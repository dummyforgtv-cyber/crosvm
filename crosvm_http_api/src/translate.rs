// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Case-by-case translation and validation from Cloud Hypervisor [`VmConfig`] to `crosvm run`
//! command-line arguments.

use std::collections::HashMap;
use std::path::Path;

use thiserror::Error;

use crate::schema::ConsoleConfig;
use crate::schema::ConsoleOutputMode;
use crate::schema::VhostMode;
use crate::schema::VmConfig;

const MIB: u64 = 1024 * 1024;

#[derive(Debug, Error)]
pub enum TranslateError {
    /// Invalid or malformed configuration values (maps to HTTP 400 Bad Request).
    #[error("invalid VM configuration: {0}")]
    Invalid(String),
    /// Cloud Hypervisor feature not supported by crosvm (maps to HTTP 501 Not Implemented).
    #[error("unsupported VM configuration: {0}")]
    Unsupported(String),
}

/// Extra launch options configured on the external `crosvm-http-api` daemon itself.
#[derive(Debug, Clone, Default)]
pub struct LaunchOptions {
    pub disable_sandbox: bool,
    pub pci_hotplug_slots: Option<u8>,
    pub vfio_isolate_hotplug: bool,
    pub extra_crosvm_args: Vec<String>,
}

/// Result of translating a [`VmConfig`] into `crosvm run` arguments.
#[derive(Debug, Clone)]
pub struct TranslatedVm {
    /// Arguments passed to `crosvm run` (excluding the `run` subcommand itself).
    pub run_args: Vec<String>,
    /// Mapping of Cloud Hypervisor disk `id` (for built-in virtio-blk disks) to crosvm's 0-based
    /// `disk_index` used by `VmRequest::DiskCommand`.
    pub disk_indices: HashMap<String, usize>,
    /// Warnings emitted for compatible-default or ignored hint fields.
    pub warnings: Vec<String>,
}

fn validate_no_nul_or_control(value: &str, field: &str) -> Result<(), TranslateError> {
    if value.is_empty() {
        return Err(TranslateError::Invalid(format!(
            "{field} must not be empty"
        )));
    }
    if value.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err(TranslateError::Invalid(format!(
            "{field} contains forbidden control characters"
        )));
    }
    Ok(())
}

/// Format a value for crosvm's `serde_keyvalue` CLI parser, quoting when needed.
fn kv_escape(value: &str) -> String {
    if value.contains([',', '=', '"', '[', ']']) {
        let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        value.to_string()
    }
}

fn translate_console(
    args: &mut Vec<String>,
    cfg: &ConsoleConfig,
    hardware: &str,
    is_console: bool,
    field_name: &str,
) -> Result<(), TranslateError> {
    if cfg.iommu {
        return Err(TranslateError::Unsupported(format!(
            "{field_name}.iommu is not supported by crosvm"
        )));
    }

    let mut parts = vec![format!("hardware={hardware}")];
    match cfg.mode {
        ConsoleOutputMode::Off => return Ok(()),
        ConsoleOutputMode::Null => {
            parts.push("type=sink".to_string());
        }
        ConsoleOutputMode::Tty => {
            parts.push("type=stdout".to_string());
        }
        ConsoleOutputMode::File => {
            let file = cfg.file.as_deref().ok_or_else(|| {
                TranslateError::Invalid(format!("{field_name}.file is required when mode=File"))
            })?;
            validate_no_nul_or_control(file, &format!("{field_name}.file"))?;
            parts.push("type=file".to_string());
            parts.push(format!("path={}", kv_escape(file)));
        }
        ConsoleOutputMode::Socket => {
            let socket = cfg.socket.as_deref().ok_or_else(|| {
                TranslateError::Invalid(format!("{field_name}.socket is required when mode=Socket"))
            })?;
            validate_no_nul_or_control(socket, &format!("{field_name}.socket"))?;
            parts.push("type=unix-stream".to_string());
            parts.push(format!("path={}", kv_escape(socket)));
            parts.push("input-unix-stream=true".to_string());
        }
        ConsoleOutputMode::Pty => {
            return Err(TranslateError::Unsupported(format!(
                "{field_name}.mode=Pty is not supported by crosvm; use Socket, File, Tty, or Null"
            )));
        }
    }
    if is_console {
        parts.push("console=true".to_string());
    }

    args.push("--serial".to_string());
    args.push(parts.join(","));
    Ok(())
}

/// Validate `cfg` and translate it into `crosvm run` arguments.
///
/// `control_socket` is passed as `--socket <PATH>`.
/// `startup_mode` controls whether `--suspended-vcpus` or `--restore <PATH> --suspended` is added.
#[derive(Debug, Clone, Copy)]
pub enum StartupMode<'a> {
    /// Start normally (vCPUs immediately running).
    Running,
    /// Create the VM and devices, holding vCPUs suspended until `VmRequest::ResumeVcpus`.
    SuspendedVcpus,
    /// Restore a snapshot and remain fully suspended until `VmRequest::ResumeVm`.
    RestoreSuspended(&'a Path),
}

pub fn translate_vm_config(
    cfg: &VmConfig,
    control_socket: &Path,
    startup_mode: StartupMode<'_>,
    launch: &LaunchOptions,
) -> Result<TranslatedVm, TranslateError> {
    let mut args: Vec<String> = Vec::new();
    let mut disk_indices = HashMap::new();
    let mut warnings = Vec::new();

    // --- Reject top-level unsupported features loudly ---
    if cfg.watchdog {
        return Err(TranslateError::Unsupported(
            "watchdog device is not supported by crosvm".to_string(),
        ));
    }
    if cfg.numa.as_ref().is_some_and(|v| !v.is_empty()) {
        return Err(TranslateError::Unsupported(
            "numa topology is not supported by crosvm".to_string(),
        ));
    }
    if cfg.vdpa.as_ref().is_some_and(|v| !v.is_empty()) {
        return Err(TranslateError::Unsupported(
            "vdpa devices are not supported by crosvm".to_string(),
        ));
    }
    if cfg.user_devices.as_ref().is_some_and(|v| !v.is_empty()) {
        return Err(TranslateError::Unsupported(
            "user_devices (vfio-user) are not supported by crosvm".to_string(),
        ));
    }
    if cfg.sgx_epc.as_ref().is_some_and(|v| !v.is_empty()) {
        return Err(TranslateError::Unsupported(
            "sgx_epc is not supported by crosvm".to_string(),
        ));
    }
    if cfg.landlock_enable || cfg.landlock_rules.as_ref().is_some_and(|v| !v.is_empty()) {
        return Err(TranslateError::Unsupported(
            "landlock is not supported by crosvm (crosvm uses Minijail/seccomp)".to_string(),
        ));
    }
    if cfg
        .rate_limit_groups
        .as_ref()
        .is_some_and(|v| !v.is_empty())
    {
        return Err(TranslateError::Unsupported(
            "rate_limit_groups are not supported by crosvm".to_string(),
        ));
    }
    if cfg.pci_segments.as_ref().is_some_and(|v| !v.is_empty()) {
        return Err(TranslateError::Unsupported(
            "pci_segments are not supported by crosvm (single PCI segment 0 only)".to_string(),
        ));
    }
    if cfg.preserved_fds.as_ref().is_some_and(|v| !v.is_empty()) {
        return Err(TranslateError::Unsupported(
            "preserved_fds are not supported by external crosvm-http-api".to_string(),
        ));
    }
    if !cfg.pvpanic {
        warnings
            .push("pvpanic=false ignored: crosvm attaches PvPanicPciDevice by default".to_string());
    }

    // --- Control socket & startup mode ---
    args.push("--socket".to_string());
    args.push(control_socket.to_string_lossy().into_owned());

    match startup_mode {
        StartupMode::Running => {}
        StartupMode::SuspendedVcpus => {
            args.push("--suspended-vcpus".to_string());
        }
        StartupMode::RestoreSuspended(path) => {
            args.push("--restore".to_string());
            args.push(path.to_string_lossy().into_owned());
            args.push("--suspended".to_string());
        }
    }

    if launch.disable_sandbox {
        args.push("--disable-sandbox".to_string());
    }
    if let Some(slots) = launch.pci_hotplug_slots {
        args.push("--pci-hotplug-slots".to_string());
        args.push(slots.to_string());
    }
    if launch.vfio_isolate_hotplug {
        args.push("--vfio-isolate-hotplug".to_string());
    }

    // --- Payload ---
    if cfg.payload.igvm.is_some() || cfg.payload.host_data.is_some() {
        return Err(TranslateError::Unsupported(
            "payload.igvm and payload.host_data are not supported by crosvm".to_string(),
        ));
    }
    if cfg.payload.kernel.is_none() && cfg.payload.firmware.is_none() {
        return Err(TranslateError::Invalid(
            "payload must specify at least kernel or firmware".to_string(),
        ));
    }
    if let Some(ref initramfs) = cfg.payload.initramfs {
        validate_no_nul_or_control(initramfs, "payload.initramfs")?;
        args.push("--initrd".to_string());
        args.push(initramfs.clone());
    }
    if let Some(ref cmdline) = cfg.payload.cmdline {
        validate_no_nul_or_control(cmdline, "payload.cmdline")?;
        args.push("-p".to_string());
        args.push(cmdline.clone());
    }

    // --- CPUs ---
    if cfg.cpus.boot_vcpus == 0 {
        return Err(TranslateError::Invalid(
            "cpus.boot_vcpus must be at least 1".to_string(),
        ));
    }
    if cfg.cpus.max_vcpus < cfg.cpus.boot_vcpus {
        return Err(TranslateError::Invalid(
            "cpus.max_vcpus must be >= cpus.boot_vcpus".to_string(),
        ));
    }
    if cfg.cpus.max_vcpus > cfg.cpus.boot_vcpus {
        return Err(TranslateError::Unsupported(
            "cpus.max_vcpus > cpus.boot_vcpus (vCPU hotplug) is not supported by crosvm"
                .to_string(),
        ));
    }
    if cfg.cpus.kvm_hyperv {
        return Err(TranslateError::Unsupported(
            "cpus.kvm_hyperv is not supported by crosvm".to_string(),
        ));
    }
    if cfg.cpus.features.amx {
        return Err(TranslateError::Unsupported(
            "cpus.features.amx is not supported by crosvm".to_string(),
        ));
    }
    if cfg.cpus.max_phys_bits.is_some() {
        warnings.push(
            "cpus.max_phys_bits ignored: crosvm auto-detects host physical address width"
                .to_string(),
        );
    }

    args.push("--cpus".to_string());
    args.push(format!("num-cores={}", cfg.cpus.boot_vcpus));

    if let Some(ref topology) = cfg.cpus.topology {
        if topology.dies_per_package != 1
            || topology.packages != 1
            || (topology.cores_per_die != 1
                && usize::from(topology.cores_per_die) * usize::from(topology.threads_per_core)
                    != usize::from(cfg.cpus.boot_vcpus))
        {
            return Err(TranslateError::Unsupported(
                "custom cpus.topology (dies/packages) is not supported by crosvm".to_string(),
            ));
        }
        if topology.threads_per_core == 1 {
            args.push("--no-smt".to_string());
        } else if topology.threads_per_core != 2 {
            return Err(TranslateError::Unsupported(format!(
                "cpus.topology.threads_per_core={} is not supported by crosvm",
                topology.threads_per_core
            )));
        }
    }

    if let Some(ref affinity) = cfg.cpus.affinity {
        if !affinity.is_empty() {
            let mut entries = Vec::with_capacity(affinity.len());
            for item in affinity {
                if item.host_cpus.is_empty() {
                    return Err(TranslateError::Invalid(format!(
                        "cpus.affinity for vcpu {} must specify at least one host CPU",
                        item.vcpu
                    )));
                }
                let host_list = item
                    .host_cpus
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                entries.push(format!("{}={host_list}", item.vcpu));
            }
            args.push("--cpu-affinity".to_string());
            args.push(entries.join(":"));
        }
    }

    if let Some(nested) = cfg.cpus.nested {
        args.push("--nested".to_string());
        args.push(if nested { "on" } else { "off" }.to_string());
    }

    // --- Memory ---
    if cfg.memory.hotplug_size.is_some()
        || cfg.memory.hotplugged_size.is_some()
        || cfg.memory.hotplug_method.is_some()
    {
        return Err(TranslateError::Unsupported(
            "memory hotplug (hotplug_size/hotplug_method) is not supported by crosvm".to_string(),
        ));
    }
    if cfg.memory.zones.as_ref().is_some_and(|v| !v.is_empty()) {
        return Err(TranslateError::Unsupported(
            "memory.zones are not supported by crosvm".to_string(),
        ));
    }
    if cfg.memory.size < MIB || !cfg.memory.size.is_multiple_of(MIB) {
        return Err(TranslateError::Invalid(
            "memory.size must be a positive multiple of 1 MiB (1048576 bytes)".to_string(),
        ));
    }
    let mem_mib = cfg.memory.size / MIB;
    args.push("--mem".to_string());
    args.push(format!("size={mem_mib}"));

    if cfg.memory.hugepages {
        args.push("--hugepages".to_string());
    }
    if cfg.memory.hugepage_size.is_some() {
        warnings.push(
            "memory.hugepage_size ignored: crosvm uses default system hugepage size".to_string(),
        );
    }
    if cfg.memory.mergeable {
        warnings.push("memory.mergeable ignored by crosvm".to_string());
    }
    if cfg.memory.prefault {
        warnings.push("memory.prefault ignored by crosvm".to_string());
    }
    if !cfg.memory.thp {
        warnings.push("memory.thp=false ignored by crosvm".to_string());
    }

    // --- Balloon ---
    match &cfg.balloon {
        None => {
            args.push("--no-balloon".to_string());
        }
        Some(balloon) => {
            if balloon.size > 0 {
                if !balloon.size.is_multiple_of(MIB) {
                    return Err(TranslateError::Invalid(
                        "balloon.size must be a multiple of 1 MiB".to_string(),
                    ));
                }
                if balloon.size >= cfg.memory.size {
                    return Err(TranslateError::Invalid(
                        "balloon.size must be smaller than memory.size".to_string(),
                    ));
                }
                let init_mem_mib = (cfg.memory.size - balloon.size) / MIB;
                args.push("--init-mem".to_string());
                args.push(init_mem_mib.to_string());
            }
            if balloon.free_page_reporting {
                args.push("--balloon-page-reporting".to_string());
            }
            if !balloon.deflate_on_oom {
                warnings.push(
                    "balloon.deflate_on_oom=false ignored: crosvm enables deflate-on-OOM by default"
                        .to_string(),
                );
            }
        }
    }

    // --- RNG ---
    match &cfg.rng {
        None => {
            args.push("--no-rng".to_string());
        }
        Some(rng) => {
            if rng.iommu {
                return Err(TranslateError::Unsupported(
                    "rng.iommu is not supported by crosvm".to_string(),
                ));
            }
            if rng.src != "/dev/urandom" {
                warnings.push(format!(
                    "rng.src={} ignored: crosvm uses built-in host entropy source",
                    rng.src
                ));
            }
        }
    }

    // --- Disks ---
    if let Some(ref disks) = cfg.disks {
        let mut builtin_disk_index = 0usize;
        for (i, disk) in disks.iter().enumerate() {
            if disk.iommu {
                return Err(TranslateError::Unsupported(format!(
                    "disks[{i}].iommu is not supported by crosvm"
                )));
            }
            if disk.pci_segment != 0 {
                return Err(TranslateError::Unsupported(format!(
                    "disks[{i}].pci_segment={} is not supported by crosvm",
                    disk.pci_segment
                )));
            }
            if disk.rate_limiter_config.is_some() || disk.rate_limit_group.is_some() {
                return Err(TranslateError::Unsupported(format!(
                    "disks[{i}] rate limiting is not supported by crosvm"
                )));
            }
            if let Some(ref img_type) = disk.image_type {
                let lower = img_type.to_ascii_lowercase();
                if !matches!(lower.as_str(), "raw" | "qcow2" | "unknown") {
                    return Err(TranslateError::Unsupported(format!(
                        "disks[{i}].image_type={img_type} is not supported by crosvm"
                    )));
                }
            }

            if disk.vhost_user {
                let socket = disk.vhost_socket.as_deref().ok_or_else(|| {
                    TranslateError::Invalid(format!(
                        "disks[{i}].vhost_socket is required when vhost_user=true"
                    ))
                })?;
                validate_no_nul_or_control(socket, &format!("disks[{i}].vhost_socket"))?;
                let mut parts = vec![
                    "type=block".to_string(),
                    format!("socket={}", kv_escape(socket)),
                ];
                if disk.queue_size != 128 {
                    parts.push(format!("max-queue-size={}", disk.queue_size));
                }
                args.push("--vhost-user".to_string());
                args.push(parts.join(","));
            } else {
                let path = disk.path.as_deref().ok_or_else(|| {
                    TranslateError::Invalid(format!(
                        "disks[{i}].path is required when vhost_user=false"
                    ))
                })?;
                validate_no_nul_or_control(path, &format!("disks[{i}].path"))?;
                let mut parts = vec![
                    format!("path={}", kv_escape(path)),
                    format!("ro={}", disk.readonly),
                    format!("direct={}", disk.direct),
                    format!("sparse={}", disk.sparse),
                ];
                if let Some(ref id) = disk.id {
                    validate_no_nul_or_control(id, &format!("disks[{i}].id"))?;
                    if disk_indices
                        .insert(id.clone(), builtin_disk_index)
                        .is_some()
                    {
                        return Err(TranslateError::Invalid(format!("duplicate disk id: {id}")));
                    }
                } else {
                    disk_indices.insert(format!("_disk{builtin_disk_index}"), builtin_disk_index);
                }
                if let Some(ref serial) = disk.serial {
                    validate_no_nul_or_control(serial, &format!("disks[{i}].serial"))?;
                    if serial.len() > 20 || !serial.is_ascii() {
                        return Err(TranslateError::Invalid(format!(
                            "disks[{i}].serial must be at most 20 ASCII characters"
                        )));
                    }
                    parts.push(format!("id={}", kv_escape(serial)));
                }
                if disk.num_queues > 1 {
                    parts.push("multiple-workers=true".to_string());
                    warnings.push(format!(
                        "disks[{i}].num_queues={} mapped to multiple-workers=true",
                        disk.num_queues
                    ));
                }
                if disk.queue_size != 128 {
                    warnings.push(format!(
                        "disks[{i}].queue_size={} ignored for built-in virtio-blk",
                        disk.queue_size
                    ));
                }
                if let Some(ref img_type) = disk.image_type {
                    if img_type.eq_ignore_ascii_case("raw") {
                        parts.push("format=raw".to_string());
                    }
                }
                args.push("--block".to_string());
                args.push(parts.join(","));
                builtin_disk_index += 1;
            }
        }
    }

    // --- Networking ---
    if let Some(ref nets) = cfg.net {
        for (i, net) in nets.iter().enumerate() {
            if net.iommu {
                return Err(TranslateError::Unsupported(format!(
                    "net[{i}].iommu is not supported by crosvm"
                )));
            }
            if net.pci_segment != 0 {
                return Err(TranslateError::Unsupported(format!(
                    "net[{i}].pci_segment={} is not supported by crosvm",
                    net.pci_segment
                )));
            }
            if net.rate_limiter_config.is_some() {
                return Err(TranslateError::Unsupported(format!(
                    "net[{i}].rate_limiter_config is not supported by crosvm"
                )));
            }
            if net.vhost_user {
                if net.vhost_mode == VhostMode::Server {
                    return Err(TranslateError::Unsupported(format!(
                        "net[{i}].vhost_mode=Server is not supported by crosvm"
                    )));
                }
                let socket = net.vhost_socket.as_deref().ok_or_else(|| {
                    TranslateError::Invalid(format!(
                        "net[{i}].vhost_socket is required when vhost_user=true"
                    ))
                })?;
                validate_no_nul_or_control(socket, &format!("net[{i}].vhost_socket"))?;
                let mut parts = vec![
                    "type=net".to_string(),
                    format!("socket={}", kv_escape(socket)),
                ];
                if net.queue_size != 256 {
                    parts.push(format!("max-queue-size={}", net.queue_size));
                }
                args.push("--vhost-user".to_string());
                args.push(parts.join(","));
            } else {
                let mut parts = Vec::new();
                if let Some(ref tap) = net.tap {
                    validate_no_nul_or_control(tap, &format!("net[{i}].tap"))?;
                    parts.push(format!("tap-name={}", kv_escape(tap)));
                    if let Some(ref mac) = net.mac {
                        validate_no_nul_or_control(mac, &format!("net[{i}].mac"))?;
                        parts.push(format!("mac={}", kv_escape(mac)));
                    }
                } else if let Some(ref fds) = net.fds {
                    if fds.len() != 1 {
                        return Err(TranslateError::Unsupported(format!(
                            "net[{i}].fds with {} entries is not supported (crosvm accepts a single tap-fd)",
                            fds.len()
                        )));
                    }
                    parts.push(format!("tap-fd={}", fds[0]));
                    if let Some(ref mac) = net.mac {
                        validate_no_nul_or_control(mac, &format!("net[{i}].mac"))?;
                        parts.push(format!("mac={}", kv_escape(mac)));
                    }
                } else if let (Some(ip), Some(mask), Some(mac)) = (&net.ip, &net.mask, &net.mac) {
                    validate_no_nul_or_control(ip, &format!("net[{i}].ip"))?;
                    validate_no_nul_or_control(mask, &format!("net[{i}].mask"))?;
                    validate_no_nul_or_control(mac, &format!("net[{i}].mac"))?;
                    parts.push(format!("host-ip={}", kv_escape(ip)));
                    parts.push(format!("netmask={}", kv_escape(mask)));
                    parts.push(format!("mac={}", kv_escape(mac)));
                } else {
                    return Err(TranslateError::Invalid(format!(
                        "net[{i}] must specify tap, fds, vhost_user+vhost_socket, or (ip, mask, mac)"
                    )));
                }

                if net.num_queues < 2 || !net.num_queues.is_multiple_of(2) {
                    return Err(TranslateError::Invalid(format!(
                        "net[{i}].num_queues must be an even integer >= 2"
                    )));
                }
                let vq_pairs = net.num_queues / 2;
                if vq_pairs > 1 {
                    parts.push(format!("vq-pairs={vq_pairs}"));
                }
                if net.queue_size != 256 {
                    warnings.push(format!(
                        "net[{i}].queue_size={} ignored for built-in virtio-net",
                        net.queue_size
                    ));
                }
                if net.mtu.is_some()
                    || net.host_mac.is_some()
                    || !net.offload_tso
                    || !net.offload_ufo
                    || !net.offload_csum
                {
                    warnings.push(format!(
                        "net[{i}] offload/mtu/host_mac hints ignored by crosvm"
                    ));
                }
                args.push("--net".to_string());
                args.push(parts.join(","));
            }
        }
    }

    // --- Serial, Virtio-Console, Debug Console ---
    translate_console(&mut args, &cfg.serial, "serial", false, "serial")?;
    translate_console(&mut args, &cfg.console, "virtio-console", true, "console")?;
    if cfg.debug_console.mode != ConsoleOutputMode::Off {
        let mut parts = vec![
            "hardware=debugcon".to_string(),
            format!("debugcon_port={}", cfg.debug_console.iobase),
        ];
        match cfg.debug_console.mode {
            ConsoleOutputMode::Off => {}
            ConsoleOutputMode::Null => parts.push("type=sink".to_string()),
            ConsoleOutputMode::Tty => parts.push("type=stdout".to_string()),
            ConsoleOutputMode::File => {
                let file = cfg.debug_console.file.as_deref().ok_or_else(|| {
                    TranslateError::Invalid(
                        "debug_console.file is required when mode=File".to_string(),
                    )
                })?;
                validate_no_nul_or_control(file, "debug_console.file")?;
                parts.push("type=file".to_string());
                parts.push(format!("path={}", kv_escape(file)));
            }
            ConsoleOutputMode::Socket | ConsoleOutputMode::Pty => {
                return Err(TranslateError::Unsupported(format!(
                    "debug_console.mode={:?} is not supported by crosvm",
                    cfg.debug_console.mode
                )));
            }
        }
        args.push("--serial".to_string());
        args.push(parts.join(","));
    }

    // --- Virtio-fs (via vhost-user) ---
    if let Some(ref fs_list) = cfg.fs {
        for (i, fs) in fs_list.iter().enumerate() {
            if fs.pci_segment != 0 {
                return Err(TranslateError::Unsupported(format!(
                    "fs[{i}].pci_segment={} is not supported by crosvm",
                    fs.pci_segment
                )));
            }
            validate_no_nul_or_control(&fs.socket, &format!("fs[{i}].socket"))?;
            let mut parts = vec![
                "type=fs".to_string(),
                format!("socket={}", kv_escape(&fs.socket)),
            ];
            if fs.queue_size != 128 {
                parts.push(format!("max-queue-size={}", fs.queue_size));
            }
            args.push("--vhost-user".to_string());
            args.push(parts.join(","));
        }
    }

    // --- PMEM ---
    if let Some(ref pmem_list) = cfg.pmem {
        for (i, pmem) in pmem_list.iter().enumerate() {
            if pmem.iommu {
                return Err(TranslateError::Unsupported(format!(
                    "pmem[{i}].iommu is not supported by crosvm"
                )));
            }
            if pmem.pci_segment != 0 {
                return Err(TranslateError::Unsupported(format!(
                    "pmem[{i}].pci_segment={} is not supported by crosvm",
                    pmem.pci_segment
                )));
            }
            validate_no_nul_or_control(&pmem.file, &format!("pmem[{i}].file"))?;
            let mut parts = vec![format!("path={}", kv_escape(&pmem.file))];
            if pmem.discard_writes {
                parts.push("ro=true".to_string());
            }
            args.push("--pmem".to_string());
            args.push(parts.join(","));
        }
    }

    // --- Vsock ---
    if let Some(ref vsock) = cfg.vsock {
        if vsock.iommu {
            return Err(TranslateError::Unsupported(
                "vsock.iommu is not supported by crosvm".to_string(),
            ));
        }
        if vsock.pci_segment != 0 {
            return Err(TranslateError::Unsupported(format!(
                "vsock.pci_segment={} is not supported by crosvm",
                vsock.pci_segment
            )));
        }
        if vsock.socket.as_deref().is_some_and(|s| !s.is_empty()) {
            return Err(TranslateError::Unsupported(
                "vsock.socket (Cloud Hypervisor hybrid-vsock Unix mux) is not supported by crosvm; omit vsock.socket to use kernel /dev/vhost-vsock".to_string(),
            ));
        }
        args.push("--vsock".to_string());
        args.push(format!("cid={}", vsock.cid));
    }

    // --- VFIO Devices ---
    let mut has_vfio = false;
    if let Some(ref devices) = cfg.devices {
        for (i, dev) in devices.iter().enumerate() {
            if dev.pci_segment != 0 {
                return Err(TranslateError::Unsupported(format!(
                    "devices[{i}].pci_segment={} is not supported by crosvm",
                    dev.pci_segment
                )));
            }
            if dev.x_nv_gpudirect_clique.is_some() {
                return Err(TranslateError::Unsupported(format!(
                    "devices[{i}].x_nv_gpudirect_clique is not supported by crosvm"
                )));
            }
            validate_no_nul_or_control(&dev.path, &format!("devices[{i}].path"))?;
            has_vfio = true;
            let mut val = kv_escape(&dev.path);
            if dev.iommu || cfg.iommu {
                val.push_str(",iommu=viommu");
            }
            args.push("--vfio".to_string());
            args.push(val);
        }
    }
    if cfg.iommu && !has_vfio {
        warnings.push(
            "iommu=true specified without VFIO devices; crosvm only attaches viommu to VFIO devices"
                .to_string(),
        );
    }

    // --- TPM ---
    if let Some(ref tpm) = cfg.tpm {
        validate_no_nul_or_control(&tpm.socket, "tpm.socket")?;
        args.push("--swtpm-socket".to_string());
        args.push(tpm.socket.clone());
    }

    // --- Platform / SMBIOS ---
    if let Some(ref platform) = cfg.platform {
        if platform.tdx {
            return Err(TranslateError::Unsupported(
                "platform.tdx is not supported by crosvm".to_string(),
            ));
        }
        if platform.sev_snp {
            return Err(TranslateError::Unsupported(
                "platform.sev_snp is not supported by crosvm".to_string(),
            ));
        }
        if platform.num_pci_segments > 1 {
            return Err(TranslateError::Unsupported(format!(
                "platform.num_pci_segments={} is not supported by crosvm",
                platform.num_pci_segments
            )));
        }
        if platform
            .iommu_segments
            .as_ref()
            .is_some_and(|v| !v.is_empty())
        {
            return Err(TranslateError::Unsupported(
                "platform.iommu_segments is not supported by crosvm".to_string(),
            ));
        }
        if platform.iommu_address_width.is_some() {
            warnings.push("platform.iommu_address_width ignored by crosvm".to_string());
        }

        let mut smbios_parts = Vec::new();
        if let Some(ref serial) = platform.serial_number {
            validate_no_nul_or_control(serial, "platform.serial_number")?;
            smbios_parts.push(format!("serial-number={}", kv_escape(serial)));
        }
        if let Some(ref uuid) = platform.uuid {
            validate_no_nul_or_control(uuid, "platform.uuid")?;
            smbios_parts.push(format!("uuid={}", kv_escape(uuid)));
        }
        if let Some(ref oem_strings) = platform.oem_strings {
            if !oem_strings.is_empty() {
                let mut escaped = Vec::with_capacity(oem_strings.len());
                for s in oem_strings {
                    validate_no_nul_or_control(s, "platform.oem_strings")?;
                    escaped.push(kv_escape(s));
                }
                smbios_parts.push(format!("oem-strings=[{}]", escaped.join(",")));
            }
        }
        if !smbios_parts.is_empty() {
            args.push("--smbios".to_string());
            args.push(smbios_parts.join(","));
        }
    }

    // --- Daemon extra pass-through args ---
    args.extend(launch.extra_crosvm_args.iter().cloned());

    // --- Boot executable (BIOS or positional KERNEL last) ---
    if let Some(ref kernel) = cfg.payload.kernel {
        validate_no_nul_or_control(kernel, "payload.kernel")?;
        if cfg.payload.firmware.is_some() {
            warnings
                .push("payload.firmware ignored when payload.kernel is also provided".to_string());
        }
        args.push(kernel.clone());
    } else if let Some(ref firmware) = cfg.payload.firmware {
        validate_no_nul_or_control(firmware, "payload.firmware")?;
        args.push("--bios".to_string());
        args.push(firmware.clone());
    }

    Ok(TranslatedVm {
        run_args: args,
        disk_indices,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::*;

    fn minimal_cfg() -> VmConfig {
        VmConfig {
            payload: PayloadConfig {
                kernel: Some("/boot/vmlinux".to_string()),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn translate_minimal_suspended_vcpus() {
        let cfg = minimal_cfg();
        let translated = translate_vm_config(
            &cfg,
            Path::new("/tmp/ctrl.sock"),
            StartupMode::SuspendedVcpus,
            &LaunchOptions::default(),
        )
        .unwrap();
        assert!(translated
            .run_args
            .windows(2)
            .any(|w| w == ["--socket", "/tmp/ctrl.sock"]));
        assert!(translated
            .run_args
            .contains(&"--suspended-vcpus".to_string()));
        assert!(translated
            .run_args
            .windows(2)
            .any(|w| w == ["--cpus", "num-cores=1"]));
        assert!(translated
            .run_args
            .windows(2)
            .any(|w| w == ["--mem", "size=512"]));
        assert!(translated.run_args.contains(&"--no-balloon".to_string()));
        assert!(translated.run_args.contains(&"--no-rng".to_string()));
        assert_eq!(
            translated.run_args.last().map(String::as_str),
            Some("/boot/vmlinux")
        );
    }

    #[test]
    fn translate_disks_net_balloon_smbios_and_track_ids() {
        let json = r#"{
            "cpus": {
                "boot_vcpus": 2,
                "max_vcpus": 2,
                "affinity": [{"vcpu": 0, "host_cpus": [0, 1]}],
                "nested": true
            },
            "memory": {"size": 1073741824, "hugepages": true},
            "payload": {
                "kernel": "/boot/vmlinux",
                "initramfs": "/boot/initrd",
                "cmdline": "console=ttyS0"
            },
            "disks": [
                {"path": "/disk0.raw", "id": "00000000-0000-0000-0000-000000000001", "serial": "rootdisk", "readonly": false, "direct": true},
                {"vhost_user": true, "vhost_socket": "/tmp/vu-blk.sock", "id": "vu0"},
                {"path": "/disk1.raw", "id": "data", "readonly": true}
            ],
            "net": [
                {"tap": "tap0", "mac": "12:34:56:78:90:ab", "num_queues": 4}
            ],
            "balloon": {"size": 268435456, "deflate_on_oom": true, "free_page_reporting": true},
            "rng": {"src": "/dev/urandom"},
            "serial": {"mode": "Socket", "socket": "/tmp/serial.sock"},
            "console": {"mode": "Off"},
            "platform": {
                "serial_number": "SN-42",
                "uuid": "11111111-2222-3333-4444-555555555555",
                "oem_strings": ["hello"]
            }
        }"#;
        let cfg: VmConfig = serde_json::from_str(json).unwrap();
        let translated = translate_vm_config(
            &cfg,
            Path::new("/tmp/ctrl.sock"),
            StartupMode::Running,
            &LaunchOptions {
                disable_sandbox: true,
                pci_hotplug_slots: Some(2),
                vfio_isolate_hotplug: true,
                extra_crosvm_args: vec![],
            },
        )
        .unwrap();

        // vhost-user disk does not increment built-in disk index; arbitrary-length UUID `id` is
        // tracked in the HTTP API while `serial` maps to crosvm's 20-byte `--block id=`.
        assert_eq!(
            translated
                .disk_indices
                .get("00000000-0000-0000-0000-000000000001"),
            Some(&0)
        );
        assert_eq!(translated.disk_indices.get("data"), Some(&1));
        assert!(!translated.disk_indices.contains_key("vu0"));
        assert!(translated.run_args.windows(2).any(|w| w
            == [
                "--block",
                "path=/disk0.raw,ro=false,direct=true,sparse=true,id=rootdisk"
            ]));
        assert!(translated.run_args.windows(2).any(|w| w
            == [
                "--block",
                "path=/disk1.raw,ro=true,direct=false,sparse=true"
            ]));

        assert!(translated
            .run_args
            .windows(2)
            .any(|w| w == ["--init-mem", "768"]));
        assert!(translated
            .run_args
            .contains(&"--balloon-page-reporting".to_string()));
        assert!(translated
            .run_args
            .windows(2)
            .any(|w| w == ["--cpu-affinity", "0=0,1"]));
        assert!(translated
            .run_args
            .windows(2)
            .any(|w| w == ["--nested", "on"]));
        assert!(translated
            .run_args
            .windows(2)
            .any(|w| w == ["--net", "tap-name=tap0,mac=12:34:56:78:90:ab,vq-pairs=2"]));
        assert!(translated.run_args.windows(2).any(|w| w
            == [
                "--smbios",
                "serial-number=SN-42,uuid=11111111-2222-3333-4444-555555555555,oem-strings=[hello]"
            ]));
    }

    #[test]
    fn reject_unsupported_features_case_by_case() {
        // max_vcpus > boot_vcpus
        let mut cfg = minimal_cfg();
        cfg.cpus.max_vcpus = 4;
        assert!(matches!(
            translate_vm_config(
                &cfg,
                Path::new("/tmp/s"),
                StartupMode::Running,
                &Default::default()
            ),
            Err(TranslateError::Unsupported(_))
        ));

        // memory hotplug
        let mut cfg = minimal_cfg();
        cfg.memory.hotplug_size = Some(1024 * MIB);
        assert!(matches!(
            translate_vm_config(
                &cfg,
                Path::new("/tmp/s"),
                StartupMode::Running,
                &Default::default()
            ),
            Err(TranslateError::Unsupported(_))
        ));

        // watchdog
        let mut cfg = minimal_cfg();
        cfg.watchdog = true;
        assert!(matches!(
            translate_vm_config(
                &cfg,
                Path::new("/tmp/s"),
                StartupMode::Running,
                &Default::default()
            ),
            Err(TranslateError::Unsupported(_))
        ));

        // platform.tdx
        let mut cfg = minimal_cfg();
        cfg.platform = Some(PlatformConfig {
            tdx: true,
            ..Default::default()
        });
        assert!(matches!(
            translate_vm_config(
                &cfg,
                Path::new("/tmp/s"),
                StartupMode::Running,
                &Default::default()
            ),
            Err(TranslateError::Unsupported(_))
        ));

        // Pty console mode
        let mut cfg = minimal_cfg();
        cfg.serial.mode = ConsoleOutputMode::Pty;
        assert!(matches!(
            translate_vm_config(
                &cfg,
                Path::new("/tmp/s"),
                StartupMode::Running,
                &Default::default()
            ),
            Err(TranslateError::Unsupported(_))
        ));

        // vsock with CH hybrid socket
        let mut cfg = minimal_cfg();
        cfg.vsock = Some(VsockConfig {
            cid: 3,
            socket: Some("/tmp/vsock.sock".to_string()),
            iommu: false,
            pci_segment: 0,
            id: None,
        });
        assert!(matches!(
            translate_vm_config(
                &cfg,
                Path::new("/tmp/s"),
                StartupMode::Running,
                &Default::default()
            ),
            Err(TranslateError::Unsupported(_))
        ));
    }
}

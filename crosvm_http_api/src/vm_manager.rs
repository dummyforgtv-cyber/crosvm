// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! VM lifecycle state machine, child `crosvm` process supervision, and `vm_control` IPC driver.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Child;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;
use std::time::Instant;

use thiserror::Error;
use vm_control::BalloonControlCommand;
use vm_control::DeviceControlRequest;
use vm_control::DiskControlCommand;
use vm_control::HotPlugDeviceInfo;
use vm_control::HotPlugDeviceType;
use vm_control::NetControlCommand;
use vm_control::SnapshotCommand;
use vm_control::SwapCommand;
use vm_control::VmRequest;
use vm_control::VmResponse;

use crate::http::HttpStatus;
use crate::schema::DeviceConfig;
use crate::schema::DeviceNode;
use crate::schema::NetConfig;
use crate::schema::PayloadConfig;
use crate::schema::PciDeviceInfo;
use crate::schema::RestoreConfig;
use crate::schema::VmConfig;
use crate::schema::VmCounters;
use crate::schema::VmInfo;
use crate::schema::VmRemoveDevice;
use crate::schema::VmResize;
use crate::schema::VmResizeDisk;
use crate::schema::VmSnapshotConfig;
use crate::schema::VmState;
use crate::schema::VmmPingResponse;
use crate::translate::translate_vm_config;
use crate::translate::LaunchOptions;
use crate::translate::StartupMode;
use crate::translate::TranslateError;

const CONTROL_SOCKET_READY_TIMEOUT: Duration = Duration::from_secs(30);
const CONTROL_SOCKET_POLL_INTERVAL: Duration = Duration::from_millis(25);
const CHILD_EXIT_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const SNAPSHOT_CONFIG_FILENAME: &str = "config.json";
const SNAPSHOT_SUBDIR_NAME: &str = "crosvm_snapshot";

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    NotImplemented(String),
    #[error("{0}")]
    Internal(String),
}

impl ApiError {
    pub fn status(&self) -> HttpStatus {
        match self {
            Self::BadRequest(_) => HttpStatus::BadRequest,
            Self::NotFound(_) => HttpStatus::NotFound,
            Self::Conflict(_) => HttpStatus::Conflict,
            Self::NotImplemented(_) => HttpStatus::NotImplemented,
            Self::Internal(_) => HttpStatus::InternalServerError,
        }
    }
}

impl From<TranslateError> for ApiError {
    fn from(err: TranslateError) -> Self {
        match err {
            TranslateError::Invalid(msg) => Self::BadRequest(msg),
            TranslateError::Unsupported(msg) => Self::NotImplemented(msg),
        }
    }
}

/// Handle to a supervised `crosvm` child process.
pub trait ManagedChild: Send {
    fn id(&self) -> u32;
    fn try_wait(&mut self) -> std::io::Result<Option<i32>>;
    fn kill_and_reap(&mut self);
}

struct ProcessChild {
    child: Child,
}

impl ManagedChild for ProcessChild {
    fn id(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> std::io::Result<Option<i32>> {
        self.child
            .try_wait()
            .map(|opt| opt.map(|status| status.code().unwrap_or(-1)))
    }

    fn kill_and_reap(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Abstraction over spawning `crosvm` and speaking `vm_control` IPC so tests can inject a mock.
pub trait VmmDriver: Send + Sync {
    fn spawn_crosvm(
        &self,
        args: &[String],
        control_socket: &Path,
    ) -> Result<Box<dyn ManagedChild>, ApiError>;

    fn send_request(
        &self,
        control_socket: &Path,
        request: &VmRequest,
    ) -> Result<VmResponse, ApiError>;

    fn wait_until_ready(
        &self,
        control_socket: &Path,
        child: &mut dyn ManagedChild,
    ) -> Result<(), ApiError> {
        let deadline = Instant::now() + CONTROL_SOCKET_READY_TIMEOUT;
        loop {
            if let Ok(Some(code)) = child.try_wait() {
                return Err(ApiError::Internal(format!(
                    "crosvm exited prematurely with status {code} before control socket became ready"
                )));
            }
            if control_socket.exists()
                && matches!(
                    self.send_request(control_socket, &VmRequest::VcpuPidTid),
                    Ok(VmResponse::VcpuPidTidResponse { .. })
                )
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(ApiError::Internal(format!(
                    "timed out waiting for crosvm control socket {}",
                    control_socket.display()
                )));
            }
            thread::sleep(CONTROL_SOCKET_POLL_INTERVAL);
        }
    }
}

/// Production driver backed by the `crosvm` binary and `vm_control::client::handle_request`.
pub struct CrosvmDriver {
    crosvm_bin: PathBuf,
}

impl CrosvmDriver {
    pub fn new(crosvm_bin: PathBuf) -> Self {
        Self { crosvm_bin }
    }
}

impl VmmDriver for CrosvmDriver {
    fn spawn_crosvm(
        &self,
        args: &[String],
        control_socket: &Path,
    ) -> Result<Box<dyn ManagedChild>, ApiError> {
        if control_socket.exists() {
            let _ = fs::remove_file(control_socket);
        }
        let child = Command::new(&self.crosvm_bin)
            .arg("run")
            .args(args)
            .spawn()
            .map_err(|e| {
                ApiError::Internal(format!(
                    "failed to spawn {}: {e}",
                    self.crosvm_bin.display()
                ))
            })?;
        Ok(Box::new(ProcessChild { child }))
    }

    fn send_request(
        &self,
        control_socket: &Path,
        request: &VmRequest,
    ) -> Result<VmResponse, ApiError> {
        #[cfg(unix)]
        {
            vm_control::client::handle_request(request, control_socket).map_err(|()| {
                ApiError::Internal(format!(
                    "vm_control request failed on {}",
                    control_socket.display()
                ))
            })
        }
        #[cfg(not(unix))]
        {
            let _ = (control_socket, request);
            Err(ApiError::NotImplemented(
                "vm_control Unix socket client is only supported on Unix".to_string(),
            ))
        }
    }
}

#[derive(Debug, Clone)]
enum HotpluggedDevice {
    Net { bus: u8 },
    Vfio { path: PathBuf },
}

enum OperatingMode {
    Managed {
        control_socket: PathBuf,
        launch: LaunchOptions,
    },
    Attached {
        control_socket: PathBuf,
    },
}

struct VmSlot {
    state: Option<VmState>,
    config: Option<VmConfig>,
    child: Option<Box<dyn ManagedChild>>,
    disk_indices: HashMap<String, usize>,
    hotplugged_devices: BTreeMap<String, HotpluggedDevice>,
    next_device_seq: u64,
}

impl VmSlot {
    fn empty() -> Self {
        Self {
            state: None,
            config: None,
            child: None,
            disk_indices: HashMap::new(),
            hotplugged_devices: BTreeMap::new(),
            next_device_seq: 0,
        }
    }

    fn attached() -> Self {
        Self {
            state: Some(VmState::Running),
            config: Some(VmConfig {
                payload: PayloadConfig::default(),
                ..Default::default()
            }),
            child: None,
            disk_indices: HashMap::new(),
            hotplugged_devices: BTreeMap::new(),
            next_device_seq: 0,
        }
    }

    /// Reconcile the tracked VM state with the child process if it exited on its own.
    fn reconcile_child(&mut self) {
        let exited = match self.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(Some(_))),
            None => false,
        };
        if exited {
            self.child = None;
            if matches!(
                self.state,
                Some(VmState::Created | VmState::Running | VmState::Paused)
            ) {
                self.state = Some(VmState::Shutdown);
            }
        }
    }

    fn next_id(&mut self, prefix: &str) -> String {
        loop {
            let candidate = format!("{prefix}{}", self.next_device_seq);
            self.next_device_seq += 1;
            if !self.hotplugged_devices.contains_key(&candidate) {
                return candidate;
            }
        }
    }
}

/// Thread-safe VM manager backing the HTTP router.
pub struct VmManager {
    driver: Arc<dyn VmmDriver>,
    mode: OperatingMode,
    slot: Mutex<VmSlot>,
    shutdown_flag: Arc<AtomicBool>,
}

impl VmManager {
    pub fn new_managed(
        driver: Arc<dyn VmmDriver>,
        control_socket: PathBuf,
        launch: LaunchOptions,
        shutdown_flag: Arc<AtomicBool>,
    ) -> Self {
        Self {
            driver,
            mode: OperatingMode::Managed {
                control_socket,
                launch,
            },
            slot: Mutex::new(VmSlot::empty()),
            shutdown_flag,
        }
    }

    pub fn new_attached(
        driver: Arc<dyn VmmDriver>,
        control_socket: PathBuf,
        shutdown_flag: Arc<AtomicBool>,
    ) -> Self {
        Self {
            driver,
            mode: OperatingMode::Attached { control_socket },
            slot: Mutex::new(VmSlot::attached()),
            shutdown_flag,
        }
    }

    fn control_socket(&self) -> &Path {
        match &self.mode {
            OperatingMode::Managed { control_socket, .. }
            | OperatingMode::Attached { control_socket } => control_socket,
        }
    }

    fn is_attached(&self) -> bool {
        matches!(self.mode, OperatingMode::Attached { .. })
    }

    fn stop_child_locked(&self, slot: &mut VmSlot) {
        if let Some(mut child) = slot.child.take() {
            let _ = self
                .driver
                .send_request(self.control_socket(), &VmRequest::Exit);
            let deadline = Instant::now() + CHILD_EXIT_WAIT_TIMEOUT;
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(CONTROL_SOCKET_POLL_INTERVAL);
                    }
                    _ => {
                        child.kill_and_reap();
                        break;
                    }
                }
            }
            if !self.is_attached() {
                let _ = fs::remove_file(self.control_socket());
            }
        } else if self.is_attached() {
            let _ = self
                .driver
                .send_request(self.control_socket(), &VmRequest::Exit);
        }
    }

    pub fn vmm_ping(&self) -> VmmPingResponse {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        let pid = slot
            .child
            .as_ref()
            .map(|c| i64::from(c.id()))
            .unwrap_or_else(|| i64::from(std::process::id()));
        let mut features = vec![
            "crosvm-external-http-api".to_string(),
            "balloon".to_string(),
            "snapshot".to_string(),
            "disk-resize".to_string(),
        ];
        if matches!(
            &self.mode,
            OperatingMode::Managed {
                launch: LaunchOptions {
                    pci_hotplug_slots: Some(_),
                    ..
                },
                ..
            }
        ) {
            features.push("pci-hotplug".to_string());
        }
        VmmPingResponse {
            build_version: format!("crosvm-http-api {}", env!("CARGO_PKG_VERSION")),
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid,
            features,
        }
    }

    pub fn vmm_shutdown(&self) -> Result<(), ApiError> {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        if !self.is_attached() {
            self.stop_child_locked(&mut slot);
            slot.state = None;
            slot.config = None;
            slot.disk_indices.clear();
            slot.hotplugged_devices.clear();
        }
        self.shutdown_flag.store(true, Ordering::Release);
        Ok(())
    }

    pub fn vm_create(&self, cfg: VmConfig) -> Result<(), ApiError> {
        let OperatingMode::Managed {
            control_socket,
            launch,
        } = &self.mode
        else {
            return Err(ApiError::Conflict(
                "vm.create is not supported in attach mode".to_string(),
            ));
        };

        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        if slot.state.is_some() {
            return Err(ApiError::Conflict("VM is already created".to_string()));
        }

        let translated =
            translate_vm_config(&cfg, control_socket, StartupMode::SuspendedVcpus, launch)?;
        for warning in &translated.warnings {
            log::warn!("vm.create: {warning}");
        }

        let mut child = self
            .driver
            .spawn_crosvm(&translated.run_args, control_socket)?;
        if let Err(err) = self.driver.wait_until_ready(control_socket, child.as_mut()) {
            child.kill_and_reap();
            let _ = fs::remove_file(control_socket);
            return Err(err);
        }

        slot.state = Some(VmState::Created);
        slot.config = Some(cfg);
        slot.child = Some(child);
        slot.disk_indices = translated.disk_indices;
        slot.hotplugged_devices.clear();
        Ok(())
    }

    pub fn vm_boot(&self) -> Result<(), ApiError> {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        match slot.state {
            Some(VmState::Created) => {
                expect_ok(
                    self.driver
                        .send_request(self.control_socket(), &VmRequest::ResumeVcpus)?,
                )?;
                slot.state = Some(VmState::Running);
                Ok(())
            }
            Some(VmState::Shutdown) => {
                let OperatingMode::Managed {
                    control_socket,
                    launch,
                } = &self.mode
                else {
                    return Err(ApiError::Conflict(
                        "cannot re-boot a shut-down VM in attach mode".to_string(),
                    ));
                };
                let cfg = slot.config.clone().ok_or_else(|| {
                    ApiError::Conflict("VM configuration is not available".to_string())
                })?;
                let translated =
                    translate_vm_config(&cfg, control_socket, StartupMode::Running, launch)?;
                let mut child = self
                    .driver
                    .spawn_crosvm(&translated.run_args, control_socket)?;
                if let Err(err) = self.driver.wait_until_ready(control_socket, child.as_mut()) {
                    child.kill_and_reap();
                    let _ = fs::remove_file(control_socket);
                    return Err(err);
                }
                slot.child = Some(child);
                slot.disk_indices = translated.disk_indices;
                slot.hotplugged_devices.clear();
                slot.state = Some(VmState::Running);
                Ok(())
            }
            Some(state) => Err(ApiError::Conflict(format!(
                "cannot boot VM in state {state:?}"
            ))),
            None => Err(ApiError::Conflict("VM has not been created".to_string())),
        }
    }

    pub fn vm_shutdown(&self) -> Result<(), ApiError> {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        match slot.state {
            Some(VmState::Running | VmState::Paused) => {
                self.stop_child_locked(&mut slot);
                slot.hotplugged_devices.clear();
                slot.state = Some(VmState::Shutdown);
                Ok(())
            }
            Some(state) => Err(ApiError::Conflict(format!(
                "cannot shutdown VM in state {state:?}"
            ))),
            None => Err(ApiError::Conflict("VM has not been created".to_string())),
        }
    }

    pub fn vm_delete(&self) -> Result<(), ApiError> {
        if self.is_attached() {
            return Err(ApiError::NotImplemented(
                "vm.delete is not supported in attach mode".to_string(),
            ));
        }
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        if slot.state.is_none() {
            return Err(ApiError::Conflict("VM has not been created".to_string()));
        }
        self.stop_child_locked(&mut slot);
        slot.state = None;
        slot.config = None;
        slot.disk_indices.clear();
        slot.hotplugged_devices.clear();
        Ok(())
    }

    pub fn vm_reboot(&self) -> Result<(), ApiError> {
        let OperatingMode::Managed {
            control_socket,
            launch,
        } = &self.mode
        else {
            return Err(ApiError::NotImplemented(
                "vm.reboot requires managed mode (crosvm has no in-place reset VmRequest)"
                    .to_string(),
            ));
        };
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        match slot.state {
            Some(VmState::Running | VmState::Paused) => {
                let cfg = slot.config.clone().ok_or_else(|| {
                    ApiError::Conflict("VM configuration is not available".to_string())
                })?;
                self.stop_child_locked(&mut slot);
                let translated =
                    translate_vm_config(&cfg, control_socket, StartupMode::Running, launch)?;
                let mut child = self
                    .driver
                    .spawn_crosvm(&translated.run_args, control_socket)?;
                if let Err(err) = self.driver.wait_until_ready(control_socket, child.as_mut()) {
                    child.kill_and_reap();
                    let _ = fs::remove_file(control_socket);
                    slot.state = Some(VmState::Shutdown);
                    return Err(err);
                }
                slot.child = Some(child);
                slot.disk_indices = translated.disk_indices;
                slot.hotplugged_devices.clear();
                slot.state = Some(VmState::Running);
                Ok(())
            }
            Some(state) => Err(ApiError::Conflict(format!(
                "cannot reboot VM in state {state:?}"
            ))),
            None => Err(ApiError::Conflict("VM has not been created".to_string())),
        }
    }

    pub fn vm_pause(&self) -> Result<(), ApiError> {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        match slot.state {
            Some(VmState::Running) => {
                expect_ok(
                    self.driver
                        .send_request(self.control_socket(), &VmRequest::SuspendVm)?,
                )?;
                slot.state = Some(VmState::Paused);
                Ok(())
            }
            Some(state) => Err(ApiError::Conflict(format!(
                "cannot pause VM in state {state:?}"
            ))),
            None => Err(ApiError::Conflict("VM has not been created".to_string())),
        }
    }

    pub fn vm_resume(&self) -> Result<(), ApiError> {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        match slot.state {
            Some(VmState::Paused) => {
                expect_ok(
                    self.driver
                        .send_request(self.control_socket(), &VmRequest::ResumeVm)?,
                )?;
                slot.state = Some(VmState::Running);
                Ok(())
            }
            Some(state) => Err(ApiError::Conflict(format!(
                "cannot resume VM in state {state:?}"
            ))),
            None => Err(ApiError::Conflict("VM has not been created".to_string())),
        }
    }

    pub fn vm_power_button(&self) -> Result<(), ApiError> {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        match slot.state {
            Some(VmState::Running) => expect_ok(
                self.driver
                    .send_request(self.control_socket(), &VmRequest::Powerbtn)?,
            ),
            Some(state) => Err(ApiError::Conflict(format!(
                "cannot press power button in state {state:?}"
            ))),
            None => Err(ApiError::Conflict("VM has not been created".to_string())),
        }
    }

    pub fn vm_info(&self) -> Result<VmInfo, ApiError> {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        let state = slot
            .state
            .ok_or_else(|| ApiError::NotFound("VM has not been created".to_string()))?;
        let config = slot
            .config
            .clone()
            .ok_or_else(|| ApiError::NotFound("VM configuration not available".to_string()))?;

        let memory_actual_size = if matches!(state, VmState::Running | VmState::Paused) {
            if config.balloon.is_some() || self.is_attached() {
                match self.driver.send_request(
                    self.control_socket(),
                    &VmRequest::BalloonCommand(BalloonControlCommand::Stats {}),
                ) {
                    Ok(VmResponse::BalloonStats { balloon_actual, .. }) => {
                        Some(config.memory.size.saturating_sub(balloon_actual))
                    }
                    _ => Some(config.memory.size),
                }
            } else {
                Some(config.memory.size)
            }
        } else {
            Some(config.memory.size)
        };

        let device_tree = if slot.hotplugged_devices.is_empty() {
            None
        } else {
            let mut tree = BTreeMap::new();
            for (id, dev) in &slot.hotplugged_devices {
                let pci_bdf = match dev {
                    HotpluggedDevice::Net { bus } => Some(format!("0000:{bus:02x}:00.0")),
                    HotpluggedDevice::Vfio { .. } => None,
                };
                tree.insert(
                    id.clone(),
                    DeviceNode {
                        id: Some(id.clone()),
                        resources: None,
                        children: None,
                        pci_bdf,
                    },
                );
            }
            Some(tree)
        };

        Ok(VmInfo {
            config,
            state,
            memory_actual_size,
            device_tree,
        })
    }

    pub fn vm_counters(&self) -> Result<VmCounters, ApiError> {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        let state = slot
            .state
            .ok_or_else(|| ApiError::NotFound("VM has not been created".to_string()))?;
        if !matches!(state, VmState::Running | VmState::Paused) {
            return Ok(VmCounters::new());
        }

        let mut counters = VmCounters::new();

        if let Ok(VmResponse::BalloonStats {
            stats,
            balloon_actual,
        }) = self.driver.send_request(
            self.control_socket(),
            &VmRequest::BalloonCommand(BalloonControlCommand::Stats {}),
        ) {
            let mut map = BTreeMap::new();
            map.insert("balloon_actual".to_string(), balloon_actual as i64);
            if let Some(v) = stats.swap_in {
                map.insert("swap_in".to_string(), v as i64);
            }
            if let Some(v) = stats.swap_out {
                map.insert("swap_out".to_string(), v as i64);
            }
            if let Some(v) = stats.major_faults {
                map.insert("major_faults".to_string(), v as i64);
            }
            if let Some(v) = stats.minor_faults {
                map.insert("minor_faults".to_string(), v as i64);
            }
            if let Some(v) = stats.free_memory {
                map.insert("free_memory".to_string(), v as i64);
            }
            if let Some(v) = stats.total_memory {
                map.insert("total_memory".to_string(), v as i64);
            }
            if let Some(v) = stats.available_memory {
                map.insert("available_memory".to_string(), v as i64);
            }
            if let Some(v) = stats.disk_caches {
                map.insert("disk_caches".to_string(), v as i64);
            }
            counters.insert("balloon".to_string(), map);
        }

        if let Ok(VmResponse::SwapStatus(status)) = self
            .driver
            .send_request(self.control_socket(), &VmRequest::Swap(SwapCommand::Status))
        {
            let mut map = BTreeMap::new();
            map.insert(
                "resident_pages".to_string(),
                status.metrics.resident_pages as i64,
            );
            map.insert(
                "copied_from_file_pages".to_string(),
                status.metrics.copied_from_file_pages as i64,
            );
            map.insert(
                "copied_from_staging_pages".to_string(),
                status.metrics.copied_from_staging_pages as i64,
            );
            map.insert(
                "zeroed_pages".to_string(),
                status.metrics.zeroed_pages as i64,
            );
            map.insert(
                "staging_pages".to_string(),
                status.metrics.staging_pages as i64,
            );
            map.insert("swap_pages".to_string(), status.metrics.swap_pages as i64);
            counters.insert("swap".to_string(), map);
        }

        Ok(counters)
    }

    pub fn vm_resize(&self, req: VmResize) -> Result<(), ApiError> {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        match slot.state {
            Some(VmState::Running | VmState::Paused) => {}
            Some(state) => {
                return Err(ApiError::Conflict(format!(
                    "cannot resize VM in state {state:?}"
                )));
            }
            None => return Err(ApiError::Conflict("VM has not been created".to_string())),
        }

        if req.desired_vcpus.is_some() {
            return Err(ApiError::NotImplemented(
                "desired_vcpus (vCPU hotplug) is not supported by crosvm".to_string(),
            ));
        }
        if req.desired_ram.is_some() {
            return Err(ApiError::NotImplemented(
                "desired_ram (virtio-mem / ACPI RAM hotplug) is not supported by crosvm; use desired_balloon"
                    .to_string(),
            ));
        }
        let desired_balloon = req.desired_balloon.ok_or_else(|| {
            ApiError::BadRequest("vm.resize requires desired_balloon".to_string())
        })?;

        expect_ok(self.driver.send_request(
            self.control_socket(),
            &VmRequest::BalloonCommand(BalloonControlCommand::Adjust {
                num_bytes: desired_balloon,
                wait_for_success: false,
            }),
        )?)
    }

    pub fn vm_resize_disk(&self, req: VmResizeDisk) -> Result<(), ApiError> {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        match slot.state {
            Some(VmState::Running | VmState::Paused) => {}
            Some(state) => {
                return Err(ApiError::Conflict(format!(
                    "cannot resize disk in state {state:?}"
                )));
            }
            None => return Err(ApiError::Conflict("VM has not been created".to_string())),
        }

        let disk_index = match slot.disk_indices.get(&req.id).copied() {
            Some(idx) => idx,
            None if self.is_attached() => req
                .id
                .strip_prefix("_disk")
                .or_else(|| req.id.strip_prefix("disk"))
                .unwrap_or(&req.id)
                .parse::<usize>()
                .map_err(|_| {
                    ApiError::NotFound(format!(
                        "unknown disk id '{}' (in attach mode, pass numeric index or diskN)",
                        req.id
                    ))
                })?,
            None => {
                return Err(ApiError::NotFound(format!("unknown disk id '{}'", req.id)));
            }
        };

        expect_ok(self.driver.send_request(
            self.control_socket(),
            &VmRequest::DiskCommand {
                disk_index,
                command: DiskControlCommand::Resize { new_size: req.size },
            },
        )?)
    }

    pub fn vm_snapshot(&self, req: VmSnapshotConfig) -> Result<(), ApiError> {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        match slot.state {
            Some(VmState::Paused) => {}
            Some(state) => {
                return Err(ApiError::Conflict(format!(
                    "VM must be Paused before vm.snapshot (current state: {state:?})"
                )));
            }
            None => return Err(ApiError::Conflict("VM has not been created".to_string())),
        }

        let dest_dir = parse_file_url(&req.destination_url)?;
        fs::create_dir_all(&dest_dir).map_err(|e| {
            ApiError::Internal(format!(
                "failed to create snapshot directory {}: {e}",
                dest_dir.display()
            ))
        })?;
        let snapshot_path = dest_dir.join(SNAPSHOT_SUBDIR_NAME);
        if snapshot_path.exists() {
            return Err(ApiError::Conflict(format!(
                "snapshot already exists at {}",
                snapshot_path.display()
            )));
        }

        expect_ok(self.driver.send_request(
            self.control_socket(),
            &VmRequest::Snapshot(SnapshotCommand::Take {
                snapshot_path,
                compress_memory: false,
                encrypt: false,
            }),
        )?)?;

        if let Some(ref cfg) = slot.config {
            let cfg_bytes = serde_json::to_vec_pretty(cfg)
                .map_err(|e| ApiError::Internal(format!("failed to serialize VmConfig: {e}")))?;
            fs::write(dest_dir.join(SNAPSHOT_CONFIG_FILENAME), cfg_bytes).map_err(|e| {
                ApiError::Internal(format!(
                    "failed to write snapshot config.json in {}: {e}",
                    dest_dir.display()
                ))
            })?;
        }

        Ok(())
    }

    pub fn vm_restore(&self, req: RestoreConfig) -> Result<(), ApiError> {
        let OperatingMode::Managed {
            control_socket,
            launch,
        } = &self.mode
        else {
            return Err(ApiError::NotImplemented(
                "vm.restore is only supported in managed mode".to_string(),
            ));
        };
        if req.net_fds.as_ref().is_some_and(|v| !v.is_empty()) {
            return Err(ApiError::NotImplemented(
                "restore net_fds override is not supported by crosvm".to_string(),
            ));
        }

        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        if slot.state.is_some() {
            return Err(ApiError::Conflict(
                "cannot restore when a VM is already created".to_string(),
            ));
        }

        let src_dir = parse_file_url(&req.source_url)?;
        let cfg_path = src_dir.join(SNAPSHOT_CONFIG_FILENAME);
        let snapshot_path = src_dir.join(SNAPSHOT_SUBDIR_NAME);
        if !cfg_path.is_file() || !snapshot_path.is_dir() {
            return Err(ApiError::NotFound(format!(
                "snapshot directory {} is missing {} or {}",
                src_dir.display(),
                SNAPSHOT_CONFIG_FILENAME,
                SNAPSHOT_SUBDIR_NAME
            )));
        }

        let cfg_bytes = fs::read(&cfg_path).map_err(|e| {
            ApiError::Internal(format!("failed to read {}: {e}", cfg_path.display()))
        })?;
        let cfg: VmConfig = serde_json::from_slice(&cfg_bytes)
            .map_err(|e| ApiError::BadRequest(format!("invalid snapshot config.json: {e}")))?;

        let translated = translate_vm_config(
            &cfg,
            control_socket,
            StartupMode::RestoreSuspended(&snapshot_path),
            launch,
        )?;
        let mut child = self
            .driver
            .spawn_crosvm(&translated.run_args, control_socket)?;
        if let Err(err) = self.driver.wait_until_ready(control_socket, child.as_mut()) {
            child.kill_and_reap();
            let _ = fs::remove_file(control_socket);
            return Err(err);
        }

        slot.state = Some(VmState::Paused);
        slot.config = Some(cfg);
        slot.child = Some(child);
        slot.disk_indices = translated.disk_indices;
        slot.hotplugged_devices.clear();
        Ok(())
    }

    pub fn vm_add_net(&self, cfg: NetConfig) -> Result<PciDeviceInfo, ApiError> {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        match slot.state {
            Some(VmState::Running | VmState::Paused) => {}
            Some(state) => {
                return Err(ApiError::Conflict(format!(
                    "cannot hotplug network device in state {state:?}"
                )));
            }
            None => return Err(ApiError::Conflict("VM has not been created".to_string())),
        }

        if cfg.vhost_user || cfg.vhost_socket.is_some() {
            return Err(ApiError::NotImplemented(
                "vhost-user-net hotplug is not supported by crosvm vm_control".to_string(),
            ));
        }
        if cfg.fds.is_some() || cfg.ip.is_some() || cfg.mask.is_some() {
            return Err(ApiError::NotImplemented(
                "only TAP name hotplug (tap field) is supported by crosvm HotPlugNetCommand"
                    .to_string(),
            ));
        }
        if cfg.mac.is_some() || cfg.num_queues != 2 || cfg.iommu || cfg.pci_segment != 0 {
            return Err(ApiError::NotImplemented(
                "custom mac, num_queues, iommu, or pci_segment on hotplugged net devices is not supported by crosvm HotPlugNetCommand".to_string(),
            ));
        }
        if cfg.rate_limiter_config.is_some() {
            return Err(ApiError::NotImplemented(
                "rate_limiter_config is not supported by crosvm".to_string(),
            ));
        }
        let tap_name = cfg.tap.ok_or_else(|| {
            ApiError::BadRequest("vm.add-net requires 'tap' interface name".to_string())
        })?;
        if tap_name.is_empty() {
            return Err(ApiError::BadRequest(
                "tap name must not be empty".to_string(),
            ));
        }

        let id = match cfg.id {
            Some(id) => {
                if slot.hotplugged_devices.contains_key(&id) {
                    return Err(ApiError::Conflict(format!("duplicate device id '{id}'")));
                }
                id
            }
            None => slot.next_id("_net"),
        };

        let resp = self.driver.send_request(
            self.control_socket(),
            &VmRequest::HotPlugNetCommand(NetControlCommand::AddTap(tap_name)),
        )?;
        let bus = match resp {
            VmResponse::PciHotPlugResponse { bus } => bus,
            VmResponse::ErrString(msg) => return Err(ApiError::Internal(msg)),
            VmResponse::Err(e) => return Err(ApiError::Internal(format!("crosvm error: {e}"))),
            other => {
                return Err(ApiError::Internal(format!(
                    "unexpected response from crosvm: {other}"
                )));
            }
        };

        slot.hotplugged_devices
            .insert(id.clone(), HotpluggedDevice::Net { bus });

        Ok(PciDeviceInfo {
            id,
            bdf: format!("0000:{bus:02x}:00.0"),
        })
    }

    pub fn vm_add_device(&self, cfg: DeviceConfig) -> Result<PciDeviceInfo, ApiError> {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        match slot.state {
            Some(VmState::Running | VmState::Paused) => {}
            Some(state) => {
                return Err(ApiError::Conflict(format!(
                    "cannot hotplug VFIO device in state {state:?}"
                )));
            }
            None => return Err(ApiError::Conflict("VM has not been created".to_string())),
        }

        if cfg.pci_segment != 0 || cfg.x_nv_gpudirect_clique.is_some() {
            return Err(ApiError::NotImplemented(
                "pci_segment and x_nv_gpudirect_clique are not supported by crosvm".to_string(),
            ));
        }
        if cfg.path.is_empty() {
            return Err(ApiError::BadRequest(
                "vm.add-device requires non-empty sysfs path".to_string(),
            ));
        }

        let id = match cfg.id {
            Some(id) => {
                if slot.hotplugged_devices.contains_key(&id) {
                    return Err(ApiError::Conflict(format!("duplicate device id '{id}'")));
                }
                id
            }
            None => slot.next_id("_vfio"),
        };

        let path = PathBuf::from(&cfg.path);
        expect_ok(self.driver.send_request(
            self.control_socket(),
            &VmRequest::DeviceControl(DeviceControlRequest::HotPlugVfioCommand {
                device: HotPlugDeviceInfo {
                    device_type: HotPlugDeviceType::EndPoint,
                    path: path.clone(),
                    hp_interrupt: true,
                },
                add: true,
            }),
        )?)?;

        slot.hotplugged_devices
            .insert(id.clone(), HotpluggedDevice::Vfio { path });

        Ok(PciDeviceInfo {
            id,
            bdf: String::new(),
        })
    }

    pub fn vm_remove_device(&self, req: VmRemoveDevice) -> Result<(), ApiError> {
        let mut slot = self.slot.lock().unwrap();
        slot.reconcile_child();
        match slot.state {
            Some(VmState::Running | VmState::Paused) => {}
            Some(state) => {
                return Err(ApiError::Conflict(format!(
                    "cannot remove device in state {state:?}"
                )));
            }
            None => return Err(ApiError::Conflict("VM has not been created".to_string())),
        }

        let device = slot
            .hotplugged_devices
            .get(&req.id)
            .cloned()
            .ok_or_else(|| {
                ApiError::NotFound(format!(
                    "hotplugged device '{}' not found (only devices added via vm.add-net or vm.add-device can be removed)",
                    req.id
                ))
            })?;

        match device {
            HotpluggedDevice::Net { bus } => {
                expect_ok(self.driver.send_request(
                    self.control_socket(),
                    &VmRequest::HotPlugNetCommand(NetControlCommand::RemoveTap(bus)),
                )?)?;
            }
            HotpluggedDevice::Vfio { path } => {
                expect_ok(self.driver.send_request(
                    self.control_socket(),
                    &VmRequest::DeviceControl(DeviceControlRequest::HotPlugVfioCommand {
                        device: HotPlugDeviceInfo {
                            device_type: HotPlugDeviceType::EndPoint,
                            path,
                            hp_interrupt: false,
                        },
                        add: false,
                    }),
                )?)?;
            }
        }

        slot.hotplugged_devices.remove(&req.id);
        Ok(())
    }

    /// Cleanly stop any managed child VM on daemon exit (e.g. SIGINT/SIGTERM).
    pub fn cleanup_on_exit(&self) {
        let mut slot = self.slot.lock().unwrap();
        if !self.is_attached() {
            self.stop_child_locked(&mut slot);
        }
    }
}

fn expect_ok(resp: VmResponse) -> Result<(), ApiError> {
    match resp {
        VmResponse::Ok => Ok(()),
        VmResponse::ErrString(msg) => Err(ApiError::Internal(msg)),
        VmResponse::Err(e) => Err(ApiError::Internal(format!("crosvm error: {e}"))),
        other => Err(ApiError::Internal(format!(
            "unexpected response from crosvm: {other}"
        ))),
    }
}

/// Parse a `file://` URL (as specified by Cloud Hypervisor's OpenAPI spec) into a local `PathBuf`.
pub fn parse_file_url(url: &str) -> Result<PathBuf, ApiError> {
    let path_str = url.strip_prefix("file://").ok_or_else(|| {
        ApiError::BadRequest(format!(
            "unsupported URL scheme in '{url}': only file:// URLs are supported"
        ))
    })?;
    if path_str.is_empty() {
        return Err(ApiError::BadRequest(
            "file:// URL path must not be empty".to_string(),
        ));
    }
    Ok(PathBuf::from(path_str))
}

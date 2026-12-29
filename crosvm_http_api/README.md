# crosvm-http-api

External Cloud Hypervisor-compatible HTTP/1.1 REST API daemon for `crosvm`.

## Security Design

`crosvm-http-api` runs as a **separate, unprivileged external process** outside `crosvm`'s VMM and
jailed device security boundary. No HTTP parser or JSON API server is added to the `crosvm` binary.
All interactions with the VM go strictly through:

1. Launching `crosvm run` with validated CLI arguments (using `--suspended-vcpus` for `vm.create`
   and `--restore <PATH> --suspended` for `vm.restore`).
1. Sending typed `vm_control::VmRequest` messages over `crosvm`'s existing Unix seqpacket control
   socket (`--socket`).

## Usage

### Managed Mode (Cloud Hypervisor Workflow)

```bash
crosvm-http-api --api-socket /tmp/crosvm-api.sock --crosvm-bin ./target/debug/crosvm
```

Then interact with `curl --unix-socket` or `ch-remote`:

```bash
# Ping the API daemon
curl --unix-socket /tmp/crosvm-api.sock http://localhost/api/v1/vmm.ping

# Create a VM (initializes crosvm with --suspended-vcpus)
curl --unix-socket /tmp/crosvm-api.sock -i -X PUT http://localhost/api/v1/vm.create \
  -H "Content-Type: application/json" \
  -d '{
    "cpus": {"boot_vcpus": 2, "max_vcpus": 2},
    "memory": {"size": 536870912},
    "payload": {
      "kernel": "/path/to/vmlinux",
      "cmdline": "console=ttyS0 root=/dev/vda rw"
    },
    "disks": [{"path": "/path/to/rootfs.raw", "id": "root"}],
    "serial": {"mode": "Tty"},
    "console": {"mode": "Off"}
  }'

# Boot the VM (sends VmRequest::ResumeVcpus)
curl --unix-socket /tmp/crosvm-api.sock -i -X PUT http://localhost/api/v1/vm.boot

# Inspect VM state
curl --unix-socket /tmp/crosvm-api.sock http://localhost/api/v1/vm.info

# Pause, snapshot, and resume
curl --unix-socket /tmp/crosvm-api.sock -i -X PUT http://localhost/api/v1/vm.pause
curl --unix-socket /tmp/crosvm-api.sock -i -X PUT http://localhost/api/v1/vm.snapshot \
  -d '{"destination_url": "file:///tmp/vm-snap"}'
curl --unix-socket /tmp/crosvm-api.sock -i -X PUT http://localhost/api/v1/vm.resume

# Shutdown VM and exit API server
curl --unix-socket /tmp/crosvm-api.sock -i -X PUT http://localhost/api/v1/vm.shutdown
curl --unix-socket /tmp/crosvm-api.sock -i -X PUT http://localhost/api/v1/vmm.shutdown
```

### Attach Mode (Existing `crosvm` Instance)

Front an already-running `crosvm` instance launched externally with `--socket`:

```bash
crosvm-http-api --api-socket /tmp/crosvm-api.sock --crosvm-socket /tmp/crosvm.sock
```

______________________________________________________________________

## Endpoint Compatibility Matrix (`/api/v1/*`)

### Fully Supported (13 endpoints)

| Method & Path                 | Status Codes               | Backing crosvm Mechanism                                                                                    |
| ----------------------------- | -------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `GET /api/v1/vmm.ping`        | `200`                      | Served by daemon (`VmmPingResponse`)                                                                        |
| `PUT /api/v1/vmm.shutdown`    | `204`                      | Sends `VmRequest::Exit` if managed child exists, reaps child, exits daemon                                  |
| `PUT /api/v1/vm.create`       | `204`, `400`, `409`, `501` | Validates `VmConfig`, spawns `crosvm run --suspended-vcpus`, probes `VcpuPidTid`                            |
| `PUT /api/v1/vm.boot`         | `204`, `409`, `500`        | From `Created`: `VmRequest::ResumeVcpus`. From `Shutdown`: respawns `crosvm run`                            |
| `PUT /api/v1/vm.shutdown`     | `204`, `409`               | Sends `VmRequest::Exit`, reaps child, retains `VmConfig` (`Shutdown` state)                                 |
| `PUT /api/v1/vm.delete`       | `204`, `409`               | Stops child if active, clears `VmConfig` and device registries                                              |
| `PUT /api/v1/vm.pause`        | `204`, `409`               | Sends `VmRequest::SuspendVm` (vCPUs + devices)                                                              |
| `PUT /api/v1/vm.resume`       | `204`, `409`               | Sends `VmRequest::ResumeVm` (devices + vCPUs)                                                               |
| `PUT /api/v1/vm.power-button` | `204`, `409`               | Sends `VmRequest::Powerbtn`                                                                                 |
| `GET /api/v1/vm.info`         | `200`, `404`               | Reconciles child exit state; queries `BalloonControlCommand::Stats` for `memory_actual_size`                |
| `PUT /api/v1/vm.snapshot`     | `204`, `400`, `409`        | Sends `SnapshotCommand::Take` into `<dir>/crosvm_snapshot` + saves `<dir>/config.json`                      |
| `PUT /api/v1/vm.restore`      | `204`, `400`, `404`, `409` | Loads `<dir>/config.json`, spawns `crosvm run --restore <dir>/crosvm_snapshot --suspended` (`Paused` state) |
| `PUT /api/v1/vm.resize-disk`  | `204`, `400`, `404`, `409` | Maps disk `id` → `disk_index`, sends `DiskControlCommand::Resize`                                           |

### Partially Supported (6 endpoints)

| Method & Path                  | Supported Behavior                                                                                                | Unsupported Cases (`501 Not Implemented`)                                      |
| ------------------------------ | ----------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| `PUT /api/v1/vm.reboot`        | Cold restart in managed mode (`Exit` + respawn)                                                                   | Attach mode (no in-place KVM reset `VmRequest`)                                |
| `PUT /api/v1/vm.resize`        | `desired_balloon` → `BalloonControlCommand::Adjust`                                                               | `desired_vcpus` (CPU hotplug), `desired_ram` (`virtio-mem` / ACPI RAM hotplug) |
| `PUT /api/v1/vm.add-net`       | TAP hotplug (`tap` field) via `HotPlugNetCommand(AddTap)` (requires x86_64 `pci-hotplug` + `--pci-hotplug-slots`) | `vhost-user-net` hotplug, custom MAC/queues/IOMMU on hotplug                   |
| `PUT /api/v1/vm.add-device`    | VFIO PCI endpoint hotplug (`HotPlugVfioCommand { add: true }`)                                                    | Guest BDF not returned by `VmResponse::Ok`; `pci_segment != 0`                 |
| `PUT /api/v1/vm.remove-device` | Unplugs devices added via `vm.add-net` or `vm.add-device`                                                         | Removing static boot devices                                                   |
| `GET /api/v1/vm.counters`      | Balloon stats + swap metrics (if enabled)                                                                         | Per-virtio-device RX/TX counters                                               |

### Unsupported (11 endpoints → `501 Not Implemented`)

| Method & Path                      | Reason                                  |
| ---------------------------------- | --------------------------------------- |
| `PUT /api/v1/vm.add-disk`          | No block device hotplug in `vm_control` |
| `PUT /api/v1/vm.add-fs`            | No virtio-fs / vhost-user-fs hotplug    |
| `PUT /api/v1/vm.add-pmem`          | No virtio-pmem hotplug                  |
| `PUT /api/v1/vm.add-vsock`         | No vsock hotplug                        |
| `PUT /api/v1/vm.add-vdpa`          | No vDPA support in crosvm               |
| `PUT /api/v1/vm.add-user-device`   | No `vfio-user` hotplug                  |
| `PUT /api/v1/vm.resize-zone`       | No NUMA memory zones / `virtio-mem`     |
| `PUT /api/v1/vm.nmi`               | No NMI injection `VmRequest`            |
| `PUT /api/v1/vm.coredump`          | No guest ELF coredump `VmRequest`       |
| `PUT /api/v1/vm.send-migration`    | No live migration over `vm_control`     |
| `PUT /api/v1/vm.receive-migration` | No live migration over `vm_control`     |

______________________________________________________________________

## Case-by-Case `VmConfig` Field Support Table

| Section / Field                                                                                                           | Policy             | Mapping / Notes                                                                                     |
| ------------------------------------------------------------------------------------------------------------------------- | ------------------ | --------------------------------------------------------------------------------------------------- |
| `payload.kernel`                                                                                                          | Supported          | Positional `<KERNEL>`                                                                               |
| `payload.firmware`                                                                                                        | Supported          | `--bios <PATH>` (when `kernel` omitted)                                                             |
| `payload.initramfs`                                                                                                       | Supported          | `--initrd <PATH>`                                                                                   |
| `payload.cmdline`                                                                                                         | Supported          | `-p <CMDLINE>`                                                                                      |
| `payload.igvm`, `payload.host_data`                                                                                       | Reject (`501`)     | IGVM boot not supported                                                                             |
| `cpus.boot_vcpus`                                                                                                         | Supported          | `--cpus num-cores=<N>`                                                                              |
| `cpus.max_vcpus`                                                                                                          | Conditional        | Allowed when `== boot_vcpus`; Reject (`501`) if `> boot_vcpus`                                      |
| `cpus.affinity`                                                                                                           | Supported          | `--cpu-affinity <vcpu=host:...>`                                                                    |
| `cpus.nested`                                                                                                             | Supported          | `--nested on\|off`                                                                                  |
| `cpus.topology`                                                                                                           | Conditional        | `threads_per_core=1` → `--no-smt`; custom dies/packages → Reject (`501`)                            |
| `cpus.max_phys_bits`                                                                                                      | Warn & ignore      | crosvm auto-detects host physical address width                                                     |
| `cpus.kvm_hyperv`, `cpus.features.amx`                                                                                    | Reject (`501`)     | Not exposed by crosvm CLI                                                                           |
| `memory.size`                                                                                                             | Supported          | `--mem size=<MiB>` (must be positive MiB multiple)                                                  |
| `memory.hugepages`                                                                                                        | Supported          | `--hugepages`                                                                                       |
| `memory.shared`                                                                                                           | Compatible default | crosvm backs guest memory with memfd/shm by default                                                 |
| `memory.hugepage_size`, `mergeable`, `prefault`, `thp`                                                                    | Warn & ignore      | Host memory-management hints                                                                        |
| `memory.hotplug_size`, `hotplug_method`, `hotplugged_size`, `zones`                                                       | Reject (`501`)     | No `virtio-mem` or NUMA memory zones                                                                |
| `disks[].path`, `readonly`, `direct`, `sparse`, `serial`, `id`                                                            | Supported          | `--block path=...,ro=...,direct=...,sparse=...[,id=<serial>]`; arbitrary-length `id` tracked in API |
| `disks[].vhost_user` + `vhost_socket`                                                                                     | Supported          | `--vhost-user type=block,socket=...`                                                                |
| `disks[].num_queues`, `queue_size`                                                                                        | Conditional / Warn | `num_queues > 1` → `multiple-workers=true`; `queue_size` applied to vhost-user                      |
| `disks[].rate_limiter_config`, `rate_limit_group`, `iommu`, `pci_segment != 0`                                            | Reject (`501`)     | Not supported by crosvm                                                                             |
| `net[].tap`, `ip`+`mask`+`mac`, `mac`, `num_queues`                                                                       | Supported          | `--net tap-name=...` or `host-ip=...,netmask=...,mac=...` + `vq-pairs`                              |
| `net[].fds`                                                                                                               | Conditional        | Single FD → `--net tap-fd=<FD>`; multiple FDs → Reject (`501`)                                      |
| `net[].vhost_user` + `vhost_socket`                                                                                       | Supported          | `--vhost-user type=net,socket=...` (`vhost_mode=Server` → Reject `501`)                             |
| `net[].mtu`, `host_mac`, `offload_*`, `queue_size`                                                                        | Warn & ignore      | Not individually toggleable in crosvm `--net`                                                       |
| `net[].rate_limiter_config`, `iommu`, `pci_segment != 0`                                                                  | Reject (`501`)     | Not supported by crosvm                                                                             |
| `serial`, `console` (`Off`, `Null`, `Tty`, `File`, `Socket`)                                                              | Supported          | `--serial hardware=serial\|virtio-console,type=...`                                                 |
| `debug_console` (`Off`, `Null`, `Tty`, `File`, `iobase`)                                                                  | Supported          | `--serial hardware=debugcon,debugcon_port=...,type=...`                                             |
| `serial`/`console`/`debug_console` `mode=Pty`                                                                             | Reject (`501`)     | crosvm serial does not allocate host PTYs directly                                                  |
| `rng`                                                                                                                     | Supported          | Default on (`--no-rng` when omitted); warns if `src != /dev/urandom`                                |
| `balloon` (`size`, `free_page_reporting`, `deflate_on_oom`)                                                               | Supported          | `--no-balloon` when omitted; `--init-mem`, `--balloon-page-reporting`                               |
| `fs[]` (`socket`, `tag`, `queue_size`)                                                                                    | Supported          | `--vhost-user type=fs,socket=...`                                                                   |
| `pmem[]` (`file`, `discard_writes`)                                                                                       | Supported          | `--pmem path=...[,ro=true]`                                                                         |
| `vsock` (`cid`, `socket`)                                                                                                 | Conditional        | `cid` → `--vsock cid=<CID>`; non-empty `socket` → Reject (`501`, CH hybrid-vsock mux unsupported)   |
| `devices[]` (`path`, `iommu`)                                                                                             | Supported          | `--vfio <PATH>[,iommu=viommu]`                                                                      |
| `tpm` (`socket`)                                                                                                          | Supported          | `--swtpm-socket <SOCKET>`                                                                           |
| `platform.serial_number`, `uuid`, `oem_strings`                                                                           | Supported          | `--smbios serial-number=...,uuid=...,oem-strings=[...]`                                             |
| `platform.tdx`, `sev_snp`, `num_pci_segments > 1`, `iommu_segments`                                                       | Reject (`501`)     | Not supported by crosvm                                                                             |
| `pvpanic`                                                                                                                 | Compatible default | Always attached on x86_64/aarch64; warns if `false`                                                 |
| `watchdog`, `numa`, `vdpa`, `user_devices`, `sgx_epc`, `landlock_*`, `rate_limit_groups`, `pci_segments`, `preserved_fds` | Reject (`501`)     | Not supported by crosvm                                                                             |
| Unknown JSON fields                                                                                                       | Reject (`400`)     | `#[serde(deny_unknown_fields)]`                                                                     |

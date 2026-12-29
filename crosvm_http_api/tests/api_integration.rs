// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! End-to-end HTTP-over-Unix-socket integration tests for `crosvm_http_api`, using a real
//! `UnixHttpServer` talking to a mock `vm_control` `UnixSeqpacketListener` (on Unix) plus
//! cross-platform router/state-machine tests.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Mutex;

use balloon_control::BalloonStats;
use crosvm_http_api::http::HttpMethod;
use crosvm_http_api::http::HttpRequest;
use crosvm_http_api::http::HttpStatus;
use crosvm_http_api::router::dispatch;
use crosvm_http_api::schema::PciDeviceInfo;
use crosvm_http_api::schema::VmCounters;
use crosvm_http_api::schema::VmInfo;
use crosvm_http_api::schema::VmState;
use crosvm_http_api::schema::VmmPingResponse;
use crosvm_http_api::translate::LaunchOptions;
use crosvm_http_api::vm_manager::ApiError;
use crosvm_http_api::vm_manager::ManagedChild;
use crosvm_http_api::vm_manager::VmManager;
use crosvm_http_api::vm_manager::VmmDriver;
use tempfile::TempDir;
use vm_control::BalloonControlCommand;
use vm_control::DeviceControlRequest;
use vm_control::DiskControlCommand;
use vm_control::NetControlCommand;
use vm_control::SnapshotCommand;
use vm_control::VmRequest;
use vm_control::VmResponse;

struct FakeChild {
    pid: u32,
    exited: Arc<AtomicBool>,
}

impl ManagedChild for FakeChild {
    fn id(&self) -> u32 {
        self.pid
    }

    fn try_wait(&mut self) -> std::io::Result<Option<i32>> {
        if self.exited.load(Ordering::Acquire) {
            Ok(Some(0))
        } else {
            Ok(None)
        }
    }

    fn kill_and_reap(&mut self) {
        self.exited.store(true, Ordering::Release);
    }
}

struct MockDriver {
    spawned_args: Mutex<Vec<Vec<String>>>,
    requests: Mutex<Vec<String>>,
    balloon_actual: Mutex<u64>,
    current_child_exited: Mutex<Option<Arc<AtomicBool>>>,
    next_hotplug_bus: Mutex<u8>,
}

impl MockDriver {
    fn new() -> Self {
        Self {
            spawned_args: Mutex::new(Vec::new()),
            requests: Mutex::new(Vec::new()),
            balloon_actual: Mutex::new(0),
            current_child_exited: Mutex::new(None),
            next_hotplug_bus: Mutex::new(1),
        }
    }
}

impl VmmDriver for MockDriver {
    fn spawn_crosvm(
        &self,
        args: &[String],
        control_socket: &Path,
    ) -> Result<Box<dyn ManagedChild>, ApiError> {
        self.spawned_args.lock().unwrap().push(args.to_vec());
        // Touch the control socket path so wait_until_ready sees it.
        fs::write(control_socket, b"").unwrap();
        let exited = Arc::new(AtomicBool::new(false));
        *self.current_child_exited.lock().unwrap() = Some(Arc::clone(&exited));
        Ok(Box::new(FakeChild { pid: 4242, exited }))
    }

    fn send_request(
        &self,
        _control_socket: &Path,
        request: &VmRequest,
    ) -> Result<VmResponse, ApiError> {
        let label = match request {
            VmRequest::VcpuPidTid => {
                let mut map = BTreeMap::new();
                map.insert(0, (4242, 4243));
                return Ok(VmResponse::VcpuPidTidResponse { pid_tid_map: map });
            }
            VmRequest::ResumeVcpus => "ResumeVcpus".to_string(),
            VmRequest::SuspendVm => "SuspendVm".to_string(),
            VmRequest::ResumeVm => "ResumeVm".to_string(),
            VmRequest::Powerbtn => "Powerbtn".to_string(),
            VmRequest::Exit => {
                if let Some(flag) = self.current_child_exited.lock().unwrap().as_ref() {
                    flag.store(true, Ordering::Release);
                }
                "Exit".to_string()
            }
            VmRequest::BalloonCommand(BalloonControlCommand::Adjust { num_bytes, .. }) => {
                *self.balloon_actual.lock().unwrap() = *num_bytes;
                format!("BalloonAdjust({num_bytes})")
            }
            VmRequest::BalloonCommand(BalloonControlCommand::Stats) => {
                let actual = *self.balloon_actual.lock().unwrap();
                return Ok(VmResponse::BalloonStats {
                    stats: BalloonStats {
                        free_memory: Some(128 * 1024 * 1024),
                        total_memory: Some(512 * 1024 * 1024),
                        ..Default::default()
                    },
                    balloon_actual: actual,
                });
            }
            VmRequest::DiskCommand {
                disk_index,
                command: DiskControlCommand::Resize { new_size },
            } => format!("DiskResize({disk_index},{new_size})"),
            VmRequest::Snapshot(SnapshotCommand::Take { snapshot_path, .. }) => {
                fs::create_dir_all(snapshot_path).unwrap();
                fs::write(snapshot_path.join("mem"), b"fake").unwrap();
                format!("Snapshot({})", snapshot_path.display())
            }
            VmRequest::HotPlugNetCommand(NetControlCommand::AddTap(tap)) => {
                let mut bus_guard = self.next_hotplug_bus.lock().unwrap();
                let bus = *bus_guard;
                *bus_guard += 1;
                self.requests
                    .lock()
                    .unwrap()
                    .push(format!("AddTap({tap})->bus{bus}"));
                return Ok(VmResponse::PciHotPlugResponse { bus });
            }
            VmRequest::HotPlugNetCommand(NetControlCommand::RemoveTap(bus)) => {
                format!("RemoveTap({bus})")
            }
            VmRequest::DeviceControl(DeviceControlRequest::HotPlugVfioCommand { device, add }) => {
                format!("VfioHotplug(add={add},{})", device.path.display())
            }
            VmRequest::Swap(_) => {
                return Ok(VmResponse::Err(base::Error::new(libc::ENOTSUP)));
            }
            other => format!("{other:?}"),
        };
        self.requests.lock().unwrap().push(label);
        Ok(VmResponse::Ok)
    }
}

fn make_req(method: HttpMethod, path: &str, body: &str) -> HttpRequest {
    HttpRequest {
        method,
        path: path.to_string(),
        query: None,
        headers: Default::default(),
        body: body.as_bytes().to_vec(),
        keep_alive: false,
    }
}

#[test]
fn full_vm_lifecycle_snapshot_restore_and_hotplug() {
    let dir = TempDir::new().unwrap();
    let ctrl_sock = dir.path().join("crosvm.sock");
    let snap_dir = dir.path().join("snap1");
    let driver = Arc::new(MockDriver::new());
    let shutdown = Arc::new(AtomicBool::new(false));
    let mgr = VmManager::new_managed(
        driver.clone(),
        ctrl_sock,
        LaunchOptions {
            pci_hotplug_slots: Some(2),
            ..Default::default()
        },
        Arc::clone(&shutdown),
    );

    // 1. vmm.ping works before vm.create
    let resp = dispatch(&mgr, &make_req(HttpMethod::Get, "/api/v1/vmm.ping", ""));
    assert_eq!(resp.status, HttpStatus::Ok);
    let ping: VmmPingResponse = serde_json::from_slice(&resp.body).unwrap();
    assert!(ping.features.contains(&"pci-hotplug".to_string()));

    // 2. vm.info returns 404 before vm.create
    let resp = dispatch(&mgr, &make_req(HttpMethod::Get, "/api/v1/vm.info", ""));
    assert_eq!(resp.status, HttpStatus::NotFound);

    // 3. vm.create spawns crosvm with --suspended-vcpus
    let create_body = r#"{
        "cpus": {"boot_vcpus": 2, "max_vcpus": 2},
        "memory": {"size": 536870912},
        "payload": {"kernel": "/boot/vmlinux"},
        "disks": [{"path": "/root.raw", "id": "root"}],
        "balloon": {"size": 0, "deflate_on_oom": true}
    }"#;
    let resp = dispatch(
        &mgr,
        &make_req(HttpMethod::Put, "/api/v1/vm.create", create_body),
    );
    assert_eq!(resp.status, HttpStatus::NoContent);
    {
        let spawned = driver.spawned_args.lock().unwrap();
        assert_eq!(spawned.len(), 1);
        assert!(spawned[0].contains(&"--suspended-vcpus".to_string()));
    }

    // vm.info reports Created
    let resp = dispatch(&mgr, &make_req(HttpMethod::Get, "/api/v1/vm.info", ""));
    assert_eq!(resp.status, HttpStatus::Ok);
    let info: VmInfo = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(info.state, VmState::Created);

    // 4. vm.boot sends ResumeVcpus -> Running
    let resp = dispatch(&mgr, &make_req(HttpMethod::Put, "/api/v1/vm.boot", ""));
    assert_eq!(resp.status, HttpStatus::NoContent);
    let info: VmInfo = serde_json::from_slice(
        &dispatch(&mgr, &make_req(HttpMethod::Get, "/api/v1/vm.info", "")).body,
    )
    .unwrap();
    assert_eq!(info.state, VmState::Running);

    // 5. vm.resize (balloon) & verify memory_actual_size + vm.counters
    let resp = dispatch(
        &mgr,
        &make_req(
            HttpMethod::Put,
            "/api/v1/vm.resize",
            r#"{"desired_balloon": 67108864}"#,
        ),
    );
    assert_eq!(resp.status, HttpStatus::NoContent);
    let info: VmInfo = serde_json::from_slice(
        &dispatch(&mgr, &make_req(HttpMethod::Get, "/api/v1/vm.info", "")).body,
    )
    .unwrap();
    assert_eq!(info.memory_actual_size, Some(536_870_912 - 67_108_864));

    let counters_resp = dispatch(&mgr, &make_req(HttpMethod::Get, "/api/v1/vm.counters", ""));
    assert_eq!(counters_resp.status, HttpStatus::Ok);
    let counters: VmCounters = serde_json::from_slice(&counters_resp.body).unwrap();
    assert_eq!(counters["balloon"]["balloon_actual"], 67_108_864i64);

    // vm.resize with desired_vcpus returns 501
    let resp = dispatch(
        &mgr,
        &make_req(
            HttpMethod::Put,
            "/api/v1/vm.resize",
            r#"{"desired_vcpus": 4}"#,
        ),
    );
    assert_eq!(resp.status, HttpStatus::NotImplemented);

    // 6. vm.resize-disk maps "root" -> disk_index 0
    let resp = dispatch(
        &mgr,
        &make_req(
            HttpMethod::Put,
            "/api/v1/vm.resize-disk",
            r#"{"id": "root", "size": 2147483648}"#,
        ),
    );
    assert_eq!(resp.status, HttpStatus::NoContent);

    // 7. vm.add-net + vm.add-device + vm.remove-device
    let net_resp = dispatch(
        &mgr,
        &make_req(
            HttpMethod::Put,
            "/api/v1/vm.add-net",
            r#"{"tap": "tap1", "id": "net1"}"#,
        ),
    );
    assert_eq!(net_resp.status, HttpStatus::Ok);
    let net_info: PciDeviceInfo = serde_json::from_slice(&net_resp.body).unwrap();
    assert_eq!(net_info.id, "net1");
    assert_eq!(net_info.bdf, "0000:01:00.0");

    let dev_resp = dispatch(
        &mgr,
        &make_req(
            HttpMethod::Put,
            "/api/v1/vm.add-device",
            r#"{"path": "/sys/bus/pci/devices/0000:03:00.0", "id": "gpu0"}"#,
        ),
    );
    assert_eq!(dev_resp.status, HttpStatus::Ok);
    let dev_info: PciDeviceInfo = serde_json::from_slice(&dev_resp.body).unwrap();
    assert_eq!(dev_info.id, "gpu0");

    assert_eq!(
        dispatch(
            &mgr,
            &make_req(
                HttpMethod::Put,
                "/api/v1/vm.remove-device",
                r#"{"id": "net1"}"#
            )
        )
        .status,
        HttpStatus::NoContent
    );
    assert_eq!(
        dispatch(
            &mgr,
            &make_req(
                HttpMethod::Put,
                "/api/v1/vm.remove-device",
                r#"{"id": "gpu0"}"#
            )
        )
        .status,
        HttpStatus::NoContent
    );

    // 8. vm.power-button
    assert_eq!(
        dispatch(
            &mgr,
            &make_req(HttpMethod::Put, "/api/v1/vm.power-button", "")
        )
        .status,
        HttpStatus::NoContent
    );

    // 9. vm.snapshot requires Paused
    let snap_body = format!(r#"{{"destination_url":"file://{}"}}"#, snap_dir.display());
    assert_eq!(
        dispatch(
            &mgr,
            &make_req(HttpMethod::Put, "/api/v1/vm.snapshot", &snap_body)
        )
        .status,
        HttpStatus::Conflict
    );

    // Pause -> Snapshot -> Resume
    assert_eq!(
        dispatch(&mgr, &make_req(HttpMethod::Put, "/api/v1/vm.pause", "")).status,
        HttpStatus::NoContent
    );
    assert_eq!(
        dispatch(
            &mgr,
            &make_req(HttpMethod::Put, "/api/v1/vm.snapshot", &snap_body)
        )
        .status,
        HttpStatus::NoContent
    );
    assert!(snap_dir.join("config.json").is_file());
    assert!(snap_dir.join("crosvm_snapshot").is_dir());
    assert_eq!(
        dispatch(&mgr, &make_req(HttpMethod::Put, "/api/v1/vm.resume", "")).status,
        HttpStatus::NoContent
    );

    // 10. vm.reboot cold-restarts crosvm
    assert_eq!(
        dispatch(&mgr, &make_req(HttpMethod::Put, "/api/v1/vm.reboot", "")).status,
        HttpStatus::NoContent
    );

    // 11. vm.shutdown -> vm.delete -> vm.restore -> vm.resume
    assert_eq!(
        dispatch(&mgr, &make_req(HttpMethod::Put, "/api/v1/vm.shutdown", "")).status,
        HttpStatus::NoContent
    );
    assert_eq!(
        dispatch(&mgr, &make_req(HttpMethod::Put, "/api/v1/vm.delete", "")).status,
        HttpStatus::NoContent
    );

    let restore_body = format!(r#"{{"source_url":"file://{}"}}"#, snap_dir.display());
    assert_eq!(
        dispatch(
            &mgr,
            &make_req(HttpMethod::Put, "/api/v1/vm.restore", &restore_body)
        )
        .status,
        HttpStatus::NoContent
    );
    let info: VmInfo = serde_json::from_slice(
        &dispatch(&mgr, &make_req(HttpMethod::Get, "/api/v1/vm.info", "")).body,
    )
    .unwrap();
    assert_eq!(info.state, VmState::Paused);
    assert_eq!(
        dispatch(&mgr, &make_req(HttpMethod::Put, "/api/v1/vm.resume", "")).status,
        HttpStatus::NoContent
    );

    // 12. Unsupported endpoints return 501 Not Implemented
    for unsupported in [
        "/api/v1/vm.add-disk",
        "/api/v1/vm.add-fs",
        "/api/v1/vm.add-pmem",
        "/api/v1/vm.add-vsock",
        "/api/v1/vm.add-vdpa",
        "/api/v1/vm.add-user-device",
        "/api/v1/vm.resize-zone",
        "/api/v1/vm.nmi",
        "/api/v1/vm.coredump",
        "/api/v1/vm.send-migration",
        "/api/v1/vm.receive-migration",
    ] {
        let resp = dispatch(&mgr, &make_req(HttpMethod::Put, unsupported, "{}"));
        assert_eq!(
            resp.status,
            HttpStatus::NotImplemented,
            "expected 501 for {unsupported}"
        );
    }

    // Wrong HTTP method returns 405 Method Not Allowed
    assert_eq!(
        dispatch(&mgr, &make_req(HttpMethod::Post, "/api/v1/vmm.ping", "")).status,
        HttpStatus::MethodNotAllowed
    );

    // 13. vmm.shutdown sets shutdown flag
    assert_eq!(
        dispatch(&mgr, &make_req(HttpMethod::Put, "/api/v1/vmm.shutdown", "")).status,
        HttpStatus::NoContent
    );
    assert!(shutdown.load(Ordering::Acquire));

    // Verify expected vm_control sequence was sent
    let reqs = driver.requests.lock().unwrap();
    assert!(reqs.contains(&"ResumeVcpus".to_string()));
    assert!(reqs.contains(&"BalloonAdjust(67108864)".to_string()));
    assert!(reqs.contains(&"DiskResize(0,2147483648)".to_string()));
    assert!(reqs.contains(&"AddTap(tap1)->bus1".to_string()));
    assert!(reqs.contains(&"RemoveTap(1)".to_string()));
    assert!(reqs.contains(&"Powerbtn".to_string()));
    assert!(reqs.contains(&"SuspendVm".to_string()));
    assert!(reqs.contains(&"ResumeVm".to_string()));
}

#[cfg(unix)]
#[test]
fn unix_http_server_talks_to_real_vm_control_seqpacket_socket() {
    use std::io::Read;
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::thread;

    use base::Tube;
    use base::UnixSeqpacketListener;
    use crosvm_http_api::http::unix_server::UnixHttpServer;
    use crosvm_http_api::vm_manager::CrosvmDriver;

    let dir = TempDir::new().unwrap();
    let api_sock = dir.path().join("api.sock");
    let ctrl_sock = dir.path().join("crosvm.sock");

    // Start a real UnixSeqpacketListener emulating crosvm's control socket.
    let seq_listener = UnixSeqpacketListener::bind(&ctrl_sock).unwrap();
    let received_requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let received_clone = Arc::clone(&received_requests);
    let mock_vmm = thread::spawn(move || {
        // Expect 2 vm_control requests: Powerbtn, SuspendVm
        for _ in 0..2 {
            let conn = seq_listener.accept().unwrap();
            let tube = Tube::try_from(conn).unwrap();
            let req: VmRequest = tube.recv().unwrap();
            received_clone.lock().unwrap().push(format!("{req:?}"));
            tube.send(&VmResponse::Ok).unwrap();
        }
    });

    // Launch real UnixHttpServer in attach mode pointing at `ctrl_sock`.
    let shutdown = Arc::new(AtomicBool::new(false));
    let driver = Arc::new(CrosvmDriver::new(std::path::PathBuf::from("crosvm")));
    let mgr = Arc::new(VmManager::new_attached(
        driver,
        ctrl_sock,
        Arc::clone(&shutdown),
    ));

    let server = UnixHttpServer::bind(&api_sock).unwrap();
    let mgr_for_server = Arc::clone(&mgr);
    let shutdown_for_server = Arc::clone(&shutdown);
    let server_thread = thread::spawn(move || {
        let handler = Arc::new(move |req: &HttpRequest| dispatch(&mgr_for_server, req));
        server.serve(shutdown_for_server, handler);
    });

    let send_http = |raw: &str| -> String {
        let mut stream = UnixStream::connect(&api_sock).unwrap();
        stream.write_all(raw.as_bytes()).unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).unwrap();
        buf
    };

    let ping =
        send_http("GET /api/v1/vmm.ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(ping.starts_with("HTTP/1.1 200 OK\r\n"));

    let pwr = send_http(
        "PUT /api/v1/vm.power-button HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(pwr.starts_with("HTTP/1.1 204 No Content\r\n"));

    let pause =
        send_http("PUT /api/v1/vm.pause HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert!(pause.starts_with("HTTP/1.1 204 No Content\r\n"));

    let vmm_stop = send_http(
        "PUT /api/v1/vmm.shutdown HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(vmm_stop.starts_with("HTTP/1.1 204 No Content\r\n"));

    server_thread.join().unwrap();
    mock_vmm.join().unwrap();

    let recorded = received_requests.lock().unwrap();
    assert_eq!(*recorded, vec!["Powerbtn", "SuspendVm"]);
}

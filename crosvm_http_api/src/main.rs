// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Standalone `crosvm-http-api` server binary exposing a Cloud Hypervisor-compatible HTTP/1.1 API
//! over a Unix domain socket.

use std::path::PathBuf;

use argh::FromArgs;

#[cfg_attr(not(unix), allow(dead_code))]
#[derive(FromArgs)]
/// Cloud Hypervisor-compatible external HTTP/1.1 API server for crosvm.
struct Args {
    /// path to the Unix domain socket for the HTTP/1.1 API (same convention as cloud-hypervisor
    /// --api-socket)
    #[argh(option, arg_name = "PATH")]
    api_socket: PathBuf,

    /// path to the crosvm executable (default: "crosvm" in PATH)
    #[argh(option, default = r#"PathBuf::from("crosvm")"#)]
    crosvm_bin: PathBuf,

    /// attach to an already-running crosvm instance via its existing vm_control socket instead of
    /// spawning and managing a child crosvm process
    #[argh(option, arg_name = "PATH")]
    crosvm_socket: Option<PathBuf>,

    /// custom path for the internal vm_control socket created in managed mode (defaults to
    /// <api-socket>.crosvm.sock)
    #[argh(option, arg_name = "PATH")]
    control_socket: Option<PathBuf>,

    /// pass --disable-sandbox to managed crosvm instances
    #[argh(switch)]
    disable_sandbox: bool,

    /// pass --pci-hotplug-slots N to managed crosvm instances (required for vm.add-net hotplug)
    #[argh(option)]
    pci_hotplug_slots: Option<u8>,

    /// pass --vfio-isolate-hotplug to managed crosvm instances
    #[argh(switch)]
    vfio_isolate_hotplug: bool,

    /// additional verbatim argument passed to `crosvm run` (repeatable)
    #[argh(option, arg_name = "ARG")]
    extra_crosvm_arg: Vec<String>,
}

#[cfg(unix)]
mod unix_main {
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;

    use anyhow::Context;
    use anyhow::Result;
    use crosvm_http_api::http::unix_server::UnixHttpServer;
    use crosvm_http_api::router::dispatch;
    use crosvm_http_api::translate::LaunchOptions;
    use crosvm_http_api::vm_manager::CrosvmDriver;
    use crosvm_http_api::vm_manager::VmManager;

    use super::Args;

    static GLOBAL_SHUTDOWN: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_termination_signal(_sig: libc::c_int) {
        GLOBAL_SHUTDOWN.store(true, Ordering::Release);
    }

    fn install_signal_handlers() {
        // SAFETY: `handle_termination_signal` only stores to an `AtomicBool` (async-signal-safe).
        unsafe {
            libc::signal(
                libc::SIGINT,
                handle_termination_signal as *const () as libc::sighandler_t,
            );
            libc::signal(
                libc::SIGTERM,
                handle_termination_signal as *const () as libc::sighandler_t,
            );
        }
    }

    fn default_control_socket_path(api_socket: &std::path::Path) -> PathBuf {
        let mut os = OsString::from(api_socket.as_os_str());
        os.push(".crosvm.sock");
        PathBuf::from(os)
    }

    pub fn run(args: Args) -> Result<()> {
        base::syslog::init().context("failed to initialize logging")?;
        install_signal_handlers();

        let shutdown_flag = Arc::new(AtomicBool::new(false));
        let shutdown_for_signals = Arc::clone(&shutdown_flag);
        std::thread::spawn(move || loop {
            if GLOBAL_SHUTDOWN.load(Ordering::Acquire) {
                shutdown_for_signals.store(true, Ordering::Release);
                break;
            }
            if shutdown_for_signals.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        });

        let driver = Arc::new(CrosvmDriver::new(args.crosvm_bin));
        let manager = Arc::new(if let Some(existing_socket) = args.crosvm_socket {
            VmManager::new_attached(driver, existing_socket, Arc::clone(&shutdown_flag))
        } else {
            let control_socket = args
                .control_socket
                .unwrap_or_else(|| default_control_socket_path(&args.api_socket));
            let launch = LaunchOptions {
                disable_sandbox: args.disable_sandbox,
                pci_hotplug_slots: args.pci_hotplug_slots,
                vfio_isolate_hotplug: args.vfio_isolate_hotplug,
                extra_crosvm_args: args.extra_crosvm_arg,
            };
            VmManager::new_managed(driver, control_socket, launch, Arc::clone(&shutdown_flag))
        });

        let server = UnixHttpServer::bind(&args.api_socket)?;
        log::info!("crosvm-http-api listening on {}", args.api_socket.display());

        let mgr_for_handler = Arc::clone(&manager);
        let handler = Arc::new(move |req: &crosvm_http_api::http::HttpRequest| {
            dispatch(&mgr_for_handler, req)
        });
        server.serve(shutdown_flag, handler);

        manager.cleanup_on_exit();
        Ok(())
    }
}

fn main() -> anyhow::Result<()> {
    let args: Args = argh::from_env();
    #[cfg(unix)]
    {
        unix_main::run(args)
    }
    #[cfg(not(unix))]
    {
        let _ = args;
        anyhow::bail!("crosvm-http-api is only supported on Unix platforms");
    }
}

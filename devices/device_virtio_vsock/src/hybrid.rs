// Copyright 2026 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Userspace hybrid-vsock backend multiplexed over a host Unix domain socket.
//!
//! Implements the Firecracker / Cloud Hypervisor hybrid-vsock protocol so VMs can use
//! virtio-vsock without `/dev/vhost-vsock` or host-wide CID collisions:
//! - Host -> Guest: Host connects to `<socket>`, sends `CONNECT <guest_port>\n`, receives
//!   `OK <local_port>\n`, then exchanges raw bidirectional stream data.
//! - Guest -> Host: Guest connects to CID 2, port `<P>`; the device connects to
//!   `<socket>_<P>` and relays bidirectional stream data.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::ffi::OsString;
use std::io;
use std::io::Read;
use std::io::Write;
use std::net::Shutdown;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixListener;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::path::PathBuf;

use anyhow::anyhow;
use anyhow::bail;
use anyhow::Context;
use base::debug;
use base::error;
use base::warn;
use base::AsRawDescriptor;
use base::Event;
use base::EventToken;
use base::EventType;
use base::RawDescriptor;
use base::WaitContext;
use base::WorkerThread;
use data_model::Le16;
use data_model::Le32;
use data_model::Le64;
use devices::virtio::copy_config;
use devices::virtio::device_constants::vsock::NUM_QUEUES;
use devices::virtio::DeviceType;
use devices::virtio::Interrupt;
use devices::virtio::Queue;
use devices::virtio::VirtioDevice;
use serde::Deserialize;
use serde::Serialize;
use snapshot::AnySnapshot;
use virtio_sys::virtio_vsock::virtio_vsock_event;
use virtio_sys::virtio_vsock::virtio_vsock_event_id_VIRTIO_VSOCK_EVENT_TRANSPORT_RESET;
use virtio_sys::virtio_vsock::virtio_vsock_op_VIRTIO_VSOCK_OP_CREDIT_REQUEST;
use virtio_sys::virtio_vsock::virtio_vsock_op_VIRTIO_VSOCK_OP_CREDIT_UPDATE;
use virtio_sys::virtio_vsock::virtio_vsock_op_VIRTIO_VSOCK_OP_REQUEST;
use virtio_sys::virtio_vsock::virtio_vsock_op_VIRTIO_VSOCK_OP_RESPONSE;
use virtio_sys::virtio_vsock::virtio_vsock_op_VIRTIO_VSOCK_OP_RST;
use virtio_sys::virtio_vsock::virtio_vsock_op_VIRTIO_VSOCK_OP_RW;
use virtio_sys::virtio_vsock::virtio_vsock_op_VIRTIO_VSOCK_OP_SHUTDOWN;
use virtio_sys::virtio_vsock::virtio_vsock_shutdown_VIRTIO_VSOCK_SHUTDOWN_RCV;
use virtio_sys::virtio_vsock::virtio_vsock_shutdown_VIRTIO_VSOCK_SHUTDOWN_SEND;
use virtio_sys::virtio_vsock::virtio_vsock_type_VIRTIO_VSOCK_TYPE_STREAM;
use vm_memory::GuestMemory;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

use crate::VsockConfig;

const HOST_CID: u64 = 2;
const DEFAULT_MAX_QUEUE_SIZE: u16 = 256;

/// Staging buffer size for host -> guest reads per connection.
const MAX_RX_PKT_BUF_SIZE: usize = 4096;

/// Receive window (`buf_alloc`) advertised to the guest for guest -> host writes.
const CONN_TX_BUF_SIZE: u32 = 64 * 1024;

/// Hard upper bound on queued guest -> host bytes waiting to flush to a Unix socket.
/// Protects host memory if a guest ignores advertised credit limits.
const MAX_HOST_WRITE_BUF_SIZE: usize = (CONN_TX_BUF_SIZE as usize) * 2;

/// Maximum accepted payload length in a single guest TX packet.
const MAX_TX_PKT_PAYLOAD: usize = 64 * 1024;

/// Threshold of forwarded bytes since last advertised `fwd_cnt` before sending a proactive
/// `VIRTIO_VSOCK_OP_CREDIT_UPDATE`.
const CREDIT_UPDATE_THRESHOLD: u32 = CONN_TX_BUF_SIZE / 4;

/// First ephemeral host port assigned to Host -> Guest connections.
const EPHEMERAL_PORT_MIN: u32 = 1024;

/// Maximum length of the ASCII `CONNECT <port>\n` line.
const MAX_CONNECT_CMD_LEN: usize = 64;

/// Maximum total concurrent connections (pending handshakes + established).
const MAX_CONNECTIONS: usize = 1024;

/// Maximum queued stateless RST headers waiting for RX descriptors.
const MAX_PENDING_RSTS: usize = 1024;

const TYPE_STREAM: u16 = virtio_vsock_type_VIRTIO_VSOCK_TYPE_STREAM as u16;
const OP_REQUEST: u16 = virtio_vsock_op_VIRTIO_VSOCK_OP_REQUEST as u16;
const OP_RESPONSE: u16 = virtio_vsock_op_VIRTIO_VSOCK_OP_RESPONSE as u16;
const OP_RST: u16 = virtio_vsock_op_VIRTIO_VSOCK_OP_RST as u16;
const OP_SHUTDOWN: u16 = virtio_vsock_op_VIRTIO_VSOCK_OP_SHUTDOWN as u16;
const OP_RW: u16 = virtio_vsock_op_VIRTIO_VSOCK_OP_RW as u16;
const OP_CREDIT_UPDATE: u16 = virtio_vsock_op_VIRTIO_VSOCK_OP_CREDIT_UPDATE as u16;
const OP_CREDIT_REQUEST: u16 = virtio_vsock_op_VIRTIO_VSOCK_OP_CREDIT_REQUEST as u16;
const SHUTDOWN_RCV: u32 = virtio_vsock_shutdown_VIRTIO_VSOCK_SHUTDOWN_RCV;
const SHUTDOWN_SEND: u32 = virtio_vsock_shutdown_VIRTIO_VSOCK_SHUTDOWN_SEND;

/// Wire-format virtio-vsock packet header (44 bytes).
#[repr(C, packed)]
#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, FromBytes, Immutable, IntoBytes, KnownLayout,
)]
struct VirtioVsockHdr {
    src_cid: Le64,
    dst_cid: Le64,
    src_port: Le32,
    dst_port: Le32,
    len: Le32,
    type_: Le16,
    op: Le16,
    flags: Le32,
    buf_alloc: Le32,
    fwd_cnt: Le32,
}

const HDR_SIZE: usize = std::mem::size_of::<VirtioVsockHdr>();
const _: () = assert!(HDR_SIZE == 44);

/// Canonicalizes the parent directory of `socket_path` so that both the host process and a
/// pivot-rooted Minijail child refer to the exact same absolute path.
pub(crate) fn resolve_socket_parent(socket_path: &Path) -> anyhow::Result<PathBuf> {
    let raw_parent = match socket_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    raw_parent.canonicalize().with_context(|| {
        format!(
            "failed to resolve parent directory for hybrid-vsock socket {}",
            socket_path.display()
        )
    })
}

fn resolve_socket_path(socket_path: &Path) -> anyhow::Result<PathBuf> {
    let file_name = socket_path.file_name().with_context(|| {
        format!(
            "hybrid-vsock socket path must include a file name: {}",
            socket_path.display()
        )
    })?;
    let parent = resolve_socket_parent(socket_path)?;
    Ok(parent.join(file_name))
}

fn host_port_socket_path(base_socket: &Path, port: u32) -> PathBuf {
    let mut os = OsString::from(base_socket.as_os_str());
    os.push(format!("_{port}"));
    PathBuf::from(os)
}

fn parse_connect_cmd(line: &[u8]) -> Option<u32> {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let text = std::str::from_utf8(line).ok()?;
    let port_str = text.strip_prefix("CONNECT ")?;
    port_str.parse::<u32>().ok()
}

#[derive(Serialize, Deserialize)]
struct HybridVsockSnapshot {
    cid: u64,
    avail_features: u64,
    acked_features: u64,
}

struct WorkerExit {
    rx_queue: Queue,
    tx_queue: Queue,
    event_queue: Queue,
    listener: UnixListener,
    had_active_conns: bool,
    needs_transport_reset: bool,
}

/// Userspace virtio-vsock device multiplexed over a host Unix domain socket.
pub struct HybridVsock {
    worker_thread: Option<WorkerThread<WorkerExit>>,
    listener: Option<UnixListener>,
    socket_path: PathBuf,
    /// Whether `Drop` should unlink `socket_path`. When sandboxed, the parent sets this to
    /// `false` so dropping the parent's copy after `fork()` does not remove the socket while the
    /// jailed child is using it; the child sets it back to `true` in `on_device_sandboxed()`.
    remove_socket_on_drop: bool,
    cid: u64,
    avail_features: u64,
    acked_features: u64,
    needs_transport_reset: bool,
    max_queue_sizes: [u16; NUM_QUEUES],
}

impl HybridVsock {
    /// Creates a new hybrid-vsock device bound to `vsock_config.socket`.
    pub fn new(base_features: u64, vsock_config: &VsockConfig) -> anyhow::Result<Self> {
        Self::new_with_sandbox(base_features, vsock_config, false)
    }

    /// Creates a new hybrid-vsock device, configuring socket cleanup ownership according to
    /// whether the device will be forked into a Minijail sandbox.
    pub fn new_with_sandbox(
        base_features: u64,
        vsock_config: &VsockConfig,
        sandboxed: bool,
    ) -> anyhow::Result<Self> {
        let raw_socket_path = vsock_config
            .socket
            .as_deref()
            .context("hybrid-vsock requires `socket` path in VsockConfig")?;
        let socket_path = resolve_socket_path(raw_socket_path)?;

        // Clean up a stale Unix domain socket at this path if present.
        match std::fs::symlink_metadata(&socket_path) {
            Ok(meta) if meta.file_type().is_socket() => {
                std::fs::remove_file(&socket_path).with_context(|| {
                    format!(
                        "failed to remove stale hybrid-vsock socket {}",
                        socket_path.display()
                    )
                })?;
            }
            Ok(_) => {
                bail!(
                    "hybrid-vsock socket path {} already exists and is not a socket",
                    socket_path.display()
                );
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "failed to inspect hybrid-vsock socket path {}",
                        socket_path.display()
                    )
                });
            }
        }

        let listener = UnixListener::bind(&socket_path).with_context(|| {
            format!(
                "failed to bind hybrid-vsock socket {}",
                socket_path.display()
            )
        })?;
        listener
            .set_nonblocking(true)
            .context("failed to set hybrid-vsock listener nonblocking")?;

        Ok(Self {
            worker_thread: None,
            listener: Some(listener),
            socket_path,
            remove_socket_on_drop: !sandboxed,
            cid: vsock_config.cid,
            avail_features: base_features,
            acked_features: 0,
            needs_transport_reset: false,
            max_queue_sizes: vsock_config
                .max_queue_sizes
                .unwrap_or([DEFAULT_MAX_QUEUE_SIZE; NUM_QUEUES]),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn acked_features(&self) -> u64 {
        self.acked_features
    }

    fn stop_worker(&mut self) -> Option<WorkerExit> {
        self.worker_thread.take().map(WorkerThread::stop)
    }
}

impl Drop for HybridVsock {
    fn drop(&mut self) {
        if let Some(exit) = self.stop_worker() {
            self.listener = Some(exit.listener);
        }
        // Close the listener FD before unlinking the socket file.
        self.listener = None;
        if self.remove_socket_on_drop {
            if let Err(e) = std::fs::remove_file(&self.socket_path) {
                if e.kind() != io::ErrorKind::NotFound {
                    warn!(
                        "hybrid-vsock: failed to remove socket {} on drop: {e}",
                        self.socket_path.display()
                    );
                }
            }
        }
    }
}

impl VirtioDevice for HybridVsock {
    fn keep_rds(&self) -> Vec<RawDescriptor> {
        let mut keep_rds = Vec::new();
        if let Some(listener) = &self.listener {
            keep_rds.push(listener.as_raw_descriptor());
        }
        keep_rds
    }

    fn device_type(&self) -> DeviceType {
        DeviceType::Vsock
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &self.max_queue_sizes[..]
    }

    fn features(&self) -> u64 {
        self.avail_features
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let cid = Le64::from(self.cid);
        copy_config(data, 0, cid.as_bytes(), offset);
    }

    fn ack_features(&mut self, value: u64) {
        let mut v = value;
        let unrequested_features = v & !self.avail_features;
        if unrequested_features != 0 {
            warn!("hybrid-vsock: got unknown feature ack: {v:#x}");
            v &= !unrequested_features;
        }
        self.acked_features |= v;
    }

    fn on_device_sandboxed(&mut self) {
        // Now running inside the jailed child process which owns the socket lifecycle.
        self.remove_socket_on_drop = true;
    }

    fn activate(
        &mut self,
        _mem: GuestMemory,
        _interrupt: Interrupt,
        mut queues: BTreeMap<usize, Queue>,
    ) -> anyhow::Result<()> {
        if queues.len() != NUM_QUEUES {
            return Err(anyhow!(
                "hybrid-vsock: expected {} queues, got {}",
                NUM_QUEUES,
                queues.len()
            ));
        }

        let rx_queue = queues.remove(&0).context("missing rx queue")?;
        let tx_queue = queues.remove(&1).context("missing tx queue")?;
        let event_queue = queues.remove(&2).context("missing event queue")?;
        let listener = self
            .listener
            .take()
            .context("hybrid-vsock listener missing")?;

        let cid = self.cid;
        let socket_path = self.socket_path.clone();
        let needs_transport_reset = self.needs_transport_reset;
        self.needs_transport_reset = false;

        self.worker_thread = Some(WorkerThread::start("hybrid_vsock", move |kill_evt| {
            let worker = Worker::new(
                cid,
                socket_path,
                listener,
                rx_queue,
                tx_queue,
                event_queue,
                needs_transport_reset,
            );
            worker.run(kill_evt)
        }));

        Ok(())
    }

    fn reset(&mut self) -> anyhow::Result<()> {
        if let Some(exit) = self.stop_worker() {
            self.listener = Some(exit.listener);
        }
        self.acked_features = 0;
        self.needs_transport_reset = false;
        Ok(())
    }

    fn virtio_sleep(&mut self) -> anyhow::Result<Option<BTreeMap<usize, Queue>>> {
        if let Some(exit) = self.stop_worker() {
            self.listener = Some(exit.listener);
            if exit.had_active_conns || exit.needs_transport_reset {
                self.needs_transport_reset = true;
            }
            return Ok(Some(BTreeMap::from([
                (0, exit.rx_queue),
                (1, exit.tx_queue),
                (2, exit.event_queue),
            ])));
        }
        Ok(None)
    }

    fn virtio_wake(
        &mut self,
        device_state: Option<(GuestMemory, Interrupt, BTreeMap<usize, Queue>)>,
    ) -> anyhow::Result<()> {
        match device_state {
            None => Ok(()),
            Some((mem, interrupt, queues)) => self.activate(mem, interrupt, queues),
        }
    }

    fn virtio_snapshot(&mut self) -> anyhow::Result<AnySnapshot> {
        AnySnapshot::to_any(HybridVsockSnapshot {
            cid: self.cid,
            avail_features: self.avail_features,
            acked_features: self.acked_features,
        })
        .context("failed to snapshot hybrid-vsock")
    }

    fn virtio_restore(&mut self, data: AnySnapshot) -> anyhow::Result<()> {
        let deser: HybridVsockSnapshot =
            AnySnapshot::from_any(data).context("failed to deserialize hybrid-vsock")?;
        anyhow::ensure!(
            self.cid == deser.cid,
            "hybrid-vsock incorrect cid for restore:\n Expected: {}, Actual: {}",
            self.cid,
            deser.cid,
        );
        anyhow::ensure!(
            self.avail_features == deser.avail_features,
            "hybrid-vsock incorrect avail features for restore:\n Expected: {}, Actual: {}",
            self.avail_features,
            deser.avail_features,
        );
        self.acked_features = deser.acked_features;
        // Inform the guest on next wake that any connections active at snapshot time were reset.
        self.needs_transport_reset = true;
        Ok(())
    }
}

#[derive(EventToken)]
enum Token {
    Kill,
    RxQueue,
    TxQueue,
    EventQueue,
    Listener,
    PendingConn(u32),
    Conn(u32),
}

#[derive(Copy, Clone, Debug, Hash, PartialEq, Eq)]
struct ConnKey {
    host_port: u32,
    guest_port: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ConnState {
    WaitGuestResponse,
    Established,
}

struct PendingConn {
    stream: UnixStream,
    cmd_buf: Vec<u8>,
}

struct Connection {
    key: ConnKey,
    stream: UnixStream,
    state: ConnState,
    registered_events: Option<EventType>,
    host_read_buf: VecDeque<u8>,
    host_write_buf: VecDeque<u8>,
    /// Leading bytes in `host_write_buf` belonging to the host-side `OK <port>\n` handshake
    /// banner rather than guest `OP_RW` payload (excluded from `fwd_cnt`).
    ok_prefix_remaining: usize,

    // Host -> Guest credit tracking
    tx_cnt: u32,
    peer_buf_alloc: u32,
    peer_fwd_cnt: u32,
    credit_request_sent: bool,

    // Guest -> Host credit tracking
    buf_alloc: u32,
    fwd_cnt: u32,
    last_fwd_cnt_sent: u32,

    // Pending RX control packets
    need_send_request: bool,
    need_send_response: bool,
    need_send_credit_update: bool,
    need_send_credit_request: bool,
    pending_shutdown_flags: u32,

    // Shutdown / EOF flags
    host_eof: bool,
    guest_shutdown_send: bool,
    guest_shutdown_rcv: bool,
    host_write_shutdown_done: bool,
}

impl Connection {
    fn peer_free_credit(&self) -> u32 {
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.peer_buf_alloc.saturating_sub(in_flight)
    }

    fn update_peer_credit(&mut self, hdr: &VirtioVsockHdr) {
        self.peer_buf_alloc = hdr.buf_alloc.to_native();
        self.peer_fwd_cnt = hdr.fwd_cnt.to_native();
        if self.peer_free_credit() > 0 {
            self.credit_request_sent = false;
        }
    }

    fn make_rx_hdr(&mut self, guest_cid: u64, op: u16, len: u32, flags: u32) -> VirtioVsockHdr {
        self.last_fwd_cnt_sent = self.fwd_cnt;
        self.need_send_credit_update = false;
        VirtioVsockHdr {
            src_cid: HOST_CID.into(),
            dst_cid: guest_cid.into(),
            src_port: self.key.host_port.into(),
            dst_port: self.key.guest_port.into(),
            len: len.into(),
            type_: TYPE_STREAM.into(),
            op: op.into(),
            flags: flags.into(),
            buf_alloc: self.buf_alloc.into(),
            fwd_cnt: self.fwd_cnt.into(),
        }
    }

    fn desired_events(&self, rx_queue_starved: bool) -> Option<EventType> {
        let want_read = self.state == ConnState::Established
            && !self.need_send_response
            && !self.host_eof
            && !self.guest_shutdown_rcv
            && self.host_read_buf.is_empty()
            && self.peer_free_credit() > 0
            && !rx_queue_starved;
        let want_write = !self.host_write_buf.is_empty();
        match (want_read, want_write) {
            (false, false) => None,
            (true, false) => Some(EventType::Read),
            (false, true) => Some(EventType::Write),
            (true, true) => Some(EventType::ReadWrite),
        }
    }
}

struct Worker {
    guest_cid: u64,
    socket_path: PathBuf,
    listener: UnixListener,
    rx_queue: Queue,
    tx_queue: Queue,
    event_queue: Queue,
    needs_transport_reset: bool,

    next_conn_id: u32,
    next_ephemeral_port: u32,
    pending_conns: HashMap<u32, PendingConn>,
    conns: HashMap<u32, Connection>,
    key_to_id: HashMap<ConnKey, u32>,
    pending_rsts: VecDeque<ConnKey>,
    rx_queue_starved: bool,
}

impl Worker {
    fn new(
        guest_cid: u64,
        socket_path: PathBuf,
        listener: UnixListener,
        rx_queue: Queue,
        tx_queue: Queue,
        event_queue: Queue,
        needs_transport_reset: bool,
    ) -> Self {
        Self {
            guest_cid,
            socket_path,
            listener,
            rx_queue,
            tx_queue,
            event_queue,
            needs_transport_reset,
            next_conn_id: 1,
            next_ephemeral_port: EPHEMERAL_PORT_MIN,
            pending_conns: HashMap::new(),
            conns: HashMap::new(),
            key_to_id: HashMap::new(),
            pending_rsts: VecDeque::new(),
            rx_queue_starved: false,
        }
    }

    fn alloc_conn_id(&mut self) -> u32 {
        loop {
            let id = self.next_conn_id;
            self.next_conn_id = self.next_conn_id.wrapping_add(1);
            if id != 0 && !self.pending_conns.contains_key(&id) && !self.conns.contains_key(&id) {
                return id;
            }
        }
    }

    fn alloc_ephemeral_port(&mut self, guest_port: u32) -> u32 {
        loop {
            let port = self.next_ephemeral_port;
            self.next_ephemeral_port = if port == u32::MAX {
                EPHEMERAL_PORT_MIN
            } else {
                port + 1
            };
            let key = ConnKey {
                host_port: port,
                guest_port,
            };
            if !self.key_to_id.contains_key(&key) {
                return port;
            }
        }
    }

    fn run(mut self, kill_evt: Event) -> WorkerExit {
        let wait_ctx: WaitContext<Token> = match WaitContext::build_with(&[
            (&kill_evt, Token::Kill),
            (self.rx_queue.event(), Token::RxQueue),
            (self.tx_queue.event(), Token::TxQueue),
            (self.event_queue.event(), Token::EventQueue),
            (&self.listener, Token::Listener),
        ]) {
            Ok(ctx) => ctx,
            Err(e) => {
                error!("hybrid-vsock: failed to build WaitContext: {e}");
                return self.into_exit();
            }
        };

        // Handle any events/packets already queued prior to activation or wake.
        self.try_send_transport_reset();
        self.process_tx_queue(&wait_ctx);
        self.drain_rx(&wait_ctx);

        loop {
            let events = match wait_ctx.wait() {
                Ok(events) => events,
                Err(e) => {
                    error!("hybrid-vsock: WaitContext::wait failed: {e}");
                    break;
                }
            };

            let mut need_rx_drain = false;
            let mut rx_queue_notified = false;

            for ev in events.iter() {
                match ev.token {
                    Token::Kill => {
                        return self.into_exit();
                    }
                    Token::EventQueue => {
                        if let Err(e) = self.event_queue.event().wait() {
                            error!("hybrid-vsock: failed reading event_queue event: {e}");
                        }
                        self.try_send_transport_reset();
                    }
                    Token::RxQueue => {
                        if let Err(e) = self.rx_queue.event().wait() {
                            error!("hybrid-vsock: failed reading rx_queue event: {e}");
                        }
                        rx_queue_notified = true;
                        need_rx_drain = true;
                    }
                    Token::TxQueue => {
                        if let Err(e) = self.tx_queue.event().wait() {
                            error!("hybrid-vsock: failed reading tx_queue event: {e}");
                        }
                        self.process_tx_queue(&wait_ctx);
                        need_rx_drain = true;
                    }
                    Token::Listener => {
                        self.accept_connections(&wait_ctx);
                    }
                    Token::PendingConn(id) => {
                        if self.handle_pending_conn(&wait_ctx, id) {
                            need_rx_drain = true;
                        }
                    }
                    Token::Conn(id) => {
                        if ev.is_writable && self.handle_conn_writable(&wait_ctx, id) {
                            need_rx_drain = true;
                        }
                        if (ev.is_readable || ev.is_hungup)
                            && self.handle_conn_readable(&wait_ctx, id)
                        {
                            need_rx_drain = true;
                        }
                    }
                }
            }

            if rx_queue_notified && self.rx_queue_starved {
                self.rx_queue_starved = false;
                self.update_all_conn_poll_interest(&wait_ctx);
            }

            if need_rx_drain {
                self.drain_rx(&wait_ctx);
            }
        }

        self.into_exit()
    }

    fn into_exit(self) -> WorkerExit {
        WorkerExit {
            rx_queue: self.rx_queue,
            tx_queue: self.tx_queue,
            event_queue: self.event_queue,
            listener: self.listener,
            had_active_conns: !self.conns.is_empty() || !self.pending_conns.is_empty(),
            needs_transport_reset: self.needs_transport_reset,
        }
    }

    fn try_send_transport_reset(&mut self) {
        if !self.needs_transport_reset {
            return;
        }
        let Some(mut avail_desc) = self.event_queue.pop() else {
            return;
        };
        let event = virtio_vsock_event {
            id: virtio_vsock_event_id_VIRTIO_VSOCK_EVENT_TRANSPORT_RESET.into(),
        };
        if let Err(e) = avail_desc.writer.write_obj(event) {
            warn!("hybrid-vsock: failed to write transport reset event: {e}");
        } else {
            self.needs_transport_reset = false;
        }
        self.event_queue.add_used(avail_desc);
        self.event_queue.trigger_interrupt();
    }

    fn queue_rst(&mut self, key: ConnKey) {
        if self.pending_rsts.len() < MAX_PENDING_RSTS {
            self.pending_rsts.push_back(key);
        } else {
            warn!("hybrid-vsock: pending RST queue full, dropping RST for {key:?}");
        }
    }

    fn remove_conn(&mut self, wait_ctx: &WaitContext<Token>, id: u32, send_rst: bool) {
        if let Some(conn) = self.conns.remove(&id) {
            if conn.registered_events.is_some() {
                let _ = wait_ctx.delete(&conn.stream);
            }
            self.key_to_id.remove(&conn.key);
            if send_rst {
                self.queue_rst(conn.key);
            }
        }
    }

    fn update_conn_poll_interest(&mut self, wait_ctx: &WaitContext<Token>, id: u32) {
        let Some(conn) = self.conns.get_mut(&id) else {
            return;
        };
        let desired = conn.desired_events(self.rx_queue_starved);
        if desired == conn.registered_events {
            return;
        }
        match (conn.registered_events, desired) {
            (None, Some(ev)) => {
                if let Err(e) = wait_ctx.add_for_event(&conn.stream, ev, Token::Conn(id)) {
                    error!("hybrid-vsock: failed to register conn {id} in WaitContext: {e}");
                    return;
                }
            }
            (Some(_), Some(ev)) => {
                if let Err(e) = wait_ctx.modify(&conn.stream, ev, Token::Conn(id)) {
                    error!("hybrid-vsock: failed to modify conn {id} in WaitContext: {e}");
                    return;
                }
            }
            (Some(_), None) => {
                let _ = wait_ctx.delete(&conn.stream);
            }
            (None, None) => {}
        }
        conn.registered_events = desired;
    }

    fn update_all_conn_poll_interest(&mut self, wait_ctx: &WaitContext<Token>) {
        let ids: Vec<u32> = self.conns.keys().copied().collect();
        for id in ids {
            self.update_conn_poll_interest(wait_ctx, id);
        }
    }

    fn accept_connections(&mut self, wait_ctx: &WaitContext<Token>) {
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if self.pending_conns.len() + self.conns.len() >= MAX_CONNECTIONS {
                        warn!("hybrid-vsock: max connections ({MAX_CONNECTIONS}) reached, rejecting host connect");
                        continue;
                    }
                    if let Err(e) = stream.set_nonblocking(true) {
                        warn!("hybrid-vsock: failed to set accepted stream nonblocking: {e}");
                        continue;
                    }
                    let id = self.alloc_conn_id();
                    if let Err(e) =
                        wait_ctx.add_for_event(&stream, EventType::Read, Token::PendingConn(id))
                    {
                        warn!("hybrid-vsock: failed to register pending conn: {e}");
                        continue;
                    }
                    self.pending_conns.insert(
                        id,
                        PendingConn {
                            stream,
                            cmd_buf: Vec::with_capacity(MAX_CONNECT_CMD_LEN),
                        },
                    );
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    error!("hybrid-vsock: accept failed: {e}");
                    break;
                }
            }
        }
    }

    /// Reads the `CONNECT <guest_port>\n` command from a newly accepted host Unix stream.
    /// Returns `true` if a new connection was transitioned and needs an RX `OP_REQUEST` sent.
    fn handle_pending_conn(&mut self, wait_ctx: &WaitContext<Token>, id: u32) -> bool {
        let mut drop_pending = false;
        let mut parsed: Option<(u32, Vec<u8>)> = None;

        if let Some(pending) = self.pending_conns.get_mut(&id) {
            let mut tmp = [0u8; 256];
            loop {
                match pending.stream.read(&mut tmp) {
                    Ok(0) => {
                        drop_pending = true;
                        break;
                    }
                    Ok(n) => {
                        pending.cmd_buf.extend_from_slice(&tmp[..n]);
                        if let Some(nl_pos) = pending.cmd_buf.iter().position(|&b| b == b'\n') {
                            if let Some(guest_port) = parse_connect_cmd(&pending.cmd_buf[..nl_pos])
                            {
                                let leftover = pending.cmd_buf[nl_pos + 1..].to_vec();
                                parsed = Some((guest_port, leftover));
                            } else {
                                debug!("hybrid-vsock: invalid CONNECT command from host");
                                drop_pending = true;
                            }
                            break;
                        }
                        if pending.cmd_buf.len() > MAX_CONNECT_CMD_LEN {
                            debug!("hybrid-vsock: CONNECT command too long");
                            drop_pending = true;
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        drop_pending = true;
                        break;
                    }
                }
            }
        } else {
            return false;
        }

        if drop_pending {
            if let Some(pending) = self.pending_conns.remove(&id) {
                let _ = wait_ctx.delete(&pending.stream);
            }
            return false;
        }

        if let Some((guest_port, leftover)) = parsed {
            let pending = self.pending_conns.remove(&id).unwrap();
            let _ = wait_ctx.delete(&pending.stream);

            let host_port = self.alloc_ephemeral_port(guest_port);
            let key = ConnKey {
                host_port,
                guest_port,
            };
            let conn = Connection {
                key,
                stream: pending.stream,
                state: ConnState::WaitGuestResponse,
                registered_events: None,
                host_read_buf: VecDeque::from(leftover),
                host_write_buf: VecDeque::new(),
                ok_prefix_remaining: 0,
                tx_cnt: 0,
                peer_buf_alloc: 0,
                peer_fwd_cnt: 0,
                credit_request_sent: false,
                buf_alloc: CONN_TX_BUF_SIZE,
                fwd_cnt: 0,
                last_fwd_cnt_sent: 0,
                need_send_request: true,
                need_send_response: false,
                need_send_credit_update: false,
                need_send_credit_request: false,
                pending_shutdown_flags: 0,
                host_eof: false,
                guest_shutdown_send: false,
                guest_shutdown_rcv: false,
                host_write_shutdown_done: false,
            };
            self.key_to_id.insert(key, id);
            self.conns.insert(id, conn);
            return true;
        }

        false
    }

    fn process_tx_queue(&mut self, wait_ctx: &WaitContext<Token>) {
        let mut used_any = false;
        while let Some(mut desc) = self.tx_queue.pop() {
            used_any = true;
            let hdr: VirtioVsockHdr = match desc.reader.read_obj() {
                Ok(h) => h,
                Err(e) => {
                    warn!("hybrid-vsock: failed to read TX header: {e}");
                    self.tx_queue.add_used(desc);
                    continue;
                }
            };
            self.handle_tx_packet(wait_ctx, hdr, &mut desc.reader);
            self.tx_queue.add_used(desc);
        }
        if used_any {
            self.tx_queue.trigger_interrupt();
        }
    }

    fn handle_tx_packet(
        &mut self,
        wait_ctx: &WaitContext<Token>,
        hdr: VirtioVsockHdr,
        reader: &mut devices::virtio::Reader,
    ) {
        let key = ConnKey {
            host_port: hdr.dst_port.to_native(),
            guest_port: hdr.src_port.to_native(),
        };
        let op = hdr.op.to_native();

        // Only STREAM sockets between guest_cid and HOST_CID are supported.
        if hdr.type_.to_native() != TYPE_STREAM
            || hdr.dst_cid.to_native() != HOST_CID
            || hdr.src_cid.to_native() != self.guest_cid
        {
            if op != OP_RST {
                self.queue_rst(key);
            }
            return;
        }

        match op {
            OP_REQUEST => self.handle_tx_request(wait_ctx, key, hdr),
            OP_RESPONSE => self.handle_tx_response(wait_ctx, key, hdr),
            OP_RW => self.handle_tx_rw(wait_ctx, key, hdr, reader),
            OP_CREDIT_UPDATE => self.handle_tx_credit_update(wait_ctx, key, hdr),
            OP_CREDIT_REQUEST => self.handle_tx_credit_request(wait_ctx, key, hdr),
            OP_SHUTDOWN => self.handle_tx_shutdown(wait_ctx, key, hdr),
            OP_RST => {
                if let Some(&id) = self.key_to_id.get(&key) {
                    self.remove_conn(wait_ctx, id, false);
                }
            }
            other => {
                warn!("hybrid-vsock: unsupported TX op {other}");
                self.queue_rst(key);
            }
        }
    }

    fn handle_tx_request(
        &mut self,
        wait_ctx: &WaitContext<Token>,
        key: ConnKey,
        hdr: VirtioVsockHdr,
    ) {
        if self.key_to_id.contains_key(&key) {
            warn!("hybrid-vsock: duplicate guest OP_REQUEST for {key:?}");
            self.queue_rst(key);
            return;
        }
        if self.pending_conns.len() + self.conns.len() >= MAX_CONNECTIONS {
            warn!("hybrid-vsock: max connections reached on guest OP_REQUEST");
            self.queue_rst(key);
            return;
        }

        let target_path = host_port_socket_path(&self.socket_path, key.host_port);
        let stream = match UnixStream::connect(&target_path) {
            Ok(s) => s,
            Err(e) => {
                debug!(
                    "hybrid-vsock: connect to {} failed: {e}",
                    target_path.display()
                );
                self.queue_rst(key);
                return;
            }
        };
        if let Err(e) = stream.set_nonblocking(true) {
            warn!("hybrid-vsock: failed to set guest->host stream nonblocking: {e}");
            self.queue_rst(key);
            return;
        }

        let id = self.alloc_conn_id();
        let conn = Connection {
            key,
            stream,
            state: ConnState::Established,
            registered_events: None,
            host_read_buf: VecDeque::new(),
            host_write_buf: VecDeque::new(),
            ok_prefix_remaining: 0,
            tx_cnt: 0,
            peer_buf_alloc: hdr.buf_alloc.to_native(),
            peer_fwd_cnt: hdr.fwd_cnt.to_native(),
            credit_request_sent: false,
            buf_alloc: CONN_TX_BUF_SIZE,
            fwd_cnt: 0,
            last_fwd_cnt_sent: 0,
            need_send_request: false,
            need_send_response: true,
            need_send_credit_update: false,
            need_send_credit_request: false,
            pending_shutdown_flags: 0,
            host_eof: false,
            guest_shutdown_send: false,
            guest_shutdown_rcv: false,
            host_write_shutdown_done: false,
        };
        self.key_to_id.insert(key, id);
        self.conns.insert(id, conn);
        self.update_conn_poll_interest(wait_ctx, id);
    }

    fn handle_tx_response(
        &mut self,
        wait_ctx: &WaitContext<Token>,
        key: ConnKey,
        hdr: VirtioVsockHdr,
    ) {
        let Some(&id) = self.key_to_id.get(&key) else {
            self.queue_rst(key);
            return;
        };
        let Some(conn) = self.conns.get_mut(&id) else {
            self.queue_rst(key);
            return;
        };
        if conn.state != ConnState::WaitGuestResponse {
            return;
        }
        conn.update_peer_credit(&hdr);
        conn.state = ConnState::Established;

        let ok_banner = format!("OK {}\n", key.host_port);
        let ok_bytes = ok_banner.as_bytes();
        // Prepend OK banner ahead of any queued payload bytes (though none exist yet).
        for &b in ok_bytes.iter().rev() {
            conn.host_write_buf.push_front(b);
        }
        conn.ok_prefix_remaining += ok_bytes.len();

        // Flush OK banner immediately to the host Unix stream if writable.
        let _ = self.flush_host_write_buf(wait_ctx, id);
        self.update_conn_poll_interest(wait_ctx, id);
    }

    fn handle_tx_rw(
        &mut self,
        wait_ctx: &WaitContext<Token>,
        key: ConnKey,
        hdr: VirtioVsockHdr,
        reader: &mut devices::virtio::Reader,
    ) {
        let Some(&id) = self.key_to_id.get(&key) else {
            self.queue_rst(key);
            return;
        };
        let payload_len = hdr.len.to_native() as usize;
        if payload_len > MAX_TX_PKT_PAYLOAD || payload_len > reader.available_bytes() {
            warn!(
                "hybrid-vsock: invalid TX payload len {payload_len} (avail={})",
                reader.available_bytes()
            );
            self.remove_conn(wait_ctx, id, true);
            return;
        }

        let mut payload = vec![0u8; payload_len];
        if let Err(e) = reader.read_exact(&mut payload) {
            warn!("hybrid-vsock: failed reading TX payload: {e}");
            self.remove_conn(wait_ctx, id, true);
            return;
        }

        let overflow = {
            let Some(conn) = self.conns.get_mut(&id) else {
                return;
            };
            conn.update_peer_credit(&hdr);
            if conn.state != ConnState::Established || conn.guest_shutdown_send {
                true
            } else if conn.host_write_buf.len().saturating_add(payload_len)
                > MAX_HOST_WRITE_BUF_SIZE
            {
                warn!("hybrid-vsock: guest exceeded write buffer limit on {key:?}, resetting");
                true
            } else {
                conn.host_write_buf.extend(&payload);
                false
            }
        };

        if overflow {
            self.remove_conn(wait_ctx, id, true);
            return;
        }

        let _ = self.flush_host_write_buf(wait_ctx, id);
        self.update_conn_poll_interest(wait_ctx, id);
    }

    fn handle_tx_credit_update(
        &mut self,
        wait_ctx: &WaitContext<Token>,
        key: ConnKey,
        hdr: VirtioVsockHdr,
    ) {
        let Some(&id) = self.key_to_id.get(&key) else {
            self.queue_rst(key);
            return;
        };
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.update_peer_credit(&hdr);
        }
        self.update_conn_poll_interest(wait_ctx, id);
    }

    fn handle_tx_credit_request(
        &mut self,
        wait_ctx: &WaitContext<Token>,
        key: ConnKey,
        hdr: VirtioVsockHdr,
    ) {
        let Some(&id) = self.key_to_id.get(&key) else {
            self.queue_rst(key);
            return;
        };
        if let Some(conn) = self.conns.get_mut(&id) {
            conn.update_peer_credit(&hdr);
            conn.need_send_credit_update = true;
        }
        self.update_conn_poll_interest(wait_ctx, id);
    }

    fn handle_tx_shutdown(
        &mut self,
        wait_ctx: &WaitContext<Token>,
        key: ConnKey,
        hdr: VirtioVsockHdr,
    ) {
        let Some(&id) = self.key_to_id.get(&key) else {
            self.queue_rst(key);
            return;
        };
        let flags = hdr.flags.to_native();
        let mut close_now = false;

        if let Some(conn) = self.conns.get_mut(&id) {
            conn.update_peer_credit(&hdr);
            if flags & SHUTDOWN_SEND != 0 {
                conn.guest_shutdown_send = true;
                if conn.host_write_buf.is_empty() && !conn.host_write_shutdown_done {
                    let _ = conn.stream.shutdown(Shutdown::Write);
                    conn.host_write_shutdown_done = true;
                }
            }
            if flags & SHUTDOWN_RCV != 0 {
                conn.guest_shutdown_rcv = true;
                conn.host_read_buf.clear();
                let _ = conn.stream.shutdown(Shutdown::Read);
            }
            if conn.guest_shutdown_send && conn.guest_shutdown_rcv && conn.host_write_buf.is_empty()
            {
                close_now = true;
            }
        }

        if close_now {
            self.remove_conn(wait_ctx, id, true);
        } else {
            self.update_conn_poll_interest(wait_ctx, id);
        }
    }

    /// Flushes buffered writes to the host UnixStream. Returns `true` if RX packets (e.g.
    /// `CREDIT_UPDATE` or `RST`) were queued.
    fn flush_host_write_buf(&mut self, wait_ctx: &WaitContext<Token>, id: u32) -> bool {
        let mut reset_conn = false;
        let mut need_rx = false;

        if let Some(conn) = self.conns.get_mut(&id) {
            while !conn.host_write_buf.is_empty() {
                let (slice, _) = conn.host_write_buf.as_slices();
                if slice.is_empty() {
                    conn.host_write_buf.make_contiguous();
                    continue;
                }
                match conn.stream.write(slice) {
                    Ok(0) => {
                        reset_conn = true;
                        break;
                    }
                    Ok(n) => {
                        conn.host_write_buf.drain(..n);
                        let ok_written = n.min(conn.ok_prefix_remaining);
                        conn.ok_prefix_remaining -= ok_written;
                        let payload_written = n - ok_written;
                        conn.fwd_cnt = conn.fwd_cnt.wrapping_add(payload_written as u32);
                        if conn.fwd_cnt.wrapping_sub(conn.last_fwd_cnt_sent)
                            >= CREDIT_UPDATE_THRESHOLD
                        {
                            conn.need_send_credit_update = true;
                            need_rx = true;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        reset_conn = true;
                        break;
                    }
                }
            }

            if !reset_conn && conn.host_write_buf.is_empty() && conn.guest_shutdown_send {
                if !conn.host_write_shutdown_done {
                    let _ = conn.stream.shutdown(Shutdown::Write);
                    conn.host_write_shutdown_done = true;
                }
                if conn.guest_shutdown_rcv {
                    reset_conn = true;
                }
            }
        }

        if reset_conn {
            self.remove_conn(wait_ctx, id, true);
            return true;
        }
        need_rx
    }

    fn handle_conn_writable(&mut self, wait_ctx: &WaitContext<Token>, id: u32) -> bool {
        let need_rx = self.flush_host_write_buf(wait_ctx, id);
        self.update_conn_poll_interest(wait_ctx, id);
        need_rx
    }

    /// Reads available bytes from a host UnixStream into `host_read_buf` (up to available guest
    /// credit). Returns `true` if RX packets are ready to be sent.
    fn handle_conn_readable(&mut self, wait_ctx: &WaitContext<Token>, id: u32) -> bool {
        let mut need_rx = false;
        let mut reset_conn = false;

        if let Some(conn) = self.conns.get_mut(&id) {
            if conn.state != ConnState::Established
                || conn.need_send_response
                || conn.host_eof
                || conn.guest_shutdown_rcv
                || !conn.host_read_buf.is_empty()
            {
                return false;
            }

            let credit = conn.peer_free_credit() as usize;
            if credit == 0 {
                if !conn.credit_request_sent {
                    conn.need_send_credit_request = true;
                    conn.credit_request_sent = true;
                    need_rx = true;
                }
            } else {
                let to_read = credit.min(MAX_RX_PKT_BUF_SIZE);
                let mut buf = [0u8; MAX_RX_PKT_BUF_SIZE];
                loop {
                    match conn.stream.read(&mut buf[..to_read]) {
                        Ok(0) => {
                            conn.host_eof = true;
                            conn.pending_shutdown_flags |= SHUTDOWN_SEND;
                            if conn.guest_shutdown_send {
                                conn.pending_shutdown_flags |= SHUTDOWN_RCV;
                            }
                            need_rx = true;
                            break;
                        }
                        Ok(n) => {
                            conn.host_read_buf.extend(&buf[..n]);
                            need_rx = true;
                            break;
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == io::ErrorKind::ConnectionReset => {
                            reset_conn = true;
                            break;
                        }
                        Err(_) => {
                            reset_conn = true;
                            break;
                        }
                    }
                }
            }
        }

        if reset_conn {
            self.remove_conn(wait_ctx, id, true);
            return true;
        }
        self.update_conn_poll_interest(wait_ctx, id);
        need_rx
    }

    /// Writes a header-only control packet onto the RX queue. Returns `false` if the RX queue has
    /// no available descriptors.
    fn send_rx_ctrl(&mut self, hdr: VirtioVsockHdr, used_any: &mut bool) -> bool {
        loop {
            let Some(mut desc) = self.rx_queue.pop() else {
                return false;
            };
            if desc.writer.available_bytes() < HDR_SIZE {
                warn!(
                    "hybrid-vsock: RX descriptor too small ({} < {HDR_SIZE})",
                    desc.writer.available_bytes()
                );
                self.rx_queue.add_used(desc);
                *used_any = true;
                continue;
            }
            if let Err(e) = desc.writer.write_obj(hdr) {
                warn!("hybrid-vsock: failed to write RX control header: {e}");
            }
            self.rx_queue.add_used(desc);
            *used_any = true;
            return true;
        }
    }

    /// Drains all pending RX control packets and buffered host -> guest payloads into the RX
    /// virtqueue.
    fn drain_rx(&mut self, wait_ctx: &WaitContext<Token>) {
        let mut used_any = false;
        let mut starved = false;

        // 1. Drain stateless RST packets first.
        while let Some(&key) = self.pending_rsts.front() {
            let hdr = VirtioVsockHdr {
                src_cid: HOST_CID.into(),
                dst_cid: self.guest_cid.into(),
                src_port: key.host_port.into(),
                dst_port: key.guest_port.into(),
                len: 0.into(),
                type_: TYPE_STREAM.into(),
                op: OP_RST.into(),
                flags: 0.into(),
                buf_alloc: 0.into(),
                fwd_cnt: 0.into(),
            };
            if !self.send_rx_ctrl(hdr, &mut used_any) {
                starved = true;
                break;
            }
            self.pending_rsts.pop_front();
        }

        // 2. Round-robin across active connections for control packets, buffered data, and
        //    shutdown notifications (preserving OP_REQUEST/RESPONSE -> OP_RW -> OP_SHUTDOWN order).
        if !starved {
            let conn_ids: Vec<u32> = self.conns.keys().copied().collect();
            for id in conn_ids {
                if !self.drain_conn_rx(id, &mut used_any) {
                    starved = true;
                    break;
                }
            }
        }

        if used_any {
            self.rx_queue.trigger_interrupt();
        }

        let now_starved = starved || self.rx_queue.peek().is_none();
        if now_starved != self.rx_queue_starved {
            self.rx_queue_starved = now_starved;
            self.update_all_conn_poll_interest(wait_ctx);
        } else {
            // Re-enable Read interest on any connection whose host_read_buf just drained.
            self.update_all_conn_poll_interest(wait_ctx);
        }
    }

    /// Drains pending RX packets for a single connection. Returns `false` if the RX queue ran out
    /// of descriptors.
    fn drain_conn_rx(&mut self, id: u32, used_any: &mut bool) -> bool {
        // Control: OP_REQUEST
        if self.conns.get(&id).is_some_and(|c| c.need_send_request) {
            let hdr =
                self.conns
                    .get_mut(&id)
                    .unwrap()
                    .make_rx_hdr(self.guest_cid, OP_REQUEST, 0, 0);
            if !self.send_rx_ctrl(hdr, used_any) {
                return false;
            }
            if let Some(c) = self.conns.get_mut(&id) {
                c.need_send_request = false;
            }
        }

        // Control: OP_RESPONSE
        if self.conns.get(&id).is_some_and(|c| c.need_send_response) {
            let hdr =
                self.conns
                    .get_mut(&id)
                    .unwrap()
                    .make_rx_hdr(self.guest_cid, OP_RESPONSE, 0, 0);
            if !self.send_rx_ctrl(hdr, used_any) {
                return false;
            }
            if let Some(c) = self.conns.get_mut(&id) {
                c.need_send_response = false;
            }
        }

        // Data: OP_RW from host_read_buf
        loop {
            let can_send = self.conns.get(&id).is_some_and(|c| {
                c.state == ConnState::Established
                    && !c.need_send_response
                    && !c.guest_shutdown_rcv
                    && !c.host_read_buf.is_empty()
                    && c.peer_free_credit() > 0
            });
            if !can_send {
                break;
            }

            let Some(mut desc) = self.rx_queue.pop() else {
                return false;
            };
            let avail = desc.writer.available_bytes();
            if avail <= HDR_SIZE {
                warn!("hybrid-vsock: RX descriptor too small for RW payload ({avail} bytes)");
                self.rx_queue.add_used(desc);
                *used_any = true;
                continue;
            }
            let max_payload = avail - HDR_SIZE;

            let conn = self.conns.get_mut(&id).unwrap();
            let credit = conn.peer_free_credit() as usize;
            let send_len = conn.host_read_buf.len().min(max_payload).min(credit);
            let hdr = conn.make_rx_hdr(self.guest_cid, OP_RW, send_len as u32, 0);

            if let Err(e) = desc.writer.write_obj(hdr) {
                warn!("hybrid-vsock: failed to write RX RW header: {e}");
                self.rx_queue.add_used(desc);
                *used_any = true;
                continue;
            }

            let mut remaining = send_len;
            while remaining > 0 {
                let (front, _) = conn.host_read_buf.as_slices();
                if front.is_empty() {
                    conn.host_read_buf.make_contiguous();
                    continue;
                }
                let chunk = front.len().min(remaining);
                if let Err(e) = desc.writer.write_all(&front[..chunk]) {
                    warn!("hybrid-vsock: failed to write RX RW payload: {e}");
                    break;
                }
                conn.host_read_buf.drain(..chunk);
                remaining -= chunk;
            }
            let actually_sent = send_len - remaining;
            conn.tx_cnt = conn.tx_cnt.wrapping_add(actually_sent as u32);
            if conn.peer_free_credit() == 0 && !conn.credit_request_sent {
                conn.need_send_credit_request = true;
                conn.credit_request_sent = true;
            }

            self.rx_queue.add_used(desc);
            *used_any = true;
        }

        // Control: OP_CREDIT_UPDATE
        if self
            .conns
            .get(&id)
            .is_some_and(|c| c.need_send_credit_update)
        {
            let hdr = self.conns.get_mut(&id).unwrap().make_rx_hdr(
                self.guest_cid,
                OP_CREDIT_UPDATE,
                0,
                0,
            );
            if !self.send_rx_ctrl(hdr, used_any) {
                return false;
            }
        }

        // Control: OP_CREDIT_REQUEST
        if self
            .conns
            .get(&id)
            .is_some_and(|c| c.need_send_credit_request)
        {
            let hdr = self.conns.get_mut(&id).unwrap().make_rx_hdr(
                self.guest_cid,
                OP_CREDIT_REQUEST,
                0,
                0,
            );
            if !self.send_rx_ctrl(hdr, used_any) {
                return false;
            }
            if let Some(c) = self.conns.get_mut(&id) {
                c.need_send_credit_request = false;
            }
        }

        // Control: OP_SHUTDOWN (only after all buffered host_read_buf bytes have been sent)
        if let Some(flags) = self.conns.get(&id).and_then(|c| {
            if c.pending_shutdown_flags != 0 && c.host_read_buf.is_empty() {
                Some(c.pending_shutdown_flags)
            } else {
                None
            }
        }) {
            let hdr =
                self.conns
                    .get_mut(&id)
                    .unwrap()
                    .make_rx_hdr(self.guest_cid, OP_SHUTDOWN, 0, flags);
            if !self.send_rx_ctrl(hdr, used_any) {
                return false;
            }
            if let Some(c) = self.conns.get_mut(&id) {
                c.pending_shutdown_flags = 0;
            }
        }

        true
    }
}

#[cfg(test)]
mod tests {
    use std::io::BufRead;
    use std::io::BufReader;
    use std::sync::Arc;
    use std::time::Duration;
    use std::time::Instant;

    use base::Event;
    use devices::virtio::QueueConfig;
    use tempfile::TempDir;
    use vm_memory::GuestAddress;
    use vm_memory::GuestMemory;

    use super::*;

    const QUEUE_SIZE: u16 = 32;
    const VIRTQ_DESC_F_WRITE: u16 = 0x2;

    #[derive(Copy, Clone, FromBytes, Immutable, IntoBytes, KnownLayout)]
    #[repr(C)]
    struct VirtqDesc {
        addr: Le64,
        len: Le32,
        flags: Le16,
        next: Le16,
    }

    /// Minimal split-virtqueue guest driver for driving RX, TX, and Event queues in unit tests.
    struct TestQueue {
        mem: GuestMemory,
        desc_addr: u64,
        avail_addr: u64,
        used_addr: u64,
        buf_base: u64,
        buf_stride: u32,
        size: u16,
        avail_idx: u16,
        used_idx: u16,
        kick_evt: Event,
        write_only: bool,
    }

    impl TestQueue {
        fn new(
            mem: GuestMemory,
            base_offset: u64,
            buf_stride: u32,
            write_only: bool,
        ) -> (Self, Queue) {
            let desc_addr = base_offset;
            let avail_addr = base_offset + 0x1000;
            let used_addr = base_offset + 0x2000;
            let buf_base = base_offset + 0x4000;

            let mut qcfg = QueueConfig::new(QUEUE_SIZE, 0);
            qcfg.set_size(QUEUE_SIZE);
            qcfg.set_desc_table(GuestAddress(desc_addr));
            qcfg.set_avail_ring(GuestAddress(avail_addr));
            qcfg.set_used_ring(GuestAddress(used_addr));
            qcfg.set_ready(true);

            let kick_evt = Event::new().unwrap();
            let interrupt = test_interrupt();
            let queue = qcfg
                .activate(&mem, kick_evt.try_clone().unwrap(), interrupt)
                .unwrap();

            let tq = Self {
                mem,
                desc_addr,
                avail_addr,
                used_addr,
                buf_base,
                buf_stride,
                size: QUEUE_SIZE,
                avail_idx: 0,
                used_idx: 0,
                kick_evt,
                write_only,
            };
            (tq, queue)
        }

        fn buf_addr(&self, desc_idx: u16) -> u64 {
            self.buf_base + u64::from(desc_idx) * u64::from(self.buf_stride)
        }

        fn offer_writable(&mut self) {
            assert!(self.write_only);
            let idx = self.avail_idx % self.size;
            let desc = VirtqDesc {
                addr: Le64::from(self.buf_addr(idx)),
                len: Le32::from(self.buf_stride),
                flags: Le16::from(VIRTQ_DESC_F_WRITE),
                next: Le16::from(0),
            };
            self.mem
                .write_obj_at_addr(desc, GuestAddress(self.desc_addr + u64::from(idx) * 16))
                .unwrap();
            let slot = self.avail_addr + 4 + 2 * u64::from(idx);
            self.mem
                .write_obj_at_addr(Le16::from(idx), GuestAddress(slot))
                .unwrap();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            self.mem
                .write_obj_at_addr(
                    Le16::from(self.avail_idx),
                    GuestAddress(self.avail_addr + 2),
                )
                .unwrap();
            self.kick_evt.signal().unwrap();
        }

        fn offer_readable(&mut self, bytes: &[u8]) {
            assert!(!self.write_only);
            assert!(bytes.len() <= self.buf_stride as usize);
            let idx = self.avail_idx % self.size;
            let addr = self.buf_addr(idx);
            self.mem
                .write_all_at_addr(bytes, GuestAddress(addr))
                .unwrap();
            let desc = VirtqDesc {
                addr: Le64::from(addr),
                len: Le32::from(bytes.len() as u32),
                flags: Le16::from(0),
                next: Le16::from(0),
            };
            self.mem
                .write_obj_at_addr(desc, GuestAddress(self.desc_addr + u64::from(idx) * 16))
                .unwrap();
            let slot = self.avail_addr + 4 + 2 * u64::from(idx);
            self.mem
                .write_obj_at_addr(Le16::from(idx), GuestAddress(slot))
                .unwrap();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            self.mem
                .write_obj_at_addr(
                    Le16::from(self.avail_idx),
                    GuestAddress(self.avail_addr + 2),
                )
                .unwrap();
            self.kick_evt.signal().unwrap();
        }

        fn try_take_used(&mut self) -> Option<Vec<u8>> {
            let used_idx: Le16 = self
                .mem
                .read_obj_from_addr(GuestAddress(self.used_addr + 2))
                .unwrap();
            if used_idx.to_native() == self.used_idx {
                return None;
            }
            let slot = self.used_addr + 4 + 8 * u64::from(self.used_idx % self.size);
            let desc_id: Le32 = self.mem.read_obj_from_addr(GuestAddress(slot)).unwrap();
            let len: Le32 = self.mem.read_obj_from_addr(GuestAddress(slot + 4)).unwrap();
            self.used_idx = self.used_idx.wrapping_add(1);

            let len = len.to_native().min(self.buf_stride) as usize;
            let mut data = vec![0u8; len];
            if len > 0 {
                self.mem
                    .read_exact_at_addr(
                        &mut data,
                        GuestAddress(self.buf_addr(desc_id.to_native() as u16)),
                    )
                    .unwrap();
            }
            Some(data)
        }

        fn wait_used(&mut self, timeout: Duration) -> Vec<u8> {
            let deadline = Instant::now() + timeout;
            while Instant::now() < deadline {
                if let Some(data) = self.try_take_used() {
                    return data;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            panic!("timed out waiting for used descriptor");
        }
    }

    struct TestHarness {
        mem: GuestMemory,
        rx: TestQueue,
        tx: TestQueue,
        event: TestQueue,
    }

    impl TestHarness {
        fn new(dev: &mut HybridVsock) -> Self {
            // 4 MiB guest RAM split across the 3 queues.
            let mem = GuestMemory::new(&[(GuestAddress(0), 4 * 1024 * 1024)]).unwrap();
            let (mut rx, rx_q) = TestQueue::new(mem.clone(), 0x0000_0000, 8192, true);
            let (tx, tx_q) = TestQueue::new(mem.clone(), 0x0010_0000, 8192, false);
            let (mut event, event_q) = TestQueue::new(mem.clone(), 0x0020_0000, 64, true);

            // Pre-populate RX and Event queues as a real Linux guest does.
            for _ in 0..16 {
                rx.offer_writable();
            }
            for _ in 0..4 {
                event.offer_writable();
            }

            let queues = BTreeMap::from([(0, rx_q), (1, tx_q), (2, event_q)]);
            dev.activate(mem.clone(), test_interrupt(), queues).unwrap();

            Self { mem, rx, tx, event }
        }

        fn send_tx(&mut self, hdr: VirtioVsockHdr, payload: &[u8]) {
            let mut pkt = Vec::with_capacity(HDR_SIZE + payload.len());
            pkt.extend_from_slice(hdr.as_bytes());
            pkt.extend_from_slice(payload);
            self.tx.offer_readable(&pkt);
            let _ = self.tx.wait_used(Duration::from_secs(2));
        }

        fn recv_rx(&mut self) -> (VirtioVsockHdr, Vec<u8>) {
            let raw = self.rx.wait_used(Duration::from_secs(2));
            self.rx.offer_writable();
            assert!(
                raw.len() >= HDR_SIZE,
                "RX packet shorter than header: {}",
                raw.len()
            );
            let hdr = VirtioVsockHdr::read_from_bytes(&raw[..HDR_SIZE]).unwrap();
            let payload = raw[HDR_SIZE..].to_vec();
            assert_eq!(hdr.len.to_native() as usize, payload.len());
            (hdr, payload)
        }

        fn recv_event(&mut self) -> virtio_vsock_event {
            let raw = self.event.wait_used(Duration::from_secs(2));
            self.event.offer_writable();
            virtio_vsock_event::read_from_bytes(&raw[..std::mem::size_of::<virtio_vsock_event>()])
                .unwrap()
        }
    }

    fn test_interrupt() -> Interrupt {
        Interrupt::new_vhost_user(Event::new().unwrap(), Box::new(|| {}))
    }

    fn make_tx_hdr(
        guest_cid: u64,
        src_port: u32,
        dst_port: u32,
        op: u16,
        len: u32,
        flags: u32,
        buf_alloc: u32,
        fwd_cnt: u32,
    ) -> VirtioVsockHdr {
        VirtioVsockHdr {
            src_cid: guest_cid.into(),
            dst_cid: HOST_CID.into(),
            src_port: src_port.into(),
            dst_port: dst_port.into(),
            len: len.into(),
            type_: TYPE_STREAM.into(),
            op: op.into(),
            flags: flags.into(),
            buf_alloc: buf_alloc.into(),
            fwd_cnt: fwd_cnt.into(),
        }
    }

    #[test]
    fn host_to_guest_handshake_bidirectional_credit_and_close() {
        let dir = TempDir::new().unwrap();
        let sock_path = dir.path().join("vm.vsock");
        let cfg = VsockConfig::new_hybrid(3, &sock_path);
        let mut dev = HybridVsock::new(0, &cfg).unwrap();

        // Config space exposes guest CID = 3.
        let mut cid_bytes = [0u8; 8];
        dev.read_config(0, &mut cid_bytes);
        assert_eq!(u64::from_le_bytes(cid_bytes), 3);

        let mut harness = TestHarness::new(&mut dev);

        // Host connects and sends fragmented `CONNECT 5000\n`.
        let mut host = UnixStream::connect(&sock_path).unwrap();
        host.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        host.write_all(b"CONNEC").unwrap();
        std::thread::sleep(Duration::from_millis(10));
        host.write_all(b"T 5000\n").unwrap();

        // Guest receives OP_REQUEST on RX queue.
        let (req, payload) = harness.recv_rx();
        assert!(payload.is_empty());
        assert_eq!(req.op.to_native(), OP_REQUEST);
        assert_eq!(req.src_cid.to_native(), HOST_CID);
        assert_eq!(req.dst_cid.to_native(), 3);
        assert_eq!(req.dst_port.to_native(), 5000);
        let host_port = req.src_port.to_native();
        assert!(host_port >= EPHEMERAL_PORT_MIN);

        // Guest accepts with small initial credit (16 bytes) to exercise credit flow control.
        let mut guest_fwd_cnt = 0u32;
        harness.send_tx(
            make_tx_hdr(3, 5000, host_port, OP_RESPONSE, 0, 0, 16, guest_fwd_cnt),
            &[],
        );

        // Host receives `OK <host_port>\n`.
        let mut host_reader = BufReader::new(host.try_clone().unwrap());
        let mut ok_line = String::new();
        host_reader.read_line(&mut ok_line).unwrap();
        assert_eq!(ok_line, format!("OK {host_port}\n"));

        // Host sends 40 bytes (> 16-byte guest credit window).
        let msg = b"0123456789abcdefghijklmnopqrstuvwxyzABCD";
        host.write_all(msg).unwrap();

        // Guest receives first 16 bytes, then CREDIT_REQUEST.
        let (p1, d1) = harness.recv_rx();
        assert_eq!(p1.op.to_native(), OP_RW);
        assert_eq!(d1, &msg[..16]);

        let (creq, _) = harness.recv_rx();
        assert_eq!(creq.op.to_native(), OP_CREDIT_REQUEST);
        assert_eq!(creq.src_port.to_native(), host_port);
        assert_eq!(creq.dst_port.to_native(), 5000);

        // Guest grants credit for the remaining bytes via OP_CREDIT_UPDATE.
        guest_fwd_cnt += 16;
        harness.send_tx(
            make_tx_hdr(
                3,
                5000,
                host_port,
                OP_CREDIT_UPDATE,
                0,
                0,
                64,
                guest_fwd_cnt,
            ),
            &[],
        );

        let mut received = d1;
        while received.len() < msg.len() {
            let (hdr, data) = harness.recv_rx();
            assert_eq!(hdr.op.to_native(), OP_RW);
            received.extend_from_slice(&data);
        }
        assert_eq!(received, msg);

        // Guest -> Host data transfer + explicit OP_CREDIT_REQUEST check.
        let reply = b"hello from guest";
        harness.send_tx(
            make_tx_hdr(
                3,
                5000,
                host_port,
                OP_RW,
                reply.len() as u32,
                0,
                64,
                msg.len() as u32,
            ),
            reply,
        );

        let mut host_buf = vec![0u8; reply.len()];
        host_reader.read_exact(&mut host_buf).unwrap();
        assert_eq!(host_buf, reply);

        // Guest requests credit update and verifies host fwd_cnt excludes `OK <port>\n`.
        harness.send_tx(
            make_tx_hdr(
                3,
                5000,
                host_port,
                OP_CREDIT_REQUEST,
                0,
                0,
                64,
                msg.len() as u32,
            ),
            &[],
        );
        let (cupd, _) = harness.recv_rx();
        assert_eq!(cupd.op.to_native(), OP_CREDIT_UPDATE);
        assert_eq!(cupd.buf_alloc.to_native(), CONN_TX_BUF_SIZE);
        assert_eq!(cupd.fwd_cnt.to_native(), reply.len() as u32);

        // Host closes write side -> guest receives OP_SHUTDOWN(SHUTDOWN_SEND).
        host.shutdown(Shutdown::Write).unwrap();
        let (sd, _) = harness.recv_rx();
        assert_eq!(sd.op.to_native(), OP_SHUTDOWN);
        assert_ne!(sd.flags.to_native() & SHUTDOWN_SEND, 0);

        // Guest closes both directions -> guest receives OP_RST and host sees EOF.
        harness.send_tx(
            make_tx_hdr(
                3,
                5000,
                host_port,
                OP_SHUTDOWN,
                0,
                SHUTDOWN_RCV | SHUTDOWN_SEND,
                64,
                msg.len() as u32,
            ),
            &[],
        );
        let (rst, _) = harness.recv_rx();
        assert_eq!(rst.op.to_native(), OP_RST);

        let mut eof_buf = [0u8; 8];
        assert_eq!(host_reader.read(&mut eof_buf).unwrap(), 0);

        drop(dev);
        assert!(!sock_path.exists(), "socket should be removed on drop");
    }

    #[test]
    fn guest_to_host_connect_bidirectional_and_refused() {
        let dir = TempDir::new().unwrap();
        let sock_path = dir.path().join("vm.vsock");
        let port_sock_path = host_port_socket_path(&sock_path, 8080);
        let host_listener = UnixListener::bind(&port_sock_path).unwrap();

        let cfg = VsockConfig::new_hybrid(3, &sock_path);
        let mut dev = HybridVsock::new(0, &cfg).unwrap();
        let mut harness = TestHarness::new(&mut dev);

        // 1. Guest connects to unbound port 9999 -> receives OP_RST.
        harness.send_tx(make_tx_hdr(3, 12000, 9999, OP_REQUEST, 0, 0, 4096, 0), &[]);
        let (rst, _) = harness.recv_rx();
        assert_eq!(rst.op.to_native(), OP_RST);
        assert_eq!(rst.src_port.to_native(), 9999);
        assert_eq!(rst.dst_port.to_native(), 12000);

        // 2. Guest connects to bound port 8080 -> receives OP_RESPONSE and exchanges data.
        harness.send_tx(make_tx_hdr(3, 12001, 8080, OP_REQUEST, 0, 0, 4096, 0), &[]);
        let (resp, _) = harness.recv_rx();
        assert_eq!(resp.op.to_native(), OP_RESPONSE);
        assert_eq!(resp.src_cid.to_native(), HOST_CID);
        assert_eq!(resp.dst_cid.to_native(), 3);
        assert_eq!(resp.src_port.to_native(), 8080);
        assert_eq!(resp.dst_port.to_native(), 12001);

        let (mut host_peer, _) = host_listener.accept().unwrap();
        host_peer
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        // Guest -> Host
        let g2h = b"ping-from-guest";
        harness.send_tx(
            make_tx_hdr(3, 12001, 8080, OP_RW, g2h.len() as u32, 0, 4096, 0),
            g2h,
        );
        let mut buf = vec![0u8; g2h.len()];
        host_peer.read_exact(&mut buf).unwrap();
        assert_eq!(buf, g2h);

        // Host -> Guest
        let h2g = b"pong-from-host";
        host_peer.write_all(h2g).unwrap();
        let (rw, payload) = harness.recv_rx();
        assert_eq!(rw.op.to_native(), OP_RW);
        assert_eq!(payload, h2g);

        // Guest sends OP_RST -> host sees EOF.
        harness.send_tx(make_tx_hdr(3, 12001, 8080, OP_RST, 0, 0, 4096, 0), &[]);
        let mut eof_buf = [0u8; 8];
        assert_eq!(host_peer.read(&mut eof_buf).unwrap(), 0);
    }

    #[test]
    fn snapshot_and_restore_to_new_socket_same_cid() {
        let dir = TempDir::new().unwrap();
        let sock1 = dir.path().join("vm1.vsock");
        let sock2 = dir.path().join("vm2.vsock");

        // Start VM1 on sock1 with cid=3, establish a connection, then sleep & snapshot.
        let cfg1 = VsockConfig::new_hybrid(3, &sock1);
        let mut dev1 = HybridVsock::new(0, &cfg1).unwrap();
        let mut harness1 = TestHarness::new(&mut dev1);

        let mut old_host = UnixStream::connect(&sock1).unwrap();
        old_host.write_all(b"CONNECT 6000\n").unwrap();
        let (req, _) = harness1.recv_rx();
        assert_eq!(req.op.to_native(), OP_REQUEST);
        harness1.send_tx(
            make_tx_hdr(
                3,
                6000,
                req.src_port.to_native(),
                OP_RESPONSE,
                0,
                0,
                4096,
                0,
            ),
            &[],
        );
        let mut old_reader = BufReader::new(old_host);
        let mut ok_line = String::new();
        old_reader.read_line(&mut ok_line).unwrap();
        assert!(ok_line.starts_with("OK "));

        let sleeping_queues = dev1.virtio_sleep().unwrap().expect("should return queues");
        let snap = dev1.virtio_snapshot().unwrap();

        // Mismatched CID restore must fail.
        let sock_bad = dir.path().join("bad.vsock");
        let mut dev_bad = HybridVsock::new(0, &VsockConfig::new_hybrid(4, &sock_bad)).unwrap();
        assert!(dev_bad.virtio_restore(snap.clone()).is_err());

        // Restore onto VM2 with a DIFFERENT socket path (`sock2`) and the SAME `cid=3`
        // while VM1's socket still exists (warm-pool fan-out!).
        let cfg2 = VsockConfig::new_hybrid(3, &sock2);
        let mut dev2 = HybridVsock::new(0, &cfg2).unwrap();
        dev2.virtio_restore(snap).unwrap();
        dev2.virtio_wake(Some((
            harness1.mem.clone(),
            test_interrupt(),
            sleeping_queues,
        )))
        .unwrap();

        // Restored guest must receive VIRTIO_VSOCK_EVENT_TRANSPORT_RESET on the event queue.
        let ev = harness1.recv_event();
        assert_eq!(
            ev.id.to_native(),
            virtio_vsock_event_id_VIRTIO_VSOCK_EVENT_TRANSPORT_RESET
        );

        // Verify Host -> Guest works on the NEW socket (`sock2`) with cid=3.
        let mut new_host = UnixStream::connect(&sock2).unwrap();
        new_host
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        new_host.write_all(b"CONNECT 7000\n").unwrap();
        let (req2, _) = harness1.recv_rx();
        assert_eq!(req2.op.to_native(), OP_REQUEST);
        assert_eq!(req2.dst_cid.to_native(), 3);
        assert_eq!(req2.dst_port.to_native(), 7000);
        let host_port2 = req2.src_port.to_native();

        harness1.send_tx(
            make_tx_hdr(3, 7000, host_port2, OP_RESPONSE, 0, 0, 4096, 0),
            &[],
        );
        let mut new_reader = BufReader::new(new_host.try_clone().unwrap());
        let mut ok2 = String::new();
        new_reader.read_line(&mut ok2).unwrap();
        assert_eq!(ok2, format!("OK {host_port2}\n"));

        new_host.write_all(b"after-restore").unwrap();
        let (rw, payload) = harness1.recv_rx();
        assert_eq!(rw.op.to_native(), OP_RW);
        assert_eq!(payload, b"after-restore");

        // Verify Guest -> Host works on `sock2_7001`.
        let port_sock2 = host_port_socket_path(&sock2, 7001);
        let listener2 = UnixListener::bind(&port_sock2).unwrap();
        harness1.send_tx(make_tx_hdr(3, 15000, 7001, OP_REQUEST, 0, 0, 4096, 0), &[]);
        let (resp2, _) = harness1.recv_rx();
        assert_eq!(resp2.op.to_native(), OP_RESPONSE);
        let (mut peer2, _) = listener2.accept().unwrap();
        peer2.write_all(b"clone-hello").unwrap();
        let (rw2, payload2) = harness1.recv_rx();
        assert_eq!(rw2.op.to_native(), OP_RW);
        assert_eq!(payload2, b"clone-hello");

        drop(dev2);
        drop(dev1);
        assert!(!sock1.exists());
        assert!(!sock2.exists());
    }

    #[test]
    fn stale_socket_cleanup_and_sandbox_drop_ownership() {
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("stale.vsock");

        // Create and drop a stale listener (leaving socket file behind).
        let stale = UnixListener::bind(&sock).unwrap();
        drop(stale);
        assert!(sock.exists());

        // HybridVsock removes stale socket and binds cleanly.
        let cfg = VsockConfig::new_hybrid(3, &sock);
        let mut sandboxed_parent = HybridVsock::new_with_sandbox(0, &cfg, true).unwrap();
        assert!(sock.exists());

        // Dropping before `on_device_sandboxed()` (parent side after fork) keeps the socket.
        let sock_clone = Arc::new(sock.clone());
        drop(sandboxed_parent);
        assert!(sock_clone.exists());

        // Re-bind with sandboxed=true and call `on_device_sandboxed()` (child side) -> removes on drop.
        sandboxed_parent = HybridVsock::new_with_sandbox(0, &cfg, true).unwrap();
        sandboxed_parent.on_device_sandboxed();
        drop(sandboxed_parent);
        assert!(!sock.exists());
    }

    #[test]
    fn half_close_and_guest_reject_rst() {
        let dir = TempDir::new().unwrap();
        let sock_path = dir.path().join("vm.vsock");
        let cfg = VsockConfig::new_hybrid(3, &sock_path);
        let mut dev = HybridVsock::new(0, &cfg).unwrap();
        let mut harness = TestHarness::new(&mut dev);

        // 1. Guest rejects Host -> Guest connection with OP_RST -> host sees EOF.
        let mut rejected_host = UnixStream::connect(&sock_path).unwrap();
        rejected_host
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        rejected_host.write_all(b"CONNECT 4000\n").unwrap();
        let (req, _) = harness.recv_rx();
        assert_eq!(req.op.to_native(), OP_REQUEST);
        harness.send_tx(
            make_tx_hdr(3, 4000, req.src_port.to_native(), OP_RST, 0, 0, 0, 0),
            &[],
        );
        let mut buf = [0u8; 8];
        assert_eq!(rejected_host.read(&mut buf).unwrap(), 0);

        // 2. Guest half-closes SEND -> host gets EOF on read, but can still write to guest.
        let mut host = UnixStream::connect(&sock_path).unwrap();
        host.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        host.write_all(b"CONNECT 4001\n").unwrap();
        let (req2, _) = harness.recv_rx();
        let host_port = req2.src_port.to_native();
        harness.send_tx(
            make_tx_hdr(3, 4001, host_port, OP_RESPONSE, 0, 0, 4096, 0),
            &[],
        );
        let mut reader = BufReader::new(host.try_clone().unwrap());
        let mut ok_line = String::new();
        reader.read_line(&mut ok_line).unwrap();
        assert_eq!(ok_line, format!("OK {host_port}\n"));

        harness.send_tx(
            make_tx_hdr(3, 4001, host_port, OP_SHUTDOWN, 0, SHUTDOWN_SEND, 4096, 0),
            &[],
        );
        assert_eq!(reader.read(&mut buf).unwrap(), 0);

        // Host -> Guest still works after guest's SHUTDOWN_SEND!
        host.write_all(b"still-alive").unwrap();
        let (rw, payload) = harness.recv_rx();
        assert_eq!(rw.op.to_native(), OP_RW);
        assert_eq!(payload, b"still-alive");
    }

    #[test]
    fn proactive_credit_update_and_rx_queue_backpressure() {
        let dir = TempDir::new().unwrap();
        let sock_path = dir.path().join("vm.vsock");
        let cfg = VsockConfig::new_hybrid(3, &sock_path);
        let mut dev = HybridVsock::new(0, &cfg).unwrap();

        // Start with only 2 RX descriptors to force RX queue starvation and replenishment.
        let mem = GuestMemory::new(&[(GuestAddress(0), 4 * 1024 * 1024)]).unwrap();
        let (mut rx, rx_q) = TestQueue::new(mem.clone(), 0x0000_0000, 8192, true);
        let (tx, tx_q) = TestQueue::new(mem.clone(), 0x0010_0000, 8192, false);
        let (mut event, event_q) = TestQueue::new(mem.clone(), 0x0020_0000, 64, true);
        rx.offer_writable();
        rx.offer_writable();
        event.offer_writable();
        dev.activate(
            mem.clone(),
            test_interrupt(),
            BTreeMap::from([(0, rx_q), (1, tx_q), (2, event_q)]),
        )
        .unwrap();
        let mut harness = TestHarness { mem, rx, tx, event };

        let mut host = UnixStream::connect(&sock_path).unwrap();
        host.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        host.write_all(b"CONNECT 5555\n").unwrap();

        // Consume OP_REQUEST without immediately replenishing all RX descriptors.
        let req_raw = harness.rx.wait_used(Duration::from_secs(2));
        let req = VirtioVsockHdr::read_from_bytes(&req_raw[..HDR_SIZE]).unwrap();
        assert_eq!(req.op.to_native(), OP_REQUEST);
        let host_port = req.src_port.to_native();

        harness.send_tx(
            make_tx_hdr(3, 5555, host_port, OP_RESPONSE, 0, 0, 65536, 0),
            &[],
        );
        let mut host_reader = BufReader::new(host.try_clone().unwrap());
        let mut ok_line = String::new();
        host_reader.read_line(&mut ok_line).unwrap();
        assert_eq!(ok_line, format!("OK {host_port}\n"));

        // Host writes 20 KiB while only 1 RX descriptor remains available.
        let expected: Vec<u8> = (0..(20 * 1024)).map(|i| (i % 251) as u8).collect();
        host.write_all(&expected).unwrap();

        // Consume first chunk, leaving 0 RX descriptors (starvation), then replenish.
        let mut received = Vec::new();
        let first_raw = harness.rx.wait_used(Duration::from_secs(2));
        let first_hdr = VirtioVsockHdr::read_from_bytes(&first_raw[..HDR_SIZE]).unwrap();
        assert_eq!(first_hdr.op.to_native(), OP_RW);
        received.extend_from_slice(&first_raw[HDR_SIZE..]);
        assert!(received.len() < expected.len());

        // Brief pause while RX queue is completely empty, then replenish descriptors.
        std::thread::sleep(Duration::from_millis(20));
        for _ in 0..8 {
            harness.rx.offer_writable();
        }
        while received.len() < expected.len() {
            let (hdr, data) = harness.recv_rx();
            assert_eq!(hdr.op.to_native(), OP_RW);
            received.extend_from_slice(&data);
        }
        assert_eq!(received, expected);

        // Guest sends >= CREDIT_UPDATE_THRESHOLD (20 KiB in 4 KiB chunks) -> receives proactive
        // OP_CREDIT_UPDATE.
        let chunk = vec![0xABu8; 4096];
        let mut total_sent = 0u32;
        for _ in 0..5 {
            harness.send_tx(
                make_tx_hdr(
                    3,
                    5555,
                    host_port,
                    OP_RW,
                    chunk.len() as u32,
                    0,
                    65536,
                    received.len() as u32,
                ),
                &chunk,
            );
            total_sent += chunk.len() as u32;
            let mut host_got = vec![0u8; chunk.len()];
            host_reader.read_exact(&mut host_got).unwrap();
            assert_eq!(host_got, chunk);
        }

        let (cupd, _) = harness.recv_rx();
        assert_eq!(cupd.op.to_native(), OP_CREDIT_UPDATE);
        assert!(cupd.fwd_cnt.to_native() >= CREDIT_UPDATE_THRESHOLD);
        assert!(cupd.fwd_cnt.to_native() <= total_sent);
    }
}

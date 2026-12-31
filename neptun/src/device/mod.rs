// Copyright (c) 2024 Nord Security. All rights reserved.
// Copyright (c) 2019-2024 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

pub mod allowed_ips;
pub mod api;
mod dev_lock;
pub mod drop_privileges;
pub mod peer;

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
#[path = "kqueue.rs"]
pub mod poll;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "epoll.rs"]
pub mod poll;

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
#[path = "tun_darwin.rs"]
pub mod tun;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "tun_linux.rs"]
pub mod tun;

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
mod packet_workers;

#[cfg(test)]
#[path = "tests/test_protect.rs"]
mod test_protect;

use crate::noise::errors::WireGuardError;
use crate::noise::handshake::parse_handshake_anon;
use crate::noise::obfuscation::{has_cookie_reply_size, Obfuscation};
use crate::noise::rate_limiter::RateLimiter;
use crate::noise::{Packet, PacketCookieReply, Tunn, TunnResult};
use crate::serialization::PubKey;
use crate::x25519;
use allowed_ips::AllowedIps;
use dev_lock::{Lock, LockReadGuard};
use peer::{AllowedIP, Peer};
use poll::{EventPoll, EventRef, WaitResult};
use rand_core::{OsRng, RngCore};
use socket2::{Domain, Protocol, Type};
use std::collections::HashMap;
use std::io::{self, BufReader, BufWriter, Write};
#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
use std::mem::swap;
use std::mem::MaybeUninit;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::RawFd;
#[cfg(not(target_os = "windows"))]
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use thiserror::Error;
use tracing::debug;
use tun::TunSocket;

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
use dispatch2::{
    DispatchGroup, DispatchQueue, DispatchQueueGlobalPriority, DispatchRetained, DispatchTime,
    GlobalQueueIdentifier,
};

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
use {
    nix::sys::socket as NixSocket,
    packet_workers::{PacketWorkers, TunnelWorkerData},
    std::net::IpAddr,
    std::os::fd::{AsFd, BorrowedFd},
    std::thread::{self, JoinHandle},
};

/// Entered span carrying a peer's masked id, so every log statement in the
/// enclosing call inherits a `peer` field.
///
/// Accepts anything a [`PubKey`] can be built from - raw bytes, an
/// `x25519::PublicKey`, or a `PubKey` itself.
///
/// `Level::ERROR` makes the span enabled under any filter, which also means
/// creating it is never free: the subscriber allocates and formats the span
/// fields on every call (~200 ns with `tracing_subscriber::fmt`). Use it on
/// control-plane and per-event paths only. Per-packet code carries
/// `peer = %peer.public_key` explicitly instead; that costs a callsite check
/// when the event is disabled.
#[inline]
pub(crate) fn peer_span(peer: impl Into<PubKey>) -> tracing::span::EnteredSpan {
    tracing::span!(tracing::Level::ERROR, "tunn", peer = %peer.into()).entered()
}

const HANDSHAKE_RATE_LIMIT: u64 = 100; // The number of handshakes per second we can tolerate before using cookies

// Max packet size of 1550 because packets are limited by the MTU sizes
// used in wild networks.
const MAX_PKT_SIZE: usize = 1550;
const MAX_ITR: usize = 100;
const WG_HEADER_OFFSET: usize = 16;
const MAX_LISTEN_SOCKET_BIND_ATTEMPTS: usize = 100;

fn bind_listen_sockets(port: u16) -> io::Result<(socket2::Socket, socket2::Socket, u16)> {
    bind_listen_sockets_with(port, |socket, address| socket.bind(&address.into()))
}

fn bind_listen_sockets_with<F>(
    port: u16,
    mut bind_ipv6: F,
) -> io::Result<(socket2::Socket, socket2::Socket, u16)>
where
    F: FnMut(&socket2::Socket, SocketAddrV6) -> io::Result<()>,
{
    let mut attempts = 0;

    loop {
        attempts += 1;
        let udp_sock4 = socket2::Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        udp_sock4.set_reuse_address(true)?;
        udp_sock4.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;

        let bound_port = if port == 0 {
            udp_sock4
                .local_addr()?
                .as_socket()
                .map(|address| address.port())
                .ok_or_else(|| io::Error::other("bound socket reported a non-IP address family"))?
        } else {
            port
        };

        let udp_sock6 = socket2::Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        udp_sock6.set_reuse_address(true)?;

        match bind_ipv6(
            &udp_sock6,
            SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, bound_port, 0, 0),
        ) {
            Ok(()) => return Ok((udp_sock4, udp_sock6, bound_port)),
            Err(error)
                if port == 0
                    && error.kind() == io::ErrorKind::AddrInUse
                    && attempts < MAX_LISTEN_SOCKET_BIND_ATTEMPTS =>
            {
                continue;
            }
            Err(error) => return Err(error),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    IoError(#[from] io::Error),
    #[error("Socket creation error: {0}")]
    Socket(io::Error),
    #[error("Socket bind error: {0}")]
    Bind(String),
    #[error("FCntl error: {0}")]
    FCntl(io::Error),
    #[error("Event queue error: {0}")]
    EventQueue(io::Error),
    #[error("IOCtl error: {0}")]
    IOCtl(io::Error),
    #[error("Connect error: {0}")]
    Connect(String),
    #[error("Set sockopt error: {0}")]
    SetSockOpt(String),
    #[error("Invalid tunnel name")]
    InvalidTunnelName,
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    #[error("Get sockopt error: {0}")]
    GetSockOpt(io::Error),
    #[error("Get socket error: {0}")]
    GetSockName(String),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[error("Timer error: {0}")]
    Timer(io::Error),
    #[error("iface read: {0}")]
    IfaceRead(io::Error),
    #[error("Failed to drop privileges: {0}")]
    DropPrivileges(String),
    #[error("API socket error: {0}")]
    ApiSocket(io::Error),
    #[error("Set tunnel error: Failed to get device lock when setting tunnel")]
    SetTunnel,
    #[error("Internal error occured: {0}")]
    InternalError(String),
}

// What the event loop should do after a handler returns
enum Action {
    Continue, // Continue the loop
    Yield,    // Yield the read lock and acquire it again
    Exit,     // Stop the loop
}

// Event handler function
type Handler = Box<dyn Fn(&mut LockReadGuard<Device>, &mut ThreadData) -> Action + Send + Sync>;

/// Opaque wrapper that lets the user hand any kind of guard over to NepTUN.
///
/// The user implements its own guard type, putting its cleanup logic into that
/// type's `Drop`, and wraps it with [`ExternalGuard::new`]. NepTUN only owns the
/// wrapper and drops it when the guarded resource is no longer used, without
/// knowing what the guard does.
#[derive(Default)]
pub struct ExternalGuard {
    // Never read, only held so its `Drop` runs together with the guard
    _inner: Option<Box<dyn Send + Sync>>,
}

impl ExternalGuard {
    /// Wraps `inner`, which is dropped together with the returned guard.
    pub fn new(inner: impl Send + Sync + 'static) -> Self {
        Self {
            _inner: Some(Box::new(inner)),
        }
    }
}

impl std::fmt::Debug for ExternalGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ExternalGuard")
    }
}

pub trait MakeExternalNeptun: Send + Sync {
    /// Makes `socket` send its traffic outside of the tunnel.
    ///
    /// NepTUN keeps the returned guard alive for as long as `socket` is open and
    /// drops it before closing the socket. Implementations which keep track of
    /// `socket` (e.g. to rebind it on network changes) must forget it when the
    /// guard is dropped: once the socket is closed, its fd number can be reused by
    /// another socket in this process, which would then be bound to the wrong
    /// network interface.
    #[must_use]
    fn make_external(&self, socket: RawFd) -> ExternalGuard;
}

pub struct MakeExternalNeptunNoop;

impl MakeExternalNeptun for MakeExternalNeptunNoop {
    fn make_external(&self, _socket: std::os::fd::RawFd) -> ExternalGuard {
        ExternalGuard::default()
    }
}

pub struct DeviceHandle {
    pub device: Arc<Lock<Device>>, // The interface this handle owns
    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
    threads: Vec<thread::JoinHandle<()>>,
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    threads: DispatchRetained<DispatchGroup>,
    sockets_to_close: Arc<Lock<Vec<Arc<TunSocket>>>>,
}

#[derive(Clone)]
pub struct DeviceConfig {
    pub n_threads: usize,
    /// On Apple platform, packets are always handled through an unconnected UDP socket.
    /// Hence, setting this value has no effect when used on Apple platform.
    pub use_connected_socket: bool,
    #[cfg(target_os = "linux")]
    pub use_multi_queue: bool,
    pub open_uapi_socket: bool,
    pub protect: Arc<dyn MakeExternalNeptun>,
    pub firewall_process_inbound_callback:
        Option<Arc<dyn Fn(&[u8; 32], &mut [u8]) -> bool + Send + Sync>>,
    pub firewall_process_outbound_callback:
        Option<Arc<dyn Fn(&[u8; 32], &mut [u8], &mut dyn std::io::Write) -> bool + Send + Sync>>,
    pub skt_buffer_size: Option<usize>,
    pub inter_thread_channel_size: Option<usize>,
    pub max_inter_thread_batched_pkts: Option<usize>,
    pub obfuscation: Obfuscation,
}

pub struct Device {
    key_pair: Option<(x25519::StaticSecret, x25519::PublicKey)>,
    queue: Arc<EventPoll<Handler>>,

    listen_port: u16,
    fwmark: Option<u32>,
    update_seq: u32,

    iface: Arc<TunSocket>,
    closed: bool,
    udp_guards: Vec<ExternalGuard>,
    udp4: Option<Arc<socket2::Socket>>,
    udp6: Option<Arc<socket2::Socket>>,

    yield_notice: Option<EventRef>,
    exit_notice: Option<EventRef>,

    peers: HashMap<x25519::PublicKey, Arc<Peer>>,
    peers_by_ip: AllowedIps<Arc<Peer>>,
    peers_by_idx: HashMap<u32, Arc<Peer>>,
    next_index: IndexLfsr,

    config: DeviceConfig,

    cleanup_paths: Vec<String>,

    mtu: AtomicUsize,

    rate_limiter: Option<Arc<RateLimiter>>,

    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
    workers: PacketWorkers,
}

struct ThreadData {
    iface: Arc<TunSocket>,
    src_buf: [u8; MAX_PKT_SIZE],
    dst_buf: [u8; MAX_PKT_SIZE],
    update_seq: u32,
}

enum IfaceReadResult<'a> {
    Packet {
        payload: &'a mut [u8],
        peer: Arc<Peer>,
    },
    Exhausted,
    Fatal,
    Skip,
}

struct CheckedMtu(usize);

impl CheckedMtu {
    fn new(mtu: usize) -> Option<Self> {
        if mtu + WG_HEADER_OFFSET > MAX_PKT_SIZE {
            tracing::error!("Insufficient packet buffer size");
            None
        } else {
            Some(Self(mtu))
        }
    }

    fn get(&self) -> usize {
        self.0
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
type EventLoopThreads = Result<(Vec<JoinHandle<()>>, Arc<Lock<Vec<Arc<TunSocket>>>>), Error>;
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
type EventLoopThreads = Result<
    (
        DispatchRetained<DispatchGroup>,
        Arc<Lock<Vec<Arc<TunSocket>>>>,
    ),
    Error,
>;

impl DeviceHandle {
    pub fn new(name: &str, config: DeviceConfig) -> Result<DeviceHandle, Error> {
        tracing::info!("NepTUN starting up. GIT_SHA: {}", env!("GIT_SHA"));
        Self::new_with_tun(TunSocket::new(name)?, config)
    }

    pub fn new_with_tun(tun: TunSocket, config: DeviceConfig) -> Result<DeviceHandle, Error> {
        tracing::info!("Obfuscation: {:?}", config.obfuscation);
        let n_threads = config.n_threads;
        let mut wg_interface = Device::new_with_tun(tun, config)?;
        wg_interface.open_listen_socket(0)?; // Start listening on a random port

        let interface_lock = Arc::new(Lock::new(wg_interface));

        let (threads, sockets_to_close) =
            Self::start_event_loop_threads(n_threads, interface_lock.clone())?;

        Ok(DeviceHandle {
            device: interface_lock,
            threads,
            sockets_to_close,
        })
    }

    fn start_event_loop_threads(
        n_threads: usize,
        interface_lock: Arc<Lock<Device>>,
    ) -> EventLoopThreads {
        let sockets_to_close = Arc::new(Lock::new(vec![]));
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
        let threads = {
            let group = DispatchGroup::new();
            // `global_queue` returns a shared singleton, so fetch it once.
            let queue = DispatchQueue::global_queue(GlobalQueueIdentifier::Priority(
                DispatchQueueGlobalPriority::High,
            ));
            for i in 0..n_threads {
                let dev = Arc::clone(&interface_lock);
                let thread_local = DeviceHandle::new_thread_local(i, &dev.read())?;
                sockets_to_close
                    .read()
                    .try_writeable(|_| {}, |fds| fds.push(thread_local.iface.clone()));
                group.exec_async(&queue, move || DeviceHandle::event_loop(thread_local, &dev));
            }
            group
        };

        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
        let threads = {
            let mut threads = vec![];
            for i in 0..n_threads {
                threads.push({
                    let dev = Arc::clone(&interface_lock);
                    let thread_local = DeviceHandle::new_thread_local(i, &dev.read())?;
                    sockets_to_close
                        .read()
                        .try_writeable(|_| {}, |fds| fds.push(thread_local.iface.clone()));
                    thread::Builder::new()
                        .name("neptun".to_string())
                        .spawn(move || DeviceHandle::event_loop(thread_local, &dev))?
                });
            }
            threads
        };

        Ok((threads, sockets_to_close))
    }

    pub fn send_uapi_cmd(&self, cmd: &str) -> String {
        let mut response = Vec::<u8>::new();
        {
            let mut reader = BufReader::new(cmd.as_bytes());
            let mut writer = BufWriter::new(&mut response);
            api::api_exec(&mut self.device.read(), &mut reader, &mut writer);
        }
        std::str::from_utf8(&response)
            .unwrap_or_else(|_| {
                tracing::warn!("Malformed response string");
                ""
            })
            .to_owned()
    }

    pub fn trigger_exit(&self) {
        self.device.read().trigger_exit();
    }

    pub fn drop_connected_sockets(&self) {
        self.device.read().drop_connected_sockets();

        // No connected sockets on Apple; rebuild the shared socket instead,
        // or it wedges with EAGAIN after a network change (LLT-7562).
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
        {
            let rebuilt = self.device.read().try_writeable(
                |device| device.trigger_yield(),
                |device| {
                    device.cancel_yield();
                    if device.closed {
                        return Ok(());
                    }
                    device.rebuild_listen_sockets()
                },
            );
            match rebuilt {
                Some(Ok(())) => {}
                Some(Err(e)) => {
                    tracing::error!("Failed to rebuild listen sockets on network change: {e:?}")
                }
                None => tracing::error!(
                    "Failed to gain write access to rebuild listen sockets on network change"
                ),
            }
        }
    }

    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
    pub fn wait(&mut self) {
        while let Some(thread) = self.threads.pop() {
            if let Err(e) = thread.join() {
                tracing::error!("Unable to gracefully close thread. {:?}", e);
            }
        }
    }

    #[cfg(all(feature = "docker-tests", target_os = "macos"))]
    pub fn is_event_loop_active(&self) -> bool {
        // A zero-timeout wait succeeds only once the group is empty, so a
        // timeout means event loop tasks are still running.
        self.threads.wait(DispatchTime::NOW).is_err()
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    pub fn wait(&mut self) {
        let _ = self.threads.wait(DispatchTime::FOREVER);
    }

    pub fn clean(&mut self) {
        for path in &self.device.read().cleanup_paths {
            // attempt to remove any file we created in the work dir
            let _ = std::fs::remove_file(path);
        }
    }

    pub fn set_iface(&mut self, new_iface: TunSocket) -> Result<(), Error> {
        // Even though device struct is not being written to, we still take a write lock on device to stop the event loop
        // The event loop must be stopped so that the old iface event handler can be safelly cleared.
        // See clear_event_by_fd() function description
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
        {
            let mut threads = vec![];
            swap(&mut threads, &mut self.threads);
        }
        self.device
            .read()
            .try_writeable(
                |device| device.trigger_yield(),
                |device| -> Result<(), Error> {
                    let sockets_to_close = self.sockets_to_close.read().clone();
                    for tun_socket in sockets_to_close {
                        // Because the event loop is stopped now, this is safe (see clear_event_by_fd() comment)
                        let unregister_ok: bool =
                            unsafe { device.queue.clear_event_by_fd(tun_socket.as_raw_fd()) };
                        if !unregister_ok {
                            tracing::warn!(
                                "Failed to clear events handler for fd {tun_socket:?} and name: {:?}",
                                device.iface.name()
                            )
                        }

                        // This will trigger the exit condition in the event_loop running on a different thread
                        // for this file descriptor.
                        tun_socket.force_close();
                    }

                    (device.update_seq, _) = device.update_seq.overflowing_add(1);
                    device.iface = Arc::new(new_iface.set_non_blocking()?);
                    device.register_read_iface_handler(device.iface.clone())?;
                    device.cancel_yield();

                    Ok(())
                },
            )
            .ok_or(Error::SetTunnel)??;
        let (threads, sockets_to_close) = DeviceHandle::start_event_loop_threads(
            self.device.read().config.n_threads,
            self.device.clone(),
        )?;
        self.threads = threads;
        self.sockets_to_close = sockets_to_close;
        Ok(())
    }

    fn event_loop(mut thread_local: ThreadData, device: &Lock<Device>) {
        loop {
            let mut device_lock = device.read();

            if device_lock.update_seq != thread_local.update_seq {
                // New threads are started when the tun interface is changed, so this
                // thread that was started for an older tun should end.
                return;
            }

            // The event loop keeps a read lock on the device, because we assume write access is rarely needed
            let queue = Arc::clone(&device_lock.queue);

            loop {
                match queue.wait() {
                    WaitResult::Ok(handler) => {
                        let action = (*handler)(&mut device_lock, &mut thread_local);
                        match action {
                            Action::Continue => {}
                            Action::Yield => break,
                            Action::Exit => {
                                device_lock.try_writeable(
                                    |dev| dev.trigger_yield(),
                                    |dev| dev.closed = true,
                                );
                                device_lock.trigger_exit();
                                return;
                            }
                        }
                    }
                    WaitResult::EoF(handler) => {
                        handler.cancel();
                    }
                    WaitResult::Error(e) => {
                        if e.contains("Interrupted system call") {
                            // Interrupts happening while we are waiting in a syscall (epoll_wait, kevent)
                            // are a normal situation, and not an error condition.
                            tracing::trace!(message = "Poll interrupt", error = ?e)
                        } else {
                            tracing::error!(message = "Poll error", error = ?e)
                        }
                    }
                }
            }
        }
    }

    fn new_thread_local(
        _thread_id: usize,
        device_lock: &LockReadGuard<Device>,
    ) -> Result<ThreadData, Error> {
        #[cfg(target_os = "linux")]
        let t_local = ThreadData {
            src_buf: [0u8; MAX_PKT_SIZE],
            dst_buf: [0u8; MAX_PKT_SIZE],
            iface: if _thread_id == 0 || !device_lock.config.use_multi_queue {
                // For the first thread use the original iface
                Arc::clone(&device_lock.iface)
            } else {
                // For for the rest create a new iface queue
                let iface_local =
                    Arc::new(TunSocket::new(&device_lock.iface.name()?)?.set_non_blocking()?);

                device_lock
                    .register_read_iface_handler(Arc::clone(&iface_local))
                    .ok();

                iface_local
            },
            update_seq: device_lock.update_seq,
        };

        #[cfg(not(target_os = "linux"))]
        let t_local = ThreadData {
            src_buf: [0u8; MAX_PKT_SIZE],
            dst_buf: [0u8; MAX_PKT_SIZE],
            iface: Arc::clone(&device_lock.iface),
            update_seq: device_lock.update_seq,
        };

        Ok(t_local)
    }
}

impl Drop for DeviceHandle {
    fn drop(&mut self) {
        self.device.read().trigger_exit();
        self.clean();
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
fn set_sock_opt<T: NixSocket::SetSockOpt<Val = usize>>(
    socket: BorrowedFd<'_>,
    buffer: T,
    buffer_size: usize,
    buffer_name: &str,
) {
    match NixSocket::setsockopt(&socket, buffer, &buffer_size) {
        Ok(()) => tracing::info!("Socket buffer {buffer_name:?} set with value {buffer_size}"),
        Err(e) => tracing::warn!("Socket buffer {buffer_name:?} failed with {e}"),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
fn modify_skt_buffer_size(socket: BorrowedFd<'_>, buffer_size: usize) {
    set_sock_opt(socket, NixSocket::sockopt::RcvBuf, buffer_size, "RcvBuf");
    set_sock_opt(socket, NixSocket::sockopt::SndBuf, buffer_size, "SndBuf");
}

impl Device {
    fn next_index(&mut self) -> u32 {
        self.next_index.next()
    }

    fn remove_peer(&mut self, pub_key: &x25519::PublicKey) {
        if let Some(peer) = self.peers.remove(pub_key) {
            let _span = peer_span(peer.public_key);
            // Found a peer to remove, now purge all references to it:
            {
                peer.shutdown_endpoint(); // close open udp socket and free the closure
                self.peers_by_idx.remove(&peer.index());
            }
            self.peers_by_ip
                .remove(&|p: &Arc<Peer>| Arc::ptr_eq(&peer, p));

            tracing::info!("Peer removed");
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn update_peer(
        &mut self,
        pub_key: x25519::PublicKey,
        update_only: bool,
        remove: bool,
        replace_ips: bool,
        endpoint: Option<SocketAddr>,
        allowed_ips: &[AllowedIP],
        keepalive: Option<u16>,
        preshared_key: Option<[u8; 32]>,
    ) -> Result<(), Error> {
        if remove {
            self.remove_peer(&pub_key);

            return Ok(());
        }

        if let Some(peer) = self.peers.get(&pub_key) {
            if let Some(endpoint) = endpoint {
                peer.set_endpoint(endpoint);
            }

            if replace_ips {
                self.peers_by_ip.remove(&|p| Arc::ptr_eq(peer, p));
                peer.set_allowed_ips(allowed_ips);
            } else {
                peer.add_allowed_ips(allowed_ips);
            }

            if let Some(keepalive) = keepalive {
                peer.tunnel.lock().set_persistent_keepalive(keepalive);
            }

            if let Some(preshared_key) = preshared_key {
                peer.set_preshared_key(preshared_key);
            }

            for AllowedIP { addr, cidr } in allowed_ips {
                self.peers_by_ip.insert(*addr, *cidr as _, Arc::clone(peer));
            }
        } else {
            if update_only {
                return Ok(());
            }

            return self
                .new_peer(pub_key, endpoint, allowed_ips, keepalive, preshared_key)
                .and(Ok(()));
        }

        Ok(())
    }

    fn new_peer(
        &mut self,
        pub_key: x25519_dalek::PublicKey,
        endpoint: Option<SocketAddr>,
        allowed_ips: &[AllowedIP],
        keepalive: Option<u16>,
        preshared_key: Option<[u8; 32]>,
    ) -> Result<Arc<Peer>, Error> {
        let next_index = self.next_index();
        let _span = peer_span(pub_key);
        let device_key_pair = self.key_pair.as_ref().ok_or_else(|| {
            tracing::error!("No device keypair specified for a peer");
            Error::InternalError("No device keypair specified for a peer".to_owned())
        })?;

        let tunn = Tunn::new(
            device_key_pair.0.clone(),
            pub_key,
            preshared_key,
            keepalive,
            next_index,
            None,
            self.config.obfuscation,
        )
        .map_err(|e| {
            tracing::error!("Failed to create state for peer {}", e);
            Error::InternalError(format!("Failed to create state for peer {}", e))
        })?;

        let peer = Arc::new(Peer::new(
            tunn,
            next_index,
            endpoint,
            allowed_ips,
            preshared_key,
            self.config.protect.clone(),
        ));

        self.peers.insert(pub_key, Arc::clone(&peer));
        self.peers_by_idx.insert(next_index, Arc::clone(&peer));

        for AllowedIP { addr, cidr } in allowed_ips {
            self.peers_by_ip
                .insert(*addr, *cidr as _, Arc::clone(&peer));
        }

        tracing::info!("Peer added");

        Ok(peer)
    }

    pub fn new(name: &str, config: DeviceConfig) -> Result<Device, Error> {
        Self::new_with_tun(TunSocket::new(name)?, config)
    }

    pub fn new_with_tun(tun: TunSocket, config: DeviceConfig) -> Result<Device, Error> {
        // Create a tunnel device
        let iface = Arc::new(tun.set_non_blocking()?);
        let mtu = iface.mtu()?;
        Self::new_with_iface(iface, mtu, config)
    }

    #[cfg(test)]
    pub(crate) fn new_with_mock_tun(
        tun: TunSocket,
        mtu: usize,
        config: DeviceConfig,
    ) -> Result<Device, Error> {
        let iface = Arc::new(tun.set_non_blocking()?);
        Self::new_with_iface(iface, mtu, config)
    }

    fn new_with_iface(
        iface: Arc<TunSocket>,
        mtu: usize,
        config: DeviceConfig,
    ) -> Result<Device, Error> {
        let poll = EventPoll::<Handler>::new()?;

        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
        let workers = PacketWorkers::new(&config);

        let mut device = Device {
            queue: Arc::new(poll),
            iface,
            closed: false,
            config,
            exit_notice: Default::default(),
            yield_notice: Default::default(),
            fwmark: Default::default(),
            key_pair: Default::default(),
            listen_port: Default::default(),
            next_index: Default::default(),
            peers: Default::default(),
            peers_by_idx: Default::default(),
            peers_by_ip: AllowedIps::new(),
            udp_guards: Default::default(),
            udp4: Default::default(),
            udp6: Default::default(),
            cleanup_paths: Default::default(),
            mtu: AtomicUsize::new(mtu),
            rate_limiter: None,
            update_seq: 0,
            #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
            workers,
        };

        if device.config.open_uapi_socket {
            device.register_api_handler()?;
        }
        device.register_read_iface_handler(Arc::clone(&device.iface))?;
        device.register_notifiers()?;
        device.register_timers()?;

        #[cfg(target_os = "macos")]
        {
            // Only for macOS write the actual socket name into WG_TUN_NAME_FILE
            if let Ok(name_file) = std::env::var("WG_TUN_NAME_FILE") {
                std::fs::write(
                    &name_file,
                    device
                        .iface
                        .name()
                        .map_err(|_| Error::InvalidTunnelName)?
                        .as_bytes(),
                )?;
                device.cleanup_paths.push(name_file);
            }
        }

        Ok(device)
    }

    fn open_listen_socket(&mut self, port: u16) -> Result<(), Error> {
        // Binds the network facing interfaces
        // First close any existing open socket, and remove them from the event loop
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
        if self.udp4.is_some() {
            self.workers.shutdown();
        }
        // Unregister old sockets from the protector before they are closed.
        // This lets the the socket protector to forget about the socket
        // (and avoid potential rebinding, even if the socket FD is re-used in other processes)
        self.udp_guards.clear();
        if let Some(udp) = self.udp4.take() {
            unsafe {
                // Safe: the event loop is either not started yet or parked
                // behind the write lock.
                self.queue.clear_event_by_fd(udp.as_raw_fd());
            }
        }
        if let Some(udp) = self.udp6.take() {
            unsafe {
                // Safe: the event loop is either not started yet or parked
                // behind the write lock.
                self.queue.clear_event_by_fd(udp.as_raw_fd());
            }
        }

        for peer in self.peers.values() {
            peer.shutdown_endpoint();
        }

        // Then open new sockets and bind to the port
        let (udp_sock4, udp_sock6, port) = bind_listen_sockets(port)?;
        udp_sock4.set_nonblocking(true)?;
        udp_sock6.set_nonblocking(true)?;
        self.udp_guards = vec![
            self.config.protect.make_external(udp_sock4.as_raw_fd()),
            self.config.protect.make_external(udp_sock6.as_raw_fd()),
        ];

        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
        if let Some(buffer_size) = self.config.skt_buffer_size {
            // Modify IPv4 IPv6 snd and recv buffers
            modify_skt_buffer_size(udp_sock4.as_fd(), buffer_size);
            modify_skt_buffer_size(udp_sock6.as_fd(), buffer_size);
        }

        let udp4 = Arc::new(udp_sock4);
        let udp6 = Arc::new(udp_sock6);
        self.udp4 = Some(udp4.clone());
        self.udp6 = Some(udp6.clone());

        self.register_udp_handler(udp4.clone())?;
        self.register_udp_handler(udp6.clone())?;

        // Process packet in a separate thread for non-Apple platforms
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
        self.workers.start(udp4, udp6, &self.config);

        self.listen_port = port;

        Ok(())
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    fn rebuild_listen_sockets(&mut self) -> Result<(), Error> {
        // Mirrors wireguard-go's BindUpdate(): close, then rebind the same
        // port (falls back to a new one) so an existing NAT mapping survives.
        let port = self.listen_port;

        match self.open_listen_socket(port) {
            Ok(()) => {
                tracing::info!("Rebuilt listen sockets on network change, kept port {port}");
            }
            Err(e) => {
                tracing::warn!("Failed to rebind port {port} ({e:?}), taking a new one");
                self.open_listen_socket(0)?;
                tracing::info!(
                    "Rebuilt listen sockets on network change on a new port {}",
                    self.listen_port
                );
            }
        }

        Ok(())
    }

    fn set_key(&mut self, private_key: x25519::StaticSecret) {
        let mut bad_peers = vec![];

        let public_key = x25519::PublicKey::from(&private_key);
        let key_pair = Some((private_key.clone(), public_key));

        // x25519 (rightly) doesn't let us expose secret keys for comparison.
        // If the public keys are the same, then the private keys are the same.
        if Some(&public_key) == self.key_pair.as_ref().map(|p| &p.1) {
            return;
        }

        let rate_limiter = Arc::new(RateLimiter::new(
            &public_key,
            HANDSHAKE_RATE_LIMIT,
            self.config.obfuscation,
        ));

        for peer in self.peers.values_mut() {
            if peer
                .tunnel
                .lock()
                .set_static_private(
                    private_key.clone(),
                    public_key,
                    Some(Arc::clone(&rate_limiter)),
                )
                .is_err()
            {
                // In case we encounter an error, we will remove that peer
                // An error will be a result of bad public key/secret key combination
                bad_peers.push(Arc::clone(peer));
            }
        }

        self.key_pair = key_pair;
        self.rate_limiter = Some(rate_limiter);
    }

    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    fn set_fwmark(&mut self, mark: u32) -> Result<(), Error> {
        self.fwmark = Some(mark);

        // First set fwmark on listeners
        if let Some(ref sock) = self.udp4 {
            sock.set_mark(mark)?;
        }

        if let Some(ref sock) = self.udp6 {
            sock.set_mark(mark)?;
        }

        // Then on all currently connected sockets
        for peer in self.peers.values() {
            if let Some(ref sock) = peer.endpoint().conn {
                sock.set_mark(mark)?
            }
        }

        Ok(())
    }

    fn clear_peers(&mut self) {
        self.peers.clear();
        self.peers_by_idx.clear();
        self.peers_by_ip.clear();
    }

    fn register_notifiers(&mut self) -> Result<(), Error> {
        let yield_ev = self
            .queue
            // The notification event handler simply returns Action::Yield
            .new_notifier(Box::new(|_, _| Action::Yield))?;
        self.yield_notice = Some(yield_ev);

        let exit_ev = self
            .queue
            // The exit event handler simply returns Action::Exit
            .new_notifier(Box::new(|_, _| Action::Exit))?;
        self.exit_notice = Some(exit_ev);
        Ok(())
    }

    fn register_timers(&self) -> Result<(), Error> {
        self.queue.new_periodic_event(
            // Reset the rate limiter every second give or take
            Box::new(|d, _| {
                if let Some(r) = d.rate_limiter.as_ref() {
                    r.reset_count()
                }
                Action::Continue
            }),
            std::time::Duration::from_secs(1),
        )?;

        self.queue.new_periodic_event(
            // Execute the timed function of every peer in the list
            Box::new(|d, t| {
                let peer_map = &d.peers;

                let (udp4, udp6) = match (d.udp4.as_ref(), d.udp6.as_ref()) {
                    (Some(udp4), Some(udp6)) => (udp4, udp6),
                    _ => return Action::Continue,
                };

                // Go over each peer and invoke the timer function
                for peer in peer_map.values() {
                    let endpoint_addr = match peer.endpoint().addr {
                        Some(addr) => addr,
                        None => continue,
                    };
                    let _span = peer_span(peer.public_key);

                    let res = {
                        let mut tun = peer.tunnel.lock();
                        tun.update_timers(&mut t.dst_buf[..])
                    };
                    match res {
                        TunnResult::Done => {}
                        TunnResult::Err(WireGuardError::ConnectionExpired) => {
                            peer.shutdown_endpoint(); // close open udp socket
                        }
                        TunnResult::Err(e) => tracing::error!(message = "Timer error", error = ?e),
                        TunnResult::WriteToNetwork(packet) => {
                            let res = match endpoint_addr {
                                SocketAddr::V4(_) => {
                                    udp4.send_to(packet, &endpoint_addr.into())
                                }
                                SocketAddr::V6(_) => {
                                    udp6.send_to(packet, &endpoint_addr.into())
                                }
                            };

                            if let Err(err) = res {
                                tracing::warn!(message = "Failed to send timers request", error = ?err, dst = ?endpoint_addr);
                            }
                        }
                        _ => tracing::error!("Unexpected result from update_timers"),
                    };
                }
                Action::Continue
            }),
            std::time::Duration::from_millis(250),
        )?;
        Ok(())
    }

    pub fn trigger_yield(&self) {
        match self.yield_notice.as_ref() {
            Some(notice) => self.queue.trigger_notification(notice),
            None => tracing::error!("Notification requested while there is no notice"),
        }
    }

    pub(crate) fn trigger_exit(&self) {
        match self.exit_notice.as_ref() {
            Some(notice) => self.queue.trigger_notification(notice),
            None => tracing::error!("Exit requested while there is no notice"),
        }
    }

    pub(crate) fn drop_connected_sockets(&self) {
        for peer in self.peers.values() {
            let endpoint = peer.endpoint();
            if endpoint.conn.is_some() {
                drop(endpoint);
                peer.shutdown_endpoint();
            }
        }
    }

    pub fn cancel_yield(&self) {
        match self.yield_notice.as_ref() {
            Some(notice) => self.queue.stop_notification(notice),
            None => tracing::error!("Cancellation requested while there is no notice"),
        }
    }

    fn register_udp_handler(&self, udp: Arc<socket2::Socket>) -> Result<(), Error> {
        self.queue.new_event(
            udp.as_raw_fd(),
            Box::new(move |d, t| {
                // Handler that handles anonymous packets over UDP
                let mut iter = MAX_ITR;
                let (private_key, public_key) = if let Some((sk, pk)) = d.key_pair.as_ref() {
                    (sk, pk)
                } else {
                    tracing::error!("Empty key pair");
                    return Action::Exit;
                };

                let rate_limiter = d.rate_limiter.as_ref();

                // Loop while we have packets on the anonymous connection

                // Safety: the `recv_from` implementation promises not to write uninitialised
                // bytes to the buffer, so this casting is safe.
                let src_buf =
                    unsafe { &mut *(&mut t.src_buf[..] as *mut [u8] as *mut [MaybeUninit<u8>]) };
                while let Ok((packet_len, addr)) = udp.recv_from(src_buf) {
                    let packet = match t.src_buf.get_mut(..packet_len) {
                        Some(p) => p,
                        None => {tracing::error!("Buffer size different from packet length"); continue;},
                    };

                    let sock = match addr.as_socket() {
                        Some(s) => s,
                        None => {tracing::warn!("Invalid socket address family"); continue;}
                    };

                    // The rate limiter initially checks mac1 and mac2, and optionally asks to send a cookie
                    let parsed_packet = match rate_limiter {
                        Some(rate_limiter) => {
                            let message = match rate_limiter.unmask(packet) {
                                Ok(message_len) => packet.get(..message_len).unwrap_or_default(),
                                Err(_) => {
                                    debug!("failed to unmask the packet");
                                    continue;
                                }
                            };

                            match rate_limiter.verify_packet(Some(sock.ip()), message, &mut t.dst_buf) {
                                Ok(packet) => packet,
                                Err(TunnResult::WriteToNetwork(cookie)) => {
                                    if let Err(err) = udp.send_to(cookie, &addr) {
                                        tracing::warn!(message = "Failed to send cookie", error = ?err, dst = ?addr);
                                    }
                                    continue;
                                }
                                Err(TunnResult::Err(WireGuardError::InvalidPacket)) => {
                                    match d.parse_cookie_reply(packet, sock) {
                                        Some(reply) => Packet::PacketCookieReply(reply),
                                        None => {
                                            debug!("failed to parse the packet");
                                            continue;
                                        }
                                    }
                                }
                                Err(e) => {
                                    debug!("verify packet failed: {e:?}");
                                    continue;
                                }
                            }
                        },
                        None => {
                            match Tunn::parse_incoming_packet(packet) {
                            Ok(packet) => packet,
                            Err(_) => continue,
                            }
                        }
                    };

                    let peer = match &parsed_packet {
                        Packet::HandshakeInit(p) => {
                            parse_handshake_anon(private_key, public_key, p)
                                .ok()
                                .and_then(|hh| {
                                    d.peers.get(&x25519::PublicKey::from(hh.peer_static_public))
                                })
                        }
                        Packet::HandshakeResponse(p) => d.peers_by_idx.get(&(p.receiver_idx >> 8)),
                        Packet::PacketCookieReply(p) => d.peers_by_idx.get(&(p.receiver_idx >> 8)),
                        Packet::PacketData(p) => d.peers_by_idx.get(&(p.receiver_idx >> 8)),
                    };

                    let peer = match peer {
                        None => continue,
                        Some(peer) => peer,
                    };

                    let mut flush = false; // Are there packets to send from the queue?
                    let res = {
                        let mut tun = peer.tunnel.lock();
                        tun.handle_verified_packet(parsed_packet, &mut t.dst_buf[..])
                    };
                    match res {
                        TunnResult::Done => {}
                        TunnResult::Err(err) => {
                            tracing::warn!(message = "Failed to handle packet", error = ?err, peer = %peer.public_key);
                            continue;
                        },
                        TunnResult::WriteToNetwork(packet) => {
                            flush = true;
                            if let Err(err) = udp.send_to(packet, &addr) {
                                tracing::warn!(message = "Failed to send packet", error = ?err, dst = ?addr, peer = %peer.public_key);
                            }
                        }
                        TunnResult::WriteToTunnel(packet, addr) => {
                            if let Some(callback) = &d.config.firewall_process_inbound_callback {
                                if !callback(peer.public_key.as_bytes(), packet) {
                                    continue;
                                }
                            }

                            if peer.is_allowed_ip(addr) {
                                _ = t.iface.as_ref().write(packet);
                                tracing::trace!(
                                    message = "Writing packet to tunnel",
                                    interface = ?t.iface.name(),
                                    packet_length = packet.len(),
                                    src_addr = ?addr,
                                    peer = %peer.public_key
                                );
                            }
                        }
                    };

                    if flush {
                        // Flush pending queue
                        loop {
                            let res = {
                                let mut tun = peer.tunnel.lock();
                                tun.decapsulate(None, &mut [], &mut t.dst_buf[..])
                            };

                            let TunnResult::WriteToNetwork(packet) = res else {
                                break;
                            };

                            if let Err(err) = udp.send_to(packet, &addr) {
                                tracing::warn!(message = "Failed to flush queue", error = ?err, dst = ?addr, peer = %peer.public_key);
                            }
                        }
                    }

                    // Update the peer's endpoint to the source of the last valid packet
                    // so outbound traffic follows a roaming peer.
                    peer.set_endpoint(sock);

                    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
                    {
                        // This packet was OK, that means we want to create a connected socket for this peer
                        let ip_addr = sock.ip();
                        if d.config.use_connected_socket {
                            // No need for additional checking, as from this point all packets will arrive to connected socket handler
                            if let Ok(sock) = peer.connect_endpoint(d.listen_port, d.config.skt_buffer_size) {
                                if let Err(e) = d.register_read_conn_skt_handler(Arc::clone(peer), sock, ip_addr) {
                                    tracing::error!(peer = %peer.public_key, "Failed to register connected socket handler {}", e);
                                    peer.shutdown_endpoint();
                                }
                            }
                        }
                    }

                    iter -= 1;
                    if iter == 0 {
                        break;
                    }
                }
                Action::Continue
            }),
        )?;
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
    fn register_read_conn_skt_handler(
        &self,
        peer: Arc<Peer>,
        udp: socket2::Socket,
        peer_addr: IpAddr,
    ) -> Result<(), Error> {
        self.queue.new_event(
            udp.as_raw_fd(),
            Box::new(move |d, t| {
                // The conn_handler handles packet received from a connected UDP socket, associated
                // with a known peer, this saves us the hustle of finding the right peer. If another
                // peer gets the same ip, it will be ignored until the socket does not expire.
                let max_batched_pkts = d.workers.max_batched_pkts;
                loop {
                    let mut batched_pkts = Vec::with_capacity(max_batched_pkts);
                    let mut socket_buffer_exhausted = false;
                    for _ in 0..batched_pkts.capacity() {
                        // Safety: the `recv_from` implementation promises not to write uninitialised
                        // bytes to the buffer, so this casting is safe.
                        let src_buf = unsafe {
                            &mut *(&mut t.src_buf[..] as *mut [u8] as *mut [MaybeUninit<u8>])
                        };

                        if let Ok(read_bytes) = udp.recv(src_buf) {
                            let mut flush = false;
                            let mut buffer = [0u8; MAX_PKT_SIZE];
                            let res = {
                                let mut tun = peer.tunnel.lock();
                                #[allow(clippy::indexing_slicing)]
                                tun.decapsulate(
                                    Some(peer_addr),
                                    &mut t.src_buf[..read_bytes],
                                    &mut buffer[..],
                                )
                            };

                            match res {
                                TunnResult::Done => {}
                                TunnResult::Err(e) => match e {
                                    WireGuardError::DuplicateCounter => {
                                        // TODO(LLT-6071): revert back to having error level for all error types
                                        tracing::debug!(message="Decapsulate error",
                                            error=?e, peer = %peer.public_key)
                                    }
                                    _ => {
                                        tracing::error!(message="Decapsulate error",
                                        error=?e, peer = %peer.public_key)
                                    }
                                },
                                TunnResult::WriteToNetwork(packet) => {
                                    // Respond to handshake packets
                                    flush = true;
                                    if let Err(err) = udp.send(packet) {
                                        tracing::warn!(message="Failed to write packet", error = ?err, peer = %peer.public_key);
                                    }
                                }
                                TunnResult::WriteToTunnel(packet, addr) => {
                                    let worker_data = TunnelWorkerData {
                                        buf_len: packet.len(),
                                        addr,
                                        buffer,
                                        iface: t.iface.clone(),
                                        peer: peer.clone(),
                                    };
                                    batched_pkts.push(worker_data);
                                }
                            }

                            if flush {
                                // Flush pending queue
                                loop {
                                    let mut dst_buf = [0u8; MAX_PKT_SIZE];
                                    let res = {
                                        let mut tun = peer.tunnel.lock();
                                        tun.decapsulate(None, &mut [], &mut dst_buf[..])
                                    };
                                    let TunnResult::WriteToNetwork(packet) = res else {
                                        break;
                                    };
                                    if let Err(err) = udp.send(packet) {
                                        tracing::warn!(message="Failed to flush queue", error = ?err, peer = %peer.public_key);
                                    }
                                }
                            }
                        } else {
                            // If the queue is empty break out of the loop
                            socket_buffer_exhausted = true;
                            break;
                        }
                    }

                    d.workers.submit_inbound(batched_pkts);

                    if socket_buffer_exhausted {
                        break;
                    }
                }
                Action::Continue
            }),
        )?;
        Ok(())
    }

    fn register_read_iface_handler(&self, iface: Arc<TunSocket>) -> Result<(), Error> {
        self.queue.new_event(
            iface.as_raw_fd(),
            Box::new(move |d, _t| {
                // The iface_handler handles packets received from the WireGuard virtual network
                // interface. The flow is as follows:
                // * Read a packet
                // * Determine peer based on packet destination ip
                // * Encapsulate the packet for the given peer
                // * Send encapsulated packet to the peer's endpoint

                let mtu = match CheckedMtu::new(d.mtu.load(Ordering::Relaxed)) {
                    Some(m) => m,
                    None => return Action::Exit,
                };

                let peers = &d.peers_by_ip;

                // On Apple platforms, process the packets inline
                #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
                {
                    process_iface_inline(d, _t, &iface, &mtu, peers)
                }

                // On non-Apple platforms, batch packets and send them to a worker thread for processing
                #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
                {
                    d.workers.dispatch_iface_read(&iface, &mtu, peers)
                }
            }),
        )?;
        Ok(())
    }

    pub fn iface(&self) -> &TunSocket {
        &self.iface
    }

    fn parse_cookie_reply<'a>(
        &self,
        packet: &'a mut [u8],
        source: SocketAddr,
    ) -> Option<PacketCookieReply<'a>> {
        if self.config.obfuscation == Obfuscation::Off || !has_cookie_reply_size(packet) {
            return None;
        }

        let message_len = self
            .peers
            .values()
            .filter(|peer| peer.endpoint().addr == Some(source))
            .find_map(|peer| {
                let tunnel = peer.tunnel.lock();
                let message_len = tunnel.unmask_cookie_reply(packet).ok()?;
                if as_cookie_reply(packet.get(..message_len)?).is_some() {
                    return Some(message_len);
                }
                // The second call undoes the first one, so the next peer gets the same packet
                tunnel.unmask_cookie_reply(packet).ok()?;
                None
            })?;
        as_cookie_reply(packet.get(..message_len)?)
    }
}

fn as_cookie_reply(message: &[u8]) -> Option<PacketCookieReply<'_>> {
    match Tunn::parse_incoming_packet(message) {
        Ok(Packet::PacketCookieReply(reply)) => Some(reply),
        _ => None,
    }
}

#[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
fn process_iface_inline(
    device: &Device,
    thread_data: &mut ThreadData,
    iface: &Arc<TunSocket>,
    mtu: &CheckedMtu,
    peers: &AllowedIps<Arc<Peer>>,
) -> Action {
    let (udp4, udp6) = match (device.udp4.as_ref(), device.udp6.as_ref()) {
        (Some(udp4), Some(udp6)) => (udp4, udp6),
        _ => {
            tracing::error!("Not connected");
            return Action::Continue;
        }
    };

    for _ in 0..MAX_ITR {
        match read_packet(iface, &mut thread_data.dst_buf, mtu, peers) {
            IfaceReadResult::Exhausted => break,
            IfaceReadResult::Fatal => return Action::Exit,
            IfaceReadResult::Skip => continue,
            IfaceReadResult::Packet { payload, peer } => {
                if let Some(callback) = &device.config.firewall_process_outbound_callback {
                    if !callback(
                        peer.public_key.as_bytes(),
                        payload,
                        &mut thread_data.iface.as_ref(),
                    ) {
                        continue;
                    }
                }

                let len = payload.len();
                encapsulate_and_send(&peer, &mut thread_data.dst_buf[..], len, udp4, udp6);
            }
        }
    }
    Action::Continue
}

fn read_packet<'a>(
    iface: &Arc<TunSocket>,
    buf: &'a mut [u8; MAX_PKT_SIZE],
    mtu: &CheckedMtu,
    peers: &AllowedIps<Arc<Peer>>,
) -> IfaceReadResult<'a> {
    // buf is [u8; MAX_PKT_SIZE] and CheckedMtu guarantees mtu + WG_HEADER_OFFSET <= MAX_PKT_SIZE
    #[allow(clippy::indexing_slicing)]
    match iface.read(&mut buf[WG_HEADER_OFFSET..WG_HEADER_OFFSET + mtu.get()]) {
        Ok(payload) => match Tunn::dst_address(payload) {
            None => IfaceReadResult::Skip,
            Some(dst_addr) => match peers.find(dst_addr) {
                None => IfaceReadResult::Skip,
                Some(peer) => IfaceReadResult::Packet {
                    payload,
                    peer: peer.clone(),
                },
            },
        },
        Err(Error::IfaceRead(e)) => match e.kind() {
            io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock => IfaceReadResult::Exhausted,
            _ => {
                tracing::error!(message = "Fatal read error on tun interface: errno", error = ?e);
                IfaceReadResult::Fatal
            }
        },
        Err(e) => {
            tracing::error!(message = "Unexpected error on tun interface", error = ?e);
            IfaceReadResult::Fatal
        }
    }
}

fn encapsulate_and_send(
    peer: &Arc<Peer>,
    buf: &mut [u8],
    payload_len: usize,
    udp4: &socket2::Socket,
    udp6: &socket2::Socket,
) {
    let res = {
        let mut tun = peer.tunnel.lock();
        tun.encapsulate_in_place(payload_len, buf)
    };

    match res {
        TunnResult::Done => {}
        TunnResult::Err(e) => {
            tracing::error!(message = "Encapsulate error",
                error = ?e, peer = %peer.public_key);
        }
        TunnResult::WriteToNetwork(packet) => {
            let endpoint = peer.endpoint();
            if let Some(conn) = endpoint.conn.as_ref() {
                match conn.send(packet) {
                    Ok(_) => {
                        tracing::trace!(
                            peer = %peer.public_key,
                            "Pkt -> ConnSock ({:?}), len: {}",
                            endpoint.addr,
                            packet.len()
                        );
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        tracing::debug!(message = "Connected socket send buffer full, dropping packet", error = ?err, peer = %peer.public_key);
                    }
                    Err(err) => {
                        tracing::debug!(message = "Failed to send packet with the connected socket", error = ?err, peer = %peer.public_key);
                        drop(endpoint);
                        peer.shutdown_endpoint();
                    }
                }
            } else if let Some(addr @ SocketAddr::V4(_)) = endpoint.addr {
                if let Err(err) = udp4.send_to(packet, &addr.into()) {
                    tracing::warn!(message = "Failed to write packet to network v4", error = ?err, dst = ?addr, peer = %peer.public_key);
                } else {
                    tracing::trace!(message = "Writing packet to network v4", packet_length = packet.len(), src_addr = ?addr, peer = %peer.public_key);
                }
            } else if let Some(addr @ SocketAddr::V6(_)) = endpoint.addr {
                if let Err(err) = udp6.send_to(packet, &addr.into()) {
                    tracing::warn!(message = "Failed to write packet to network v6", error = ?err, dst = ?addr, peer = %peer.public_key);
                } else {
                    tracing::trace!(message = "Writing packet to network v6", packet_length = packet.len(), src_addr = ?addr, peer = %peer.public_key);
                }
            } else {
                tracing::error!(peer = %peer.public_key, "No endpoint");
            }
        }
        _ => {
            tracing::error!(peer = %peer.public_key, "Unexpected result from encapsulate");
        }
    }
}

/// A basic linear-feedback shift register implemented as xorshift, used to
/// distribute peer indexes across the 24-bit address space reserved for peer
/// identification.
/// The purpose is to obscure the total number of peers using the system and to
/// ensure it requires a non-trivial amount of processing power and/or samples
/// to guess other peers' indices. Anything more ambitious than this is wasted
/// with only 24 bits of space.
struct IndexLfsr {
    initial: u32,
    lfsr: u32,
    mask: u32,
}

impl IndexLfsr {
    /// Generate a random 24-bit nonzero integer
    fn random_index() -> u32 {
        const LFSR_MAX: u32 = 0xffffff; // 24-bit seed
        loop {
            let i = OsRng.next_u32() & LFSR_MAX;
            if i > 0 {
                // LFSR seed must be non-zero
                return i;
            }
        }
    }

    /// Generate the next value in the pseudorandom sequence
    fn next(&mut self) -> u32 {
        // 24-bit polynomial for randomness. This is arbitrarily chosen to
        // inject bitflips into the value.
        const LFSR_POLY: u32 = 0xd80000; // 24-bit polynomial
        let value = self.lfsr - 1; // lfsr will never have value of 0
        self.lfsr = (self.lfsr >> 1) ^ ((0u32.wrapping_sub(self.lfsr & 1u32)) & LFSR_POLY);
        assert!(self.lfsr != self.initial, "Too many peers created");
        value ^ self.mask
    }
}

impl Default for IndexLfsr {
    fn default() -> Self {
        let seed = Self::random_index();
        IndexLfsr {
            initial: seed,
            lfsr: seed,
            mask: Self::random_index(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::test_protect::RecordingProtect;
    use std::collections::HashSet;
    use std::net::IpAddr;
    use std::os::unix::net::UnixDatagram;

    const MOCK_MTU: usize = 1420;
    const LOOPBACK_V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const LOOPBACK_V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);
    const ALWAYS_UNDER_LOAD: u64 = 0;
    const UDP_TEST_CASES: [(Obfuscation, IpAddr); 4] = [
        (Obfuscation::Off, LOOPBACK_V4),
        (Obfuscation::HeaderMaskAndPadding, LOOPBACK_V4),
        (Obfuscation::Off, LOOPBACK_V6),
        (Obfuscation::HeaderMaskAndPadding, LOOPBACK_V6),
    ];

    #[test]
    fn random_listen_port_retries_ipv6_address_in_use() {
        let mut ipv6_bind_attempts = 0;

        let (udp_sock4, udp_sock6, port) = bind_listen_sockets_with(0, |socket, address| {
            ipv6_bind_attempts += 1;
            if ipv6_bind_attempts == 1 {
                return Err(io::Error::from(io::ErrorKind::AddrInUse));
            }
            socket.bind(&address.into())
        })
        .unwrap();

        assert_eq!(ipv6_bind_attempts, 2);
        assert_ne!(port, 0);
        assert_eq!(
            udp_sock4.local_addr().unwrap().as_socket().unwrap().port(),
            port
        );
        assert_eq!(
            udp_sock6.local_addr().unwrap().as_socket().unwrap().port(),
            port
        );
    }

    #[test]
    fn random_listen_port_stops_after_maximum_bind_attempts() {
        let mut ipv6_bind_attempts = 0;

        let error = bind_listen_sockets_with(0, |_, _| {
            ipv6_bind_attempts += 1;
            Err(io::Error::from(io::ErrorKind::AddrInUse))
        })
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(ipv6_bind_attempts, MAX_LISTEN_SOCKET_BIND_ATTEMPTS);
    }

    #[test]
    fn fixed_listen_port_does_not_retry_ipv6_address_in_use() {
        let probe = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let mut ipv6_bind_attempts = 0;
        let error = bind_listen_sockets_with(port, |_, _| {
            ipv6_bind_attempts += 1;
            Err(io::Error::from(io::ErrorKind::AddrInUse))
        })
        .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert_eq!(ipv6_bind_attempts, 1);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_setting_skt_buffers() {
        let socket = socket2::Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        let _res = socket.set_reuse_address(true);
        let _res = socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into());

        const BUFFER_SIZE: usize = 11111;
        modify_skt_buffer_size(socket.as_fd(), BUFFER_SIZE);

        let get_buf = NixSocket::getsockopt(&socket.as_fd(), NixSocket::sockopt::RcvBuf).unwrap();

        // According to `man 7 socket` linux doubles the buffer size
        // internally as it assumes half is for internal kernel structures
        assert!(get_buf == (BUFFER_SIZE * 2) as usize);
    }

    #[test]
    fn checked_mtu_accepts_mtu_within_bounds() {
        let mtu = MAX_PKT_SIZE - WG_HEADER_OFFSET;
        assert!(CheckedMtu::new(mtu).is_some());
    }

    #[test]
    fn checked_mtu_boundary_over_limit_is_rejected() {
        let mtu = MAX_PKT_SIZE - WG_HEADER_OFFSET + 1;
        assert!(CheckedMtu::new(mtu).is_none());
    }

    #[test]
    fn checked_mtu_get_returns_original_value() {
        let mtu = 1420;
        let checked = CheckedMtu::new(mtu).unwrap();
        assert_eq!(checked.get(), mtu);
    }

    fn mock_tun(socket: UnixDatagram) -> TunSocket {
        use std::os::unix::io::IntoRawFd;

        // TUNGETIFF would reject a socket pair, so off Apple the fd is wrapped
        // directly.
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
        return TunSocket::new_from_fd(socket.into_raw_fd()).unwrap();
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
        return TunSocket::new_mock_from_fd(socket.into_raw_fd());
    }

    fn mock_device(n_threads: usize) -> (Device, UnixDatagram) {
        mock_device_with_protect(n_threads, Arc::new(MakeExternalNeptunNoop))
    }

    fn mock_device_with_protect(
        n_threads: usize,
        protect: Arc<dyn MakeExternalNeptun>,
    ) -> (Device, UnixDatagram) {
        // The far end keeps the socket's peer open; `near` backs the TunSocket.
        let (near, far) = UnixDatagram::pair().unwrap();

        let config = DeviceConfig {
            n_threads,
            use_connected_socket: false,
            #[cfg(target_os = "linux")]
            use_multi_queue: false,
            open_uapi_socket: false,
            protect,
            firewall_process_inbound_callback: None,
            firewall_process_outbound_callback: None,
            skt_buffer_size: None,
            inter_thread_channel_size: None,
            max_inter_thread_batched_pkts: None,
            obfuscation: Obfuscation::Off,
        };

        (
            Device::new_with_mock_tun(mock_tun(near), MOCK_MTU, config).unwrap(),
            far,
        )
    }

    fn listen_fds(device: &Device) -> HashSet<RawFd> {
        device
            .udp4
            .iter()
            .chain(device.udp6.iter())
            .map(|udp| udp.as_raw_fd())
            .collect()
    }

    #[test]
    fn open_listen_socket_registers_listen_sockets() {
        let protect = RecordingProtect::default();
        let (mut device, _far) = mock_device_with_protect(1, Arc::new(protect.clone()));

        device.open_listen_socket(0).unwrap();
        println!("{:?}", device.udp_guards);

        let fds = listen_fds(&device);
        assert_eq!(fds.len(), 2);
        assert_eq!(protect.registered(), fds);
    }

    /// The listen sockets are rebuilt on port and network changes, the old ones
    /// must not stay registered with the protector.
    #[test]
    fn reopening_listen_socket_unregisters_old_listen_sockets() {
        let protect = RecordingProtect::default();
        let (mut device, _far) = mock_device_with_protect(1, Arc::new(protect.clone()));

        device.open_listen_socket(0).unwrap();
        device.open_listen_socket(0).unwrap();

        let fds = listen_fds(&device);
        assert_eq!(fds.len(), 2);
        assert_eq!(protect.registered(), fds);
        protect.assert_unregistered_before_close();
    }

    #[test]
    fn dropping_device_unregisters_listen_sockets() {
        let protect = RecordingProtect::default();
        let (mut device, _far) = mock_device_with_protect(1, Arc::new(protect.clone()));

        device.open_listen_socket(0).unwrap();
        drop(device);

        assert!(protect.registered().is_empty());
        protect.assert_unregistered_before_close();
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    fn start_event_loop_threads_starts_one_loop_per_thread() {
        use std::convert::TryFrom;
        use std::time::Duration;

        const N_THREADS: usize = 4;

        let (device, _far) = mock_device(N_THREADS);
        let interface_lock = Arc::new(Lock::new(device));

        let (threads, sockets_to_close) =
            DeviceHandle::start_event_loop_threads(N_THREADS, Arc::clone(&interface_lock)).unwrap();

        // One `sockets_to_close` entry per thread confirms all loops started.
        assert_eq!(sockets_to_close.read().len(), N_THREADS);

        // Bounded wait: a regression fails the assertion instead of hanging.
        interface_lock.read().trigger_exit();
        assert!(
            threads
                .wait(DispatchTime::try_from(Duration::from_secs(10)).unwrap())
                .is_ok(),
            "event loops did not exit"
        );
    }

    /// Regression test for LLT-7562: a network change must rebuild the listen
    /// sockets on the same port, or the tunnel wedges until it is restarted.
    #[test]
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    fn network_change_rebuild_keeps_listen_port() {
        use std::convert::TryFrom;
        use std::time::Duration;

        let (mut device, _far) = mock_device(1);
        // Port 0 lets the kernel pick a free one, so concurrent tests cannot collide.
        device.open_listen_socket(0).unwrap();
        let port = device.listen_port;
        assert_ne!(port, 0, "no port was assigned to the listen socket");

        let interface_lock = Arc::new(Lock::new(device));
        let (threads, sockets_to_close) =
            DeviceHandle::start_event_loop_threads(1, Arc::clone(&interface_lock)).unwrap();
        let handle = DeviceHandle {
            device: Arc::clone(&interface_lock),
            threads,
            sockets_to_close,
        };

        // What the platform integration calls on a network change notification
        let old4 = Arc::downgrade(interface_lock.read().udp4.as_ref().unwrap());
        let old6 = Arc::downgrade(interface_lock.read().udp6.as_ref().unwrap());
        handle.drop_connected_sockets();
        assert!(old4.upgrade().is_none(), "the IPv4 socket was not replaced");
        assert!(old6.upgrade().is_none(), "the IPv6 socket was not replaced");
        assert_eq!(interface_lock.read().listen_port, port);
        assert_port_held(port);

        // A second rebuild must keep working
        let old4 = Arc::downgrade(interface_lock.read().udp4.as_ref().unwrap());
        let old6 = Arc::downgrade(interface_lock.read().udp6.as_ref().unwrap());
        handle.drop_connected_sockets();
        assert!(old4.upgrade().is_none(), "the IPv4 socket was not replaced");
        assert!(old6.upgrade().is_none(), "the IPv6 socket was not replaced");
        assert_eq!(interface_lock.read().listen_port, port);
        assert_port_held(port);

        interface_lock.read().trigger_exit();
        assert!(
            handle
                .threads
                .wait(DispatchTime::try_from(Duration::from_secs(10)).unwrap())
                .is_ok(),
            "event loops did not exit"
        );
    }

    /// Regression test for LLT-7521: on Apple platforms the UDP handler must
    /// update the peer's endpoint to the source address of the last valid
    /// packet (WireGuard roaming), since connected sockets are not used there.
    #[test]
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    fn udp_handler_updates_peer_endpoint_on_roaming() {
        use std::convert::TryFrom;
        use std::net::UdpSocket;
        use std::os::unix::io::IntoRawFd;
        use std::os::unix::net::UnixStream;
        use std::time::{Duration, Instant};

        const MOCK_MTU: usize = 1420;
        const MAX_PACKET: usize = 2048;

        // `_far` keeps the socket's peer end open; `near` backs the TunSocket.
        let (near, _far) = UnixStream::pair().unwrap();
        let tun = TunSocket::new_from_fd(near.into_raw_fd()).unwrap();

        let config = DeviceConfig {
            n_threads: 1,
            use_connected_socket: false,
            open_uapi_socket: false,
            protect: Arc::new(MakeExternalNeptunNoop),
            firewall_process_inbound_callback: None,
            firewall_process_outbound_callback: None,
            skt_buffer_size: None,
            inter_thread_channel_size: None,
            max_inter_thread_batched_pkts: None,
            obfuscation: Obfuscation::Off,
        };

        let device_secret = x25519::StaticSecret::random_from_rng(&mut OsRng);
        let device_public = x25519::PublicKey::from(&device_secret);
        let client_secret = x25519::StaticSecret::random_from_rng(&mut OsRng);
        let client_public = x25519::PublicKey::from(&client_secret);

        let mut device = Device::new_with_mock_tun(tun, MOCK_MTU, config).unwrap();
        device.set_key(device_secret);
        device.open_listen_socket(0).unwrap();
        let listen_port = device.listen_port;
        // Deliberately no endpoint configured: it must be learned from packets.
        device
            .update_peer(client_public, false, false, false, None, &[], None, None)
            .unwrap();

        let interface_lock = Arc::new(Lock::new(device));
        let (threads, _sockets_to_close) =
            DeviceHandle::start_event_loop_threads(1, Arc::clone(&interface_lock)).unwrap();

        let wait_for_endpoint = |expected: SocketAddr| -> bool {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let addr = interface_lock
                    .read()
                    .peers
                    .get(&client_public)
                    .unwrap()
                    .endpoint()
                    .addr;
                if addr == Some(expected) {
                    return true;
                }
                if Instant::now() > deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        };

        let mut tunnel = Tunn::new(
            client_secret,
            device_public,
            None,
            None,
            0,
            None,
            Obfuscation::Off,
        )
        .unwrap();
        let device_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, listen_port));

        let sock_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock_a
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let mut tx_buf = [0u8; MAX_PACKET];
        let mut rx_buf = [0u8; MAX_PACKET];

        let TunnResult::WriteToNetwork(init) = tunnel.encapsulate(&[], &mut tx_buf) else {
            panic!("expected handshake initiation");
        };
        sock_a.send_to(init, device_addr).unwrap();

        assert!(
            wait_for_endpoint(sock_a.local_addr().unwrap()),
            "endpoint was not learned from the handshake initiation"
        );

        // Complete the handshake: the response yields the keepalive that
        // confirms the session.
        let (len, _) = sock_a.recv_from(&mut rx_buf).unwrap();
        let TunnResult::WriteToNetwork(keepalive) =
            tunnel.decapsulate(None, &mut rx_buf[..len], &mut tx_buf)
        else {
            panic!("expected keepalive after handshake response");
        };

        // Roam: send the next valid packet from a different source port.
        let sock_b = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock_b.send_to(keepalive, device_addr).unwrap();

        assert!(
            wait_for_endpoint(sock_b.local_addr().unwrap()),
            "endpoint was not updated after the peer roamed to a new port"
        );

        interface_lock.read().trigger_exit();
        assert!(
            threads
                .wait(DispatchTime::try_from(Duration::from_secs(10)).unwrap())
                .is_ok(),
            "event loops did not exit"
        );
    }

    fn listening_mock_device(obfuscation: Obfuscation) -> (Device, TunSocket) {
        const DELIVERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

        let (mut device, far) = mock_device(1);
        far.set_read_timeout(Some(DELIVERY_TIMEOUT)).unwrap();
        device.config.obfuscation = obfuscation;
        device.set_key(x25519::StaticSecret::random_from_rng(OsRng));
        device.open_listen_socket(0).unwrap();
        (device, mock_tun(far))
    }

    fn add_peer(device: &mut Device, peer: &Device, peer_ip: IpAddr, peer_tunnel_ip: Ipv4Addr) {
        let (_, peer_public_key) = peer.key_pair.as_ref().unwrap();
        let endpoint = SocketAddr::new(peer_ip, peer.listen_port);
        let allowed_ip = AllowedIP {
            addr: peer_tunnel_ip.into(),
            cidr: Ipv4Addr::BITS as u8,
        };
        device
            .update_peer(
                *peer_public_key,
                false,
                false,
                false,
                Some(endpoint),
                &[allowed_ip],
                None,
                None,
            )
            .unwrap();
    }

    fn start_mock_device(device: Device) -> DeviceHandle {
        let n_threads = device.config.n_threads;
        let device = Arc::new(Lock::new(device));
        let (threads, sockets_to_close) =
            DeviceHandle::start_event_loop_threads(n_threads, Arc::clone(&device)).unwrap();
        DeviceHandle {
            device,
            threads,
            sockets_to_close,
        }
    }

    fn random_udp_packet(source: Ipv4Addr, destination: Ipv4Addr) -> Vec<u8> {
        const TTL: u8 = 64;
        const SOURCE_PORT: u16 = 5678;
        const DESTINATION_PORT: u16 = 23;
        const MAX_PAYLOAD_SIZE: usize =
            MOCK_MTU - etherparse::Ipv4Header::MIN_LEN - etherparse::UdpHeader::LEN;

        let mut payload = vec![0u8; rand::random_range(0..=MAX_PAYLOAD_SIZE)];
        OsRng.fill_bytes(&mut payload);

        let header = etherparse::PacketBuilder::ipv4(source.octets(), destination.octets(), TTL)
            .udp(SOURCE_PORT, DESTINATION_PORT);
        let mut packet = Vec::with_capacity(header.size(payload.len()));
        header.write(&mut packet, &payload).unwrap();
        packet
    }

    fn assert_delivered(mut from: &TunSocket, to: &TunSocket, packet: &[u8]) {
        from.write_all(packet).unwrap();

        let mut buffer = [0u8; MAX_PKT_SIZE];
        let received = to
            .read(&mut buffer)
            .unwrap_or_else(|e| panic!("{} byte packet was not delivered: {e:?}", packet.len()));
        assert!(
            received == packet,
            "{} byte packet was changed on the way, received {} bytes",
            packet.len(),
            received.len()
        );
    }

    #[test_log::test]
    fn two_devices_exchange_traffic_over_udp() {
        const PACKETS_EACH_WAY: usize = 500;
        const TUNNEL_IP_A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
        const TUNNEL_IP_B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

        for (obfuscation, loopback) in UDP_TEST_CASES {
            println!("obfuscation: {obfuscation:?}, loopback: {loopback}");
            let (mut device_a, tun_a) = listening_mock_device(obfuscation);
            let (mut device_b, tun_b) = listening_mock_device(obfuscation);
            add_peer(&mut device_a, &device_b, loopback, TUNNEL_IP_B);
            add_peer(&mut device_b, &device_a, loopback, TUNNEL_IP_A);

            let _handle_a = start_mock_device(device_a);
            let _handle_b = start_mock_device(device_b);

            for _ in 0..PACKETS_EACH_WAY {
                assert_delivered(&tun_a, &tun_b, &random_udp_packet(TUNNEL_IP_A, TUNNEL_IP_B));
                assert_delivered(&tun_b, &tun_a, &random_udp_packet(TUNNEL_IP_B, TUNNEL_IP_A));
            }
        }
    }

    fn resend_handshake_until_connected(device: &DeviceHandle, peer: &x25519::PublicKey) {
        const RETRIES: usize = 40;
        const RETRY_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);
        const FORCE_RESEND: bool = true;

        for _ in 0..RETRIES {
            std::thread::sleep(RETRY_INTERVAL);

            let device = device.device.read();
            let peer = &device.peers[peer];
            let mut tunnel = peer.tunnel.lock();
            if tunnel.current_session().is_some() {
                return;
            }

            let mut dst = [0u8; MAX_PKT_SIZE];
            let TunnResult::WriteToNetwork(init) =
                tunnel.format_handshake_initiation(&mut dst, FORCE_RESEND)
            else {
                panic!("Failed to create a handshake initiation.");
            };
            let endpoint = peer.endpoint().addr.unwrap();
            let udp = match endpoint {
                SocketAddr::V4(_) => device.udp4.as_ref(),
                SocketAddr::V6(_) => device.udp6.as_ref(),
            };
            udp.unwrap().send_to(init, &endpoint.into()).unwrap();
        }
        panic!("The devices did not finish the handshake.");
    }

    #[test_log::test]
    fn device_under_load_needs_a_cookie() {
        const OTHER_PEERS: u8 = 8;
        const TUNNEL_IP_A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
        const TUNNEL_IP_B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

        for (obfuscation, loopback) in UDP_TEST_CASES {
            println!("obfuscation: {obfuscation:?}, loopback: {loopback}");
            let (mut device_a, tun_a) = listening_mock_device(obfuscation);
            let (mut device_b, tun_b) = listening_mock_device(obfuscation);
            let (_, public_key_b) = *device_b.key_pair.as_ref().unwrap();
            device_b.rate_limiter = Some(Arc::new(RateLimiter::new(
                &public_key_b,
                ALWAYS_UNDER_LOAD,
                obfuscation,
            )));
            add_peer(&mut device_a, &device_b, loopback, TUNNEL_IP_B);
            add_peer(&mut device_b, &device_a, loopback, TUNNEL_IP_A);
            for i in 0..OTHER_PEERS {
                let (other_device, _tun) = listening_mock_device(obfuscation);
                add_peer(
                    &mut device_a,
                    &other_device,
                    loopback,
                    Ipv4Addr::new(10, 0, 1, i),
                );
            }

            let handle_a = start_mock_device(device_a);
            let _handle_b = start_mock_device(device_b);

            resend_handshake_until_connected(&handle_a, &public_key_b);
            assert_delivered(&tun_a, &tun_b, &random_udp_packet(TUNNEL_IP_A, TUNNEL_IP_B));
            assert_delivered(&tun_b, &tun_a, &random_udp_packet(TUNNEL_IP_B, TUNNEL_IP_A));
        }
    }

    #[test]
    fn initiation_with_invalid_mac1_is_not_accepted_as_a_cookie_reply() {
        const OBFUSCATION: Obfuscation = Obfuscation::HeaderMaskAndPadding;
        const FORCE_RESEND: bool = true;
        const INITIATIONS: usize = 200;
        const PEER_TUNNEL_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

        let (mut device, _tun) = listening_mock_device(OBFUSCATION);
        let (peer, _peer_tun) = listening_mock_device(OBFUSCATION);
        let (_, peer_public_key) = *peer.key_pair.as_ref().unwrap();
        add_peer(&mut device, &peer, LOOPBACK_V4, PEER_TUNNEL_IP);
        let peer_endpoint = SocketAddr::new(LOOPBACK_V4, peer.listen_port);
        let rate_limiter = device.rate_limiter.as_ref().unwrap();

        let mut initiator_to_peer = Tunn::new(
            x25519::StaticSecret::random_from_rng(OsRng),
            peer_public_key,
            None,
            None,
            0,
            None,
            OBFUSCATION,
        )
        .unwrap();

        for _ in 0..INITIATIONS {
            let mut buffer = [0u8; MAX_PKT_SIZE];
            let TunnResult::WriteToNetwork(packet) =
                initiator_to_peer.format_handshake_initiation(&mut buffer, FORCE_RESEND)
            else {
                panic!("Failed to create a handshake initiation.");
            };

            rate_limiter.unmask(packet).unwrap();
            let accepted = device.parse_cookie_reply(packet, peer_endpoint);
            assert!(accepted.is_none(), "accepted: {:?}", accepted);
        }
    }

    #[test]
    fn cookie_replies_from_peers_with_the_same_endpoint_are_accepted() {
        const OBFUSCATION: Obfuscation = Obfuscation::HeaderMaskAndPadding;
        const FORCE_RESEND: bool = false;
        const SERVERS: u8 = 4;
        const SHARED_PORT: u16 = 51820;

        let shared_endpoint = SocketAddr::new(LOOPBACK_V4, SHARED_PORT);
        let (mut client, _tun) = listening_mock_device(OBFUSCATION);
        let server_keys: Vec<x25519::PublicKey> = (0..SERVERS)
            .map(|i| {
                let (mut server, _tun) = listening_mock_device(OBFUSCATION);
                server.listen_port = SHARED_PORT;
                add_peer(
                    &mut client,
                    &server,
                    LOOPBACK_V4,
                    Ipv4Addr::new(10, 0, 0, i),
                );
                server.key_pair.as_ref().unwrap().1
            })
            .collect();
        let client_rate_limiter = client.rate_limiter.as_ref().unwrap();

        for server_key in server_keys {
            let mut tunnel = client.peers[&server_key].tunnel.lock();
            let mut init = [0u8; MAX_PKT_SIZE];
            let TunnResult::WriteToNetwork(init) =
                tunnel.format_handshake_initiation(&mut init, FORCE_RESEND)
            else {
                panic!("Failed to create a handshake initiation.");
            };
            drop(tunnel);

            let server_rate_limiter = RateLimiter::new(&server_key, ALWAYS_UNDER_LOAD, OBFUSCATION);
            let init_len = server_rate_limiter.unmask(init).unwrap();
            let mut reply = [0u8; MAX_PKT_SIZE];
            let Err(TunnResult::WriteToNetwork(reply)) =
                server_rate_limiter.verify_packet(Some(LOOPBACK_V4), &init[..init_len], &mut reply)
            else {
                panic!("Expected a cookie reply.");
            };

            client_rate_limiter.unmask(reply).unwrap();
            let reply = client
                .parse_cookie_reply(reply, shared_endpoint)
                .expect("The cookie reply was dropped.");
            let result = client.peers[&server_key]
                .tunnel
                .lock()
                .handle_verified_packet(Packet::PacketCookieReply(reply), &mut []);
            assert!(matches!(result, TunnResult::Done), "{:?}", result);
        }
    }

    fn change_running_device(handle: &DeviceHandle, change: impl FnOnce(&mut Device)) {
        handle
            .device
            .read()
            .try_writeable(
                |device| device.trigger_yield(),
                |device| {
                    device.cancel_yield();
                    change(device)
                },
            )
            .unwrap();
    }

    #[test_log::test]
    fn devices_reconnect_after_private_key_change() {
        const TUNNEL_IP_A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
        const TUNNEL_IP_B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

        for (obfuscation, loopback) in UDP_TEST_CASES {
            println!("obfuscation: {obfuscation:?}, loopback: {loopback}");
            let (mut device_a, tun_a) = listening_mock_device(obfuscation);
            let (mut device_b, tun_b) = listening_mock_device(obfuscation);
            let (_, old_public_key_a) = *device_a.key_pair.as_ref().unwrap();
            add_peer(&mut device_a, &device_b, loopback, TUNNEL_IP_B);
            add_peer(&mut device_b, &device_a, loopback, TUNNEL_IP_A);

            let handle_a = start_mock_device(device_a);
            let handle_b = start_mock_device(device_b);
            assert_delivered(&tun_a, &tun_b, &random_udp_packet(TUNNEL_IP_A, TUNNEL_IP_B));
            assert_delivered(&tun_b, &tun_a, &random_udp_packet(TUNNEL_IP_B, TUNNEL_IP_A));

            change_running_device(&handle_a, |device_a| {
                device_a.set_key(x25519::StaticSecret::random_from_rng(OsRng));
            });
            change_running_device(&handle_b, |device_b| {
                device_b.remove_peer(&old_public_key_a);
                add_peer(device_b, &handle_a.device.read(), loopback, TUNNEL_IP_A);
            });

            assert_delivered(&tun_a, &tun_b, &random_udp_packet(TUNNEL_IP_A, TUNNEL_IP_B));
            assert_delivered(&tun_b, &tun_a, &random_udp_packet(TUNNEL_IP_B, TUNNEL_IP_A));
        }
    }

    /// The event loop's dup of the socket is the last thing holding the old
    /// port, so clearing the event by the wrong descriptor leaves it bound.
    #[test]
    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
    fn changing_listen_port_releases_the_old_port() {
        let (mut device, _far) = mock_device(1);

        device.open_listen_socket(0).unwrap();
        let old_port = device.listen_port;
        assert_ne!(old_port, 0, "no port was assigned to the listen socket");

        let mut attempts = 0;
        let new_port = loop {
            let probe = std::net::UdpSocket::bind(("0.0.0.0", 0)).unwrap();
            let candidate = probe.local_addr().unwrap().port();
            drop(probe);

            if candidate != old_port && device.open_listen_socket(candidate).is_ok() {
                break candidate;
            }
            attempts += 1;
            assert!(attempts < 16, "no probed port could be bound");
        };
        assert_eq!(device.listen_port, new_port);

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let released = loop {
            if std::net::UdpSocket::bind(("0.0.0.0", old_port)).is_ok() {
                break true;
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        };

        assert!(
            released,
            "port {} is still bound, so the old socket outlived the rebind",
            old_port
        );
    }

    /// `listen_port` is a stored field, so it survives even a failed rebuild.
    /// Binding the port from outside is what proves a live socket holds it.
    /// Which socket that is comes from the `Weak` checks at the call site.
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    fn assert_port_held(port: u16) {
        match std::net::UdpSocket::bind(("0.0.0.0", port)) {
            Ok(_) => panic!("port {} is free, so nothing is listening on it", port),
            Err(e) => assert_eq!(
                e.kind(),
                std::io::ErrorKind::AddrInUse,
                "binding port {port} failed for an unexpected reason: {e:?}"
            ),
        }
    }
}

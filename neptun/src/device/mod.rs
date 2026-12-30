// Copyright (c) 2024 Nord Security. All rights reserved.
// Copyright (c) 2019-2024 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

pub mod allowed_ips;
pub mod api;
mod data_poll;
mod dev_lock;
pub mod drop_privileges;
pub(crate) mod inbound;
pub(crate) mod outbound;
mod packet_workers;
pub mod peer;
mod waker;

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

#[cfg(test)]
#[path = "tests/test_protect.rs"]
mod test_protect;

use crate::device::inbound::Inbound;
use crate::device::outbound::Outbound;
use crate::device::waker::Waker;
use crate::noise::cipher::{hardware_supported_ciphers, Cipher};
use crate::noise::errors::WireGuardError;
use crate::noise::handshake::parse_handshake_anon;
use crate::noise::rate_limiter::RateLimiter;
use crate::noise::{Packet, Tunn, TunnResult};
use crate::serialization::PubKey;
use crate::x25519;
use allowed_ips::AllowedIps;
use dev_lock::{Lock, LockReadGuard};
use parking_lot::Mutex;
use peer::{AllowedIP, Peer};
use poll::{EventPoll, EventRef, WaitResult};
use rand_core::{OsRng, RngCore};
use socket2::{Domain, Protocol, Type};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io::{self, BufReader, BufWriter};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::RawFd;
#[cfg(not(target_os = "windows"))]
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use thiserror::Error;
use tun::TunSocket;

#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
use {
    nix::sys::socket as NixSocket,
    std::os::fd::{AsFd, BorrowedFd},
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
const HANDSHAKE_QUEUE_SIZE: usize = 1024; // Number of handshake messages awaiting the control plane
const HANDSHAKE_BATCH_SIZE: usize = 64; // Number of handshake messages handled per single control plane wake

// Max packet size of 1550 because packets are limited by the MTU sizes
// used in wild networks.
const MAX_PKT_SIZE: usize = 1550;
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

/// Lets a peer's connected socket bind the listen port
///
/// Darwin allows the bind only if both the joining socket and the sockets already
/// on the port all have SO_REUSEPORT; Linux only needs SO_REUSEADDR, so this is
/// a no-op on non-Apple
fn share_listen_port(socket: &socket2::Socket) -> io::Result<()> {
    if cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos"
    )) {
        socket.set_reuse_port(true)
    } else {
        Ok(())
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
    #[error("Poll error: {0}")]
    Poll(io::Error),
}

// What the event loop should do after a handler returns
enum Action {
    Continue, // Continue the loop
    Yield,    // Yield the read lock and acquire it again
    Exit,     // Stop the loop
}

// Event handler function
type Handler =
    Box<dyn Fn(&mut LockReadGuard<Device>, &mut ControlThreadData) -> Action + Send + Sync>;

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

/// Socket registered with the protector for as long as it is open
pub(crate) struct ProtectedSocket {
    /// Declared first, so the protector forgets the fd before it is closed
    /// (see [`MakeExternalNeptun::make_external`])
    _guard: ExternalGuard,
    socket: socket2::Socket,
}

impl ProtectedSocket {
    pub(crate) fn new(protect: &dyn MakeExternalNeptun, socket: socket2::Socket) -> Self {
        Self {
            _guard: protect.make_external(socket.as_raw_fd()),
            socket,
        }
    }
}

impl std::ops::Deref for ProtectedSocket {
    type Target = socket2::Socket;

    fn deref(&self) -> &Self::Target {
        &self.socket
    }
}

pub struct DeviceHandle {
    pub device: Arc<Lock<Device>>, // The interface this handle owns
    threads: Vec<DeviceThread>,
}

#[derive(Clone)]
pub struct DeviceConfig {
    pub use_connected_socket: bool,
    pub open_uapi_socket: bool,
    pub protect: Arc<dyn MakeExternalNeptun>,
    pub firewall_process_inbound_callback:
        Option<Arc<dyn Fn(&[u8; 32], &mut [u8]) -> bool + Send + Sync>>,
    pub firewall_process_outbound_callback:
        Option<Arc<dyn Fn(&[u8; 32], &mut [u8], &mut dyn std::io::Write) -> bool + Send + Sync>>,
    pub skt_buffer_size: Option<usize>,
}

pub struct Device {
    key_pair: Option<(x25519::StaticSecret, x25519::PublicKey)>,
    queue: Arc<EventPoll<Handler>>,

    listen_port: u16,
    fwmark: Option<u32>,
    update_seq: u32,

    iface: Arc<TunSocket>,
    closed: bool,
    udp4: Option<Arc<ProtectedSocket>>,
    udp6: Option<Arc<ProtectedSocket>>,

    yield_notice: Option<EventRef>,
    exit_notice: Option<EventRef>,

    peers: HashMap<x25519::PublicKey, Arc<Peer>>,
    peers_by_ip: AllowedIps<Arc<Peer>>,
    peers_by_idx: HashMap<u32, Arc<Peer>>,
    next_index: IndexLfsr,

    config: DeviceConfig,

    cleanup_paths: Vec<String>,

    mtu: Arc<AtomicUsize>,

    rate_limiter: Option<Arc<RateLimiter>>,

    /// Set this flag to stop the data plane threads.
    data_stop: Arc<AtomicBool>,
    out_waker: Arc<Waker>,
    in_waker: Arc<Waker>,
    control_waker: Arc<Waker>,
    handshake_queue: Mutex<VecDeque<HandshakeMessage>>,
    conns_drop_requested: AtomicBool,

    net_sockets: Arc<packet_workers::NetSockets>,

    supported_ciphers: BTreeSet<Cipher>,
}

struct ControlThreadData {
    dst_buf: [u8; MAX_PKT_SIZE],
    update_seq: u32,
}

struct HandshakeMessage {
    datagram: Vec<u8>,
    src: SocketAddr,
}

enum IfaceReadResult<'a> {
    Packet {
        payload: &'a mut [u8],
        peer: Arc<Peer>,
    },
    Exhausted,
    Fatal(Error),
    Skip,
}

/// When a thread should resume its work
enum Resume {
    /// Resume immediately
    Now,
    /// Resume once the waker is signaled
    OnWake,
}

struct DeviceThread {
    name: String,
    thread: JoinHandle<()>,
}

impl DeviceThread {
    pub(crate) fn start<F>(name: &str, runner: F) -> Result<Self, Error>
    where
        F: FnOnce() + Send + 'static,
    {
        let thread = {
            thread::Builder::new()
                .name(name.to_string())
                .spawn(runner)?
        };

        Ok(Self {
            name: name.to_string(),
            thread,
        })
    }

    pub(crate) fn join(self) {
        if let Err(e) = self.thread.join() {
            tracing::error!(
                message = "Unable to gracefully close thread.",
                thread = %self.name,
                error = ?e
            );
        }
    }
}

impl DeviceHandle {
    pub fn new(name: &str, config: DeviceConfig) -> Result<DeviceHandle, Error> {
        tracing::info!("NepTUN starting up. GIT_SHA: {}", env!("GIT_SHA"));
        Self::new_with_tun(TunSocket::new(name)?, config)
    }

    pub fn new_with_tun(tun: TunSocket, config: DeviceConfig) -> Result<DeviceHandle, Error> {
        let mut wg_interface = Device::new_with_tun(tun, config)?;
        wg_interface.open_listen_socket(0)?; // Start listening on a random port

        let interface_lock = Arc::new(Lock::new(wg_interface));

        let mut handle = DeviceHandle {
            device: interface_lock,
            threads: Vec::new(),
        };

        if let Err(e) = handle.start_device_threads() {
            tracing::error!(message = "Failed to start the device threads", error = ?e);
            handle.close_and_join();
            return Err(e);
        }

        Ok(handle)
    }

    fn start_device_threads(&mut self) -> Result<(), Error> {
        let (thread_data, stop, out_waker, in_waker) = {
            let d = &self.device.read();
            let thread_data = ControlThreadData {
                dst_buf: [0u8; MAX_PKT_SIZE],
                update_seq: d.update_seq,
            };
            (
                thread_data,
                d.data_stop.clone(),
                d.out_waker.clone(),
                d.in_waker.clone(),
            )
        };

        // Control plane
        let device_clone = self.device.clone();
        let control = DeviceThread::start("neptun-control", move || {
            Self::event_loop(thread_data, &device_clone)
        })?;
        self.threads.push(control);

        // Packet workers for data plane
        let (tun_batcher, tun_queue) = packet_workers::batch_queue();
        let (net_batcher, net_queue) = packet_workers::batch_queue();
        let (net_sockets, control_waker, iface, firewall) = {
            let d = self.device.read();
            (
                d.net_sockets.clone(),
                d.control_waker.clone(),
                d.iface.clone(),
                d.config.firewall_process_inbound_callback.clone(),
            )
        };
        self.threads
            .push(DeviceThread::start("neptun-in-tun", move || {
                packet_workers::tun_worker(tun_queue, iface, firewall);
            })?);
        self.threads
            .push(DeviceThread::start("neptun-out-net", move || {
                packet_workers::network_worker(net_queue, net_sockets, control_waker);
            })?);

        // Data plane
        let inbound = Inbound::new(self.device.clone(), stop.clone(), in_waker, tun_batcher);
        let outbound = Outbound::new(self.device.clone(), stop, out_waker, net_batcher);

        let inbound = DeviceThread::start("neptun-in", move || inbound.run())?;
        self.threads.push(inbound);

        let outbound = DeviceThread::start("neptun-out", move || outbound.run())?;
        self.threads.push(outbound);

        Ok(())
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

    fn close_and_join(&mut self) {
        {
            let mut d = self.device.read();
            Self::close_device(&mut d);
        }
        self.wait();
    }

    pub(crate) fn close_device(device: &mut LockReadGuard<'_, Device>) {
        device.try_writeable(|dev| dev.trigger_yield(), |dev| dev.closed = true);
        device.trigger_exit();
    }

    pub fn trigger_exit(&self) {
        self.device.read().trigger_exit();
    }

    /// Requests dropping all connected sockets.
    ///
    /// Control thread drops them asynchronously, so they can still be in use
    /// shortly after this function returns.
    pub fn drop_connected_sockets(&self) {
        self.device.read().request_drop_connected_sockets();

        // Apple also needs the listen sockets rebuilt, or they
        // wedge with EAGAIN after a network change (LLT-7562).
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

    pub fn wait(&mut self) {
        while let Some(thread) = self.threads.pop() {
            thread.join();
        }
    }

    pub fn clean(&mut self) {
        for path in &self.device.read().cleanup_paths {
            // attempt to remove any file we created in the work dir
            let _ = std::fs::remove_file(path);
        }
    }

    pub fn set_iface(&mut self, new_iface: TunSocket) -> Result<(), Error> {
        // Even though device struct is not being written to, we still take a write lock on device to stop the event loop
        self.device
            .read()
            .try_writeable(
                |device| device.trigger_yield(),
                |device| -> Result<(), Error> {
                    (device.update_seq, _) = device.update_seq.overflowing_add(1);
                    device.iface = Arc::new(new_iface.set_non_blocking()?);
                    device.cancel_yield();

                    Ok(())
                },
            )
            .ok_or(Error::SetTunnel)??;

        self.device.read().stop_data_plane();
        self.wait();
        self.device.read().resume_data_plane();

        if let Err(e) = self.start_device_threads() {
            tracing::error!(message = "Failed to start device threads on setting an iface.", error = ?e);
            self.close_and_join();
            return Err(e);
        }

        Ok(())
    }

    fn event_loop(mut thread_local: ControlThreadData, device: &Lock<Device>) {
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
        supported_ciphers: Option<BTreeSet<Cipher>>,
        keepalive: Option<u16>,
        preshared_key: Option<[u8; 32]>,
    ) -> Result<(), Error> {
        if remove {
            self.remove_peer(&pub_key);

            return Ok(());
        }

        if let Some(peer) = self.peers.get(&pub_key) {
            let _span = peer_span(pub_key);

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

            if let Some(ciphers) = supported_ciphers {
                peer.set_ciphers(ciphers, &self.supported_ciphers);
            }
        } else {
            if update_only {
                return Ok(());
            }

            return self
                .new_peer(
                    pub_key,
                    endpoint,
                    allowed_ips,
                    supported_ciphers,
                    keepalive,
                    preshared_key,
                )
                .and(Ok(()));
        }

        Ok(())
    }

    fn new_peer(
        &mut self,
        pub_key: x25519_dalek::PublicKey,
        endpoint: Option<SocketAddr>,
        allowed_ips: &[AllowedIP],
        supported_ciphers: Option<BTreeSet<Cipher>>,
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
        if let Some(ciphers) = supported_ciphers {
            peer.set_ciphers(ciphers, &self.supported_ciphers);
        }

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
        let supported_ciphers = hardware_supported_ciphers();
        tracing::info!("Ciphers supported by the device: {:?}", supported_ciphers);
        Self::new_with_iface(iface, mtu, config, supported_ciphers)
    }

    #[cfg(test)]
    pub(crate) fn new_with_mock_tun(
        tun: TunSocket,
        mtu: usize,
        config: DeviceConfig,
    ) -> Result<Device, Error> {
        let iface = Arc::new(tun.set_non_blocking()?);
        Self::new_with_iface(
            iface,
            mtu,
            config,
            BTreeSet::from([Cipher::ChaCha20Poly1305]),
        )
    }

    fn new_with_iface(
        iface: Arc<TunSocket>,
        mtu: usize,
        config: DeviceConfig,
        supported_ciphers: BTreeSet<Cipher>,
    ) -> Result<Device, Error> {
        let poll = EventPoll::<Handler>::new()?;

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
            udp4: Default::default(),
            udp6: Default::default(),
            cleanup_paths: Default::default(),
            mtu: Arc::new(AtomicUsize::new(mtu)),
            rate_limiter: None,
            update_seq: 0,
            data_stop: Arc::new(AtomicBool::new(false)),
            out_waker: Arc::new(Waker::new()?),
            in_waker: Arc::new(Waker::new()?),
            control_waker: Arc::new(Waker::new()?),
            handshake_queue: Mutex::new(VecDeque::new()),
            conns_drop_requested: AtomicBool::new(false),
            net_sockets: Default::default(),
            supported_ciphers,
        };

        if device.config.open_uapi_socket {
            device.register_api_handler()?;
        }
        device.register_notifiers()?;
        device.register_timers()?;
        device.register_control_waker()?;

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

    // Binds the network facing interfaces
    fn open_listen_socket(&mut self, port: u16) -> Result<(), Error> {
        // Pause the network worker and release the sockets for the port rebinding
        let mut net_sockets = self.net_sockets.write();
        *net_sockets = None;

        // Unregister any existing open socket from the protector and close it
        _ = self.udp4.take();
        _ = self.udp6.take();

        for peer in self.peers.values() {
            peer.shutdown_endpoint();
        }

        // Then open new sockets and bind to the port
        let (udp_sock4, udp_sock6, port) = bind_listen_sockets(port)?;
        udp_sock4.set_nonblocking(true)?;
        udp_sock6.set_nonblocking(true)?;

        // After the bind, so the listen socket can't join a port someone else holds
        if self.config.use_connected_socket {
            share_listen_port(&udp_sock4)?;
            share_listen_port(&udp_sock6)?;
        }

        let udp_sock4 = ProtectedSocket::new(&*self.config.protect, udp_sock4);
        let udp_sock6 = ProtectedSocket::new(&*self.config.protect, udp_sock6);

        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
        if let Some(buffer_size) = self.config.skt_buffer_size {
            // Modify IPv4 IPv6 snd and recv buffers
            modify_skt_buffer_size(udp_sock4.as_fd(), buffer_size);
            modify_skt_buffer_size(udp_sock6.as_fd(), buffer_size);
        }

        let udp4 = Arc::new(udp_sock4);
        let udp6 = Arc::new(udp_sock6);
        *net_sockets = Some((udp4.clone(), udp6.clone()));
        self.udp4 = Some(udp4);
        self.udp6 = Some(udp6);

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

        let rate_limiter = Arc::new(RateLimiter::new(&public_key, HANDSHAKE_RATE_LIMIT));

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
        for peer in self.peers.values() {
            peer.shutdown_endpoint();
        }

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

    fn register_control_waker(&self) -> Result<(), Error> {
        self.queue.new_event(
            self.control_waker.wait_fd().as_raw_fd(),
            Box::new(|d, t| {
                d.control_waker.ack(); // ACK must come before serving, so a request raised in the meantime wakes the control plane again
                d.disconnect_requested(); // drop stale connected sockets before the handshakes open new ones
                d.handle_queued_handshakes(&mut t.dst_buf[..]);
                d.update_requested_endpoints();
                d.flush_requested_queues(&mut t.dst_buf[..]);
                d.initiate_requested_handshakes(&mut t.dst_buf[..]);
                Action::Continue
            }),
        )?;
        Ok(())
    }

    pub(crate) fn queue_handshake(&self, datagram: &[u8], src: SocketAddr) {
        let message = HandshakeMessage {
            datagram: datagram.to_vec(),
            src,
        };

        {
            let mut queue = self.handshake_queue.lock();
            if queue.len() >= HANDSHAKE_QUEUE_SIZE {
                tracing::debug!(message = "Handshake queue is full, dropping a message", src = ?src);
                return;
            }
            queue.push_back(message);
        }

        self.notify_control();
    }

    fn handle_queued_handshakes(&self, dst: &mut [u8]) {
        for _ in 0..HANDSHAKE_BATCH_SIZE {
            let Some(message) = self.handshake_queue.lock().pop_front() else {
                return;
            };
            self.handle_handshake(&message, dst);
        }

        // The rest is handled on the next wake, so that other events are not starved
        if !self.handshake_queue.lock().is_empty() {
            self.notify_control();
        }
    }

    fn handle_handshake(&self, message: &HandshakeMessage, dst: &mut [u8]) {
        let Ok(packet) = Tunn::parse_incoming_packet(&message.datagram) else {
            return;
        };

        let peer = match &packet {
            Packet::HandshakeInit(p) => {
                let Some((private_key, public_key)) = self.key_pair.as_ref() else {
                    return;
                };
                parse_handshake_anon(private_key, public_key, p)
                    .ok()
                    .and_then(|hh| {
                        self.peers
                            .get(&x25519::PublicKey::from(hh.peer_static_public))
                    })
            }
            Packet::HandshakeResponse(p) => self.peers_by_idx.get(&(p.receiver_idx >> 8)),
            Packet::PacketCookieReply(p) => self.peers_by_idx.get(&(p.receiver_idx >> 8)),
            Packet::PacketData(_) => None,
        };

        let Some(peer) = peer else {
            return;
        };

        let _span = peer_span(peer.public_key);

        let res = {
            let mut tun = peer.tunnel.lock();
            tun.handle_verified_packet(packet, dst)
        };

        match res {
            TunnResult::Done => {}
            TunnResult::WriteToNetwork(packet) => self.send_to_addr(packet, message.src),
            TunnResult::Err(e) => {
                tracing::warn!(message = "Failed to handle handshake", error = ?e);
                return;
            }
            _ => {
                tracing::error!("Unexpected result from handshake");
                return;
            }
        }

        self.flush_queued(peer, message.src, dst);
        self.update_endpoint(peer, message.src);
    }

    // On Apple, loopback peers stay on the listen sockets
    fn uses_connected_socket(&self, addr: SocketAddr) -> bool {
        self.config.use_connected_socket
            && !(cfg!(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos"
            )) && addr.ip().to_canonical().is_loopback())
    }

    fn needs_endpoint_update(&self, peer: &Peer, addr: SocketAddr) -> bool {
        peer.needs_endpoint_update(addr, self.uses_connected_socket(addr))
    }

    fn update_endpoint(&self, peer: &Peer, addr: SocketAddr) {
        let mut conn_skts_changed = peer.set_endpoint(addr);

        if self.uses_connected_socket(addr) {
            match peer.connect_endpoint(self.listen_port, self.config.skt_buffer_size) {
                Ok(()) => conn_skts_changed = true,
                Err(Error::Connect(_)) => {}
                Err(e) => {
                    tracing::error!(message = "Failed to create connected socket for a peer", error = ?e)
                }
            }
        }

        if conn_skts_changed {
            self.notify_inbound();
        }
    }

    fn update_requested_endpoints(&self) {
        for peer in self.peers.values() {
            if let Some(addr) = peer.take_endpoint_request() {
                let _span = peer_span(peer.public_key);
                self.update_endpoint(peer, addr);
            }
        }
    }

    fn flush_requested_queues(&self, dst: &mut [u8]) {
        for peer in self.peers.values() {
            if !peer.take_flush_request() {
                continue;
            }

            let _span = peer_span(peer.public_key);

            let Some(addr) = peer.endpoint().addr else {
                continue;
            };

            self.flush_queued(peer, addr, dst);
        }
    }

    fn initiate_requested_handshakes(&self, dst: &mut [u8]) {
        for peer in self.peers.values() {
            if !peer.take_handshake_request() {
                continue;
            }

            let _span = peer_span(peer.public_key);

            let res = {
                let mut tun = peer.tunnel.lock();
                tun.initiate_handshake(dst)
            };
            let addr = peer.endpoint().addr;

            match res {
                TunnResult::Done => {}
                TunnResult::WriteToNetwork(packet) => match addr {
                    Some(addr) => self.send_to_addr(packet, addr),
                    None => tracing::error!("No endpoint"),
                },
                TunnResult::Err(e) => {
                    tracing::error!(message = "Handshake initiation error", error = ?e);
                    continue;
                }
                _ => tracing::error!("Unexpected result from handshake initiation"),
            };
        }
    }

    fn flush_queued(&self, peer: &Peer, addr: SocketAddr, dst: &mut [u8]) {
        while let TunnResult::WriteToNetwork(packet) = encapsulate_queued(&peer.tunnel, dst) {
            self.send_to_addr(packet, addr);
        }
    }

    fn send_to_addr(&self, packet: &[u8], addr: SocketAddr) {
        let sock = match addr {
            SocketAddr::V4(_) => self.udp4.as_ref(),
            SocketAddr::V6(_) => self.udp6.as_ref(),
        };

        let Some(sock) = sock else {
            tracing::warn!(message = "Not connected, dropping packet", dst = ?addr);
            return;
        };

        if let Err(e) = sock.send_to(packet, &addr.into()) {
            tracing::warn!(message = "Failed to send packet", error = ?e, dst = ?addr);
        }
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
                            // close open udp socket and notify inbound
                            if peer.shutdown_endpoint() {
                                d.notify_inbound();
                            }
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

        // Data plane threads run under device read lock guard, so they must be woken
        // to drop the guard before try_writeable can take the write lock
        self.notify_data_plane();
    }

    pub(crate) fn trigger_exit(&self) {
        self.stop_data_plane();

        match self.exit_notice.as_ref() {
            Some(notice) => self.queue.trigger_notification(notice),
            None => tracing::error!("Exit requested while there is no notice"),
        }
    }

    pub(crate) fn request_drop_connected_sockets(&self) {
        if !self.conns_drop_requested.swap(true, Ordering::AcqRel) {
            self.notify_control();
        }
    }

    fn disconnect_requested(&self) {
        let drop_all = self.conns_drop_requested.swap(false, Ordering::AcqRel);
        let mut conn_skts_changed = false;

        for peer in self.peers.values() {
            let requested = peer.take_disconnect_request();
            if requested || drop_all {
                let _span = peer_span(peer.public_key);
                conn_skts_changed |= peer.shutdown_endpoint();
            }
        }

        if conn_skts_changed {
            // Inbound data plane uses connected sockets, so must be notified about the change
            self.notify_inbound();
        }
    }

    pub fn cancel_yield(&self) {
        match self.yield_notice.as_ref() {
            Some(notice) => self.queue.stop_notification(notice),
            None => tracing::error!("Cancellation requested while there is no notice"),
        }
    }

    pub fn iface(&self) -> &TunSocket {
        &self.iface
    }

    pub(crate) fn notify_control(&self) {
        self.control_waker.wake();
    }

    pub(crate) fn notify_inbound(&self) {
        self.in_waker.wake();
    }

    pub(crate) fn notify_outbound(&self) {
        self.out_waker.wake();
    }

    pub(crate) fn notify_data_plane(&self) {
        self.notify_inbound();
        self.notify_outbound();
    }

    pub(crate) fn stop_data_plane(&self) {
        self.data_stop.store(true, Ordering::Relaxed);
        self.notify_data_plane();
    }

    pub(crate) fn resume_data_plane(&self) {
        self.out_waker.ack();
        self.in_waker.ack();
        self.data_stop.store(false, Ordering::Relaxed);
    }
}

fn encapsulate_queued<'a>(tunnel: &Mutex<Tunn>, dst: &'a mut [u8]) -> TunnResult<'a> {
    let Some(dequeued) = tunnel.lock().begin_flush() else {
        return TunnResult::Done;
    };

    // Tunnel lock is released at this point
    match dequeued.seal(dst) {
        Ok(sealed) => TunnResult::WriteToNetwork(tunnel.lock().commit_tx(sealed)),
        Err(unsent) => TunnResult::Err(tunnel.lock().requeue(unsent)),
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

    fn mock_device() -> (Device, std::os::unix::net::UnixStream) {
        mock_device_with_protect(Arc::new(MakeExternalNeptunNoop))
    }

    fn mock_device_with_protect(
        protect: Arc<dyn MakeExternalNeptun>,
    ) -> (Device, std::os::unix::net::UnixStream) {
        use std::os::unix::io::IntoRawFd;
        use std::os::unix::net::UnixStream;

        const MOCK_MTU: usize = 1420;

        // The far end keeps the socket's peer open; `near` backs the TunSocket.
        // TUNGETIFF would reject a socket pair, so off Apple the fd is wrapped
        // directly.
        let (near, far) = UnixStream::pair().unwrap();
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
        let tun = TunSocket::new_from_fd(near.into_raw_fd()).unwrap();
        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
        let tun = TunSocket::new_mock_from_fd(near.into_raw_fd());

        let config = DeviceConfig {
            use_connected_socket: false,
            open_uapi_socket: false,
            protect,
            firewall_process_inbound_callback: None,
            firewall_process_outbound_callback: None,
            skt_buffer_size: None,
        };

        (
            Device::new_with_mock_tun(tun, MOCK_MTU, config).unwrap(),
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
        let (mut device, _far) = mock_device_with_protect(Arc::new(protect.clone()));

        device.open_listen_socket(0).unwrap();

        let fds = listen_fds(&device);
        assert_eq!(fds.len(), 2);
        assert_eq!(protect.registered(), fds);
    }

    /// The listen sockets are rebuilt on port and network changes, the old ones
    /// must not stay registered with the protector.
    #[test]
    fn reopening_listen_socket_unregisters_old_listen_sockets() {
        let protect = RecordingProtect::default();
        let (mut device, _far) = mock_device_with_protect(Arc::new(protect.clone()));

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
        let (mut device, _far) = mock_device_with_protect(Arc::new(protect.clone()));

        device.open_listen_socket(0).unwrap();
        drop(device);

        assert!(protect.registered().is_empty());
        protect.assert_unregistered_before_close();
    }

    #[test]
    fn listen_sockets_that_outlive_the_device_stay_registered() {
        let protect = RecordingProtect::default();
        let (mut device, _far) = mock_device_with_protect(Arc::new(protect.clone()));

        device.open_listen_socket(0).unwrap();
        let fds = listen_fds(&device);

        // keep a reference to the device's sockets that outlives the device, as the network worker can
        let worker_sockets = device.net_sockets.clone();
        drop(device);
        assert_eq!(protect.registered(), fds);

        drop(worker_sockets);
        assert!(protect.registered().is_empty());
        protect.assert_unregistered_before_close();
    }

    #[test]
    fn listen_port_is_shared_only_with_connected_sockets_on_darwin() {
        let is_apple = cfg!(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos"
        ));
        let (mut device, _far) = mock_device();
        device.open_listen_socket(0).unwrap();
        assert!(!device.udp4.as_ref().unwrap().reuse_port().unwrap());
        assert!(!device.udp6.as_ref().unwrap().reuse_port().unwrap());

        device.config.use_connected_socket = true;
        device.open_listen_socket(0).unwrap();
        assert_eq!(
            device.udp4.as_ref().unwrap().reuse_port().unwrap(),
            is_apple
        );
        assert_eq!(
            device.udp6.as_ref().unwrap().reuse_port().unwrap(),
            is_apple
        );
    }

    #[test]
    fn protector_tracks_connected_sockets_in_use() {
        let protect = RecordingProtect::default();
        let (mut device, _far) = mock_device_with_protect(Arc::new(protect.clone()));
        let device_secret = x25519::StaticSecret::random_from_rng(&mut OsRng);

        device.config.use_connected_socket = true;
        device.set_key(device_secret);
        device.open_listen_socket(0).unwrap();

        // create several peers - an fd closed too early is reused by the next connect
        let peers: Vec<_> = (0..3)
            .map(|i| {
                let key = x25519::StaticSecret::random_from_rng(&mut OsRng);
                let peer = device
                    .new_peer(x25519::PublicKey::from(&key), None, &[], None, None, None)
                    .unwrap();
                (peer, SocketAddr::from((Ipv4Addr::LOCALHOST, 50000 + i)))
            })
            .collect();

        let connect_all = |device: &Device| {
            #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
            for (peer, addr) in &peers {
                device.update_endpoint(peer, *addr);
            }
            // Loopback ensures a reachable address for the test, but on Apple the device
            // doesn't connect loopback peers, so connect them directly
            #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
            for (peer, addr) in &peers {
                peer.set_endpoint(*addr);
                peer.connect_endpoint(device.listen_port, None).unwrap();
            }
        };
        let in_use = |device: &Device| -> HashSet<RawFd> {
            let conns = peers.iter().map(|(peer, _)| {
                peer.endpoint()
                    .conn
                    .as_ref()
                    .expect("peer not connected")
                    .as_raw_fd()
            });
            listen_fds(device).into_iter().chain(conns).collect()
        };

        connect_all(&device);
        assert_eq!(protect.registered(), in_use(&device));

        // a new listen port drops all conn skts
        device.open_listen_socket(0).unwrap();
        assert_eq!(protect.registered(), listen_fds(&device));

        connect_all(&device);
        assert_eq!(protect.registered(), in_use(&device));

        drop(peers);
        drop(device);
        assert!(protect.registered().is_empty());
        protect.assert_unregistered_before_close();
    }

    #[test]
    fn loopback_peers_are_not_connected_on_apple() {
        let is_apple = cfg!(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos"
        ));
        let (mut device, _far) = mock_device();
        let remote = [
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 51820)),
            SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 51820)),
        ];
        let loopback = [
            SocketAddr::from((Ipv4Addr::LOCALHOST, 51820)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, 51820)),
            SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 51820)),
        ];

        for addr in remote.iter().chain(&loopback) {
            assert!(!device.uses_connected_socket(*addr));
        }

        device.config.use_connected_socket = true;
        for addr in remote {
            assert!(device.uses_connected_socket(addr));
        }
        for addr in loopback {
            assert_eq!(device.uses_connected_socket(addr), !is_apple, "{addr}");
        }
    }

    // Inbound and endpoint updates must agree on connected sockets, or a peer left
    // without one will keep requesting an endpoint update for every single packet
    #[test]
    fn updated_loopback_peer_needs_no_further_endpoint_update() {
        let (mut device, _far) = mock_device();
        device.config.use_connected_socket = true;
        device.set_key(x25519::StaticSecret::random_from_rng(&mut OsRng));
        device.open_listen_socket(0).unwrap();
        let key = x25519::StaticSecret::random_from_rng(&mut OsRng);
        let peer = device
            .new_peer(x25519::PublicKey::from(&key), None, &[], None, None, None)
            .unwrap();
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 50000));

        assert!(device.needs_endpoint_update(&peer, addr));
        device.update_endpoint(&peer, addr);

        assert_eq!(
            peer.endpoint().conn.is_some(),
            device.uses_connected_socket(addr)
        );
        assert!(!device.needs_endpoint_update(&peer, addr));
    }

    /// Regression test for LLT-7562: a network change must rebuild the listen
    /// sockets on the same port, or the tunnel wedges until it is restarted.
    #[test]
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    fn network_change_rebuild_keeps_listen_port() {
        use std::time::{Duration, Instant};

        let protect = RecordingProtect::default();
        let (mut device, _far) = mock_device_with_protect(Arc::new(protect.clone()));
        // Port 0 lets the kernel pick a free one, so concurrent tests cannot collide.
        device.open_listen_socket(0).unwrap();
        let port = device.listen_port;
        assert_ne!(port, 0, "no port was assigned to the listen socket");

        let interface_lock = Arc::new(Lock::new(device));

        let mut handle = DeviceHandle {
            device: interface_lock.clone(),
            threads: Vec::new(),
        };

        handle.start_device_threads().unwrap();

        // What the platform integration calls on a network change notification
        let old4 = Arc::downgrade(interface_lock.read().udp4.as_ref().unwrap());
        let old6 = Arc::downgrade(interface_lock.read().udp6.as_ref().unwrap());
        handle.drop_connected_sockets();
        assert!(old4.upgrade().is_none(), "the IPv4 socket was not replaced");
        assert!(old6.upgrade().is_none(), "the IPv6 socket was not replaced");
        assert_eq!(protect.registered(), listen_fds(&interface_lock.read()));
        assert_eq!(interface_lock.read().listen_port, port);
        assert_port_held(port);

        // A second rebuild must keep working
        let old4 = Arc::downgrade(interface_lock.read().udp4.as_ref().unwrap());
        let old6 = Arc::downgrade(interface_lock.read().udp6.as_ref().unwrap());
        handle.drop_connected_sockets();
        assert!(old4.upgrade().is_none(), "the IPv4 socket was not replaced");
        assert!(old6.upgrade().is_none(), "the IPv6 socket was not replaced");
        assert_eq!(protect.registered(), listen_fds(&interface_lock.read()));
        assert_eq!(interface_lock.read().listen_port, port);
        assert_port_held(port);

        interface_lock.read().trigger_exit();
        assert!(
            handle
                .threads
                .iter()
                .try_for_each(|t| {
                    let timeout = Instant::now() + Duration::from_secs(10);
                    while !t.thread.is_finished() {
                        if Instant::now() >= timeout {
                            return Err(());
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Ok(())
                })
                .is_ok(),
            "event loops did not exit"
        );

        protect.assert_unregistered_before_close();
    }

    /// Regression test for LLT-7521: without connected sockets, the UDP handler
    /// must update the peer's endpoint to the source address of the last valid
    /// packet (WireGuard roaming).
    #[test]
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "tvos"))]
    fn udp_handler_updates_peer_endpoint_on_roaming() {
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
            use_connected_socket: false,
            open_uapi_socket: false,
            protect: Arc::new(MakeExternalNeptunNoop),
            firewall_process_inbound_callback: None,
            firewall_process_outbound_callback: None,
            skt_buffer_size: None,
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
            .update_peer(
                client_public,
                false,
                false,
                false,
                None,
                &[],
                None,
                None,
                None,
            )
            .unwrap();

        let interface_lock = Arc::new(Lock::new(device));

        let mut handle = DeviceHandle {
            device: interface_lock.clone(),
            threads: Vec::new(),
        };

        handle.start_device_threads().unwrap();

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

        let mut tunnel = Tunn::new(client_secret, device_public, None, None, 0, None).unwrap();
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
            tunnel.decapsulate(None, &rx_buf[..len], &mut tx_buf)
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
            handle
                .threads
                .iter()
                .try_for_each(|t| {
                    let timeout = Instant::now() + Duration::from_secs(10);
                    while !t.thread.is_finished() {
                        if Instant::now() >= timeout {
                            return Err(());
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Ok(())
                })
                .is_ok(),
            "event loops did not exit"
        );
    }

    /// The event loop's dup of the socket is the last thing holding the old
    /// port, so clearing the event by the wrong descriptor leaves it bound.
    #[test]
    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "tvos")))]
    fn changing_listen_port_releases_the_old_port() {
        let (mut device, _far) = mock_device();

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

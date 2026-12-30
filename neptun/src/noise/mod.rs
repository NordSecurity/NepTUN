// Copyright (c) 2024 Nord Security. All rights reserved.
// Copyright (c) 2019-2024 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

mod aead;

pub(crate) mod cipher;
pub mod errors;
pub mod handshake;
pub mod rate_limiter;
pub mod safe_duration;

mod session;
mod timers;

use session::DATA_OFFSET;

use crate::noise::cipher::Cipher;
use crate::noise::errors::WireGuardError;
use crate::noise::handshake::Handshake;
use crate::noise::rate_limiter::RateLimiter;
use crate::noise::session::{message_data_len, Session};
use crate::noise::timers::{TimerName, Timers};
use crate::x25519;

use std::collections::VecDeque;
use std::convert::{TryFrom, TryInto};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// The default value to use for rate limiting, when no other rate limiter is defined
const PEER_HANDSHAKE_RATE_LIMIT: u64 = 10;

const IPV4_MIN_HEADER_SIZE: usize = 20;
const IPV4_LEN_OFF: usize = 2;
const IPV4_SRC_IP_OFF: usize = 12;
const IPV4_DST_IP_OFF: usize = 16;
const IPV4_IP_SZ: usize = 4;

const IPV6_MIN_HEADER_SIZE: usize = 40;
const IPV6_LEN_OFF: usize = 4;
const IPV6_SRC_IP_OFF: usize = 8;
const IPV6_DST_IP_OFF: usize = 24;
const IPV6_IP_SZ: usize = 16;

const IP_LEN_SZ: usize = 2;

const MAX_QUEUE_DEPTH: usize = 256;
/// number of sessions in the ring, better keep a PoT
const N_SESSIONS: usize = 8;

#[derive(Debug)]
pub enum TunnResult<'a> {
    Done,
    Err(WireGuardError),
    WriteToNetwork(&'a mut [u8]),
    WriteToTunnel(&'a mut [u8], IpAddr),
}

impl<'a> From<WireGuardError> for TunnResult<'a> {
    fn from(err: WireGuardError) -> TunnResult<'a> {
        TunnResult::Err(err)
    }
}

/// Tunnel represents a point-to-point WireGuard connection
pub struct Tunn {
    /// The handshake currently in progress
    handshake: handshake::Handshake,
    /// The N_SESSIONS most recent sessions, index is session id modulo N_SESSIONS
    sessions: [Option<Arc<session::Session>>; N_SESSIONS],
    /// Index of most recently used session
    current: usize,
    /// Queue to store blocked packets
    packet_queue: VecDeque<Vec<u8>>,
    /// Keeps tabs on the expiring timers
    timers: timers::Timers,
    tx_bytes: u64,
    rx_bytes: u64,
    rate_limiter: Arc<RateLimiter>,

    pub peer_static_public: x25519_dalek::PublicKey,
    /// Cipher suite to be used for the tunnel's encryption
    cipher: Cipher,
}

const HANDSHAKE_INIT: u8 = 1;
const HANDSHAKE_RESP: u8 = 2;
const COOKIE_REPLY: u8 = 3;
const DATA: u8 = 4;

pub const HANDSHAKE_INIT_SZ: u64 = 148;
pub const HANDSHAKE_RESP_SZ: u64 = 92;
const COOKIE_REPLY_SZ: u64 = 64;
const DATA_OVERHEAD_SZ: u64 = 32;

#[derive(Debug)]
pub struct HandshakeInit<'a> {
    cipher: Cipher,
    sender_idx: u32,
    unencrypted_ephemeral: &'a [u8; 32],
    encrypted_static: &'a [u8],
    encrypted_timestamp: &'a [u8],
}

#[derive(Debug)]
pub struct HandshakeResponse<'a> {
    sender_idx: u32,
    pub receiver_idx: u32,
    unencrypted_ephemeral: &'a [u8; 32],
    encrypted_nothing: &'a [u8],
}

#[derive(Debug)]
pub struct PacketCookieReply<'a> {
    pub receiver_idx: u32,
    nonce: &'a [u8],
    encrypted_cookie: &'a [u8],
}

#[derive(Debug)]
pub struct PacketData<'a> {
    pub receiver_idx: u32,
    counter: u64,
    encrypted_encapsulated_packet: &'a [u8],
}

/// Describes a packet from network
#[derive(Debug)]
pub enum Packet<'a> {
    HandshakeInit(HandshakeInit<'a>),
    HandshakeResponse(HandshakeResponse<'a>),
    PacketCookieReply(PacketCookieReply<'a>),
    PacketData(PacketData<'a>),
}

/// Parsed inbound packet
#[derive(Debug)]
pub enum Decapsulated<'a> {
    Keepalive,
    IpPacket(&'a mut [u8], IpAddr),
}

impl<'a> TryFrom<&'a mut [u8]> for Decapsulated<'a> {
    type Error = WireGuardError;

    /// Verifies authenticated packet and truncates it to the length declared in its header.
    fn try_from(value: &'a mut [u8]) -> Result<Self, Self::Error> {
        let version = match value.first() {
            // A zero-length payload is a keepalive packet
            None => return Ok(Decapsulated::Keepalive),
            Some(first) => first >> 4,
        };

        let (min_header, declared_len, src_addr) = match version {
            4 if value.len() >= IPV4_MIN_HEADER_SIZE => (
                IPV4_MIN_HEADER_SIZE,
                read_u16_be(value, IPV4_LEN_OFF)? as usize,
                IpAddr::from(read_addr::<IPV4_IP_SZ>(value, IPV4_SRC_IP_OFF)?),
            ),
            6 if value.len() >= IPV6_MIN_HEADER_SIZE => (
                IPV6_MIN_HEADER_SIZE,
                read_u16_be(value, IPV6_LEN_OFF)? as usize + IPV6_MIN_HEADER_SIZE,
                IpAddr::from(read_addr::<IPV6_IP_SZ>(value, IPV6_SRC_IP_OFF)?),
            ),
            _ => return Err(WireGuardError::InvalidPacket),
        };

        if declared_len < min_header {
            return Err(WireGuardError::InvalidPacket);
        }

        let payload = value
            .get_mut(..declared_len)
            .ok_or(WireGuardError::InvalidPacket)?;

        Ok(Decapsulated::IpPacket(payload, src_addr))
    }
}

impl<'a> From<Decapsulated<'a>> for TunnResult<'a> {
    fn from(decapsulated: Decapsulated<'a>) -> Self {
        match decapsulated {
            Decapsulated::Keepalive => TunnResult::Done,
            Decapsulated::IpPacket(packet, src_addr) => TunnResult::WriteToTunnel(packet, src_addr),
        }
    }
}

/// Session for encrypting a single packet
pub struct TxSession {
    session: Arc<Session>,
    payload_len: usize,
}

impl TxSession {
    /// Encrypts the payload staged in `dst`
    pub fn seal<'a>(self, dst: &'a mut [u8]) -> Result<Sealed<'a>, WireGuardError> {
        let packet = self.session.format_packet_data(self.payload_len, dst)?;
        Ok(Sealed {
            packet,
            payload_len: self.payload_len,
        })
    }
}

/// Outcome of sending without a session
pub enum NoSession {
    Queued,
    NeedsHandshake,
    Err(WireGuardError),
}

/// Encrypted packet awaiting commit
pub struct Sealed<'a> {
    packet: &'a mut [u8],
    payload_len: usize,
}

/// Queued packet with a session for encrypting it
pub struct Dequeued {
    session: Arc<Session>,
    payload: Vec<u8>,
}

impl Dequeued {
    /// Stages the payload in `dst` and encrypts it
    pub fn seal<'a>(self, dst: &'a mut [u8]) -> Result<Sealed<'a>, Unsent> {
        let Self { session, payload } = self;

        let Some(staged) = dst.get_mut(DATA_OFFSET..DATA_OFFSET + payload.len()) else {
            return Err(Unsent {
                payload,
                err: WireGuardError::InvalidLength,
            });
        };
        staged.copy_from_slice(&payload);

        let tx = TxSession {
            session,
            payload_len: payload.len(),
        };
        tx.seal(dst).map_err(|err| Unsent { payload, err })
    }
}

/// Dequeued packet that failed to be encrypted
pub struct Unsent {
    payload: Vec<u8>,
    err: WireGuardError,
}

/// Session for decrypting a single packet
pub struct RxSession<'p> {
    session: Arc<Session>,
    packet: PacketData<'p>,
}

impl RxSession<'_> {
    /// Authenticates the packet and decrypts it into `dst`
    pub fn open<'a>(self, dst: &'a mut [u8]) -> Result<Opened<'a>, WireGuardError> {
        let authenticated = self.session.receive_packet_data(self.packet, dst)?;
        Ok(Opened {
            session: self.session,
            decapsulated: Decapsulated::try_from(authenticated),
        })
    }
}

/// Authenticated packet awaiting commit
pub struct Opened<'a> {
    session: Arc<Session>,
    decapsulated: Result<Decapsulated<'a>, WireGuardError>,
}

/// Data packet decapsulation result
pub struct RxResult<'a> {
    /// Decrypted packet
    pub decapsulated: Result<Decapsulated<'a>, WireGuardError>,
    /// Session changed while packets are queued
    pub queue_ready: bool,
}

impl From<WireGuardError> for RxResult<'_> {
    fn from(e: WireGuardError) -> Self {
        Self {
            decapsulated: Err(e),
            queue_ready: false,
        }
    }
}

impl Tunn {
    pub fn peer_static_public(&self) -> x25519_dalek::PublicKey {
        self.peer_static_public
    }

    #[inline(always)]
    #[allow(clippy::indexing_slicing)]
    pub fn parse_incoming_packet(src: &[u8]) -> Result<Packet<'_>, WireGuardError> {
        if src.len() < 4 {
            return Err(WireGuardError::InvalidPacket);
        }

        // Checks the type, the reserved zero fields, and the cipher id
        let message_header: [u8; 4] = src[..4].try_into().map_err(|e| {
            tracing::error!("Error getting packet type {}", e);
            WireGuardError::InvalidPacket
        })?;

        Ok(match (message_header, src.len() as u64) {
            ([HANDSHAKE_INIT, 0, 0, cipher_id], HANDSHAKE_INIT_SZ) => {
                Packet::HandshakeInit(HandshakeInit {
                    cipher: Cipher::try_from(cipher_id).map_err(|_| {
                        tracing::debug!(message = "Unknown cipher id", cipher_id);
                        WireGuardError::InvalidPacket
                    })?,
                    sender_idx: u32::from_le_bytes(src[4..8].try_into().map_err(|e| {
                        tracing::error!("Error getting HANDSHAKE_INIT sender_idx {}", e);
                        WireGuardError::InvalidPacket
                    })?),
                    unencrypted_ephemeral: src[8..40].try_into().map_err(|e| {
                        tracing::error!("Error getting HANDSHAKE_INIT unencrypted_ephemeral {}", e);
                        WireGuardError::InvalidPacket
                    })?,
                    encrypted_static: &src[40..88],
                    encrypted_timestamp: &src[88..116],
                })
            }
            ([HANDSHAKE_RESP, 0, 0, 0], HANDSHAKE_RESP_SZ) => {
                Packet::HandshakeResponse(HandshakeResponse {
                    sender_idx: u32::from_le_bytes(src[4..8].try_into().map_err(|e| {
                        tracing::error!("Error getting HANDSHAKE_RESP sender_idx {}", e);
                        WireGuardError::InvalidPacket
                    })?),
                    receiver_idx: u32::from_le_bytes(src[8..12].try_into().map_err(|e| {
                        tracing::error!("Error getting HANDSHAKE_RESP receiver_idx {}", e);
                        WireGuardError::InvalidPacket
                    })?),
                    unencrypted_ephemeral: src[12..44].try_into().map_err(|e| {
                        tracing::error!("Error getting HANDSHAKE_RESP unencrypted_ephemeral {}", e);
                        WireGuardError::InvalidPacket
                    })?,
                    encrypted_nothing: &src[44..60],
                })
            }
            ([COOKIE_REPLY, 0, 0, 0], COOKIE_REPLY_SZ) => {
                Packet::PacketCookieReply(PacketCookieReply {
                    receiver_idx: u32::from_le_bytes(src[4..8].try_into().map_err(|e| {
                        tracing::error!("Error getting COOKIE_REPLY receiver_idx {}", e);
                        WireGuardError::InvalidPacket
                    })?),
                    nonce: &src[8..32],
                    encrypted_cookie: &src[32..64],
                })
            }
            ([DATA, 0, 0, 0], DATA_OVERHEAD_SZ..=u64::MAX) => Packet::PacketData(PacketData {
                receiver_idx: u32::from_le_bytes(src[4..8].try_into().map_err(|e| {
                    tracing::error!("Error getting DATA receiver_idx {}", e);
                    WireGuardError::InvalidPacket
                })?),
                counter: u64::from_le_bytes(src[8..16].try_into().map_err(|e| {
                    tracing::error!("Error getting DATA counter {}", e);
                    WireGuardError::InvalidPacket
                })?),
                encrypted_encapsulated_packet: &src[16..],
            }),
            _ => return Err(WireGuardError::InvalidPacket),
        })
    }

    pub fn is_expired(&self) -> bool {
        self.handshake.is_expired()
    }

    pub fn dst_address(packet: &[u8]) -> Option<IpAddr> {
        match packet.first()? >> 4 {
            4 if packet.len() >= IPV4_MIN_HEADER_SIZE => Some(IpAddr::from(
                read_addr::<IPV4_IP_SZ>(packet, IPV4_DST_IP_OFF).ok()?,
            )),
            6 if packet.len() >= IPV6_MIN_HEADER_SIZE => Some(IpAddr::from(
                read_addr::<IPV6_IP_SZ>(packet, IPV6_DST_IP_OFF).ok()?,
            )),
            _ => None,
        }
    }

    /// Create a new tunnel using own private key and the peer public key
    pub fn new(
        static_private: x25519::StaticSecret,
        peer_static_public: x25519::PublicKey,
        preshared_key: Option<[u8; 32]>,
        persistent_keepalive: Option<u16>,
        index: u32,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) -> Result<Self, &'static str> {
        let static_public = x25519::PublicKey::from(&static_private);

        let tunn = Tunn {
            peer_static_public,
            handshake: Handshake::new(
                static_private,
                static_public,
                peer_static_public,
                index << 8,
                preshared_key,
            )
            .map_err(|_| "Invalid parameters")?,
            sessions: Default::default(),
            current: Default::default(),
            tx_bytes: Default::default(),
            rx_bytes: Default::default(),

            packet_queue: VecDeque::new(),
            timers: Timers::new(persistent_keepalive, rate_limiter.is_none()),

            rate_limiter: rate_limiter.unwrap_or_else(|| {
                Arc::new(RateLimiter::new(&static_public, PEER_HANDSHAKE_RATE_LIMIT))
            }),

            cipher: Cipher::ChaCha20Poly1305,
        };

        Ok(tunn)
    }

    #[allow(clippy::indexing_slicing)]
    fn current_session(&self) -> Option<Arc<Session>> {
        self.sessions[self.current % N_SESSIONS].clone()
    }

    #[allow(clippy::indexing_slicing)]
    fn session_for(&self, packet: &PacketData<'_>) -> Option<Arc<Session>> {
        self.sessions[packet.receiver_idx as usize % N_SESSIONS].clone()
    }

    /// Checks if the `session` is still in the session ring, _i.e._ it wasn't
    /// replaced or cleared
    #[allow(clippy::indexing_slicing)]
    fn is_live(&self, session: &Arc<Session>) -> bool {
        self.sessions[session.local_index() % N_SESSIONS]
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(s, session))
    }

    pub(crate) fn current_session_cipher(&self) -> Option<Cipher> {
        self.current_session().map(|s| s.cipher())
    }

    /// The no-session path
    fn queue_and_init<'a>(&mut self, src_len: usize, dst: &'a mut [u8]) -> TunnResult<'a> {
        if src_len.ne(&0) {
            match dst.get(DATA_OFFSET..src_len + DATA_OFFSET) {
                Some(p) => self.queue_packet(p),
                None => return TunnResult::Err(WireGuardError::InvalidLength),
            }
        }

        self.format_handshake_initiation(dst, false)
    }

    /// Queues the packet without initiating a handshake
    ///
    /// Returns `true` if a handshake has to be initiated
    fn queue_for_handshake(&mut self, src_len: usize, dst: &[u8]) -> Result<bool, WireGuardError> {
        if src_len.ne(&0) {
            let packet = dst
                .get(DATA_OFFSET..src_len + DATA_OFFSET)
                .ok_or(WireGuardError::InvalidLength)?;
            self.queue_packet(packet);
        }
        Ok(!self.handshake.is_in_progress())
    }

    /// Initiates a handshake if there is no session and no handshake in progress
    pub fn initiate_handshake<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        if self.current_session().is_some() {
            return TunnResult::Done;
        }
        self.format_handshake_initiation(dst, false)
    }

    /// Starts encrypting `src_len` bytes of payload staged in `dst`
    ///
    /// Without a session, the payload is queued instead
    pub fn begin_tx(&mut self, src_len: usize, dst: &[u8]) -> Result<TxSession, NoSession> {
        if let Some(session) = self.current_session() {
            return Ok(TxSession {
                session,
                payload_len: src_len,
            });
        }

        Err(match self.queue_for_handshake(src_len, dst) {
            Ok(true) => NoSession::NeedsHandshake,
            Ok(false) => NoSession::Queued,
            Err(e) => NoSession::Err(e),
        })
    }

    /// Records the sent packet
    pub fn commit_tx<'a>(&mut self, sealed: Sealed<'a>) -> &'a mut [u8] {
        self.timer_tick(TimerName::TimeLastPacketSent);
        if sealed.payload_len != 0 {
            self.timer_tick(TimerName::TimeLastDataPacketSent);
        }
        self.tx_bytes += sealed.packet.len() as u64;
        sealed.packet
    }

    /// Takes the oldest queued packet if there is a session for encrypting it
    pub fn begin_flush(&mut self) -> Option<Dequeued> {
        let session = self.current_session()?;
        let payload = self.dequeue_packet()?;
        Some(Dequeued { session, payload })
    }

    /// Returns the packet to the front of the queue
    pub fn requeue(&mut self, unsent: Unsent) -> WireGuardError {
        self.requeue_packet(unsent.payload);
        unsent.err
    }

    /// Starts decrypting the data packet
    pub fn begin_rx<'p>(&self, packet: PacketData<'p>) -> Result<RxSession<'p>, WireGuardError> {
        match self.session_for(&packet) {
            Some(session) => Ok(RxSession { session, packet }),
            None => {
                tracing::trace!(
                    message = "No current session available",
                    remote_idx = packet.receiver_idx,
                );
                Err(WireGuardError::NoCurrentSession)
            }
        }
    }

    /// Records the authenticated packet
    pub fn commit_rx<'a>(&mut self, opened: Opened<'a>) -> RxResult<'a> {
        let Opened {
            session,
            decapsulated,
        } = opened;
        let current = self.current;

        let decapsulated = if self.is_live(&session) {
            self.set_current_session(session.local_index());
            self.timer_tick(TimerName::TimeLastPacketReceived);

            match &decapsulated {
                Ok(Decapsulated::Keepalive) => self.rx_bytes += message_data_len(0) as u64,
                Ok(Decapsulated::IpPacket(packet, _)) => {
                    self.timer_tick(TimerName::TimeLastDataPacketReceived);
                    self.rx_bytes += message_data_len(packet.len()) as u64;
                }
                Err(_) => {}
            }
            decapsulated
        } else {
            Err(WireGuardError::NoCurrentSession)
        };

        RxResult {
            decapsulated,
            queue_ready: self.current != current && !self.packet_queue.is_empty(),
        }
    }

    /// Update the private key and clear existing sessions
    pub fn set_static_private(
        &mut self,
        static_private: x25519::StaticSecret,
        static_public: x25519::PublicKey,
        rate_limiter: Option<Arc<RateLimiter>>,
    ) -> Result<(), WireGuardError> {
        self.timers.should_reset_rr = rate_limiter.is_none();
        self.rate_limiter = rate_limiter.unwrap_or_else(|| {
            Arc::new(RateLimiter::new(&static_public, PEER_HANDSHAKE_RATE_LIMIT))
        });
        self.handshake
            .set_static_private(static_private, static_public)?;
        self.sessions.fill(None);
        Ok(())
    }

    /// Update the preshared key and clear sessions
    pub fn set_preshared_key(&mut self, preshared_key: Option<[u8; 32]>) {
        self.handshake.set_preshared_key(preshared_key);
        self.sessions.fill(None);
    }

    /// Encapsulate a single packet from the tunnel interface.
    /// Returns TunnResult.
    ///
    /// # Panics
    /// Panics if dst buffer is too small.
    /// Size of dst should be at least src.len() + 32, and no less than 148 bytes.
    pub fn encapsulate<'a>(&mut self, src: &[u8], dst: &'a mut [u8]) -> TunnResult<'a> {
        match dst.get_mut(DATA_OFFSET..src.len() + DATA_OFFSET) {
            Some(d) => d.copy_from_slice(src),
            None => return TunnResult::Err(WireGuardError::InvalidLength),
        }
        self.encapsulate_in_place(src.len(), dst)
    }

    pub fn encapsulate_in_place<'a>(
        &mut self,
        src_len: usize,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        let Some(session) = self.current_session() else {
            return self.queue_and_init(src_len, dst);
        };

        let tx = TxSession {
            session,
            payload_len: src_len,
        };

        match tx.seal(dst) {
            Ok(sealed) => TunnResult::WriteToNetwork(self.commit_tx(sealed)),
            Err(e) => TunnResult::Err(e),
        }
    }

    /// Receives a UDP datagram from the network and parses it.
    /// Returns TunnResult.
    ///
    /// If the result is of type TunnResult::WriteToNetwork, should repeat the call with empty datagram,
    /// until TunnResult::Done is returned. If batch processing packets, it is OK to defer until last
    /// packet is processed.
    pub fn decapsulate<'a>(
        &mut self,
        src_addr: Option<IpAddr>,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        if datagram.is_empty() {
            // Indicates a repeated call
            return self.send_queued_packet(dst);
        }

        let mut cookie = [0u8; COOKIE_REPLY_SZ as usize];
        let packet = match self
            .rate_limiter
            .verify_packet(src_addr, datagram, &mut cookie)
        {
            Ok(packet) => packet,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                match dst.get_mut(..cookie.len()) {
                    Some(d) => d.copy_from_slice(cookie),
                    None => return TunnResult::Err(WireGuardError::InvalidLength),
                }
                self.tx_bytes += cookie.len() as u64;
                if let Some(d) = dst.get_mut(..cookie.len()) {
                    return TunnResult::WriteToNetwork(d);
                } else {
                    return TunnResult::Err(WireGuardError::InvalidLength);
                }
            }
            Err(TunnResult::Err(e)) => return TunnResult::Err(e),
            _ => unreachable!(),
        };

        self.handle_verified_packet(packet, dst)
    }

    #[cfg(feature = "xray")]
    pub fn decrypt<'a>(
        &self,
        datagram: &[u8],
        dst: &'a mut [u8],
    ) -> Result<&'a [u8], WireGuardError> {
        let packet = Tunn::parse_incoming_packet(datagram)?;
        match packet {
            Packet::PacketData(p) => {
                let r_idx = p.receiver_idx;

                // Get the (probably) right session
                let decapsulated_packet = {
                    let session = self.sessions.iter().find_map(|s| match s {
                        Some(session) if session.is_right_session(r_idx) => Some(session),
                        _ => None,
                    });
                    let session = session.ok_or_else(|| {
                        tracing::trace!(
                            message = "No current session available",
                            remote_idx = r_idx
                        );
                        WireGuardError::NoCurrentSession
                    })?;
                    session.decrypt_data_packet(p, dst)?
                };

                match Decapsulated::try_from(decapsulated_packet)? {
                    Decapsulated::IpPacket(packet, _) => Ok(packet),
                    Decapsulated::Keepalive => Err(WireGuardError::UnexpectedPacket),
                }
            }
            _ => Err(WireGuardError::WrongPacketType),
        }
    }

    pub(crate) fn handle_verified_packet<'a>(
        &mut self,
        packet: Packet,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        match packet {
            Packet::HandshakeInit(p) => self.handle_handshake_init(p, dst),
            Packet::HandshakeResponse(p) => self.handle_handshake_response(p, dst),
            Packet::PacketCookieReply(p) => self.handle_cookie_reply(p),
            Packet::PacketData(p) => self.handle_data(p, dst),
        }
        .unwrap_or_else(TunnResult::from)
    }

    fn handle_handshake_init<'a>(
        &mut self,
        p: HandshakeInit,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received handshake_initiation",
            remote_idx = p.sender_idx,
            cipher = ?p.cipher,
        );

        if p.cipher != self.cipher {
            tracing::debug!(message = "Cipher mismatch", received = ?p.cipher, selected = ?self.cipher);
            return Err(WireGuardError::InvalidPacket);
        }

        let (packet, session) = self.handshake.receive_handshake_initialization(p, dst)?;

        // We received a valid handshake initialization
        // Increase the rx_bytes accordingly
        self.rx_bytes += HANDSHAKE_INIT_SZ;

        // Store new session in ring buffer
        let index = session.local_index();
        #[allow(clippy::indexing_slicing)]
        {
            self.sessions[index % N_SESSIONS] = Some(Arc::new(session));
        }

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick(TimerName::TimeLastPacketSent);
        self.timer_tick_session_established(false, index); // New session established, we are not the initiator

        tracing::debug!(message = "Sending handshake_response", local_idx = index);

        // We are ready to send a Handshake response
        // Increase the tx_bytes accordingly
        self.tx_bytes += packet.len() as u64;
        Ok(TunnResult::WriteToNetwork(packet))
    }

    fn handle_handshake_response<'a>(
        &mut self,
        p: HandshakeResponse,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received handshake_response",
            local_idx = p.receiver_idx,
            remote_idx = p.sender_idx
        );

        let session = self.handshake.receive_handshake_response(p)?;
        // We received a valid handshake response
        // Increase the rx_bytes accordingly
        self.rx_bytes += HANDSHAKE_RESP_SZ;

        let keepalive_packet = session.format_packet_data(0, dst)?;
        // Store new session in ring buffer
        let l_idx = session.local_index();
        #[allow(clippy::indexing_slicing)]
        let index = {
            let idx = l_idx % N_SESSIONS;
            self.sessions[idx] = Some(Arc::new(session));
            idx
        };

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick_session_established(true, index); // New session established, we are the initiator
        self.set_current_session(l_idx);

        tracing::debug!("Sending keepalive");
        self.tx_bytes += keepalive_packet.len() as u64;

        Ok(TunnResult::WriteToNetwork(keepalive_packet)) // Send a keepalive as a response
    }

    fn handle_cookie_reply<'a>(
        &mut self,
        p: PacketCookieReply,
    ) -> Result<TunnResult<'a>, WireGuardError> {
        tracing::debug!(
            message = "Received cookie_reply",
            local_idx = p.receiver_idx
        );

        self.handshake.receive_cookie_reply(p)?;

        // We received a valid cookie reply
        // Increase the rx_bytes accordingly
        self.rx_bytes += COOKIE_REPLY_SZ;

        self.timer_tick(TimerName::TimeLastPacketReceived);
        self.timer_tick(TimerName::TimeCookieReceived);

        tracing::debug!("Did set cookie");

        Ok(TunnResult::Done)
    }

    /// Update the index of the currently used session, if needed
    #[allow(clippy::indexing_slicing)]
    fn set_current_session(&mut self, new_idx: usize) {
        let cur_idx = self.current;
        if cur_idx == new_idx {
            // There is nothing to do, already using this session, this is the common case
            return;
        }
        if self.sessions[cur_idx % N_SESSIONS].is_none()
            || self.timers.session_timers[new_idx % N_SESSIONS]
                >= self.timers.session_timers[cur_idx % N_SESSIONS]
        {
            self.current = new_idx;
            tracing::debug!(
                message = "New session",
                session = new_idx,
                cipher = ?self.current_session_cipher(),
            );
        }
    }

    /// Decrypts a data packet, and stores the decapsulated packet in `dst`
    fn handle_data<'a>(
        &mut self,
        packet: PacketData,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        let opened = self.begin_rx(packet)?.open(dst)?;
        self.commit_rx(opened).decapsulated.map(TunnResult::from)
    }

    /// Formats a new handshake initiation message and store it in dst. If force_resend is true will send
    /// a new handshake, even if a handshake is already in progress (for example when a handshake times out)
    pub fn format_handshake_initiation<'a>(
        &mut self,
        dst: &'a mut [u8],
        force_resend: bool,
    ) -> TunnResult<'a> {
        if self.handshake.is_in_progress() && !force_resend {
            return TunnResult::Done;
        }

        if self.handshake.is_expired() {
            self.timers.clear();
        }

        let starting_new_handshake = !self.handshake.is_in_progress();

        match self.handshake.format_handshake_initiation(dst, self.cipher) {
            Ok(packet) => {
                tracing::debug!(
                    message = "Sending handshake_initiation",
                    cipher = ?self.cipher,
                );

                if starting_new_handshake {
                    self.timer_tick(TimerName::TimeLastHandshakeStarted);
                }
                self.timer_tick(TimerName::TimeLastPacketSent);
                self.tx_bytes += packet.len() as u64;

                TunnResult::WriteToNetwork(packet)
            }
            Err(e) => TunnResult::Err(e),
        }
    }

    /// Get a packet from the queue, and try to encapsulate it
    fn send_queued_packet<'a>(&mut self, dst: &'a mut [u8]) -> TunnResult<'a> {
        if let Some(packet) = self.dequeue_packet() {
            match self.encapsulate(&packet, dst) {
                TunnResult::Err(_) => {
                    // On error, return packet to the queue
                    self.requeue_packet(packet);
                }
                r => return r,
            }
        }
        TunnResult::Done
    }

    /// Push packet to the back of the queue
    fn queue_packet(&mut self, packet: &[u8]) {
        if self.packet_queue.len() < MAX_QUEUE_DEPTH {
            // Drop if too many are already in queue
            self.packet_queue.push_back(packet.to_vec());
        }
    }

    /// Push packet to the front of the queue
    fn requeue_packet(&mut self, packet: Vec<u8>) {
        if self.packet_queue.len() < MAX_QUEUE_DEPTH {
            // Drop if too many are already in queue
            self.packet_queue.push_front(packet);
        }
    }

    fn dequeue_packet(&mut self) -> Option<Vec<u8>> {
        self.packet_queue.pop_front()
    }

    pub(crate) fn set_cipher(&mut self, cipher: Cipher) {
        if self.cipher != cipher {
            tracing::info!(
                message = "Selected cipher changed",
                from = ?self.cipher,
                to = ?cipher,
            );
            self.cipher = cipher;
            self.sessions.fill(None);
            self.handshake.clear_in_progress();
        }
    }

    fn estimate_loss(&self) -> f32 {
        let session_idx = self.current;

        let mut weight = 9.0;
        let mut cur_avg = 0.0;
        let mut total_weight = 0.0;

        for i in 0..N_SESSIONS {
            #[allow(clippy::indexing_slicing)]
            if let Some(ref session) = self.sessions[(session_idx.wrapping_sub(i)) % N_SESSIONS] {
                let (expected, received) = session.current_packet_cnt();

                let loss = if expected == 0 {
                    0.0
                } else {
                    1.0 - received as f32 / expected as f32
                };

                cur_avg += loss * weight;
                total_weight += weight;
                weight /= 3.0;
            }
        }

        if total_weight == 0.0 {
            0.0
        } else {
            cur_avg / total_weight
        }
    }

    /// Return stats from the tunnel:
    /// * Time since last handshake in seconds
    /// * Data bytes sent
    /// * Data bytes received
    pub fn stats(&self) -> (Option<Duration>, u64, u64, f32, Option<u32>) {
        let time = self.time_since_last_handshake();
        let tx_bytes = self.tx_bytes;
        let rx_bytes = self.rx_bytes;
        let loss = self.estimate_loss();
        let rtt = self.handshake.last_rtt;

        (time, tx_bytes, rx_bytes, loss, rtt)
    }
}

#[inline(always)]
fn read_u16_be(buf: &[u8], off: usize) -> Result<u16, WireGuardError> {
    let bytes: [u8; IP_LEN_SZ] = buf
        .get(off..off + IP_LEN_SZ)
        .and_then(|s| s.try_into().ok())
        .ok_or(WireGuardError::InvalidPacket)?;
    Ok(u16::from_be_bytes(bytes))
}

#[inline(always)]
fn read_addr<const N: usize>(buf: &[u8], off: usize) -> Result<[u8; N], WireGuardError> {
    buf.get(off..off + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(WireGuardError::InvalidPacket)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::noise::timers::{
        REJECT_AFTER_TIME, REKEY_AFTER_TIME, REKEY_ATTEMPT_TIME, REKEY_TIMEOUT,
    };
    #[cfg(feature = "mock-instant")]
    use mock_instant::thread_local::MockClock;

    use super::*;
    use rand_core::{OsRng, RngCore};

    fn create_two_tuns() -> (Tunn, Tunn) {
        let my_secret_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let my_public_key = x25519_dalek::PublicKey::from(&my_secret_key);
        let my_idx = OsRng.next_u32();

        let their_secret_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let their_public_key = x25519_dalek::PublicKey::from(&their_secret_key);
        let their_idx = OsRng.next_u32();

        let my_tun = Tunn::new(my_secret_key, their_public_key, None, None, my_idx, None).unwrap();

        let their_tun =
            Tunn::new(their_secret_key, my_public_key, None, None, their_idx, None).unwrap();

        (my_tun, their_tun)
    }

    fn create_handshake_init(tun: &mut Tunn) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_init = tun.format_handshake_initiation(&mut dst, false);
        assert!(matches!(handshake_init, TunnResult::WriteToNetwork(_)));
        let handshake_init = if let TunnResult::WriteToNetwork(sent) = handshake_init {
            sent
        } else {
            unreachable!();
        };

        handshake_init.into()
    }

    fn create_handshake_response(tun: &mut Tunn, handshake_init: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let handshake_resp = tun.decapsulate(None, handshake_init, &mut dst);
        assert!(matches!(handshake_resp, TunnResult::WriteToNetwork(_)));

        let handshake_resp = if let TunnResult::WriteToNetwork(sent) = handshake_resp {
            sent
        } else {
            unreachable!();
        };

        handshake_resp.into()
    }

    fn parse_handshake_resp(tun: &mut Tunn, handshake_resp: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(None, handshake_resp, &mut dst);
        assert!(matches!(keepalive, TunnResult::WriteToNetwork(_)));

        let keepalive = if let TunnResult::WriteToNetwork(sent) = keepalive {
            sent
        } else {
            unreachable!();
        };

        keepalive.into()
    }

    fn parse_keepalive(tun: &mut Tunn, keepalive: &[u8]) {
        let mut dst = vec![0u8; 2048];
        let keepalive = tun.decapsulate(None, keepalive, &mut dst);
        assert!(matches!(keepalive, TunnResult::Done));
    }

    fn create_two_tuns_and_handshake() -> (Tunn, Tunn) {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);

        (my_tun, their_tun)
    }

    fn create_ipv4_udp_packet() -> Vec<u8> {
        let header =
            etherparse::PacketBuilder::ipv4([192, 168, 1, 2], [192, 168, 1, 3], 5).udp(5678, 23);
        let payload = [0, 1, 2, 3];
        let mut packet = Vec::<u8>::with_capacity(header.size(payload.len()));
        header.write(&mut packet, &payload).unwrap();
        packet
    }

    fn create_large_ipv4_udp_packet() -> Vec<u8> {
        let header =
            etherparse::PacketBuilder::ipv4([192, 168, 1, 2], [192, 168, 1, 3], 5).udp(5678, 23);
        let payload = [0u8; 1400];
        let mut packet = Vec::<u8>::with_capacity(header.size(payload.len()));
        header.write(&mut packet, &payload).unwrap();
        packet
    }

    #[cfg(feature = "mock-instant")]
    fn update_timer_results_in_handshake(tun: &mut Tunn) {
        let mut dst = vec![0u8; 2048];
        let result = tun.update_timers(&mut dst);
        assert!(matches!(result, TunnResult::WriteToNetwork(_)));
        let packet_data = if let TunnResult::WriteToNetwork(data) = result {
            data
        } else {
            unreachable!();
        };
        let packet = Tunn::parse_incoming_packet(packet_data).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    #[test]
    fn create_two_tunnels_linked_to_eachother() {
        let (_my_tun, _their_tun) = create_two_tuns();
    }

    #[test]
    fn handshake_init() {
        let (mut my_tun, _their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(&init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    #[test]
    fn handshake_init_and_response() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let packet = Tunn::parse_incoming_packet(&resp).unwrap();
        assert!(matches!(packet, Packet::HandshakeResponse(_)));
    }

    #[test]
    fn full_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns();
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        let packet = Tunn::parse_incoming_packet(&keepalive).unwrap();
        assert!(matches!(packet, Packet::PacketData(_)));
    }

    #[test]
    fn full_handshake_plus_timers() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        // Time has not yet advanced so their is nothing to do
        assert!(matches!(my_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
    }

    #[cfg(feature = "mock-instant")]
    #[test]
    fn no_handshake_if_no_keepalive() {
        // if no keepalive is set and no activity happens, expect silence
        let (mut my_tun, _) = create_two_tuns();

        let mut my_dst = [0u8; 1024];
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::Done
        ));
    }

    #[cfg(feature = "mock-instant")]
    #[test]
    fn handshake_if_keepalive() {
        // if keepalive is set, then it should be a trigger for handshake
        let (mut my_tun, _) = create_two_tuns();

        my_tun.set_persistent_keepalive(25);

        let mut my_dst = [0u8; 1024];
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::WriteToNetwork(_)
        ));
    }

    #[cfg(feature = "mock-instant")]
    #[test]
    fn handshake_if_keepalive_after_wg_rekey_attempt_time() {
        // From the sender's perspective: failing to establish a
        // handshake for REKEY_ATTEMPT_TIME but having keepalive set
        // must force new handshake attempt instead of ceasing action.
        let (mut my_tun, _) = create_two_tuns();

        my_tun.set_persistent_keepalive(25);

        let mut my_dst = [0u8; 1024];
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::WriteToNetwork(_)
        ));

        MockClock::advance(REKEY_ATTEMPT_TIME.into());
        // TODO: fast-forwarding right onto boundary seems to be silent so fast-forwarding
        // by an additional second to combat this off-by-one issue
        MockClock::advance(Duration::from_secs(1));
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::WriteToNetwork(_)
        ));
    }

    #[cfg(feature = "mock-instant")]
    #[test]
    fn no_handshake_if_no_keepalive_after_wg_rekey_attempt_time() {
        // From the sender's perspective: failing to establish a
        // handshake for REKEY_ATTEMPT_TIME with no keepalive set
        // should result in ceased attempts.
        let (mut my_tun, _) = create_two_tuns();

        // First lets trigger the handshake
        let mut my_dst = [0u8; 1024];

        let sent_packet_buf = create_ipv4_udp_packet();
        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));

        MockClock::advance(REKEY_ATTEMPT_TIME.into());

        // TODO: Fast forwarding right onto boundary seems to attempt one more handshake, something
        // seems to be off-by-one somewhere
        MockClock::advance(Duration::from_secs(1));

        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::Err(WireGuardError::ConnectionExpired)
        ));
    }
    #[cfg(feature = "mock-instant")]
    #[test]
    fn assert_no_handshake_if_no_keepalive_after_3x_wg_reject_after_time() {
        // WireGuard#6.3:
        // <...>
        // If no new secure session is created after (Reject-After-Time × 3) seconds,
        // the current secure session, the previous secure session, and potentially
        // the next secure session are discarded and zeroed out, in addition to any
        // possible partially-completed handshake states and ephemeral keys.
        // <...>

        let (mut my_tun, mut their_tun) = create_two_tuns();

        let mut my_dst = [0u8; 1024];

        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::Done
        ));
        let sent_packet_buf = create_ipv4_udp_packet();
        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));

        // Expire the session
        MockClock::advance((REJECT_AFTER_TIME * 3).into());

        assert!(matches!(
            my_tun.update_timers(&mut []),
            TunnResult::Err(WireGuardError::ConnectionExpired)
        ));
    }

    #[cfg(feature = "mock-instant")]
    #[test]
    fn assert_handshake_if_keepalive_after_3x_wg_reject_after_time() {
        // WireGuard#6.3:
        // <...>
        // If no new secure session is created after (Reject-After-Time × 3) seconds,
        // the current secure session, the previous secure session, and potentially
        // the next secure session are discarded and zeroed out, in addition to any
        // possible partially-completed handshake states and ephemeral keys.
        // <...>

        let (mut my_tun, _) = create_two_tuns();

        // Persistent-Keepalive value doesn't matter, while it's non zero
        my_tun.set_persistent_keepalive(25);

        let mut my_dst = [0u8; 1024];

        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::WriteToNetwork(_)
        ));

        // Expire the session
        MockClock::advance((REJECT_AFTER_TIME * 3).into());

        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::WriteToNetwork(_)
        ));
    }
    #[test]
    #[cfg(feature = "mock-instant")]
    fn new_handshake_after_two_mins() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];

        // Advance time 1 second and "send" 1 packet so that we send a handshake
        // after the timeout
        MockClock::advance(Duration::from_secs(1));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(
            my_tun.update_timers(&mut my_dst),
            TunnResult::Done
        ));
        let sent_packet_buf = create_ipv4_udp_packet();
        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));

        //Advance to timeout
        MockClock::advance(REKEY_AFTER_TIME.into());
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
        update_timer_results_in_handshake(&mut my_tun);
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn handshake_no_resp_rekey_timeout() {
        let (mut my_tun, _their_tun) = create_two_tuns();

        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(&init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));

        mock_instant::thread_local::MockClock::advance(REKEY_TIMEOUT.into());
        update_timer_results_in_handshake(&mut my_tun)
    }

    #[test]
    fn one_ip_packet() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1024];
        let mut their_dst = [0u8; 1024];

        let sent_packet_buf = create_ipv4_udp_packet();

        let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);
        assert!(matches!(data, TunnResult::WriteToNetwork(_)));
        let data = if let TunnResult::WriteToNetwork(sent) = data {
            sent
        } else {
            unreachable!();
        };

        let data = their_tun.decapsulate(None, data, &mut their_dst);
        assert!(matches!(data, TunnResult::WriteToTunnel(..)));
        let recv_packet_buf = if let TunnResult::WriteToTunnel(recv, _addr) = data {
            recv
        } else {
            unreachable!();
        };
        assert_eq!(sent_packet_buf, recv_packet_buf);
    }

    #[test]
    fn test_long_running_streams() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake();
        let mut my_dst = [0u8; 1500];
        let mut their_dst = [0u8; 1500];

        let sent_packet_buf = create_large_ipv4_udp_packet();

        for _ in 0..4_000_000 {
            let data = my_tun.encapsulate(&sent_packet_buf, &mut my_dst);

            let data = if let TunnResult::WriteToNetwork(sent) = data {
                sent
            } else {
                unreachable!("Invalid TunnResult type");
            };

            their_tun.decapsulate(None, data, &mut their_dst);
        }

        let (_, _, rx, _, _) = their_tun.stats();
        let (_, tx, _, _, _) = my_tun.stats();
        assert!(rx >= 1424 * 4_000_000, "Rx bytes overflowed");
        assert!(tx >= 1424 * 4_000_000, "Tx bytes overflowed");
    }

    const IP_PAYLOAD_LEN: usize = 100;
    const IPV4_PKT_LEN: usize = IPV4_MIN_HEADER_SIZE + IP_PAYLOAD_LEN;
    const IPV6_PKT_LEN: usize = IPV6_MIN_HEADER_SIZE + IP_PAYLOAD_LEN;
    const IPV4_SRC_ADDR: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
    const IPV6_SRC_ADDR: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    const IPV4_DST_ADDR: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);
    const IPV6_DST_ADDR: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);

    fn ipv4_packet<'a>(buf: &'a mut [u8], total_len: u16) -> &'a mut [u8] {
        const IP_VERSION: u8 = 4;
        let ip_len_bytes = total_len.to_be_bytes();
        let src_addr_bytes = IPV4_SRC_ADDR.octets();
        let dst_addr_bytes = IPV4_DST_ADDR.octets();

        buf[0] = IP_VERSION << 4;
        buf[2..4].copy_from_slice(&ip_len_bytes);
        buf[12..16].copy_from_slice(&src_addr_bytes);
        buf[16..20].copy_from_slice(&dst_addr_bytes);

        buf
    }

    fn ipv6_packet<'a>(buf: &'a mut [u8], payload_len: u16) -> &'a mut [u8] {
        const IP_VERSION: u8 = 6;
        let ip_len_bytes = payload_len.to_be_bytes();
        let src_addr_bytes = IPV6_SRC_ADDR.octets();
        let dst_addr_bytes = IPV6_DST_ADDR.octets();

        buf[0] = IP_VERSION << 4;
        buf[4..6].copy_from_slice(&ip_len_bytes);
        buf[8..24].copy_from_slice(&src_addr_bytes);
        buf[24..40].copy_from_slice(&dst_addr_bytes);

        buf
    }

    #[test]
    fn test_parse_inbound_ip() {
        // keepalive packet
        let keepalive_packet = &mut [];
        let parsed =
            Decapsulated::try_from(<&mut [u8] as Into<&mut [u8]>>::into(keepalive_packet)).unwrap();
        assert!(
            matches!(parsed, Decapsulated::Keepalive),
            "Empty packet should be treated as a keepalive packet."
        );

        // IPv4 packet
        let mut buf = [0; IPV4_PKT_LEN];
        let packet = ipv4_packet(&mut buf, IPV4_PKT_LEN as u16);
        let expected_payload = packet.to_vec();
        let parsed = Decapsulated::try_from(packet).unwrap();
        let Decapsulated::IpPacket(payload, src_addr) = parsed else {
            panic!("Expected a valid IPv4 packet, but got: {:?}", parsed);
        };
        assert_eq!(payload, expected_payload, "Payload bytes mismatch.");
        assert_eq!(
            src_addr,
            IpAddr::V4(IPV4_SRC_ADDR),
            "Source IP address mismatch."
        );

        // IPv4 packet of minimal length (header only)
        let mut buf = [0; IPV4_MIN_HEADER_SIZE];
        let packet = ipv4_packet(&mut buf, IPV4_MIN_HEADER_SIZE as u16);
        let expected_payload = packet.to_vec();
        let parsed = Decapsulated::try_from(packet).unwrap();
        let Decapsulated::IpPacket(payload, src_addr) = parsed else {
            panic!("Expected a valid IPv4 packet, but got: {:?}", parsed);
        };
        assert_eq!(payload, expected_payload, "Payload bytes mismatch.");
        assert_eq!(
            src_addr,
            IpAddr::V4(IPV4_SRC_ADDR),
            "Source IP address mismatch."
        );

        // IPv4 packet with declared length < min header length
        let mut buf = [0; IPV4_MIN_HEADER_SIZE];
        let packet = ipv4_packet(&mut buf, (IPV4_MIN_HEADER_SIZE - 1) as u16);
        assert!(matches!(
            Decapsulated::try_from(packet).unwrap_err(),
            WireGuardError::InvalidPacket
        ));

        // IPv4 packet shorter than declared
        let mut buf = [0; IPV4_PKT_LEN - 1];
        let packet = ipv4_packet(&mut buf, IPV4_PKT_LEN as u16);
        assert!(matches!(
            Decapsulated::try_from(packet).unwrap_err(),
            WireGuardError::InvalidPacket
        ));

        // IPv6 packet
        let mut buf = [0; IPV6_PKT_LEN];
        let packet = ipv6_packet(&mut buf, IP_PAYLOAD_LEN as u16);
        let expected_payload = packet.to_vec();
        let parsed = Decapsulated::try_from(packet).unwrap();
        let Decapsulated::IpPacket(payload, src_addr) = parsed else {
            panic!("Expected a valid IPv6 packet, but got: {:?}", parsed);
        };
        assert_eq!(payload, expected_payload, "Payload bytes mismatch.");
        assert_eq!(
            src_addr,
            IpAddr::V6(IPV6_SRC_ADDR),
            "Source IP address mismatch."
        );

        // IPv6 packet of minimal length (header only)
        let mut buf = [0; IPV6_MIN_HEADER_SIZE];
        let packet = ipv6_packet(&mut buf, 0);
        let expected_payload = packet.to_vec();
        let parsed = Decapsulated::try_from(packet).unwrap();
        let Decapsulated::IpPacket(payload, src_addr) = parsed else {
            panic!("Expected a valid IPv6 packet, but got: {:?}", parsed);
        };
        assert_eq!(payload, expected_payload, "Payload bytes mismatch.");
        assert_eq!(
            src_addr,
            IpAddr::V6(IPV6_SRC_ADDR),
            "Source IP address mismatch."
        );

        // IPv6 packet shorter than declared
        let mut buf = [0; IPV6_PKT_LEN - 1];
        let packet = ipv6_packet(&mut buf, IP_PAYLOAD_LEN as u16);
        assert!(matches!(
            Decapsulated::try_from(packet).unwrap_err(),
            WireGuardError::InvalidPacket
        ));

        // invalid IP version
        let packet = &mut [127; 1];
        assert!(matches!(
            Decapsulated::try_from(<&mut [u8] as Into<&mut [u8]>>::into(packet)).unwrap_err(),
            WireGuardError::InvalidPacket
        ));
    }

    #[test]
    fn test_dst_address() {
        // IPv4 packet
        let mut buf = [0; IPV4_PKT_LEN];
        let packet = ipv4_packet(&mut buf, IPV4_PKT_LEN as u16);
        assert_eq!(
            Tunn::dst_address(packet).unwrap(),
            IpAddr::V4(IPV4_DST_ADDR)
        );

        // IPv6 packet
        let mut buf = [0; IPV6_PKT_LEN];
        let packet = ipv6_packet(&mut buf, IP_PAYLOAD_LEN as u16);
        assert_eq!(
            Tunn::dst_address(packet).unwrap(),
            IpAddr::V6(IPV6_DST_ADDR)
        );

        // invalid IP version
        let packet = &mut [0; 1];
        assert!(Tunn::dst_address(packet).is_none());
    }

    fn stage(buf: &mut [u8], payload: &[u8]) -> usize {
        buf[DATA_OFFSET..DATA_OFFSET + payload.len()].copy_from_slice(payload);
        payload.len()
    }

    fn encrypt(tun: &mut Tunn, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0; 2048];
        let TunnResult::WriteToNetwork(packet) = tun.encapsulate(payload, &mut buf) else {
            panic!("Expected an encrypted packet.");
        };
        packet.to_vec()
    }

    fn data_packet(encrypted: &[u8]) -> PacketData<'_> {
        let Ok(Packet::PacketData(packet)) = Tunn::parse_incoming_packet(encrypted) else {
            panic!("Expected data packet.");
        };
        packet
    }

    #[test]
    fn begin_tx_without_session_queues_packet_and_requests_handshake() {
        let (mut tun, _) = create_two_tuns();
        let ip_packet = create_ipv4_udp_packet();
        let mut buf = vec![0; 2048];
        let len = stage(&mut buf, &ip_packet);

        assert!(
            matches!(tun.begin_tx(len, &buf), Err(NoSession::NeedsHandshake)),
            "Sending without a session should request a handshake."
        );

        let TunnResult::WriteToNetwork(_) = tun.initiate_handshake(&mut buf) else {
            panic!("Expected handshake initiation.");
        };

        // a keepalive is not queued, handshake is already in progress
        assert!(matches!(tun.begin_tx(0, &buf), Err(NoSession::Queued)));

        assert_eq!(
            tun.dequeue_packet(),
            Some(ip_packet),
            "The packet should wait in the queue for the session."
        );
        assert_eq!(
            tun.dequeue_packet(),
            None,
            "A keepalive should not be queued."
        );
    }

    #[test]
    fn handshake_is_initiated_once() {
        let (mut tun, _) = create_two_tuns();
        let mut buf = vec![0; 2048];

        let TunnResult::WriteToNetwork(sent) = tun.initiate_handshake(&mut buf) else {
            panic!("Expected handshake initiation.");
        };

        assert!(matches!(
            Tunn::parse_incoming_packet(sent),
            Ok(Packet::HandshakeInit(_))
        ));
        assert!(
            matches!(tun.initiate_handshake(&mut buf), TunnResult::Done),
            "A handshake in progress should not be initiated again."
        )
    }

    #[test]
    fn handshake_is_not_initiated_with_session() {
        let (mut tun_a, _tun_b) = create_two_tuns_and_handshake();
        let mut buf = vec![0; 2048];

        assert!(
            matches!(tun_a.initiate_handshake(&mut buf), TunnResult::Done),
            "A handshake should not be initiated once a session is established."
        )
    }

    #[test]
    fn sealed_packet_is_committed() {
        let (mut tun_a, mut tun_b) = create_two_tuns_and_handshake();
        let ip_packet = create_ipv4_udp_packet();
        let mut buf = vec![0; 2048];
        let len = stage(&mut buf, &ip_packet);
        let tx_before = tun_a.stats().1;

        let Ok(tx) = tun_a.begin_tx(len, &buf) else {
            panic!("Expected a session.");
        };

        let sealed = tx.seal(&mut buf).unwrap();
        let sent = tun_a.commit_tx(sealed);
        let sent_len = sent.len() as u64;

        let mut out = vec![0; 2048];
        let TunnResult::WriteToTunnel(received, _) = tun_b.decapsulate(None, sent, &mut out) else {
            panic!("Expected to get a decrypted packet.");
        };

        assert_eq!(received, ip_packet.as_slice());
        assert_eq!(
            tun_a.stats().1,
            tx_before + sent_len,
            "Tx bytes should grow by the size of the encrypted packet."
        );
    }

    #[test]
    fn seal_fails_on_too_small_buffer() {
        let (mut tun, _) = create_two_tuns_and_handshake();
        let ip_packet = create_ipv4_udp_packet();
        // insufficient space for the AEAD tag
        let mut buf = vec![0; DATA_OFFSET + ip_packet.len()];
        let len = stage(&mut buf, &ip_packet);

        let Ok(tx) = tun.begin_tx(len, &buf) else {
            panic!("Expected a session.");
        };

        assert!(matches!(
            tx.seal(&mut buf),
            Err(WireGuardError::IncorrectPacketLength)
        ));
    }

    #[test]
    fn begin_flush_on_empty_queue_returns_none() {
        let (mut tun, _) = create_two_tuns_and_handshake();
        assert!(tun.begin_flush().is_none());
    }

    #[test]
    fn begin_flush_without_session_leaves_queue_untouched() {
        let (mut tun, _) = create_two_tuns();
        let ip_packet = create_ipv4_udp_packet();
        tun.requeue_packet(ip_packet.clone());

        assert!(
            tun.begin_flush().is_none(),
            "Flushing without a session should not dequeue."
        );
        assert_eq!(tun.dequeue_packet(), Some(ip_packet));
        assert_eq!(
            tun.dequeue_packet(),
            None,
            "The packet should not be duplicated."
        );
    }

    #[test]
    fn dequeued_packet_is_sealed_and_committed() {
        let (mut tun_a, mut tun_b) = create_two_tuns_and_handshake();
        let ip_packet = create_ipv4_udp_packet();
        tun_a.requeue_packet(ip_packet.clone());
        let mut buf = vec![0; 2048];

        let dequeued = tun_a.begin_flush().expect("Expected a queued packet.");

        let Ok(sealed) = dequeued.seal(&mut buf) else {
            panic!("Expected an encrypted packet.");
        };
        let sent = tun_a.commit_tx(sealed);

        let mut out = vec![0; 2048];
        let TunnResult::WriteToTunnel(received, _) = tun_b.decapsulate(None, sent, &mut out) else {
            panic!("Expected to get a decrypted packet.");
        };

        assert_eq!(received, ip_packet.as_slice());
        assert_eq!(tun_a.dequeue_packet(), None, "Queue should be drained.");
    }

    #[test]
    fn unsent_packet_is_requeued_at_front_when_buffer_is_too_small() {
        let (mut tun, _) = create_two_tuns_and_handshake();
        let first = create_ipv4_udp_packet();
        let second = create_large_ipv4_udp_packet();
        // requeue pushes to the front
        tun.requeue_packet(second.clone());
        tun.requeue_packet(first.clone());
        let mut buf = vec![0; DATA_OFFSET];

        let dequeued = tun.begin_flush().expect("Expected a queued packet.");
        let Err(unsent) = dequeued.seal(&mut buf) else {
            panic!("Expected the packet not to fit.");
        };
        assert!(matches!(tun.requeue(unsent), WireGuardError::InvalidLength));

        assert_eq!(
            tun.dequeue_packet(),
            Some(first),
            "The packet should be requeued at the front."
        );
        assert_eq!(tun.dequeue_packet(), Some(second));
    }

    #[test]
    fn unsent_packet_is_requeued_on_failed_encryption() {
        let (mut tun, _) = create_two_tuns_and_handshake();
        let ip_packet = create_ipv4_udp_packet();
        tun.requeue_packet(ip_packet.clone());
        // insufficient space for the AEAD tag
        let mut buf = vec![0; DATA_OFFSET + ip_packet.len()];

        let dequeued = tun.begin_flush().expect("Expected a queued packet.");
        let Err(unsent) = dequeued.seal(&mut buf) else {
            panic!("Expected the encryption to fail.");
        };
        assert!(matches!(
            tun.requeue(unsent),
            WireGuardError::IncorrectPacketLength
        ));

        assert_eq!(
            tun.dequeue_packet(),
            Some(ip_packet),
            "The packet should be requeued."
        );
    }

    #[test]
    fn opened_packet_is_committed() {
        let (mut tun_a, mut tun_b) = create_two_tuns_and_handshake();
        let ip_packet = create_ipv4_udp_packet();
        let encrypted = encrypt(&mut tun_a, &ip_packet);
        let rx_before = tun_b.stats().2;
        let mut dst = vec![0; 2048];

        let opened = tun_b
            .begin_rx(data_packet(&encrypted))
            .unwrap()
            .open(&mut dst)
            .unwrap();
        let Ok(Decapsulated::IpPacket(received, _)) = tun_b.commit_rx(opened).decapsulated else {
            panic!("Expected a decrypted packet.");
        };
        assert_eq!(received, ip_packet.as_slice());
        assert_eq!(
            tun_b.stats().2,
            rx_before + message_data_len(ip_packet.len()) as u64,
            "Rx bytes should grow by the size of the data message."
        );
    }

    #[test]
    fn opened_keepalive_is_committed() {
        let (mut tun_a, mut tun_b) = create_two_tuns_and_handshake();
        let encrypted = encrypt(&mut tun_a, &[]);
        let rx_before = tun_b.stats().2;
        let mut dst = vec![0; 2048];

        let opened = tun_b
            .begin_rx(data_packet(&encrypted))
            .unwrap()
            .open(&mut dst)
            .unwrap();

        assert!(matches!(
            tun_b.commit_rx(opened).decapsulated,
            Ok(Decapsulated::Keepalive)
        ));
        assert_eq!(
            tun_b.stats().2,
            rx_before + message_data_len(0) as u64,
            "Rx bytes should grow by the size of the keepalive message."
        );
    }

    #[test]
    fn begin_rx_without_session_is_rejected() {
        let (mut tun_a, mut tun_b) = create_two_tuns_and_handshake();
        let encrypted = encrypt(&mut tun_a, &create_ipv4_udp_packet());

        // setting preshared key clears all sessions
        tun_b.set_preshared_key(None);

        assert!(matches!(
            tun_b.begin_rx(data_packet(&encrypted)),
            Err(WireGuardError::NoCurrentSession)
        ));
    }

    #[test]
    fn open_rejects_corrupted_packet() {
        let (mut tun_a, tun_b) = create_two_tuns_and_handshake();
        let mut encrypted = encrypt(&mut tun_a, &create_ipv4_udp_packet());
        let mut dst = vec![0; 2048];

        // corrupt AEAD tag
        *encrypted.last_mut().unwrap() ^= 1;

        let rx = tun_b.begin_rx(data_packet(&encrypted)).unwrap();
        assert!(matches!(
            rx.open(&mut dst),
            Err(WireGuardError::InvalidAeadTag)
        ));
    }

    #[test]
    fn commit_rx_rejects_session_cleared_mid_flight() {
        let (mut tun_a, mut tun_b) = create_two_tuns_and_handshake();
        let encrypted = encrypt(&mut tun_a, &create_ipv4_udp_packet());
        let mut dst = vec![0; 2048];

        let opened = tun_b
            .begin_rx(data_packet(&encrypted))
            .unwrap()
            .open(&mut dst)
            .unwrap();

        // setting preshared key clears all sessions
        tun_b.set_preshared_key(None);

        let rx_before = tun_b.stats().2;
        assert!(
            matches!(
                tun_b.commit_rx(opened).decapsulated,
                Err(WireGuardError::NoCurrentSession)
            ),
            "Result should err if session was cleared mid flight."
        );
        assert_eq!(
            tun_b.stats().2,
            rx_before,
            "Rx bytes should not be appended if session was cleared mid flight."
        );
    }

    #[test]
    fn confirming_responder_session_reports_queue_ready() {
        let (mut tun_a, mut tun_b) = create_two_tuns();
        let init = create_handshake_init(&mut tun_a);
        let resp = create_handshake_response(&mut tun_b, &init);
        let keepalive = parse_handshake_resp(&mut tun_a, &resp);
        tun_b.requeue_packet(create_ipv4_udp_packet());
        let mut dst = vec![0; 2048];

        let opened = tun_b
            .begin_rx(data_packet(&keepalive))
            .unwrap()
            .open(&mut dst)
            .unwrap();
        let received = tun_b.commit_rx(opened);
        assert!(matches!(received.decapsulated, Ok(Decapsulated::Keepalive)));
        assert!(
            received.queue_ready,
            "Confirming the responder session should report the queued packets."
        );

        let encrypted = encrypt(&mut tun_a, &[]);
        let opened = tun_b
            .begin_rx(data_packet(&encrypted))
            .unwrap()
            .open(&mut dst)
            .unwrap();
        assert!(
            !tun_b.commit_rx(opened).queue_ready,
            "A packet on the current session should not report the queue again."
        );
    }

    #[test]
    fn malformed_authenticated_packet_confirms_session() {
        let (mut tun_a, mut tun_b) = create_two_tuns();
        let init = create_handshake_init(&mut tun_a);
        let resp = create_handshake_response(&mut tun_b, &init);
        parse_handshake_resp(&mut tun_a, &resp);
        tun_b.requeue_packet(create_ipv4_udp_packet());
        let rx_before = tun_b.stats().2;
        let mut dst = vec![0; 2048];

        // invalid IP version
        let encrypted = encrypt(&mut tun_a, &[0xff; IPV4_MIN_HEADER_SIZE]);
        let opened = tun_b
            .begin_rx(data_packet(&encrypted))
            .unwrap()
            .open(&mut dst)
            .unwrap();
        let received = tun_b.commit_rx(opened);

        assert!(matches!(
            received.decapsulated,
            Err(WireGuardError::InvalidPacket)
        ));
        assert!(
            received.queue_ready,
            "An authenticated packet should confirm the session."
        );
        assert_eq!(
            tun_b.stats().2,
            rx_before,
            "Rx bytes should not grow for a malformed packet."
        );
    }

    #[test]
    fn setting_same_cipher_keeps_sessions() {
        let (mut tun_a, mut tun_b) = create_two_tuns_and_handshake();
        let encrypted = encrypt(&mut tun_a, &create_ipv4_udp_packet());

        // tunnel started with the default ChaCha20-Poly1305, so the cipher doesn't change
        tun_b.set_cipher(Cipher::ChaCha20Poly1305);

        assert!(tun_b.begin_rx(data_packet(&encrypted)).is_ok());
    }

    #[test]
    fn changing_cipher_clears_sessions() {
        let (mut tun_a, mut tun_b) = create_two_tuns_and_handshake();
        let encrypted = encrypt(&mut tun_a, &create_ipv4_udp_packet());

        // tunnel started with the default ChaCha20-Poly1305
        tun_b.set_cipher(Cipher::Aegis256);

        assert!(matches!(
            tun_b.begin_rx(data_packet(&encrypted)),
            Err(WireGuardError::NoCurrentSession)
        ));
    }

    #[test]
    fn changing_cipher_drops_handshake_currently_in_flight() {
        let (mut tun_a, mut tun_b) = create_two_tuns();
        let init = create_handshake_init(&mut tun_a);
        let resp = create_handshake_response(&mut tun_b, &init);

        // tunnel started with the default ChaCha20-Poly1305
        tun_a.set_cipher(Cipher::Aegis256);

        let mut dst = vec![0u8; 2048];
        assert!(matches!(
            tun_a.decapsulate(None, &resp, &mut dst),
            TunnResult::Err(WireGuardError::UnexpectedPacket)
        ));
    }

    fn assert_packet_delivered(sender: &mut Tunn, receiver: &mut Tunn) {
        let packet = create_ipv4_udp_packet();
        let encrypted = encrypt(sender, &packet);
        let mut dst = vec![0u8; 2048];
        let TunnResult::WriteToTunnel(received, _) =
            receiver.decapsulate(None, &encrypted, &mut dst)
        else {
            panic!("expected a packet for the tunnel");
        };
        assert_eq!(packet, received);
    }

    fn assert_handshake_and_transport_data(cipher: Cipher) {
        let (mut tun_a, mut tun_b) = create_two_tuns();
        tun_a.set_cipher(cipher);
        tun_b.set_cipher(cipher);

        let init = create_handshake_init(&mut tun_a);
        let resp = create_handshake_response(&mut tun_b, &init);
        let keepalive = parse_handshake_resp(&mut tun_a, &resp);
        parse_keepalive(&mut tun_b, &keepalive);

        assert_eq!(tun_a.current_session_cipher(), Some(cipher));
        assert_eq!(tun_b.current_session_cipher(), Some(cipher));

        assert_packet_delivered(&mut tun_a, &mut tun_b);
        assert_packet_delivered(&mut tun_b, &mut tun_a);
    }

    #[test]
    fn test_chacha20poly1305_handshake_and_transport_data() {
        assert_handshake_and_transport_data(Cipher::ChaCha20Poly1305);
    }

    #[test]
    fn test_aegis256_handshake_and_transport_data() {
        assert_handshake_and_transport_data(Cipher::Aegis256);
    }

    #[test]
    fn test_aegis256x2_handshake_and_transport_data() {
        assert_handshake_and_transport_data(Cipher::Aegis256X2);
    }

    #[test]
    fn test_aegis256x4_handshake_and_transport_data() {
        assert_handshake_and_transport_data(Cipher::Aegis256X4);
    }

    #[test]
    fn initiation_with_unknown_cipher_id_is_rejected() {
        let (mut tun_a, mut tun_b) = create_two_tuns();
        let mut init = create_handshake_init(&mut tun_a);
        init[3] = 0xff;

        let mut dst = vec![0u8; 2048];
        assert!(matches!(
            tun_b.decapsulate(None, &init, &mut dst),
            TunnResult::Err(WireGuardError::InvalidPacket)
        ));
    }

    #[test]
    fn responder_rejects_initiation_with_different_cipher() {
        let (mut tun_a, mut tun_b) = create_two_tuns();
        // tun_a initiates with the default ChaCha20-Poly1305
        tun_b.set_cipher(Cipher::Aegis256);
        let init = create_handshake_init(&mut tun_a);

        let mut dst = vec![0u8; 2048];
        assert!(matches!(
            tun_b.decapsulate(None, &init, &mut dst),
            TunnResult::Err(WireGuardError::InvalidPacket)
        ));
    }
}

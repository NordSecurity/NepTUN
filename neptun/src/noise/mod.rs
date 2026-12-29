// Copyright (c) 2024 Nord Security. All rights reserved.
// Copyright (c) 2019-2024 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

pub mod errors;
pub mod handshake;
pub mod obfuscation;
pub mod rate_limiter;
pub mod safe_duration;

mod session;
mod timers;

use session::DATA_OFFSET;

use crate::noise::errors::WireGuardError;
use crate::noise::handshake::Handshake;
use crate::noise::obfuscation::{has_cookie_reply_size, Obfuscation};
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
}

type MessageType = u32;
const HANDSHAKE_INIT: MessageType = 1;
const HANDSHAKE_RESP: MessageType = 2;
const COOKIE_REPLY: MessageType = 3;
const DATA: MessageType = 4;

pub const HANDSHAKE_INIT_SZ: u64 = 148;
pub const HANDSHAKE_RESP_SZ: u64 = 92;
pub const COOKIE_REPLY_SZ: u64 = 64;
const DATA_OVERHEAD_SZ: u64 = 32;

/// A cookie reply is never larger than the largest message that can cause it
const MAX_COOKIE_REPLY_SZ: usize = HANDSHAKE_INIT_SZ as usize;

#[derive(Debug)]
pub struct HandshakeInit<'a> {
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

// Parsed inbound packet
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

        // Checks the type, as well as the reserved zero fields
        let packet_type = u32::from_le_bytes(src[0..4].try_into().map_err(|e| {
            tracing::error!("Error getting packet type {}", e);
            WireGuardError::InvalidPacket
        })?);

        Ok(match (packet_type, src.len() as u64) {
            (HANDSHAKE_INIT, HANDSHAKE_INIT_SZ) => Packet::HandshakeInit(HandshakeInit {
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
            }),
            (HANDSHAKE_RESP, HANDSHAKE_RESP_SZ) => Packet::HandshakeResponse(HandshakeResponse {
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
            }),
            (COOKIE_REPLY, COOKIE_REPLY_SZ) => Packet::PacketCookieReply(PacketCookieReply {
                receiver_idx: u32::from_le_bytes(src[4..8].try_into().map_err(|e| {
                    tracing::error!("Error getting COOKIE_REPLY receiver_idx {}", e);
                    WireGuardError::InvalidPacket
                })?),
                nonce: &src[8..32],
                encrypted_cookie: &src[32..64],
            }),
            (DATA, DATA_OVERHEAD_SZ..=u64::MAX) => Packet::PacketData(PacketData {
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
        obfuscation: Obfuscation,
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
                obfuscation,
            )
            .map_err(|_| "Invalid parameters")?,
            sessions: Default::default(),
            current: Default::default(),
            tx_bytes: Default::default(),
            rx_bytes: Default::default(),

            packet_queue: VecDeque::new(),
            timers: Timers::new(persistent_keepalive, rate_limiter.is_none()),

            rate_limiter: rate_limiter.unwrap_or_else(|| {
                Arc::new(RateLimiter::new(
                    &static_public,
                    PEER_HANDSHAKE_RATE_LIMIT,
                    obfuscation,
                ))
            }),
        };

        Ok(tunn)
    }

    #[allow(clippy::indexing_slicing)]
    pub(crate) fn current_session(&self) -> Option<Arc<Session>> {
        self.sessions[self.current % N_SESSIONS].clone()
    }

    #[allow(clippy::indexing_slicing)]
    pub(crate) fn session_for(&self, packet: &PacketData<'_>) -> Option<Arc<Session>> {
        self.sessions[packet.receiver_idx as usize % N_SESSIONS].clone()
    }

    /// Checks if the `session` is still in the session ring, _i.e._ it wasn't
    /// replaced or cleared while the lock was released.
    #[allow(clippy::indexing_slicing)]
    fn is_live(&self, session: &Arc<Session>) -> bool {
        self.sessions[session.local_index() % N_SESSIONS]
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(s, session))
    }

    /// The no-session path
    pub(crate) fn queue_and_init<'a>(
        &mut self,
        src_len: usize,
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        if !self.handshake.is_in_progress() {
            if let Err(e) = self.handshake.check_buffer(dst, HANDSHAKE_INIT_SZ as usize) {
                return TunnResult::Err(e);
            }
        }

        if src_len.ne(&0) {
            match dst.get(DATA_OFFSET..src_len + DATA_OFFSET) {
                Some(p) => self.queue_packet(p),
                None => return TunnResult::Err(WireGuardError::InvalidLength),
            }
        }

        self.format_handshake_initiation(dst, false)
    }

    pub(crate) fn commit_tx<'a>(
        &mut self,
        packet: &'a mut [u8],
        payload_len: usize,
    ) -> TunnResult<'a> {
        self.timer_tick(TimerName::TimeLastPacketSent);
        if payload_len != 0 {
            self.timer_tick(TimerName::TimeLastDataPacketSent);
        }
        self.tx_bytes += message_data_len(payload_len) as u64;

        TunnResult::WriteToNetwork(packet)
    }

    pub(crate) fn commit_rx<'a>(
        &mut self,
        session: &Arc<Session>,
        decapsulated: Result<Decapsulated<'a>, WireGuardError>,
    ) -> Result<TunnResult<'a>, WireGuardError> {
        // for a crypto work done off-lock, the session might be gone at the time of committing
        if !self.is_live(session) {
            return Err(WireGuardError::NoCurrentSession);
        }
        self.set_current_session(session.local_index());
        self.timer_tick(TimerName::TimeLastPacketReceived);

        match decapsulated {
            Ok(Decapsulated::Keepalive) => {
                self.rx_bytes += message_data_len(0) as u64;
                Ok(TunnResult::Done)
            }
            Ok(Decapsulated::IpPacket(packet, src_addr)) => {
                self.timer_tick(TimerName::TimeLastDataPacketReceived);
                self.rx_bytes += message_data_len(packet.len()) as u64;
                Ok(TunnResult::WriteToTunnel(packet, src_addr))
            }
            Err(e) => Err(e),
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
            Arc::new(RateLimiter::new(
                &static_public,
                PEER_HANDSHAKE_RATE_LIMIT,
                self.handshake.obfuscation(),
            ))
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
    /// Size of dst should be at least src.len() + 32, and no less than 148 bytes, or 276 bytes
    /// when obfuscation is on.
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

        let packet = match session.format_packet_data(src_len, dst) {
            Ok(packet) => packet,
            Err(e) => return TunnResult::Err(e),
        };

        self.commit_tx(packet, src_len)
    }

    /// Receives a UDP datagram from the network and parses it.
    /// Returns TunnResult.
    ///
    /// The datagram is changed in place, so don't pass the same one twice.
    ///
    /// If the result is of type TunnResult::WriteToNetwork, should repeat the call with empty datagram,
    /// until TunnResult::Done is returned. If batch processing packets, it is OK to defer until last
    /// packet is processed.
    pub fn decapsulate<'a>(
        &mut self,
        src_addr: Option<IpAddr>,
        datagram: &mut [u8],
        dst: &'a mut [u8],
    ) -> TunnResult<'a> {
        if datagram.is_empty() {
            // Indicates a repeated call
            return self.send_queued_packet(dst);
        }

        let message = match self.unmask(datagram) {
            Ok(message) => message,
            Err(e) => return TunnResult::Err(e),
        };

        let mut cookie = [0u8; MAX_COOKIE_REPLY_SZ];
        let (cookie, _) = cookie.split_at_mut(MAX_COOKIE_REPLY_SZ.min(dst.len()));
        let packet = match self.rate_limiter.verify_packet(src_addr, message, cookie) {
            Ok(packet) => packet,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                match dst.get_mut(..cookie.len()) {
                    Some(d) => d.copy_from_slice(cookie),
                    None => return TunnResult::Err(WireGuardError::InvalidLength),
                }
                self.tx_bytes += COOKIE_REPLY_SZ;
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
            remote_idx = p.sender_idx
        );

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
        self.tx_bytes += HANDSHAKE_RESP_SZ;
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

        self.handshake.check_buffer(dst, message_data_len(0))?;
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
        self.tx_bytes += message_data_len(0) as u64;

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

    fn unmask<'a>(&self, packet: &'a mut [u8]) -> Result<&'a [u8], WireGuardError> {
        // Try it the normal way, if it doesn't work and the size indicates the
        // cookie, try the other key
        let mut message_len = self.rate_limiter.unmask(packet)?;
        if has_cookie_reply_size(packet) && !Self::is_message(packet, message_len) {
            message_len = self.unmask_cookie_reply(packet)?;
        }

        packet
            .get(..message_len)
            .ok_or(WireGuardError::InvalidLength)
    }

    fn is_message(packet: &[u8], message_len: usize) -> bool {
        packet
            .get(..message_len)
            .is_some_and(|message| Self::parse_incoming_packet(message).is_ok())
    }

    pub(crate) fn unmask_cookie_reply(&self, packet: &mut [u8]) -> Result<usize, WireGuardError> {
        self.rate_limiter.unmask(packet)?;
        self.handshake.unmask_cookie_reply(packet)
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
            tracing::debug!(message = "New session", session = new_idx);
        }
    }

    /// Decrypts a data packet, and stores the decapsulated packet in dst.
    fn handle_data<'a>(
        &mut self,
        packet: PacketData,
        dst: &'a mut [u8],
    ) -> Result<TunnResult<'a>, WireGuardError> {
        let r_idx = packet.receiver_idx as usize;

        let session = self.session_for(&packet).ok_or_else(|| {
            tracing::trace!(message = "No current session available", remote_idx = r_idx);
            WireGuardError::NoCurrentSession
        })?;

        let authenticated = session.receive_packet_data(packet, dst)?;
        let decapsulated = Decapsulated::try_from(authenticated);

        self.commit_rx(&session, decapsulated)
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

        match self.handshake.format_handshake_initiation(dst) {
            Ok(packet) => {
                tracing::debug!("Sending handshake_initiation");

                if starting_new_handshake {
                    self.timer_tick(TimerName::TimeLastHandshakeStarted);
                }
                self.timer_tick(TimerName::TimeLastPacketSent);
                self.tx_bytes += HANDSHAKE_INIT_SZ;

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
    use crate::noise::obfuscation::MAX_PADDING;
    use rand_core::{OsRng, RngCore};
    use std::cmp::Reverse;
    use std::collections::{HashMap, HashSet};
    use std::ops::RangeInclusive;

    const MAC2_SIZE: usize = 16;
    const NO_MAC2: [u8; MAC2_SIZE] = [0; MAC2_SIZE];
    const FORCE_RESEND: bool = true;
    const ALWAYS_UNDER_LOAD: u64 = 0;
    const INITIATOR_ADDR: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const BUFFER_SIZE: usize = 2048;

    type FirstBytes = [u8; 4];

    fn create_two_tuns(obfuscation: Obfuscation) -> (Tunn, Tunn) {
        let my_secret_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let my_public_key = x25519_dalek::PublicKey::from(&my_secret_key);
        let my_idx = OsRng.next_u32();

        let their_secret_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let their_public_key = x25519_dalek::PublicKey::from(&their_secret_key);
        let their_idx = OsRng.next_u32();

        let my_tun = Tunn::new(
            my_secret_key,
            their_public_key,
            None,
            None,
            my_idx,
            None,
            obfuscation,
        )
        .unwrap();

        let their_tun = Tunn::new(
            their_secret_key,
            my_public_key,
            None,
            None,
            their_idx,
            None,
            obfuscation,
        )
        .unwrap();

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
        let handshake_resp = tun.decapsulate(None, &mut handshake_init.to_vec(), &mut dst);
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
        let keepalive = tun.decapsulate(None, &mut handshake_resp.to_vec(), &mut dst);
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
        let keepalive = tun.decapsulate(None, &mut keepalive.to_vec(), &mut dst);
        assert!(matches!(keepalive, TunnResult::Done));
    }

    fn create_two_tuns_and_handshake(obfuscation: Obfuscation) -> (Tunn, Tunn) {
        let (mut my_tun, mut their_tun) = create_two_tuns(obfuscation);
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        parse_keepalive(&mut their_tun, &keepalive);

        (my_tun, their_tun)
    }

    fn create_ipv4_udp_packet_with_payload(payload: &[u8]) -> Vec<u8> {
        let header =
            etherparse::PacketBuilder::ipv4([192, 168, 1, 2], [192, 168, 1, 3], 5).udp(5678, 23);
        let mut packet = Vec::<u8>::with_capacity(header.size(payload.len()));
        header.write(&mut packet, payload).unwrap();
        packet
    }

    fn create_ipv4_udp_packet() -> Vec<u8> {
        create_ipv4_udp_packet_with_payload(&[0, 1, 2, 3])
    }

    fn create_large_ipv4_udp_packet() -> Vec<u8> {
        create_ipv4_udp_packet_with_payload(&[0u8; 1400])
    }

    fn encapsulate_payload(tun: &mut Tunn, payload: &[u8]) -> Vec<u8> {
        let packet = create_ipv4_udp_packet_with_payload(payload);
        let mut dst = vec![0u8; message_data_len(packet.len())];
        let TunnResult::WriteToNetwork(datagram) = tun.encapsulate(&packet, &mut dst) else {
            panic!("Failed to encrypt a packet of {} bytes.", packet.len());
        };
        datagram.to_vec()
    }

    fn decapsulate_payload(tun: &mut Tunn, datagram: &[u8]) -> Vec<u8> {
        let mut dst = vec![0u8; datagram.len()];
        let TunnResult::WriteToTunnel(packet, _) =
            tun.decapsulate(None, &mut datagram.to_vec(), &mut dst)
        else {
            panic!("Failed to decrypt a datagram of {} bytes.", datagram.len());
        };
        let parsed = etherparse::SlicedPacket::from_ip(packet).unwrap();
        let Some(etherparse::TransportSlice::Udp(udp)) = parsed.transport else {
            panic!("Expected a UDP packet.");
        };
        udp.payload().to_vec()
    }

    fn split_into_random_sizes(mut traffic: &[u8], max_size: usize) -> Vec<&[u8]> {
        let mut payloads = Vec::new();
        while !traffic.is_empty() {
            let size = rand::random_range(1..=max_size).min(traffic.len());
            let (payload, rest) = traffic.split_at(size);
            payloads.push(payload);
            traffic = rest;
        }
        payloads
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
        let (_my_tun, _their_tun) = create_two_tuns(Obfuscation::Off);
    }

    #[test]
    fn handshake_init() {
        let (mut my_tun, _their_tun) = create_two_tuns(Obfuscation::Off);
        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(&init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));
    }

    #[test]
    fn handshake_init_and_response() {
        let (mut my_tun, mut their_tun) = create_two_tuns(Obfuscation::Off);
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let packet = Tunn::parse_incoming_packet(&resp).unwrap();
        assert!(matches!(packet, Packet::HandshakeResponse(_)));
    }

    #[test]
    fn full_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns(Obfuscation::Off);
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);
        let keepalive = parse_handshake_resp(&mut my_tun, &resp);
        let packet = Tunn::parse_incoming_packet(&keepalive).unwrap();
        assert!(matches!(packet, Packet::PacketData(_)));
    }

    #[test]
    fn full_obfuscated_handshake() {
        let (mut my_tun, mut their_tun) = create_two_tuns(Obfuscation::HeaderMaskAndPadding);
        let init = create_handshake_init(&mut my_tun);
        let resp = create_handshake_response(&mut their_tun, &init);

        let mut keepalive = parse_handshake_resp(&mut my_tun, &resp);
        assert!(Tunn::parse_incoming_packet(&keepalive).is_err());

        their_tun.rate_limiter.unmask(&mut keepalive).unwrap();
        let packet = Tunn::parse_incoming_packet(&keepalive).unwrap();
        assert!(matches!(packet, Packet::PacketData(_)));
    }

    fn unmask_message(receiver: &Tunn, packet: &[u8]) -> Vec<u8> {
        let mut packet = packet.to_vec();
        let message_len = receiver.rate_limiter.unmask(&mut packet).unwrap();
        packet.truncate(message_len);
        packet
    }

    fn mac2_of_handshake_messages(obfuscation: Obfuscation) -> Vec<[u8; MAC2_SIZE]> {
        const INITIATIONS: usize = 10;

        let (mut initiator, mut responder) = create_two_tuns(obfuscation);
        let mut messages = Vec::new();
        let mut last_init = Vec::new();
        for _ in 0..INITIATIONS {
            let mut dst = [0u8; BUFFER_SIZE];
            let init = initiator.format_handshake_initiation(&mut dst, FORCE_RESEND);
            let TunnResult::WriteToNetwork(init) = init else {
                panic!("Expected a handshake initiation, got {:?}.", init);
            };
            messages.push(unmask_message(&responder, init));
            last_init = init.to_vec();
        }
        let resp = create_handshake_response(&mut responder, &last_init);
        messages.push(unmask_message(&initiator, &resp));

        messages
            .iter()
            .map(|message| *message.last_chunk().unwrap())
            .collect()
    }

    #[test]
    fn mac2_without_cookie_is_random_when_obfuscated() {
        let mut seen = HashSet::from([NO_MAC2]);
        for mac2 in mac2_of_handshake_messages(Obfuscation::HeaderMaskAndPadding) {
            assert!(seen.insert(mac2), "mac2 is zero or repeated: {:02x?}", mac2);
        }
    }

    #[test]
    fn mac2_without_cookie_is_zero_when_not_obfuscated() {
        for mac2 in mac2_of_handshake_messages(Obfuscation::Off) {
            assert_eq!(mac2, NO_MAC2);
        }
    }

    fn create_two_tuns_with_responder_under_load(obfuscation: Obfuscation) -> (Tunn, Tunn) {
        let initiator_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let initiator_public_key = x25519_dalek::PublicKey::from(&initiator_key);
        let responder_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
        let responder_public_key = x25519_dalek::PublicKey::from(&responder_key);
        let rate_limiter = Arc::new(RateLimiter::new(
            &responder_public_key,
            ALWAYS_UNDER_LOAD,
            obfuscation,
        ));

        let initiator = Tunn::new(
            initiator_key,
            responder_public_key,
            None,
            None,
            1,
            None,
            obfuscation,
        )
        .unwrap();
        let responder = Tunn::new(
            responder_key,
            initiator_public_key,
            None,
            None,
            2,
            Some(rate_limiter),
            obfuscation,
        )
        .unwrap();
        (initiator, responder)
    }

    #[test]
    fn handshake_under_load_needs_a_cookie() {
        for obfuscation in [Obfuscation::Off, Obfuscation::HeaderMaskAndPadding] {
            println!("obfuscation: {:?}", obfuscation);
            let (mut initiator, mut responder) =
                create_two_tuns_with_responder_under_load(obfuscation);
            let mut dst = [0u8; BUFFER_SIZE];

            let mut init = create_handshake_init(&mut initiator);
            let reply = responder.decapsulate(Some(INITIATOR_ADDR), &mut init, &mut dst);
            let TunnResult::WriteToNetwork(cookie_reply) = reply else {
                panic!("Expected a cookie reply, got {:?}.", reply);
            };
            let is_masked = !cookie_reply.starts_with(&COOKIE_REPLY.to_le_bytes());
            let should_be_masked = obfuscation == Obfuscation::HeaderMaskAndPadding;
            assert_eq!(
                is_masked, should_be_masked,
                "wrong masking of a cookie reply"
            );

            let result = initiator.decapsulate(None, cookie_reply, &mut []);
            assert!(
                matches!(result, TunnResult::Done),
                "The initiator rejected the cookie reply: {:?}.",
                result
            );

            let mut init = [0u8; BUFFER_SIZE];
            let TunnResult::WriteToNetwork(init) =
                initiator.format_handshake_initiation(&mut init, FORCE_RESEND)
            else {
                panic!("Expected a handshake initiation.");
            };
            let reply = responder.decapsulate(Some(INITIATOR_ADDR), init, &mut dst);
            let TunnResult::WriteToNetwork(response) = reply else {
                panic!("Expected a handshake response, got {:?}.", reply);
            };
            let response_message = unmask_message(&initiator, response);
            assert_eq!(response_message.len(), HANDSHAKE_RESP_SZ as usize);

            let keepalive = parse_handshake_resp(&mut initiator, response);
            parse_keepalive(&mut responder, &keepalive);

            let (_, responder_tx, ..) = responder.stats();
            let (_, _, initiator_rx, ..) = initiator.stats();
            assert_eq!(responder_tx, COOKIE_REPLY_SZ + HANDSHAKE_RESP_SZ);
            assert_eq!(responder_tx, initiator_rx);
        }
    }

    struct SentSizes {
        init: usize,
        response: usize,
        keepalive: usize,
        cookie_reply_to_init: usize,
        cookie_reply_to_response: usize,
    }

    fn cookie_reply_size(
        receiver_key: &x25519::PublicKey,
        packet: &[u8],
        mode: Obfuscation,
    ) -> usize {
        let rate_limiter = RateLimiter::new(receiver_key, ALWAYS_UNDER_LOAD, mode);
        let mut packet = packet.to_vec();
        let message_len = rate_limiter.unmask(&mut packet).unwrap();
        let mut dst = [0u8; MAX_COOKIE_REPLY_SZ];
        let result =
            rate_limiter.verify_packet(Some(INITIATOR_ADDR), &packet[..message_len], &mut dst);
        let Err(TunnResult::WriteToNetwork(reply)) = result else {
            panic!("Expected a cookie reply, got {:?}.", result);
        };
        reply.len()
    }

    fn sizes_of_sent_messages(obfuscation: Obfuscation) -> SentSizes {
        let (mut initiator, mut responder) = create_two_tuns(obfuscation);
        let init = create_handshake_init(&mut initiator);
        let response = create_handshake_response(&mut responder, &init);
        let keepalive = parse_handshake_resp(&mut initiator, &response);
        parse_keepalive(&mut responder, &keepalive);

        let responder_key = initiator.peer_static_public();
        let initiator_key = responder.peer_static_public();
        SentSizes {
            init: init.len(),
            response: response.len(),
            keepalive: keepalive.len(),
            cookie_reply_to_init: cookie_reply_size(&responder_key, &init, obfuscation),
            cookie_reply_to_response: cookie_reply_size(&initiator_key, &response, obfuscation),
        }
    }

    #[test]
    fn message_sizes_are_random_when_obfuscated() {
        const HANDSHAKES: usize = 200;
        const MIN_DIFFERENT_SIZES: usize = 20;

        let sent: Vec<SentSizes> = (0..HANDSHAKES)
            .map(|_| sizes_of_sent_messages(Obfuscation::HeaderMaskAndPadding))
            .collect();

        let assert_random =
            |name: &str, range: RangeInclusive<usize>, size: fn(&SentSizes) -> usize| {
                let sizes: HashSet<usize> = sent.iter().map(size).collect();
                assert!(
                    sizes.iter().all(|size| range.contains(size)),
                    "{} sizes are not in {:?}: {:?}",
                    name,
                    range,
                    sizes
                );
                assert!(
                    sizes.len() >= MIN_DIFFERENT_SIZES,
                    "{} has only {} different sizes",
                    name,
                    sizes.len()
                );
            };
        assert_random("initiation", 149..=276, |sent| sent.init);
        assert_random("response", 93..=220, |sent| sent.response);
        assert_random("keepalive", 33..=160, |sent| sent.keepalive);
        assert_random("cookie reply to an initiation", 65..=148, |sent| {
            sent.cookie_reply_to_init
        });
        assert_random("cookie reply to a response", 65..=92, |sent| {
            sent.cookie_reply_to_response
        });
        assert!(sent.iter().all(|sent| {
            sent.cookie_reply_to_init <= sent.init && sent.cookie_reply_to_response <= sent.response
        }));
    }

    #[test]
    fn message_sizes_are_fixed_when_not_obfuscated() {
        let sent = sizes_of_sent_messages(Obfuscation::Off);
        assert_eq!(sent.init, 148);
        assert_eq!(sent.response, 92);
        assert_eq!(sent.keepalive, 32);
        assert_eq!(sent.cookie_reply_to_init, 64);
        assert_eq!(sent.cookie_reply_to_response, 64);
    }

    #[test]
    fn byte_counters_do_not_include_padding() {
        for obfuscation in [Obfuscation::Off, Obfuscation::HeaderMaskAndPadding] {
            let (initiator, responder) = create_two_tuns_and_handshake(obfuscation);
            let (_, initiator_tx, initiator_rx, ..) = initiator.stats();
            let (_, responder_tx, responder_rx, ..) = responder.stats();

            assert_eq!(initiator_tx, HANDSHAKE_INIT_SZ + DATA_OVERHEAD_SZ);
            assert_eq!(responder_tx, HANDSHAKE_RESP_SZ);
            assert_eq!(responder_rx, initiator_tx);
            assert_eq!(initiator_rx, responder_tx);
        }
    }

    fn change_padding(receiver: &Tunn, packet: &[u8], padding_len: usize) -> Vec<u8> {
        let mut packet = unmask_message(receiver, packet);
        let mut padding = vec![0u8; padding_len];
        OsRng.fill_bytes(&mut padding);
        packet.extend(padding);
        receiver.rate_limiter.unmask(&mut packet).unwrap();
        packet
    }

    #[test]
    fn handshake_messages_with_any_padding_are_accepted() {
        for padding_len in [0, 1, 15, 16, MAX_PADDING, MAX_PADDING + 1, 1000] {
            let (mut initiator, mut responder) = create_two_tuns(Obfuscation::HeaderMaskAndPadding);
            let init = create_handshake_init(&mut initiator);
            let init = change_padding(&responder, &init, padding_len);
            let response = create_handshake_response(&mut responder, &init);
            let response = change_padding(&initiator, &response, padding_len);
            let keepalive = parse_handshake_resp(&mut initiator, &response);
            parse_keepalive(&mut responder, &keepalive);
        }
    }

    fn assert_smallest_buffer(
        size: usize,
        expected_error: WireGuardError,
        mut send: impl FnMut(&mut [u8]) -> Result<(), WireGuardError>,
    ) {
        const ATTEMPTS: usize = 5;

        let mut buffer = vec![0u8; size];
        for _ in 0..ATTEMPTS {
            let error = send(&mut buffer[..size - 1]).unwrap_err();
            assert_eq!(format!("{error:?}"), format!("{expected_error:?}"));
        }
        send(&mut buffer).unwrap();
    }

    fn expect_packet(result: TunnResult) -> Result<Vec<u8>, WireGuardError> {
        match result {
            TunnResult::WriteToNetwork(packet) => Ok(packet.to_vec()),
            TunnResult::Err(e) => Err(e),
            result => panic!("Expected a packet, got {:?}.", result),
        }
    }

    #[test]
    fn too_small_buffer_is_always_an_error_and_changes_nothing() {
        for (obfuscation, padding) in [
            (Obfuscation::Off, 0),
            (Obfuscation::HeaderMaskAndPadding, MAX_PADDING),
        ] {
            let (mut initiator, mut responder) = create_two_tuns(obfuscation);
            let ip_packet = create_ipv4_udp_packet();

            let mut init = Vec::new();
            assert_smallest_buffer(
                HANDSHAKE_INIT_SZ as usize + padding,
                WireGuardError::DestinationBufferTooSmall,
                |dst| {
                    init = expect_packet(initiator.encapsulate(&ip_packet, dst))?;
                    Ok(())
                },
            );
            assert_eq!(initiator.packet_queue.len(), 1);

            let mut response = Vec::new();
            assert_smallest_buffer(
                HANDSHAKE_RESP_SZ as usize + padding,
                WireGuardError::DestinationBufferTooSmall,
                |dst| {
                    response = expect_packet(responder.decapsulate(None, &mut init.clone(), dst))?;
                    Ok(())
                },
            );

            assert_smallest_buffer(
                message_data_len(padding),
                WireGuardError::DestinationBufferTooSmall,
                |dst| {
                    expect_packet(initiator.decapsulate(None, &mut response.clone(), dst))?;
                    Ok(())
                },
            );

            assert_smallest_buffer(
                message_data_len(padding),
                WireGuardError::IncorrectPacketLength,
                |dst| {
                    expect_packet(initiator.encapsulate(&[], dst))?;
                    Ok(())
                },
            );
        }
    }

    #[test]
    fn too_small_buffer_for_a_cookie_reply_is_always_an_error() {
        for (obfuscation, size) in [
            (Obfuscation::Off, COOKIE_REPLY_SZ as usize),
            (Obfuscation::HeaderMaskAndPadding, MAX_COOKIE_REPLY_SZ),
        ] {
            let (mut initiator, mut responder) =
                create_two_tuns_with_responder_under_load(obfuscation);
            let init = create_handshake_init(&mut initiator);
            assert_smallest_buffer(size, WireGuardError::DestinationBufferTooSmall, |dst| {
                let mut init = init.clone();
                expect_packet(responder.decapsulate(Some(INITIATOR_ADDR), &mut init, dst))?;
                Ok(())
            });
        }
    }

    #[test]
    #[cfg(feature = "mock-instant")]
    fn keepalives_are_not_answered() {
        const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);

        for obfuscation in [Obfuscation::Off, Obfuscation::HeaderMaskAndPadding] {
            let (mut sender, mut receiver) = create_two_tuns_and_handshake(obfuscation);
            let mut dst = [0u8; BUFFER_SIZE];

            for _ in 0..3 {
                MockClock::advance(KEEPALIVE_INTERVAL);
                assert!(matches!(sender.update_timers(&mut dst), TunnResult::Done));
                assert!(matches!(receiver.update_timers(&mut dst), TunnResult::Done));

                let keepalive = expect_packet(sender.encapsulate(&[], &mut dst)).unwrap();
                parse_keepalive(&mut receiver, &keepalive);
            }
        }
    }

    #[test]
    fn full_handshake_plus_timers() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake(Obfuscation::Off);
        // Time has not yet advanced so their is nothing to do
        assert!(matches!(my_tun.update_timers(&mut []), TunnResult::Done));
        assert!(matches!(their_tun.update_timers(&mut []), TunnResult::Done));
    }

    #[cfg(feature = "mock-instant")]
    #[test]
    fn no_handshake_if_no_keepalive() {
        // if no keepalive is set and no activity happens, expect silence
        let (mut my_tun, _) = create_two_tuns(Obfuscation::Off);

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
        let (mut my_tun, _) = create_two_tuns(Obfuscation::Off);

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
        let (mut my_tun, _) = create_two_tuns(Obfuscation::Off);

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
        let (mut my_tun, _) = create_two_tuns(Obfuscation::Off);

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

        let (mut my_tun, mut their_tun) = create_two_tuns(Obfuscation::Off);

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

        let (mut my_tun, _) = create_two_tuns(Obfuscation::Off);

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
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake(Obfuscation::Off);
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
        let (mut my_tun, _their_tun) = create_two_tuns(Obfuscation::Off);

        let init = create_handshake_init(&mut my_tun);
        let packet = Tunn::parse_incoming_packet(&init).unwrap();
        assert!(matches!(packet, Packet::HandshakeInit(_)));

        mock_instant::thread_local::MockClock::advance(REKEY_TIMEOUT.into());
        update_timer_results_in_handshake(&mut my_tun)
    }

    #[test]
    fn handshake_after_private_key_change() {
        for obfuscation in [Obfuscation::Off, Obfuscation::HeaderMaskAndPadding] {
            let initiator_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
            let initiator_public_key = x25519_dalek::PublicKey::from(&initiator_key);
            let old_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
            let new_key = x25519_dalek::StaticSecret::random_from_rng(OsRng);
            let new_public_key = x25519_dalek::PublicKey::from(&new_key);

            let mut responder = Tunn::new(
                old_key,
                initiator_public_key,
                None,
                None,
                1,
                None,
                obfuscation,
            )
            .unwrap();
            responder
                .set_static_private(new_key, new_public_key, None)
                .unwrap();

            let mut initiator = Tunn::new(
                initiator_key,
                new_public_key,
                None,
                None,
                2,
                None,
                obfuscation,
            )
            .unwrap();

            let init = create_handshake_init(&mut initiator);
            let resp = create_handshake_response(&mut responder, &init);
            parse_handshake_resp(&mut initiator, &resp);
        }
    }

    #[test_log::test]
    fn one_ip_packet() {
        for obfuscation in [Obfuscation::Off, Obfuscation::HeaderMaskAndPadding] {
            let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake(obfuscation);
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
    }

    #[test]
    fn one_ip_packet_from_responder() {
        let (mut initiator, mut responder) = create_two_tuns_and_handshake(Obfuscation::Off);

        let sent_packet = create_ipv4_udp_packet();
        let mut responder_dst = vec![0u8; message_data_len(sent_packet.len())];
        let mut initiator_dst = vec![0u8; message_data_len(sent_packet.len())];

        let TunnResult::WriteToNetwork(datagram) =
            responder.encapsulate(&sent_packet, &mut responder_dst)
        else {
            panic!("Expected an encrypted packet.");
        };
        assert!(matches!(
            Tunn::parse_incoming_packet(datagram),
            Ok(Packet::PacketData(_))
        ));

        let TunnResult::WriteToTunnel(received_packet, _) =
            initiator.decapsulate(None, datagram, &mut initiator_dst)
        else {
            panic!("Expected a decrypted packet.");
        };
        assert_eq!(sent_packet, received_packet);
    }

    fn print_first_bytes_histogram(obfuscation: Obfuscation, packets: &[FirstBytes]) {
        const MOST_COMMON: usize = 5;
        const BUCKETS: usize = 16;
        const BUCKET_SIZE: usize = 256 / BUCKETS;

        let mut counts = HashMap::new();
        for first_bytes in packets {
            *counts.entry(first_bytes).or_insert(0) += 1;
        }
        let mut counts: Vec<(_, usize)> = counts.into_iter().collect();
        counts.sort_by_key(|(_, count)| Reverse(*count));

        println!("\nObfuscation: {:?}", obfuscation);
        println!(
            "{} packets, {} different values",
            packets.len(),
            counts.len()
        );
        println!("\nMost common first 4 bytes:");
        for (first_bytes, count) in counts.iter().take(MOST_COMMON) {
            println!("  {:02x?} {:>6}", first_bytes, count);
        }

        println!("\nPackets by value of each byte:");
        println!("  value   byte 0  byte 1  byte 2  byte 3");
        for bucket in 0..BUCKETS {
            let first = bucket * BUCKET_SIZE;
            print!("  {:02x}-{:02x}", first, first + BUCKET_SIZE - 1);
            for position in 0..std::mem::size_of::<FirstBytes>() {
                let count = packets
                    .iter()
                    .filter(|bytes| usize::from(bytes[position]) / BUCKET_SIZE == bucket)
                    .count();
                print!("  {:>6}", count);
            }
            println!();
        }
    }

    #[test]
    fn bidirectional_random_traffic() {
        for obfuscation in [Obfuscation::Off, Obfuscation::HeaderMaskAndPadding] {
            let packets = exchange_random_traffic(obfuscation);
            print_first_bytes_histogram(obfuscation, &packets);
        }
    }

    fn exchange_random_traffic(obfuscation: Obfuscation) -> Vec<FirstBytes> {
        const TRAFFIC_SIZE: usize = 10 * 1024 * 1024;
        const TUNNEL_MTU: usize = 1420;
        const MAX_PAYLOAD_SIZE: usize =
            TUNNEL_MTU - IPV4_MIN_HEADER_SIZE - etherparse::UdpHeader::LEN;

        let (mut initiator, mut responder) = create_two_tuns(obfuscation);
        let init = create_handshake_init(&mut initiator);
        let resp = create_handshake_response(&mut responder, &init);
        let keepalive = parse_handshake_resp(&mut initiator, &resp);
        parse_keepalive(&mut responder, &keepalive);
        let mut first_bytes: Vec<FirstBytes> = [init, resp, keepalive]
            .iter()
            .map(|packet| *packet.first_chunk().unwrap())
            .collect();

        let mut sent_by_initiator = vec![0u8; TRAFFIC_SIZE];
        let mut sent_by_responder = vec![0u8; TRAFFIC_SIZE];
        OsRng.fill_bytes(&mut sent_by_initiator);
        OsRng.fill_bytes(&mut sent_by_responder);

        let initiator_payloads = split_into_random_sizes(&sent_by_initiator, MAX_PAYLOAD_SIZE);
        let responder_payloads = split_into_random_sizes(&sent_by_responder, MAX_PAYLOAD_SIZE);

        let mut received_by_initiator = Vec::with_capacity(TRAFFIC_SIZE);
        let mut received_by_responder = Vec::with_capacity(TRAFFIC_SIZE);

        for i in 0..initiator_payloads.len().max(responder_payloads.len()) {
            let to_responder = initiator_payloads
                .get(i)
                .map(|payload| encapsulate_payload(&mut initiator, payload));
            let to_initiator = responder_payloads
                .get(i)
                .map(|payload| encapsulate_payload(&mut responder, payload));

            for datagram in to_responder.iter().chain(&to_initiator) {
                first_bytes.push(*datagram.first_chunk().unwrap());
            }

            if let Some(datagram) = to_responder {
                received_by_responder.extend(decapsulate_payload(&mut responder, &datagram));
            }
            if let Some(datagram) = to_initiator {
                received_by_initiator.extend(decapsulate_payload(&mut initiator, &datagram));
            }
        }

        assert!(
            received_by_responder == sent_by_initiator,
            "Responder received different traffic than the initiator sent."
        );
        assert!(
            received_by_initiator == sent_by_responder,
            "Initiator received different traffic than the responder sent."
        );
        first_bytes
    }

    #[test]
    fn test_long_running_streams() {
        let (mut my_tun, mut their_tun) = create_two_tuns_and_handshake(Obfuscation::Off);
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

    #[test]
    fn commit_rx_rejects_session_cleared_mid_flight() {
        let (mut tun_a, mut tun_b) = create_two_tuns_and_handshake(Obfuscation::Off);
        let ip_packet = create_ipv4_udp_packet();
        let mut src_buf = vec![0; 2048];
        let mut dst_buf = vec![0; 2048];

        // receive packet
        let TunnResult::WriteToNetwork(src) = tun_a.encapsulate(&ip_packet, &mut src_buf) else {
            panic!("Expected an encrypted packet.");
        };
        let Packet::PacketData(data) = Tunn::parse_incoming_packet(src).unwrap() else {
            panic!("Expected a data packet.");
        };

        let session = tun_b.session_for(&data).unwrap();
        let plaintext = session.receive_packet_data(data, &mut dst_buf).unwrap();
        let decapsulated = Decapsulated::try_from(plaintext);

        let rx_bytes = tun_b.stats().2;
        let result = tun_b.commit_rx(&session, decapsulated);
        assert!(
            result.is_ok(),
            "Result should be OK after committing a packet on a valid session."
        );
        assert!(
            tun_b.stats().2 > rx_bytes,
            "Rx bytes should grow after committing a packet on a valid session."
        );

        // receive another packet, but clear session before committing receive
        let TunnResult::WriteToNetwork(src) = tun_a.encapsulate(&ip_packet, &mut src_buf) else {
            panic!("Expected an encrypted packet.");
        };
        let Packet::PacketData(data) = Tunn::parse_incoming_packet(src).unwrap() else {
            panic!("Expected a data packet.");
        };

        let session = tun_b.session_for(&data).unwrap();
        let plaintext = session.receive_packet_data(data, &mut dst_buf).unwrap();
        let decapsulated = Decapsulated::try_from(plaintext);

        // setting preshared key clears all sessions
        tun_b.set_preshared_key(None);

        let rx_bytes = tun_b.stats().2;
        let result = tun_b.commit_rx(&session, decapsulated);
        assert!(
            result.is_err(),
            "Result should err if session was cleared mid flight."
        );
        assert_eq!(
            tun_b.stats().2,
            rx_bytes,
            "Rx bytes should not be appended if session was cleared mid flight."
        )
    }
}

// Copyright (c) 2019-2024 Nord Security. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::handshake::{b2s_hash, b2s_keyed_mac_16, b2s_keyed_mac_16_2, b2s_mac_24};
use crate::noise::handshake::{LABEL_COOKIE, LABEL_MAC1};
use crate::noise::obfuscation::{
    mask_header, max_padding, message_len, pad_and_mask, Obfuscation, ObfuscationKey,
};
use crate::noise::{HandshakeInit, HandshakeResponse, Packet, Tunn, TunnResult, WireGuardError};

#[cfg(feature = "mock-instant")]
use mock_instant::thread_local::Instant;
use std::net::IpAddr;

#[cfg(not(feature = "mock-instant"))]
use crate::sleepyinstant::Instant;

use aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305};
use parking_lot::Mutex;
use rand_core::{OsRng, RngCore};
use subtle::ConstantTimeEq;

const COOKIE_REFRESH: u64 = 128; // Use 128 and not 120 so the compiler can optimize out the division
const COOKIE_SIZE: usize = 16;
const COOKIE_NONCE_SIZE: usize = 24;

/// How often should reset count in seconds
const RESET_PERIOD: u64 = 1;

type Cookie = [u8; COOKIE_SIZE];

/// There are two places where WireGuard requires "randomness" for cookies
/// * The 24 byte nonce in the cookie message - here the only goal is to avoid nonce reuse
/// * A secret value that changes every two minutes
///
/// The main goal of the cookie is simply for a party to prove ownership of an IP address.
/// In order to avoid calls to rand we derive pseudo random values using the AEAD and
/// some counters.
/// Mutex<u64> is used in order to support 32bit targets without sacrificing security.
/// Given low number of peers the mutex should not introduce observable contention. If it happens
/// then AtomicU32 should be considered with reduced security guarantees(as it wraps around sooner).
pub struct RateLimiter {
    /// The key we use to derive the nonce
    nonce_key: [u8; 32],
    /// The key we use to derive the cookie
    secret_key: [u8; 16],
    start_time: Instant,
    /// A single 64 bit counter (should suffice for many years)
    nonce_ctr: Mutex<u64>,
    mac1_key: [u8; 32],
    cookie_key: Key,
    limit: u64,
    /// The counter since last reset
    count: Mutex<u64>,
    /// The time last reset was performed on this rate limiter
    last_reset: Mutex<Instant>,
    receiving_obfuscation_key: Option<ObfuscationKey>,
}

impl RateLimiter {
    pub fn new(
        public_key: &crate::x25519::PublicKey,
        limit: u64,
        obfuscation: Obfuscation,
    ) -> Self {
        let mut secret_key = [0u8; 16];
        OsRng.fill_bytes(&mut secret_key);
        RateLimiter {
            nonce_key: Self::rand_bytes(),
            secret_key,
            start_time: Instant::now(),
            nonce_ctr: Mutex::new(0),
            mac1_key: b2s_hash(LABEL_MAC1, public_key.as_bytes()),
            cookie_key: b2s_hash(LABEL_COOKIE, public_key.as_bytes()).into(),
            limit,
            count: Mutex::new(0),
            last_reset: Mutex::new(Instant::now()),
            receiving_obfuscation_key: obfuscation.key(public_key),
        }
    }

    /// Unmasks the packet in place and returns its length without padding
    pub fn unmask(&self, packet: &mut [u8]) -> Result<usize, WireGuardError> {
        let Some(key) = &self.receiving_obfuscation_key else {
            return Ok(packet.len());
        };
        mask_header(key, packet)?;
        Ok(message_len(packet))
    }

    fn rand_bytes() -> [u8; 32] {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        key
    }

    /// Reset packet count (ideally should be called with a period of 1 second)
    pub fn reset_count(&self) {
        // The rate limiter is not very accurate, but at the scale we care about it doesn't matter much
        let current_time = Instant::now();
        let mut last_reset_time = self.last_reset.lock();
        if current_time.duration_since(*last_reset_time).as_secs() >= RESET_PERIOD {
            *self.count.lock() = 0;
            *last_reset_time = current_time;
        }
    }

    /// Compute the correct cookie value based on the current secret value and the source IP
    fn current_cookie(&self, addr: IpAddr) -> Result<Cookie, WireGuardError> {
        let mut addr_bytes = [0u8; 16];

        #[allow(clippy::indexing_slicing)]
        match addr {
            IpAddr::V4(a) => addr_bytes[..4].copy_from_slice(&a.octets()[..]),
            IpAddr::V6(a) => addr_bytes[..].copy_from_slice(&a.octets()[..]),
        }

        // The current cookie for a given IP is the MAC(responder.changing_secret_every_two_minutes, initiator.ip_address)
        // First we derive the secret from the current time, the value of cur_counter would change with time.
        let cur_counter = Instant::now().duration_since(self.start_time).as_secs() / COOKIE_REFRESH;

        // Next we derive the cookie
        b2s_keyed_mac_16_2(&self.secret_key, &cur_counter.to_le_bytes(), &addr_bytes)
    }

    fn nonce(&self) -> Result<[u8; COOKIE_NONCE_SIZE], WireGuardError> {
        let old_val = {
            let mut lock = self.nonce_ctr.lock();
            let val = *lock;
            *lock += 1;
            val
        };

        b2s_mac_24(&self.nonce_key, &old_val.to_le_bytes())
    }

    fn is_under_load(&self) -> bool {
        let old_val = {
            let mut lock = self.count.lock();
            let val = *lock;
            *lock += 1;
            val
        };

        old_val >= self.limit
    }

    #[allow(clippy::indexing_slicing)]
    pub(crate) fn format_cookie_reply<'a>(
        &self,
        idx: u32,
        cookie: Cookie,
        mac1: &[u8],
        request_len: usize,
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        const REPLY_LEN: usize = super::COOKIE_REPLY_SZ as usize;

        // The source address of the request may be fake, so the reply must not be larger than it
        let max_padding = max_padding(self.receiving_obfuscation_key.as_ref())
            .min(request_len.saturating_sub(REPLY_LEN));
        if dst.len() < REPLY_LEN + max_padding {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }

        let (message_type, rest) = dst.split_at_mut(4);
        let (receiver_index, rest) = rest.split_at_mut(4);
        let (nonce, rest) = rest.split_at_mut(24);
        let (encrypted_cookie, _) = rest.split_at_mut(16 + 16);

        // msg.message_type = 3
        // msg.reserved_zero = { 0, 0, 0 }
        message_type.copy_from_slice(&super::COOKIE_REPLY.to_le_bytes());
        // msg.receiver_index = little_endian(initiator.sender_index)
        receiver_index.copy_from_slice(&idx.to_le_bytes());
        let nonce_bytes = self.nonce()?;
        nonce.copy_from_slice(&nonce_bytes[..]);

        let cipher = XChaCha20Poly1305::new(&self.cookie_key);

        let iv = (&nonce_bytes).into();

        let (encrypted_part, tag_part) = encrypted_cookie.split_at_mut(16);
        encrypted_part.copy_from_slice(&cookie);
        let tag = cipher
            .encrypt_inout_detached(iv, mac1, encrypted_part.into())
            .map_err(|_| WireGuardError::DestinationBufferTooSmall)?;

        tag_part.copy_from_slice(&tag);

        let Some(key) = &self.receiving_obfuscation_key else {
            return Ok(&mut dst[..REPLY_LEN]);
        };
        pad_and_mask(key, dst, REPLY_LEN, max_padding)
    }

    /// Verify the MAC fields on the datagram, and apply rate limiting if needed
    pub fn verify_packet<'a, 'b>(
        &self,
        src_addr: Option<IpAddr>,
        src: &'a [u8],
        dst: &'b mut [u8],
    ) -> Result<Packet<'a>, TunnResult<'b>> {
        let packet = Tunn::parse_incoming_packet(src)?;

        // Verify and rate limit handshake messages only
        if let Packet::HandshakeInit(HandshakeInit { sender_idx, .. })
        | Packet::HandshakeResponse(HandshakeResponse { sender_idx, .. }) = packet
        {
            let (msg, macs) = src.split_at(src.len() - 32);
            let (mac1, mac2) = macs.split_at(16);

            let computed_mac1 = b2s_keyed_mac_16(&self.mac1_key, msg)?;
            if computed_mac1
                .get(..16)
                .ok_or(WireGuardError::InvalidLength)?
                .ct_ne(mac1)
                .into()
            {
                return Err(TunnResult::Err(WireGuardError::InvalidMac));
            }

            if self.is_under_load() {
                let addr = match src_addr {
                    None => return Err(TunnResult::Err(WireGuardError::UnderLoad)),
                    Some(addr) => addr,
                };

                // Only given an address can we validate mac2
                let cookie = self.current_cookie(addr)?;
                let computed_mac2 = b2s_keyed_mac_16_2(&cookie, msg, mac1)?;

                if computed_mac2
                    .get(..16)
                    .ok_or(WireGuardError::InvalidLength)?
                    .ct_ne(mac2)
                    .into()
                {
                    let cookie_packet = self
                        .format_cookie_reply(sender_idx, cookie, mac1, src.len(), dst)
                        .map_err(TunnResult::Err)?;
                    return Err(TunnResult::WriteToNetwork(cookie_packet));
                }
            }
        }

        Ok(packet)
    }
}

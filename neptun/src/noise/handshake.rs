// Copyright (c) 2024 Nord Security. All rights reserved.
// Copyright (c) 2019-2024 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::{HandshakeInit, HandshakeResponse, PacketCookieReply};
use crate::noise::aead::{AeadKey, KEY_LEN, TAG_BYTES};
use crate::noise::cipher::Cipher;
use crate::noise::errors::WireGuardError;
use crate::noise::session::Session;
use crate::serialization::PubKey;
#[cfg(not(feature = "mock-instant"))]
use crate::sleepyinstant::Instant;
use crate::x25519;
use aead::{Aead, Payload};
use blake2::digest::consts::{U16, U24};
use blake2::digest::{FixedOutput, KeyInit};
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::XChaCha20Poly1305;
use rand_core::{CryptoRng, OsRng, RngCore};
use std::convert::{TryFrom, TryInto};
use std::time::{Duration, SystemTime};
use subtle::ConstantTimeEq;

#[cfg(feature = "mock-instant")]
use mock_instant::thread_local::Instant;

pub(crate) const LABEL_MAC1: &[u8; 8] = b"mac1----";
pub(crate) const LABEL_COOKIE: &[u8; 8] = b"cookie--";

const TIMESTAMP_LEN: usize = 12;

// initiator.chaining_key = HASH(CONSTRUCTION)
const CHACHA20_POLY1305_INITIAL_CHAIN_KEY: [u8; KEY_LEN] = [
    96, 226, 109, 174, 243, 39, 239, 192, 46, 195, 53, 226, 160, 37, 210, 208, 22, 235, 66, 6, 248,
    114, 119, 245, 45, 56, 209, 152, 139, 120, 205, 54,
];

// initiator.chaining_hash = HASH(initiator.chaining_key || IDENTIFIER)
const CHACHA20_POLY1305_INITIAL_CHAIN_HASH: [u8; KEY_LEN] = [
    34, 17, 179, 97, 8, 26, 197, 102, 105, 18, 67, 219, 69, 138, 213, 50, 45, 156, 108, 102, 34,
    147, 232, 183, 14, 225, 156, 101, 186, 7, 158, 243,
];

// initiator.chaining_key = HASH(CONSTRUCTION)
const AEGIS256_INITIAL_CHAIN_KEY: [u8; KEY_LEN] = [
    59, 204, 121, 249, 154, 15, 94, 120, 143, 89, 37, 94, 48, 31, 250, 248, 141, 232, 146, 150,
    212, 227, 172, 200, 66, 45, 71, 225, 142, 199, 61, 186,
];

// initiator.chaining_hash = HASH(initiator.chaining_key || IDENTIFIER)
const AEGIS256_INITIAL_CHAIN_HASH: [u8; KEY_LEN] = [
    36, 176, 214, 151, 97, 139, 221, 178, 66, 93, 179, 31, 180, 46, 218, 159, 125, 116, 40, 2, 202,
    250, 168, 88, 2, 58, 195, 80, 61, 17, 104, 138,
];

// initiator.chaining_key = HASH(CONSTRUCTION)
const AEGIS256X2_INITIAL_CHAIN_KEY: [u8; KEY_LEN] = [
    103, 231, 105, 60, 234, 28, 162, 135, 10, 247, 152, 132, 136, 160, 239, 0, 167, 101, 213, 118,
    82, 184, 140, 94, 196, 220, 74, 134, 253, 181, 2, 168,
];

// initiator.chaining_hash = HASH(initiator.chaining_key || IDENTIFIER)
const AEGIS256X2_INITIAL_CHAIN_HASH: [u8; KEY_LEN] = [
    132, 239, 177, 7, 19, 71, 217, 148, 160, 131, 164, 105, 107, 66, 224, 2, 167, 211, 149, 145,
    207, 223, 81, 240, 64, 201, 234, 96, 62, 162, 66, 229,
];

// initiator.chaining_key = HASH(CONSTRUCTION)
const AEGIS256X4_INITIAL_CHAIN_KEY: [u8; KEY_LEN] = [
    82, 144, 94, 212, 167, 17, 28, 105, 250, 55, 63, 128, 4, 125, 245, 195, 104, 247, 76, 87, 216,
    40, 193, 176, 84, 81, 184, 63, 46, 86, 12, 160,
];

// initiator.chaining_hash = HASH(initiator.chaining_key || IDENTIFIER)
const AEGIS256X4_INITIAL_CHAIN_HASH: [u8; KEY_LEN] = [
    226, 62, 11, 218, 86, 5, 172, 91, 138, 151, 131, 249, 76, 224, 107, 76, 254, 227, 33, 91, 188,
    164, 111, 23, 82, 85, 45, 118, 237, 237, 149, 240,
];

impl Cipher {
    fn initial_chain_key(self) -> [u8; KEY_LEN] {
        match self {
            Cipher::ChaCha20Poly1305 => CHACHA20_POLY1305_INITIAL_CHAIN_KEY,
            Cipher::Aegis256 => AEGIS256_INITIAL_CHAIN_KEY,
            Cipher::Aegis256X2 => AEGIS256X2_INITIAL_CHAIN_KEY,
            Cipher::Aegis256X4 => AEGIS256X4_INITIAL_CHAIN_KEY,
        }
    }

    fn initial_chain_hash(self) -> [u8; KEY_LEN] {
        match self {
            Cipher::ChaCha20Poly1305 => CHACHA20_POLY1305_INITIAL_CHAIN_HASH,
            Cipher::Aegis256 => AEGIS256_INITIAL_CHAIN_HASH,
            Cipher::Aegis256X2 => AEGIS256X2_INITIAL_CHAIN_HASH,
            Cipher::Aegis256X4 => AEGIS256X4_INITIAL_CHAIN_HASH,
        }
    }
}

#[inline]
pub(crate) fn b2s_hash(data1: &[u8], data2: &[u8]) -> [u8; 32] {
    let mut hash = Blake2s256::new();
    hash.update(data1);
    hash.update(data2);
    hash.finalize().into()
}

#[inline]
/// RFC 2401 HMAC+Blake2s, not to be confused with *keyed* Blake2s
pub(crate) fn b2s_hmac(key: &[u8], data1: &[u8]) -> Result<[u8; 32], WireGuardError> {
    use blake2::digest::Update;
    type HmacBlake2s = hmac::SimpleHmac<Blake2s256>;
    let mut hmac = HmacBlake2s::new_from_slice(key).map_err(|_| WireGuardError::InvalidLength)?;
    hmac.update(data1);
    Ok(hmac.finalize_fixed().into())
}

#[inline]
/// Like b2s_hmac, but chain data1 and data2 together
pub(crate) fn b2s_hmac2(
    key: &[u8],
    data1: &[u8],
    data2: &[u8],
) -> Result<[u8; 32], WireGuardError> {
    use blake2::digest::Update;
    type HmacBlake2s = hmac::SimpleHmac<Blake2s256>;
    let mut hmac = HmacBlake2s::new_from_slice(key).map_err(|_| WireGuardError::InvalidLength)?;
    hmac.update(data1);
    hmac.update(data2);
    Ok(hmac.finalize_fixed().into())
}

#[inline]
pub(crate) fn b2s_keyed_mac_16(key: &[u8], data1: &[u8]) -> Result<[u8; 16], WireGuardError> {
    let mut hmac =
        Blake2sMac::<U16>::new_from_slice(key).map_err(|_| WireGuardError::InvalidLength)?;
    blake2::digest::Update::update(&mut hmac, data1);
    Ok(hmac.finalize_fixed().into())
}

#[inline]
pub(crate) fn b2s_keyed_mac_16_2(
    key: &[u8],
    data1: &[u8],
    data2: &[u8],
) -> Result<[u8; 16], WireGuardError> {
    let mut hmac =
        Blake2sMac::<U16>::new_from_slice(key).map_err(|_| WireGuardError::InvalidLength)?;
    blake2::digest::Update::update(&mut hmac, data1);
    blake2::digest::Update::update(&mut hmac, data2);
    Ok(hmac.finalize_fixed().into())
}

pub(crate) fn b2s_mac_24(key: &[u8], data1: &[u8]) -> Result<[u8; 24], WireGuardError> {
    let mut hmac =
        Blake2sMac::<U24>::new_from_slice(key).map_err(|_| WireGuardError::InvalidLength)?;
    blake2::digest::Update::update(&mut hmac, data1);
    Ok(hmac.finalize_fixed().into())
}

#[inline]
fn aead_seal(
    cipher: Cipher,
    ciphertext: &mut [u8],
    key: &[u8; KEY_LEN],
    counter: u64,
    data: &[u8],
    aad: &[u8],
) -> Result<(), WireGuardError> {
    let (in_out, tag) = ciphertext
        .split_at_mut_checked(data.len())
        .and_then(|(c, t)| Some((c, <&mut [u8; TAG_BYTES]>::try_from(t).ok()?)))
        .ok_or(WireGuardError::InvalidLength)?;
    in_out.copy_from_slice(data);
    *tag = AeadKey::new(cipher, *key)?.seal_in_place(counter, aad, in_out)?;
    Ok(())
}

#[inline]
fn aead_open(
    cipher: Cipher,
    buffer: &mut [u8],
    key: &[u8; KEY_LEN],
    counter: u64,
    data: &[u8],
    aad: &[u8],
) -> Result<(), WireGuardError> {
    let (ciphertext, tag) = data
        .split_at_checked(buffer.len())
        .and_then(|(c, t)| Some((c, <&[u8; TAG_BYTES]>::try_from(t).ok()?)))
        .ok_or(WireGuardError::InvalidLength)?;
    buffer.copy_from_slice(ciphertext);
    AeadKey::new(cipher, *key)?.open_in_place(counter, aad, buffer, tag)
}

#[derive(Debug)]
/// This struct represents a 12 byte [Tai64N](https://cr.yp.to/libtai/tai64.html) timestamp
struct Tai64N {
    secs: u64,
    nano: u32,
}

#[derive(Debug)]
/// This struct computes a [Tai64N](https://cr.yp.to/libtai/tai64.html) timestamp from current system time
struct TimeStamper {
    duration_at_start: Duration,
    instant_at_start: Instant,
}

impl TimeStamper {
    /// Create a new TimeStamper
    pub fn new() -> Result<TimeStamper, WireGuardError> {
        Ok(TimeStamper {
            duration_at_start: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_err(|_| WireGuardError::SystemTimeError)?,
            instant_at_start: Instant::now(),
        })
    }

    /// Take time reading and generate a 12 byte timestamp
    #[allow(clippy::indexing_slicing)]
    pub fn stamp(&self) -> Result<[u8; 12], WireGuardError> {
        const TAI64_BASE: u64 = (1u64 << 62) + 37;
        let mut ext_stamp = [0u8; 12];
        let stamp = Instant::now().duration_since(self.instant_at_start) + self.duration_at_start;
        ext_stamp[0..8].copy_from_slice(&(stamp.as_secs() + TAI64_BASE).to_be_bytes());
        ext_stamp[8..12].copy_from_slice(&stamp.subsec_nanos().to_be_bytes());
        Ok(ext_stamp)
    }
}

impl Tai64N {
    /// A zeroed out timestamp
    fn zero() -> Tai64N {
        Tai64N { secs: 0, nano: 0 }
    }

    /// Parse a timestamp from a 12 byte u8 slice
    fn parse(buf: &[u8; 12]) -> Result<Tai64N, WireGuardError> {
        if buf.len() < 12 {
            return Err(WireGuardError::InvalidTai64nTimestamp);
        }

        let (sec_bytes, nano_bytes) = buf.split_at(std::mem::size_of::<u64>());
        let secs = u64::from_be_bytes(sec_bytes.try_into().map_err(|e| {
            tracing::error!("Error parsing timestamp {}", e);
            WireGuardError::InvalidTai64nTimestamp
        })?);
        let nano = u32::from_be_bytes(nano_bytes.try_into().map_err(|e| {
            tracing::error!("Error parsing timestamp {}", e);
            WireGuardError::InvalidTai64nTimestamp
        })?);

        // WireGuard does not actually expect tai64n timestamp, just monotonically increasing one
        //if secs < (1u64 << 62) || secs >= (1u64 << 63) {
        //    return Err(WireGuardError::InvalidTai64nTimestamp);
        //};
        //if nano >= 1_000_000_000 {
        //   return Err(WireGuardError::InvalidTai64nTimestamp);
        //}

        Ok(Tai64N { secs, nano })
    }

    /// Check if this timestamp represents a time that is chronologically after the time represented
    /// by the other timestamp
    pub fn after(&self, other: &Tai64N) -> bool {
        (self.secs > other.secs) || ((self.secs == other.secs) && (self.nano > other.nano))
    }
}

/// Parameters used by the noise protocol
struct NoiseParams {
    /// Our static public key
    static_public: x25519::PublicKey,
    /// Our static private key
    static_private: x25519::StaticSecret,
    /// Static public key of the other party
    peer_static_public: x25519::PublicKey,
    /// A shared key = DH(static_private, peer_static_public)
    static_shared: x25519::SharedSecret,
    /// A pre-computation of HASH("mac1----", peer_static_public) for this peer
    sending_mac1_key: [u8; KEY_LEN],
    /// An optional preshared key
    preshared_key: Option<[u8; KEY_LEN]>,
}

impl std::fmt::Debug for NoiseParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseParams")
            .field("static_public", &PubKey::from(self.static_public))
            .field("static_private", &"<redacted>")
            .field("peer_static_public", &PubKey::from(self.peer_static_public))
            .field("static_shared", &"<redacted>")
            .field("sending_mac1_key", &self.sending_mac1_key)
            // Secret key material: only whether one is set, never its bytes.
            .field("preshared_key", &self.preshared_key.map(|_| "<redacted>"))
            .finish()
    }
}

struct HandshakeInitSentState {
    local_index: u32,
    hash: [u8; KEY_LEN],
    chaining_key: [u8; KEY_LEN],
    ephemeral_private: x25519::ReusableSecret,
    time_sent: Instant,
    cipher: Cipher,
}

impl std::fmt::Debug for HandshakeInitSentState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HandshakeInitSentState")
            .field("local_index", &self.local_index)
            .field("hash", &self.hash)
            .field("chaining_key", &self.chaining_key)
            .field("ephemeral_private", &"<redacted>")
            .field("time_sent", &self.time_sent)
            .field("cipher", &self.cipher)
            .finish()
    }
}

#[derive(Debug)]
enum HandshakeState {
    /// No handshake in process
    None,
    /// We initiated the handshake
    InitSent(HandshakeInitSentState),
    /// Handshake initiated by peer
    InitReceived {
        hash: [u8; KEY_LEN],
        chaining_key: [u8; KEY_LEN],
        peer_ephemeral_public: x25519::PublicKey,
        peer_index: u32,
        cipher: Cipher,
    },
    /// Handshake was established too long ago (implies no handshake is in progress)
    Expired,
}

pub struct Handshake {
    params: NoiseParams,
    /// Index of the next session
    next_index: u32,
    /// Allow to have two outgoing handshakes in flight, because sometimes we may receive a delayed response to a handshake with bad networks
    previous: HandshakeState,
    /// Current handshake state
    state: HandshakeState,
    cookies: Cookies,
    /// The timestamp of the last handshake we received
    last_handshake_timestamp: Tai64N,
    // TODO: make TimeStamper a singleton
    stamper: TimeStamper,
    pub(super) last_rtt: Option<u32>,
}

#[derive(Default)]
struct Cookies {
    last_mac1: Option<[u8; 16]>,
    index: u32,
    write_cookie: Option<[u8; 16]>,
}

pub struct HalfHandshake {
    pub peer_index: u32,
    pub peer_static_public: [u8; 32],
}

// Deliberately not derived: a derived Debug would print the whole peer key.
impl std::fmt::Debug for HalfHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HalfHandshake")
            .field("peer_index", &self.peer_index)
            .field("peer_static_public", &PubKey::from(self.peer_static_public))
            .finish()
    }
}

pub fn parse_handshake_anon(
    static_private: &x25519::StaticSecret,
    static_public: &x25519::PublicKey,
    packet: &HandshakeInit,
) -> Result<HalfHandshake, WireGuardError> {
    let peer_index = packet.sender_idx;
    // initiator.chaining_key = HASH(CONSTRUCTION)
    let mut chaining_key = packet.cipher.initial_chain_key();
    // initiator.hash = HASH(HASH(initiator.chaining_key || IDENTIFIER) || responder.static_public)
    let mut hash = packet.cipher.initial_chain_hash();
    hash = b2s_hash(&hash, static_public.as_bytes());
    // msg.unencrypted_ephemeral = DH_PUBKEY(initiator.ephemeral_private)
    let peer_ephemeral_public = x25519::PublicKey::from(*packet.unencrypted_ephemeral);
    // initiator.hash = HASH(initiator.hash || msg.unencrypted_ephemeral)
    hash = b2s_hash(&hash, peer_ephemeral_public.as_bytes());
    // temp = HMAC(initiator.chaining_key, msg.unencrypted_ephemeral)
    // initiator.chaining_key = HMAC(temp, 0x1)
    chaining_key = b2s_hmac(
        &b2s_hmac(&chaining_key, peer_ephemeral_public.as_bytes())?,
        &[0x01],
    )?;
    // temp = HMAC(initiator.chaining_key, DH(initiator.ephemeral_private, responder.static_public))
    let ephemeral_shared = static_private.diffie_hellman(&peer_ephemeral_public);
    let temp = b2s_hmac(&chaining_key, &ephemeral_shared.to_bytes())?;
    // initiator.chaining_key = HMAC(temp, 0x1)
    chaining_key = b2s_hmac(&temp, &[0x01])?;
    // key = HMAC(temp, initiator.chaining_key || 0x2)
    let key = b2s_hmac2(&temp, &chaining_key, &[0x02])?;

    let mut peer_static_public = [0u8; KEY_LEN];
    // msg.encrypted_static = AEAD(key, 0, initiator.static_public, initiator.hash)
    aead_open(
        packet.cipher,
        &mut peer_static_public,
        &key,
        0,
        packet.encrypted_static,
        &hash,
    )?;

    Ok(HalfHandshake {
        peer_index,
        peer_static_public,
    })
}

impl NoiseParams {
    /// New noise params struct from our secret key, peers public key, and optional preshared key
    fn new(
        static_private: x25519::StaticSecret,
        static_public: x25519::PublicKey,
        peer_static_public: x25519::PublicKey,
        preshared_key: Option<[u8; 32]>,
    ) -> Result<NoiseParams, WireGuardError> {
        let static_shared = static_private.diffie_hellman(&peer_static_public);

        let initial_sending_mac_key = b2s_hash(LABEL_MAC1, peer_static_public.as_bytes());

        Ok(NoiseParams {
            static_public,
            static_private,
            peer_static_public,
            static_shared,
            sending_mac1_key: initial_sending_mac_key,
            preshared_key,
        })
    }

    /// Set a new private key
    fn set_static_private(
        &mut self,
        static_private: x25519::StaticSecret,
        static_public: x25519::PublicKey,
    ) -> Result<(), WireGuardError> {
        // Check that the public key indeed matches the private key
        let check_key = x25519::PublicKey::from(&static_private);
        assert_eq!(check_key.as_bytes(), static_public.as_bytes());

        self.static_private = static_private;
        self.static_public = static_public;

        self.static_shared = self.static_private.diffie_hellman(&self.peer_static_public);
        Ok(())
    }
}

impl Handshake {
    pub(crate) fn new(
        static_private: x25519::StaticSecret,
        static_public: x25519::PublicKey,
        peer_static_public: x25519::PublicKey,
        global_idx: u32,
        preshared_key: Option<[u8; 32]>,
    ) -> Result<Handshake, WireGuardError> {
        let params = NoiseParams::new(
            static_private,
            static_public,
            peer_static_public,
            preshared_key,
        )?;

        Ok(Handshake {
            params,
            next_index: global_idx,
            previous: HandshakeState::None,
            state: HandshakeState::None,
            last_handshake_timestamp: Tai64N::zero(),
            stamper: TimeStamper::new()?,
            cookies: Default::default(),
            last_rtt: None,
        })
    }

    pub(crate) fn is_in_progress(&self) -> bool {
        !matches!(self.state, HandshakeState::None | HandshakeState::Expired)
    }

    pub(crate) fn clear_in_progress(&mut self) {
        self.previous = HandshakeState::None;
        self.state = HandshakeState::None;
    }

    pub(crate) fn timer(&self) -> Option<Instant> {
        match self.state {
            HandshakeState::InitSent(HandshakeInitSentState { time_sent, .. }) => Some(time_sent),
            _ => None,
        }
    }

    pub(crate) fn set_expired(&mut self) {
        self.previous = HandshakeState::Expired;
        self.state = HandshakeState::Expired;
    }

    pub(crate) fn is_expired(&self) -> bool {
        matches!(self.state, HandshakeState::Expired)
    }

    pub(crate) fn has_cookie(&self) -> bool {
        self.cookies.write_cookie.is_some()
    }

    pub(crate) fn clear_cookie(&mut self) {
        self.cookies.write_cookie = None;
    }

    // The index used is 24 bits for peer index, allowing for 16M active peers per server and 8 bits for cyclic session index
    fn inc_index(&mut self) -> u32 {
        let index = self.next_index;
        let idx8 = index as u8;
        self.next_index = (index & !0xff) | u32::from(idx8.wrapping_add(1));
        self.next_index
    }

    pub(crate) fn set_static_private(
        &mut self,
        private_key: x25519::StaticSecret,
        public_key: x25519::PublicKey,
    ) -> Result<(), WireGuardError> {
        self.params.set_static_private(private_key, public_key)
    }

    pub(crate) fn set_preshared_key(&mut self, preshared_key: Option<[u8; 32]>) {
        self.params.preshared_key = preshared_key;
    }

    pub(super) fn receive_handshake_initialization<'a>(
        &mut self,
        packet: HandshakeInit,
        dst: &'a mut [u8],
    ) -> Result<(&'a mut [u8], Session), WireGuardError> {
        self.receive_handshake_initialization_with(packet, dst, OsRng)
    }

    fn receive_handshake_initialization_with<'a>(
        &mut self,
        packet: HandshakeInit,
        dst: &'a mut [u8],
        rng: impl RngCore + CryptoRng,
    ) -> Result<(&'a mut [u8], Session), WireGuardError> {
        // initiator.chaining_key = HASH(CONSTRUCTION)
        let mut chaining_key = packet.cipher.initial_chain_key();
        // initiator.hash = HASH(HASH(initiator.chaining_key || IDENTIFIER) || responder.static_public)
        let mut hash = packet.cipher.initial_chain_hash();
        hash = b2s_hash(&hash, self.params.static_public.as_bytes());
        // msg.sender_index = little_endian(initiator.sender_index)
        let peer_index = packet.sender_idx;
        // msg.unencrypted_ephemeral = DH_PUBKEY(initiator.ephemeral_private)
        let peer_ephemeral_public = x25519::PublicKey::from(*packet.unencrypted_ephemeral);
        // initiator.hash = HASH(initiator.hash || msg.unencrypted_ephemeral)
        hash = b2s_hash(&hash, peer_ephemeral_public.as_bytes());
        // temp = HMAC(initiator.chaining_key, msg.unencrypted_ephemeral)
        // initiator.chaining_key = HMAC(temp, 0x1)
        chaining_key = b2s_hmac(
            &b2s_hmac(&chaining_key, peer_ephemeral_public.as_bytes())?,
            &[0x01],
        )?;
        // temp = HMAC(initiator.chaining_key, DH(initiator.ephemeral_private, responder.static_public))
        let ephemeral_shared = self
            .params
            .static_private
            .diffie_hellman(&peer_ephemeral_public);
        let temp = b2s_hmac(&chaining_key, &ephemeral_shared.to_bytes())?;
        // initiator.chaining_key = HMAC(temp, 0x1)
        chaining_key = b2s_hmac(&temp, &[0x01])?;
        // key = HMAC(temp, initiator.chaining_key || 0x2)
        let key = b2s_hmac2(&temp, &chaining_key, &[0x02])?;

        let mut peer_static_public_decrypted = [0u8; KEY_LEN];
        // msg.encrypted_static = AEAD(key, 0, initiator.static_public, initiator.hash)
        aead_open(
            packet.cipher,
            &mut peer_static_public_decrypted,
            &key,
            0,
            packet.encrypted_static,
            &hash,
        )?;

        if self
            .params
            .peer_static_public
            .as_bytes()
            .ct_ne(&peer_static_public_decrypted)
            .into()
        {
            return Err(WireGuardError::WrongKey);
        }

        // initiator.hash = HASH(initiator.hash || msg.encrypted_static)
        hash = b2s_hash(&hash, packet.encrypted_static);
        // temp = HMAC(initiator.chaining_key, DH(initiator.static_private, responder.static_public))
        let temp = b2s_hmac(&chaining_key, self.params.static_shared.as_bytes())?;
        // initiator.chaining_key = HMAC(temp, 0x1)
        chaining_key = b2s_hmac(&temp, &[0x01])?;
        // key = HMAC(temp, initiator.chaining_key || 0x2)
        let key = b2s_hmac2(&temp, &chaining_key, &[0x02])?;
        // msg.encrypted_timestamp = AEAD(key, 0, TAI64N(), initiator.hash)
        let mut timestamp = [0u8; TIMESTAMP_LEN];
        aead_open(
            packet.cipher,
            &mut timestamp,
            &key,
            0,
            packet.encrypted_timestamp,
            &hash,
        )?;

        let timestamp = Tai64N::parse(&timestamp)?;
        if !timestamp.after(&self.last_handshake_timestamp) {
            // Possibly a replay
            return Err(WireGuardError::WrongTai64nTimestamp);
        }
        self.last_handshake_timestamp = timestamp;

        // initiator.hash = HASH(initiator.hash || msg.encrypted_timestamp)
        hash = b2s_hash(&hash, packet.encrypted_timestamp);

        self.previous = std::mem::replace(
            &mut self.state,
            HandshakeState::InitReceived {
                chaining_key,
                hash,
                peer_ephemeral_public,
                peer_index,
                cipher: packet.cipher,
            },
        );

        self.format_handshake_response(dst, rng)
    }

    pub(super) fn receive_handshake_response(
        &mut self,
        packet: HandshakeResponse,
    ) -> Result<Session, WireGuardError> {
        // Check if there is a handshake awaiting a response and return the correct one
        let (state, is_previous) = match (&self.state, &self.previous) {
            (HandshakeState::InitSent(s), _) if s.local_index == packet.receiver_idx => (s, false),
            (_, HandshakeState::InitSent(s)) if s.local_index == packet.receiver_idx => (s, true),
            _ => return Err(WireGuardError::UnexpectedPacket),
        };

        let peer_index = packet.sender_idx;
        let local_index = state.local_index;

        let unencrypted_ephemeral = x25519::PublicKey::from(*packet.unencrypted_ephemeral);
        // msg.unencrypted_ephemeral = DH_PUBKEY(responder.ephemeral_private)
        // responder.hash = HASH(responder.hash || msg.unencrypted_ephemeral)
        let mut hash = b2s_hash(&state.hash, unencrypted_ephemeral.as_bytes());
        // temp = HMAC(responder.chaining_key, msg.unencrypted_ephemeral)
        let temp = b2s_hmac(&state.chaining_key, unencrypted_ephemeral.as_bytes())?;
        // responder.chaining_key = HMAC(temp, 0x1)
        let mut chaining_key = b2s_hmac(&temp, &[0x01])?;
        // temp = HMAC(responder.chaining_key, DH(responder.ephemeral_private, initiator.ephemeral_public))
        let ephemeral_shared = state
            .ephemeral_private
            .diffie_hellman(&unencrypted_ephemeral);
        let temp = b2s_hmac(&chaining_key, &ephemeral_shared.to_bytes())?;
        // responder.chaining_key = HMAC(temp, 0x1)
        chaining_key = b2s_hmac(&temp, &[0x01])?;
        // temp = HMAC(responder.chaining_key, DH(responder.ephemeral_private, initiator.static_public))
        let temp = b2s_hmac(
            &chaining_key,
            &self
                .params
                .static_private
                .diffie_hellman(&unencrypted_ephemeral)
                .to_bytes(),
        )?;
        // responder.chaining_key = HMAC(temp, 0x1)
        chaining_key = b2s_hmac(&temp, &[0x01])?;
        // temp = HMAC(responder.chaining_key, preshared_key)
        let temp = b2s_hmac(
            &chaining_key,
            &self.params.preshared_key.unwrap_or([0u8; 32])[..],
        )?;
        // responder.chaining_key = HMAC(temp, 0x1)
        chaining_key = b2s_hmac(&temp, &[0x01])?;
        // temp2 = HMAC(temp, responder.chaining_key || 0x2)
        let temp2 = b2s_hmac2(&temp, &chaining_key, &[0x02])?;
        // key = HMAC(temp, temp2 || 0x3)
        let key = b2s_hmac2(&temp, &temp2, &[0x03])?;
        // responder.hash = HASH(responder.hash || temp2)
        hash = b2s_hash(&hash, &temp2);
        // msg.encrypted_nothing = AEAD(key, 0, [empty], responder.hash)
        aead_open(
            state.cipher,
            &mut [],
            &key,
            0,
            packet.encrypted_nothing,
            &hash,
        )?;

        // responder.hash = HASH(responder.hash || msg.encrypted_nothing)
        // hash = b2s_hash(hash, buf[ENC_NOTHING_OFF..ENC_NOTHING_OFF + ENC_NOTHING_SZ]);

        // Derive keys
        // temp1 = HMAC(initiator.chaining_key, [empty])
        // temp2 = HMAC(temp1, 0x1)
        // temp3 = HMAC(temp1, temp2 || 0x2)
        // initiator.sending_key = temp2
        // initiator.receiving_key = temp3
        // initiator.sending_key_counter = 0
        // initiator.receiving_key_counter = 0
        let temp1 = b2s_hmac(&chaining_key, &[])?;
        let temp2 = b2s_hmac(&temp1, &[0x01])?;
        let temp3 = b2s_hmac2(&temp1, &temp2, &[0x02])?;

        let rtt_time = Instant::now().duration_since(state.time_sent);
        self.last_rtt = Some(rtt_time.as_millis() as u32);

        let cipher = state.cipher;

        if is_previous {
            self.previous = HandshakeState::None;
        } else {
            self.state = HandshakeState::None;
        }
        Session::new(local_index, peer_index, temp3, temp2, cipher)
    }

    pub(super) fn receive_cookie_reply(
        &mut self,
        packet: PacketCookieReply,
    ) -> Result<(), WireGuardError> {
        let mac1 = match self.cookies.last_mac1 {
            Some(mac) => mac,
            None => {
                return Err(WireGuardError::UnexpectedPacket);
            }
        };

        let local_index = self.cookies.index;
        if packet.receiver_idx != local_index {
            return Err(WireGuardError::WrongIndex);
        }
        // msg.encrypted_cookie = XAEAD(HASH(LABEL_COOKIE || responder.static_public), msg.nonce, cookie, last_received_msg.mac1)
        let key = b2s_hash(LABEL_COOKIE, self.params.peer_static_public.as_bytes()); // TODO: pre-compute

        let payload = Payload {
            aad: mac1.get(0..16).ok_or(WireGuardError::InvalidIndex)?,
            msg: packet.encrypted_cookie,
        };
        let plaintext = XChaCha20Poly1305::new_from_slice(&key)
            .map_err(|_| WireGuardError::InvalidAeadTag)?
            .decrypt(
                packet
                    .nonce
                    .try_into()
                    .map_err(|_| WireGuardError::InvalidPacket)?,
                payload,
            )
            .map_err(|_| WireGuardError::InvalidAeadTag)?;

        let cookie = plaintext
            .try_into()
            .map_err(|_| WireGuardError::InvalidPacket)?;
        self.cookies.write_cookie = Some(cookie);
        Ok(())
    }

    // Compute and append mac1 and mac2 to a handshake message
    fn append_mac1_and_mac2<'a>(
        &mut self,
        local_index: u32,
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        let mac1_off = dst.len() - 32;
        let mac2_off = dst.len() - 16;

        // msg.mac1 = MAC(HASH(LABEL_MAC1 || responder.static_public), msg[0:offsetof(msg.mac1)])
        let msg_mac1 = b2s_keyed_mac_16(
            &self.params.sending_mac1_key,
            dst.get(..mac1_off).ok_or(WireGuardError::InvalidIndex)?,
        )?;

        dst.get_mut(mac1_off..mac2_off)
            .ok_or(WireGuardError::InvalidIndex)?
            .copy_from_slice(&msg_mac1[..]);

        //msg.mac2 = MAC(initiator.last_received_cookie, msg[0:offsetof(msg.mac2)])
        let msg_mac2: [u8; 16] = if let Some(cookie) = self.cookies.write_cookie {
            b2s_keyed_mac_16(
                &cookie,
                dst.get(..mac2_off).ok_or(WireGuardError::InvalidIndex)?,
            )?
        } else {
            [0u8; 16]
        };

        dst.get_mut(mac2_off..)
            .ok_or(WireGuardError::InvalidIndex)?
            .copy_from_slice(&msg_mac2[..]);

        self.cookies.index = local_index;
        self.cookies.last_mac1 = Some(msg_mac1);
        Ok(dst)
    }

    pub(super) fn format_handshake_initiation<'a>(
        &mut self,
        dst: &'a mut [u8],
        cipher: Cipher,
    ) -> Result<&'a mut [u8], WireGuardError> {
        let timestamp = self.stamper.stamp()?;
        self.format_handshake_initiation_with(dst, cipher, OsRng, timestamp)
    }

    fn format_handshake_initiation_with<'a>(
        &mut self,
        dst: &'a mut [u8],
        cipher: Cipher,
        rng: impl RngCore + CryptoRng,
        timestamp: [u8; TIMESTAMP_LEN],
    ) -> Result<&'a mut [u8], WireGuardError> {
        if dst.len() < super::HANDSHAKE_INIT_SZ as usize {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }

        let (message_type, rest) = dst.split_at_mut(4);
        let (sender_index, rest) = rest.split_at_mut(4);
        let (unencrypted_ephemeral, rest) = rest.split_at_mut(32);
        let (encrypted_static, rest) = rest.split_at_mut(32 + 16);
        let (encrypted_timestamp, _) = rest.split_at_mut(12 + 16);

        let local_index = self.inc_index();

        // initiator.chaining_key = HASH(CONSTRUCTION)
        let mut chaining_key = cipher.initial_chain_key();
        // initiator.hash = HASH(HASH(initiator.chaining_key || IDENTIFIER) || responder.static_public)
        let mut hash = cipher.initial_chain_hash();
        hash = b2s_hash(&hash, self.params.peer_static_public.as_bytes());
        // initiator.ephemeral_private = DH_GENERATE()
        let ephemeral_private = x25519::ReusableSecret::random_from_rng(rng);
        // msg.message_type = 1
        // msg.reserved_zero_with_cipher_id = { 0, 0, cipher_id }
        message_type.copy_from_slice(&[super::HANDSHAKE_INIT, 0, 0, cipher.wire_id()]);
        // msg.sender_index = little_endian(initiator.sender_index)
        sender_index.copy_from_slice(&local_index.to_le_bytes());
        // msg.unencrypted_ephemeral = DH_PUBKEY(initiator.ephemeral_private)
        unencrypted_ephemeral
            .copy_from_slice(x25519::PublicKey::from(&ephemeral_private).as_bytes());
        // initiator.hash = HASH(initiator.hash || msg.unencrypted_ephemeral)
        hash = b2s_hash(&hash, unencrypted_ephemeral);
        // temp = HMAC(initiator.chaining_key, msg.unencrypted_ephemeral)
        // initiator.chaining_key = HMAC(temp, 0x1)
        chaining_key = b2s_hmac(&b2s_hmac(&chaining_key, unencrypted_ephemeral)?, &[0x01])?;
        // temp = HMAC(initiator.chaining_key, DH(initiator.ephemeral_private, responder.static_public))
        let ephemeral_shared = ephemeral_private.diffie_hellman(&self.params.peer_static_public);
        let temp = b2s_hmac(&chaining_key, &ephemeral_shared.to_bytes())?;
        // initiator.chaining_key = HMAC(temp, 0x1)
        chaining_key = b2s_hmac(&temp, &[0x01])?;
        // key = HMAC(temp, initiator.chaining_key || 0x2)
        let key = b2s_hmac2(&temp, &chaining_key, &[0x02])?;
        // msg.encrypted_static = AEAD(key, 0, initiator.static_public, initiator.hash)
        aead_seal(
            cipher,
            encrypted_static,
            &key,
            0,
            self.params.static_public.as_bytes(),
            &hash,
        )?;
        // initiator.hash = HASH(initiator.hash || msg.encrypted_static)
        hash = b2s_hash(&hash, encrypted_static);
        // temp = HMAC(initiator.chaining_key, DH(initiator.static_private, responder.static_public))
        let temp = b2s_hmac(&chaining_key, self.params.static_shared.as_bytes())?;
        // initiator.chaining_key = HMAC(temp, 0x1)
        chaining_key = b2s_hmac(&temp, &[0x01])?;
        // key = HMAC(temp, initiator.chaining_key || 0x2)
        let key = b2s_hmac2(&temp, &chaining_key, &[0x02])?;
        // msg.encrypted_timestamp = AEAD(key, 0, TAI64N(), initiator.hash)
        aead_seal(cipher, encrypted_timestamp, &key, 0, &timestamp, &hash)?;
        // initiator.hash = HASH(initiator.hash || msg.encrypted_timestamp)
        hash = b2s_hash(&hash, encrypted_timestamp);

        let time_now = Instant::now();
        self.previous = std::mem::replace(
            &mut self.state,
            HandshakeState::InitSent(HandshakeInitSentState {
                local_index,
                chaining_key,
                hash,
                ephemeral_private,
                time_sent: time_now,
                cipher,
            }),
        );

        self.append_mac1_and_mac2(
            local_index,
            dst.get_mut(..super::HANDSHAKE_INIT_SZ as usize)
                .ok_or(WireGuardError::InvalidIndex)?,
        )
    }

    fn format_handshake_response<'a>(
        &mut self,
        dst: &'a mut [u8],
        rng: impl RngCore + CryptoRng,
    ) -> Result<(&'a mut [u8], Session), WireGuardError> {
        if dst.len() < super::HANDSHAKE_RESP_SZ as usize {
            return Err(WireGuardError::DestinationBufferTooSmall);
        }

        let state = std::mem::replace(&mut self.state, HandshakeState::None);
        let (mut chaining_key, mut hash, peer_ephemeral_public, peer_index, cipher) = match state {
            HandshakeState::InitReceived {
                chaining_key,
                hash,
                peer_ephemeral_public,
                peer_index,
                cipher,
            } => (
                chaining_key,
                hash,
                peer_ephemeral_public,
                peer_index,
                cipher,
            ),
            _ => {
                tracing::error!(
                    peer = %PubKey::from(self.params.peer_static_public),
                    "Unexpected attempt to call send_handshake_response"
                );
                return Err(WireGuardError::UnexpectedPacket);
            }
        };

        let (message_type, rest) = dst.split_at_mut(4);
        let (sender_index, rest) = rest.split_at_mut(4);
        let (receiver_index, rest) = rest.split_at_mut(4);
        let (unencrypted_ephemeral, rest) = rest.split_at_mut(32);
        let (encrypted_nothing, _) = rest.split_at_mut(16);

        // responder.ephemeral_private = DH_GENERATE()
        let ephemeral_private = x25519::ReusableSecret::random_from_rng(rng);
        let local_index = self.inc_index();
        // msg.message_type = 2
        // msg.reserved_zero = { 0, 0, 0 }
        message_type.copy_from_slice(&[super::HANDSHAKE_RESP, 0, 0, 0]);
        // msg.sender_index = little_endian(responder.sender_index)
        sender_index.copy_from_slice(&local_index.to_le_bytes());
        // msg.receiver_index = little_endian(initiator.sender_index)
        receiver_index.copy_from_slice(&peer_index.to_le_bytes());
        // msg.unencrypted_ephemeral = DH_PUBKEY(initiator.ephemeral_private)
        unencrypted_ephemeral
            .copy_from_slice(x25519::PublicKey::from(&ephemeral_private).as_bytes());
        // responder.hash = HASH(responder.hash || msg.unencrypted_ephemeral)
        hash = b2s_hash(&hash, unencrypted_ephemeral);
        // temp = HMAC(responder.chaining_key, msg.unencrypted_ephemeral)
        let temp = b2s_hmac(&chaining_key, unencrypted_ephemeral)?;
        // responder.chaining_key = HMAC(temp, 0x1)
        chaining_key = b2s_hmac(&temp, &[0x01])?;
        // temp = HMAC(responder.chaining_key, DH(responder.ephemeral_private, initiator.ephemeral_public))
        let ephemeral_shared = ephemeral_private.diffie_hellman(&peer_ephemeral_public);
        let temp = b2s_hmac(&chaining_key, &ephemeral_shared.to_bytes())?;
        // responder.chaining_key = HMAC(temp, 0x1)
        chaining_key = b2s_hmac(&temp, &[0x01])?;
        // temp = HMAC(responder.chaining_key, DH(responder.ephemeral_private, initiator.static_public))
        let temp = b2s_hmac(
            &chaining_key,
            &ephemeral_private
                .diffie_hellman(&self.params.peer_static_public)
                .to_bytes(),
        )?;
        // responder.chaining_key = HMAC(temp, 0x1)
        chaining_key = b2s_hmac(&temp, &[0x01])?;
        // temp = HMAC(responder.chaining_key, preshared_key)
        let temp = b2s_hmac(
            &chaining_key,
            &self.params.preshared_key.unwrap_or([0u8; 32])[..],
        )?;
        // responder.chaining_key = HMAC(temp, 0x1)
        chaining_key = b2s_hmac(&temp, &[0x01])?;
        // temp2 = HMAC(temp, responder.chaining_key || 0x2)
        let temp2 = b2s_hmac2(&temp, &chaining_key, &[0x02])?;
        // key = HMAC(temp, temp2 || 0x3)
        let key = b2s_hmac2(&temp, &temp2, &[0x03])?;
        // responder.hash = HASH(responder.hash || temp2)
        hash = b2s_hash(&hash, &temp2);
        // msg.encrypted_nothing = AEAD(key, 0, [empty], responder.hash)
        aead_seal(cipher, encrypted_nothing, &key, 0, &[], &hash)?;

        // Derive keys
        // temp1 = HMAC(initiator.chaining_key, [empty])
        // temp2 = HMAC(temp1, 0x1)
        // temp3 = HMAC(temp1, temp2 || 0x2)
        // initiator.sending_key = temp2
        // initiator.receiving_key = temp3
        // initiator.sending_key_counter = 0
        // initiator.receiving_key_counter = 0
        let temp1 = b2s_hmac(&chaining_key, &[])?;
        let temp2 = b2s_hmac(&temp1, &[0x01])?;
        let temp3 = b2s_hmac2(&temp1, &temp2, &[0x02])?;

        let dst = self.append_mac1_and_mac2(
            local_index,
            dst.get_mut(..super::HANDSHAKE_RESP_SZ as usize)
                .ok_or(WireGuardError::InvalidIndex)?,
        )?;

        Ok((
            dst,
            Session::new(local_index, peer_index, temp2, temp3, cipher)?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::{Packet, Tunn, HANDSHAKE_INIT_SZ, HANDSHAKE_RESP_SZ};

    #[test]
    fn symmetric_seal_open() {
        let aad: [u8; 32] = Default::default();
        let key: [u8; 32] = Default::default();
        let counter = 0;
        let plaintext: [u8; KEY_LEN] = std::array::from_fn(|i| i as u8);

        for cipher in Cipher::ALL {
            let mut encrypted_nothing: [u8; TAG_BYTES] = Default::default();
            aead_seal(*cipher, &mut encrypted_nothing, &key, counter, &[], &aad).unwrap();
            aead_open(*cipher, &mut [], &key, counter, &encrypted_nothing, &aad).unwrap_or_else(
                |e| panic!("{:?}: should open what we just sealed: {:?}", cipher, e),
            );

            let mut encrypted = [0u8; KEY_LEN + TAG_BYTES];
            aead_seal(*cipher, &mut encrypted, &key, counter, &plaintext, &aad).unwrap();
            let mut decrypted = [0u8; KEY_LEN];
            aead_open(*cipher, &mut decrypted, &key, counter, &encrypted, &aad).unwrap_or_else(
                |e| panic!("{:?}: should open what we just sealed: {:?}", cipher, e),
            );
            assert_eq!(decrypted, plaintext, "{:?}", cipher);
        }
    }

    #[test]
    fn aead_open_erases_buffer_on_error() {
        let aad: [u8; 32] = Default::default();
        let key: [u8; 32] = Default::default();
        let counter = 0;
        let plaintext: [u8; KEY_LEN] = std::array::from_fn(|i| i as u8);

        for cipher in Cipher::ALL {
            let mut encrypted = [0u8; KEY_LEN + TAG_BYTES];
            aead_seal(*cipher, &mut encrypted, &key, counter, &plaintext, &aad).unwrap();

            // Corrupt the AEAD tag
            encrypted[KEY_LEN] ^= 1;

            let mut decrypted = [0xffu8; KEY_LEN];
            let result = aead_open(*cipher, &mut decrypted, &key, counter, &encrypted, &aad);

            assert!(
                matches!(result, Err(WireGuardError::InvalidAeadTag)),
                "{:?}",
                cipher
            );
            assert_eq!(decrypted, [0u8; KEY_LEN], "{:?}", cipher);
        }
    }

    const INITIATOR_INDEX: u32 = 0xaabbcc01;
    const RESPONDER_INDEX: u32 = 0x11223301;

    const INITIATOR_STATIC_PRIVATE: &str =
        "1011111111111111111111111111111111111111111111111111111111111151";
    const INITIATOR_STATIC_PUBLIC: &str =
        "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13";
    const RESPONDER_STATIC_PRIVATE: &str =
        "2022222222222222222222222222222222222222222222222222222222222262";
    const RESPONDER_STATIC_PUBLIC: &str =
        "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20";
    const INITIATOR_EPHEMERAL_PRIVATE: &str =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e5f";
    const RESPONDER_EPHEMERAL_PRIVATE: &str =
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e7f";
    const TIMESTAMP: &str = "400000006789abcd00000000";

    struct FixedKey([u8; KEY_LEN]);

    impl RngCore for FixedKey {
        fn next_u32(&mut self) -> u32 {
            unimplemented!()
        }
        fn next_u64(&mut self) -> u64 {
            unimplemented!()
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.copy_from_slice(&self.0);
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for FixedKey {}

    fn key_bytes(hex_key: &str) -> [u8; KEY_LEN] {
        hex::decode(hex_key).unwrap().try_into().unwrap()
    }

    fn handshake(
        private_key: &str,
        public_key: &str,
        peer_public_key: &str,
        index: u32,
    ) -> Handshake {
        Handshake::new(
            x25519::StaticSecret::from(key_bytes(private_key)),
            x25519::PublicKey::from(key_bytes(public_key)),
            x25519::PublicKey::from(key_bytes(peer_public_key)),
            // subtract 1, so that we get the value of `index` after inc_index() increments this by one
            index - 1,
            None,
        )
        .unwrap()
    }

    fn assert_handshake_init_test_vector(cipher: Cipher, expected_init: &str) {
        let timestamp = hex::decode(TIMESTAMP).unwrap().try_into().unwrap();
        let mut dst = vec![0u8; HANDSHAKE_INIT_SZ as usize];
        let rng = FixedKey(key_bytes(INITIATOR_EPHEMERAL_PRIVATE));
        let mut initiator_handshake = handshake(
            INITIATOR_STATIC_PRIVATE,
            INITIATOR_STATIC_PUBLIC,
            RESPONDER_STATIC_PUBLIC,
            INITIATOR_INDEX,
        );

        let init = initiator_handshake
            .format_handshake_initiation_with(&mut dst, cipher, rng, timestamp)
            .unwrap();
        assert_eq!(hex::encode(init), expected_init);
    }

    fn assert_handshake_resp_test_vector(init: &str, expected_resp: &str) {
        let init = hex::decode(init).unwrap();
        let Ok(Packet::HandshakeInit(packet)) = Tunn::parse_incoming_packet(&init) else {
            panic!("not a handshake initiation");
        };
        let mut dst = vec![0u8; HANDSHAKE_RESP_SZ as usize];
        let rng = FixedKey(key_bytes(RESPONDER_EPHEMERAL_PRIVATE));
        let mut responder_handshake = handshake(
            RESPONDER_STATIC_PRIVATE,
            RESPONDER_STATIC_PUBLIC,
            INITIATOR_STATIC_PUBLIC,
            RESPONDER_INDEX,
        );

        let (resp, _) = responder_handshake
            .receive_handshake_initialization_with(packet, &mut dst, rng)
            .unwrap();
        assert_eq!(hex::encode(resp), expected_resp);
    }

    #[test]
    fn aegis256_handshake_test_vector() {
        const AEGIS256_HANDSHAKE_INIT: &str = concat!(
            "0100000101ccbbaa8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1a",
            "d1ba6f3e2138285f4535afd2a34b81a0d5c2de3d33a9c27fdc11af9fda7ce331",
            "753aa42c6adaaacde6078eb8f905ae4d4ffd3465d0f060211844176154c23be6",
            "fa9ea84c25f6cdee72457dca549969b2e025f50ff5a9531db8a1bcaf83ab51ad",
            "9fdb2db700000000000000000000000000000000",
        );
        const AEGIS256_HANDSHAKE_RESP: &str = concat!(
            "020000000133221101ccbbaa358072d6365880d1aeea329adf9121383851ed21",
            "a28e3b75e965d0d2cd166254a20b73fc6b71e65649cf24e32c199da99e7d9d9f",
            "f609d2c315172966620d377300000000000000000000000000000000",
        );
        assert_handshake_init_test_vector(Cipher::Aegis256, AEGIS256_HANDSHAKE_INIT);
        assert_handshake_resp_test_vector(AEGIS256_HANDSHAKE_INIT, AEGIS256_HANDSHAKE_RESP);
    }

    #[test]
    fn aegis256x2_handshake_test_vector() {
        const AEGIS256X2_HANDSHAKE_INIT: &str = concat!(
            "0100000201ccbbaa8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1a",
            "d1ba6f3e2138285f9f9becd4b681ef91bd2766e9b6e3d407b73ef2b66c6cfbae",
            "7d1e2ee83de541a3746cd24579797d3871f9d5554b4be20c87ae1cd359932faf",
            "32ebca7e16dde4fb07715ef1b8fde615300a528d4d0c2e14243242dc78aaf726",
            "b9f7aa0f00000000000000000000000000000000",
        );
        const AEGIS256X2_HANDSHAKE_RESP: &str = concat!(
            "020000000133221101ccbbaa358072d6365880d1aeea329adf9121383851ed21",
            "a28e3b75e965d0d2cd16625476fa084fbe691d1b5719e2ec5311fec404dbf11b",
            "1ee8fb73e29f92397a73585d00000000000000000000000000000000",
        );
        assert_handshake_init_test_vector(Cipher::Aegis256X2, AEGIS256X2_HANDSHAKE_INIT);
        assert_handshake_resp_test_vector(AEGIS256X2_HANDSHAKE_INIT, AEGIS256X2_HANDSHAKE_RESP);
    }

    #[test]
    fn aegis256x4_handshake_test_vector() {
        const AEGIS256X4_HANDSHAKE_INIT: &str = concat!(
            "0100000301ccbbaa8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1a",
            "d1ba6f3e2138285fac1817818722b0e6e3848da0622af56007bdaae3e3a4143b",
            "b3afc67493b2c5f90a983fdfa994b74052511ffb050130bb6787f27752c2e1b4",
            "c7d54df8c79d830ff4d949aa1b6620ea78a68c932fbcacf8f09d3874ba0b9d8f",
            "532a2e2f00000000000000000000000000000000",
        );
        const AEGIS256X4_HANDSHAKE_RESP: &str = concat!(
            "020000000133221101ccbbaa358072d6365880d1aeea329adf9121383851ed21",
            "a28e3b75e965d0d2cd166254315f009942a59c27d073852f147ae7c072db83cc",
            "bebd939371b157f856bb7e5900000000000000000000000000000000",
        );
        assert_handshake_init_test_vector(Cipher::Aegis256X4, AEGIS256X4_HANDSHAKE_INIT);
        assert_handshake_resp_test_vector(AEGIS256X4_HANDSHAKE_INIT, AEGIS256X4_HANDSHAKE_RESP);
    }
}

use crate::noise::{
    errors::WireGuardError,
    handshake::{b2s_hash, b2s_keyed_mac_16},
    MessageType, COOKIE_REPLY, COOKIE_REPLY_SZ, HANDSHAKE_INIT, HANDSHAKE_INIT_SZ, HANDSHAKE_RESP,
    HANDSHAKE_RESP_SZ,
};
use crate::x25519;
use rand_core::{OsRng, RngCore};

const LABEL: &[u8; 13] = b"obfuscation--";

const MASK_SIZE: usize = 16;
const SAMPLE_SIZE: usize = 16;

pub(crate) const MAX_PADDING: usize = 128;
const MAX_PADDED_COOKIE_REPLY_SIZE: usize = COOKIE_REPLY_SZ as usize + MAX_PADDING;

pub type ObfuscationKey = [u8; 32];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Obfuscation {
    #[default]
    Off,
    HeaderMaskAndPadding,
}

impl Obfuscation {
    pub(crate) fn key(self, public_key: &x25519::PublicKey) -> Option<ObfuscationKey> {
        match self {
            Obfuscation::Off => None,
            Obfuscation::HeaderMaskAndPadding => Some(b2s_hash(LABEL, public_key.as_bytes())),
        }
    }
}

pub(crate) fn mask_header(key: &ObfuscationKey, packet: &mut [u8]) -> Result<(), WireGuardError> {
    if packet.len() < MASK_SIZE + SAMPLE_SIZE {
        return Err(WireGuardError::IncorrectPacketLength);
    }

    let (body, sample) = packet.split_at_mut(packet.len() - SAMPLE_SIZE);
    let mask = b2s_keyed_mac_16(key, sample)?;
    for (byte, mask_byte) in body.iter_mut().zip(mask) {
        *byte ^= mask_byte;
    }
    Ok(())
}

pub(crate) fn max_padding(key: Option<&ObfuscationKey>) -> usize {
    key.map_or(0, |_| MAX_PADDING)
}

pub(crate) fn random_padding_len(max_padding: usize) -> usize {
    if max_padding == 0 {
        return 0;
    }
    1 + OsRng.next_u32() as usize % max_padding
}

pub(crate) fn pad_and_mask<'a>(
    key: &ObfuscationKey,
    buffer: &'a mut [u8],
    message_len: usize,
    max_padding: usize,
) -> Result<&'a mut [u8], WireGuardError> {
    if buffer.len() < message_len + max_padding {
        return Err(WireGuardError::DestinationBufferTooSmall);
    }

    let padded_len = message_len + random_padding_len(max_padding);
    let packet = buffer
        .get_mut(..padded_len)
        .ok_or(WireGuardError::DestinationBufferTooSmall)?;
    let padding = packet
        .get_mut(message_len..)
        .ok_or(WireGuardError::InvalidLength)?;
    OsRng.fill_bytes(padding);
    mask_header(key, packet)?;
    Ok(packet)
}

pub(crate) fn message_len(packet: &[u8]) -> usize {
    let Some(message_type) = packet.first_chunk() else {
        return packet.len();
    };
    let size = match MessageType::from_le_bytes(*message_type) {
        HANDSHAKE_INIT => HANDSHAKE_INIT_SZ,
        HANDSHAKE_RESP => HANDSHAKE_RESP_SZ,
        COOKIE_REPLY => COOKIE_REPLY_SZ,
        _ => return packet.len(),
    };
    packet.len().min(size as usize)
}

pub(crate) fn has_cookie_reply_size(packet: &[u8]) -> bool {
    (COOKIE_REPLY_SZ as usize..=MAX_PADDED_COOKIE_REPLY_SIZE).contains(&packet.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const MIN_PACKET_SIZE: usize = MASK_SIZE + SAMPLE_SIZE;
    const MAX_PACKET_SIZE: usize = 1500;

    fn random_key() -> ObfuscationKey {
        let mut key = ObfuscationKey::default();
        OsRng.fill_bytes(&mut key);
        key
    }

    #[test]
    fn mask_header_matches_test_vector() {
        const PUBLIC_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        const KEY: &str = "4e9c57487eefb6c98230043b3b794c9a7653a9c61f79970e8a844a5f6dd5d13a";
        const PACKET: &str = "04000000112233440700000000000000a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";
        const MASKED: &str = "21bf01cfe902cdfb1734dc22296ba3a6a0a1a2a3a4a5a6a7a8a9aaabacadaeaf";

        let mut public_key = [0u8; 32];
        hex::decode_to_slice(PUBLIC_KEY, &mut public_key).unwrap();
        let key = Obfuscation::HeaderMaskAndPadding
            .key(&public_key.into())
            .unwrap();
        assert_eq!(hex::encode(key), KEY);

        let mut packet = hex::decode(PACKET).unwrap();
        mask_header(&key, &mut packet).unwrap();
        assert_eq!(hex::encode(packet), MASKED);
    }

    #[test]
    fn random_padding_len_covers_the_whole_range() {
        const DRAWS_PER_LENGTH: usize = 50;

        for max_padding in [0, 1, 28, 84, MAX_PADDING] {
            let mut lengths: Vec<usize> = (0..=max_padding * DRAWS_PER_LENGTH)
                .map(|_| random_padding_len(max_padding))
                .collect();
            lengths.sort_unstable();
            lengths.dedup();

            let min_padding = max_padding.min(1);
            let expected: Vec<usize> = (min_padding..=max_padding).collect();
            assert_eq!(lengths, expected);
        }
    }

    #[test]
    fn padding_is_random_and_the_message_is_not_changed() {
        const PACKETS: usize = 100;
        const MESSAGE: [u8; MIN_PACKET_SIZE] = [0xaa; MIN_PACKET_SIZE];
        const MIN_DIFFERENT_BYTES: usize = 200;

        let key = random_key();
        let mut padding_bytes = HashSet::new();
        for _ in 0..PACKETS {
            let mut buffer = [0u8; MESSAGE.len() + MAX_PADDING];
            buffer[..MESSAGE.len()].copy_from_slice(&MESSAGE);

            let packet = pad_and_mask(&key, &mut buffer, MESSAGE.len(), MAX_PADDING).unwrap();
            mask_header(&key, packet).unwrap();
            let (message, padding) = packet.split_at(MESSAGE.len());
            assert_eq!(message, MESSAGE);
            padding_bytes.extend(padding.iter().copied());
        }
        assert!(padding_bytes.len() >= MIN_DIFFERENT_BYTES);
    }

    #[test]
    fn mask_header_changes_only_the_header_and_is_reversible() {
        let key = random_key();

        for size in MIN_PACKET_SIZE..=MAX_PACKET_SIZE {
            let mut original = vec![0u8; size];
            OsRng.fill_bytes(&mut original);
            let mut packet = original.clone();

            mask_header(&key, &mut packet).unwrap();
            assert_ne!(packet[..MASK_SIZE], original[..MASK_SIZE]);
            assert_eq!(packet[MASK_SIZE..], original[MASK_SIZE..]);

            mask_header(&key, &mut packet).unwrap();
            assert_eq!(packet, original);
        }
    }
}

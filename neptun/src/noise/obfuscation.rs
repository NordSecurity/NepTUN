use crate::noise::{
    errors::WireGuardError,
    handshake::{b2s_hash, b2s_keyed_mac_16},
    MessageType, COOKIE_REPLY, COOKIE_REPLY_SZ, HANDSHAKE_INIT, HANDSHAKE_INIT_SZ, HANDSHAKE_RESP,
    HANDSHAKE_RESP_SZ,
};
use crate::x25519;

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
    HeaderMask,
}

impl Obfuscation {
    pub(crate) fn key(self, public_key: &x25519::PublicKey) -> Option<ObfuscationKey> {
        match self {
            Obfuscation::Off => None,
            Obfuscation::HeaderMask => Some(b2s_hash(LABEL, public_key.as_bytes())),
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
    use rand_core::{OsRng, RngCore};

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
        let key = Obfuscation::HeaderMask.key(&public_key.into()).unwrap();
        assert_eq!(hex::encode(key), KEY);

        let mut packet = hex::decode(PACKET).unwrap();
        mask_header(&key, &mut packet).unwrap();
        assert_eq!(hex::encode(packet), MASKED);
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

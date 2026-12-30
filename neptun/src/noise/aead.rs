use std::convert::TryInto;

use aegis::{aegis256, aegis256x2, aegis256x4};
use ring::aead::{Aad, LessSafeKey, Nonce, Tag, UnboundKey, CHACHA20_POLY1305, NONCE_LEN};

use crate::noise::{cipher::Cipher, errors::WireGuardError};

// Authentication tag length in bytes
pub(crate) const TAG_BYTES: usize = 16;
pub(crate) const KEY_LEN: usize = 32;
const AEGIS_NONCE_LEN: usize = 32;

type Aegis256 = aegis256::Aegis256<TAG_BYTES>;
type Aegis256X2 = aegis256x2::Aegis256X2<TAG_BYTES>;
type Aegis256X4 = aegis256x4::Aegis256X4<TAG_BYTES>;

impl From<aegis::Error> for WireGuardError {
    fn from(_: aegis::Error) -> Self {
        WireGuardError::InvalidAeadTag
    }
}

pub(crate) struct AegisKey([u8; KEY_LEN]);

// key bytes should not be printed
impl std::fmt::Debug for AegisKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AegisKey(..)")
    }
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum AeadKey {
    ChaCha20Poly1305(LessSafeKey),
    Aegis256(AegisKey),
    Aegis256X2(AegisKey),
    Aegis256X4(AegisKey),
}

impl AeadKey {
    pub(crate) fn new(cipher: Cipher, key: [u8; KEY_LEN]) -> Result<Self, WireGuardError> {
        Ok(match cipher {
            Cipher::ChaCha20Poly1305 => AeadKey::ChaCha20Poly1305(LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, &key)
                    .map_err(|_| WireGuardError::RingUnspecifiedError)?,
            )),
            Cipher::Aegis256 => AeadKey::Aegis256(AegisKey(key)),
            Cipher::Aegis256X2 => AeadKey::Aegis256X2(AegisKey(key)),
            Cipher::Aegis256X4 => AeadKey::Aegis256X4(AegisKey(key)),
        })
    }

    #[inline]
    pub(crate) fn seal_in_place(
        &self,
        counter: u64,
        aad: &[u8],
        in_out: &mut [u8],
    ) -> Result<[u8; TAG_BYTES], WireGuardError> {
        Ok(match self {
            AeadKey::ChaCha20Poly1305(key) => {
                chacha20_seal(key, chacha20_nonce(counter), aad, in_out)?
            }
            AeadKey::Aegis256(AegisKey(key)) => {
                Aegis256::new(key, &aegis_nonce(counter)).encrypt_in_place(in_out, aad)
            }
            AeadKey::Aegis256X2(AegisKey(key)) => {
                Aegis256X2::new(key, &aegis_nonce(counter)).encrypt_in_place(in_out, aad)
            }
            AeadKey::Aegis256X4(AegisKey(key)) => {
                Aegis256X4::new(key, &aegis_nonce(counter)).encrypt_in_place(in_out, aad)
            }
        })
    }

    #[inline]
    pub(crate) fn open_in_place(
        &self,
        counter: u64,
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; TAG_BYTES],
    ) -> Result<(), WireGuardError> {
        match self {
            AeadKey::ChaCha20Poly1305(key) => {
                chacha20_open(key, chacha20_nonce(counter), aad, in_out, tag)?
            }
            AeadKey::Aegis256(AegisKey(key)) => {
                Aegis256::new(key, &aegis_nonce(counter)).decrypt_in_place(in_out, tag, aad)?
            }
            AeadKey::Aegis256X2(AegisKey(key)) => {
                Aegis256X2::new(key, &aegis_nonce(counter)).decrypt_in_place(in_out, tag, aad)?
            }
            AeadKey::Aegis256X4(AegisKey(key)) => {
                Aegis256X4::new(key, &aegis_nonce(counter)).decrypt_in_place(in_out, tag, aad)?
            }
        }
        Ok(())
    }
}

#[inline]
fn chacha20_nonce(counter: u64) -> Nonce {
    let mut nonce = [0; NONCE_LEN];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    Nonce::assume_unique_for_key(nonce)
}

#[inline]
fn aegis_nonce(counter: u64) -> [u8; AEGIS_NONCE_LEN] {
    let mut nonce = [0; AEGIS_NONCE_LEN];
    nonce[24..].copy_from_slice(&counter.to_le_bytes());
    nonce
}

#[inline]
fn chacha20_seal(
    key: &LessSafeKey,
    nonce: Nonce,
    aad: &[u8],
    in_out: &mut [u8],
) -> Result<[u8; TAG_BYTES], WireGuardError> {
    key.seal_in_place_separate_tag(nonce, Aad::from(aad), in_out)
        .map_err(|_| WireGuardError::CryptoFailed)?
        .as_ref()
        .try_into()
        .map_err(|_| WireGuardError::CryptoFailed)
}

#[inline]
fn chacha20_open(
    key: &LessSafeKey,
    nonce: Nonce,
    aad: &[u8],
    in_out: &mut [u8],
    tag: &[u8; TAG_BYTES],
) -> Result<(), WireGuardError> {
    key.open_in_place_separate_tag(nonce, Aad::from(aad), Tag::from(*tag), in_out, 0..)
        .map(|_| ())
        .map_err(|_| WireGuardError::InvalidAeadTag)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct AegisTestVector {
        name: &'static str,
        ad: &'static str,
        msg: &'static str,
        ct: &'static str,
        tag: &'static str,
    }

    type AegisSeal =
        fn(&[u8; KEY_LEN], &[u8; AEGIS_NONCE_LEN], &mut [u8], &[u8]) -> [u8; TAG_BYTES];
    type AegisOpen = fn(
        &[u8; KEY_LEN],
        &[u8; AEGIS_NONCE_LEN],
        &mut [u8],
        &[u8; TAG_BYTES],
        &[u8],
    ) -> Result<(), aegis::Error>;

    fn assert_aegis_test_vectors(
        key_hex: &str,
        nonce_hex: &str,
        vectors: &[AegisTestVector],
        seal: AegisSeal,
        open: AegisOpen,
    ) {
        let key: [u8; KEY_LEN] = hex::decode(key_hex).unwrap().try_into().unwrap();
        let nonce: [u8; AEGIS_NONCE_LEN] = hex::decode(nonce_hex).unwrap().try_into().unwrap();

        for tv in vectors {
            let name = tv.name;
            let ad = hex::decode(tv.ad).unwrap();
            let msg = hex::decode(tv.msg).unwrap();

            let mut buffer = msg.clone();
            let tag = seal(&key, &nonce, &mut buffer, &ad);
            assert_eq!(
                hex::encode(&buffer),
                tv.ct,
                "{name}: ciphertext should match expected value"
            );
            assert_eq!(
                hex::encode(&tag),
                tv.tag,
                "{name}: tag should match expected value"
            );

            open(&key, &nonce, &mut buffer, &tag, &ad)
                .unwrap_or_else(|e| panic!("{}: should open what we just sealed: {e:?}", name));
            assert_eq!(buffer, msg, "{name}: plaintext should match expected value");
        }
    }

    const AEGIS256_KEY: &str = "1001000000000000000000000000000000000000000000000000000000000000";
    const AEGIS256_NONCE: &str = "1000020000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn aegis256_test_vectors() {
        let vectors = [
            AegisTestVector {
                name: "Test Vector 1",
                ad: "",
                msg: "00000000000000000000000000000000",
                ct: "754fc3d8c973246dcc6d741412a4b236",
                tag: "3fe91994768b332ed7f570a19ec5896e",
            },
            AegisTestVector {
                name: "Test Vector 3",
                ad: "0001020304050607",
                msg: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                ct: "f373079ed84b2709faee373584585d60accd191db310ef5d8b11833df9dec711",
                tag: "8d86f91ee606e9ff26a01b64ccbdd91d",
            },
        ];
        assert_aegis_test_vectors(
            AEGIS256_KEY,
            AEGIS256_NONCE,
            &vectors,
            |key, nonce, buffer, ad| Aegis256::new(key, nonce).encrypt_in_place(buffer, ad),
            |key, nonce, buffer, tag, ad| {
                Aegis256::new(key, nonce).decrypt_in_place(buffer, tag, ad)
            },
        );
    }

    const AEGIS256X_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const AEGIS256X_NONCE: &str =
        "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
    const AEGIS256X_TV2_AD: &str = "0102030401020304";
    const AEGIS256X_TV2_MSG: &str = concat!(
        "0405060704050607040506070405060704050607040506070405060704050607",
        "0405060704050607040506070405060704050607040506070405060704050607",
        "0405060704050607040506070405060704050607040506070405060704050607",
        "040506070405060704050607040506070405060704050607",
    );

    #[test]
    fn aegis256x2_test_vectors() {
        let vectors = [
            AegisTestVector {
                name: "Test Vector 1",
                ad: "",
                msg: "",
                ct: "",
                tag: "62cdbab084c83dacdb945bb446f049c8",
            },
            AegisTestVector {
                name: "Test Vector 2",
                ad: AEGIS256X_TV2_AD,
                msg: AEGIS256X_TV2_MSG,
                ct: concat!(
                    "72120c2ea8236180d67859001f4729077b7064c414384fe3a7b52f1571f4f8a7",
                    "d0f01e18db4f3bc0adb150702e5d147a8d36522132761b994c1bd395589e2ccf",
                    "0790dfe2a3d12d61cd666b2859827739db4037dd3124c78424459376f6cac08e",
                    "1a7223a2a43e398ce6385cd654a19f481cba3b8f25910b42",
                ),
                tag: "635d391828520bf1512763f0c8f5cdbd",
            },
        ];
        assert_aegis_test_vectors(
            AEGIS256X_KEY,
            AEGIS256X_NONCE,
            &vectors,
            |key, nonce, buffer, ad| Aegis256X2::new(key, nonce).encrypt_in_place(buffer, ad),
            |key, nonce, buffer, tag, ad| {
                Aegis256X2::new(key, nonce).decrypt_in_place(buffer, tag, ad)
            },
        );
    }

    #[test]
    fn aegis256x4_test_vectors() {
        let vectors = [
            AegisTestVector {
                name: "Test Vector 1",
                ad: "",
                msg: "",
                ct: "",
                tag: "3b7fee6cee7bf17888ad11ed2397beb4",
            },
            AegisTestVector {
                name: "Test Vector 2",
                ad: AEGIS256X_TV2_AD,
                msg: AEGIS256X_TV2_MSG,
                ct: concat!(
                    "bfc2085b7e8017da99b0b6d646ae4d01f4ba8f2e7dfca1d759ae48a135139b9a",
                    "aac6b4f5db810d426be1fdaff4e1454153a34b11da78ed7e418ee2ee9853042e",
                    "95536aecbb694cea1b16a478eb0d4d1bf6509b1ce652a45af58e0e46ffccfa2d",
                    "0426e702391d2ff5813808b81748a490dd656465fed61f09",
                ),
                tag: "b63b611b13975e2f3dc3cb6c2397bfcd",
            },
        ];
        assert_aegis_test_vectors(
            AEGIS256X_KEY,
            AEGIS256X_NONCE,
            &vectors,
            |key, nonce, buffer, ad| Aegis256X4::new(key, nonce).encrypt_in_place(buffer, ad),
            |key, nonce, buffer, tag, ad| {
                Aegis256X4::new(key, nonce).decrypt_in_place(buffer, tag, ad)
            },
        );
    }

    #[test]
    fn chacha20_seal_rfc8439_test_vector() {
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];

        let key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key).unwrap());
        let nonce = Nonce::assume_unique_for_key(nonce);
        let mut buffer = *plaintext;

        let tag = chacha20_seal(&key, nonce, &aad, &mut buffer).unwrap();

        const EXPECTED_CIPHERTEXT: [u8; 114] = [
            0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef,
            0x7e, 0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7,
            0x36, 0xee, 0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa,
            0xfb, 0x69, 0xda, 0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29,
            0x05, 0xd6, 0xa5, 0xb6, 0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77,
            0x8b, 0x8c, 0x98, 0x03, 0xae, 0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4,
            0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85, 0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4,
            0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5, 0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b,
            0x61, 0x16,
        ];
        const EXPECTED_TAG: [u8; 16] = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];

        assert_eq!(buffer, EXPECTED_CIPHERTEXT);
        assert_eq!(tag, EXPECTED_TAG);
    }
}

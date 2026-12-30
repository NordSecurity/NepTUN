use std::{collections::BTreeSet, convert::TryFrom};

macro_rules! define_ciphers {
    ($($(#[$doc:meta])* $variant:ident),+ $(,)?) => {
        /// AEAD cipher suite, declared from least to most preferred.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub enum Cipher {
            $($(#[$doc])* $variant,)+
        }

        impl Cipher {
            pub const ALL: &'static [Cipher] = &[$(Cipher::$variant,)+];
        }
    }
}

define_ciphers! {
    /// ChaCha20-Poly1305, the WireGuard default.
    ChaCha20Poly1305,
    /// AEGIS-256 with a 128-bit tag.
    Aegis256,
    /// AEGIS-256 with two parallel instances and a 128-bit tag.
    Aegis256X2,
    /// AEGIS-256 with four parallel instances and a 128-bit tag.
    Aegis256X4,
}

impl Cipher {
    /// Supported IANA registry AEAD cipher name
    pub const fn as_str(self) -> &'static str {
        match self {
            Cipher::ChaCha20Poly1305 => "AEAD_CHACHA20_POLY1305",
            Cipher::Aegis256 => "AEAD_AEGIS256",
            Cipher::Aegis256X2 => "AEAD_AEGIS256X2",
            Cipher::Aegis256X4 => "AEAD_AEGIS256X4",
        }
    }

    /// Cipher identifier used as indicator in the handshake initiation message
    ///
    /// The cipher's id corresponds to its preference order, which in turn matches the order
    /// in which the enum variants are defined
    pub const fn wire_id(self) -> u8 {
        self as u8
    }
}

impl std::str::FromStr for Cipher {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Cipher::ALL
            .iter()
            .copied()
            .find(|c| c.as_str() == s)
            .ok_or(())
    }
}

impl TryFrom<u8> for Cipher {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Cipher::ALL
            .iter()
            .copied()
            .find(|c| c.wire_id() == value)
            .ok_or(())
    }
}

#[cfg(target_arch = "x86_64")]
fn is_hw_accelerated(cipher: Cipher) -> bool {
    use std::arch::is_x86_feature_detected as supports;

    let aegis256 = || supports!("aes") && supports!("avx");
    let aegis256x2 = || aegis256() && supports!("vaes") && supports!("avx2");
    let aegis256x4 = || aegis256x2() && supports!("avx512f");

    match cipher {
        Cipher::ChaCha20Poly1305 => true,
        Cipher::Aegis256 => aegis256(),
        Cipher::Aegis256X2 => aegis256x2(),
        Cipher::Aegis256X4 => aegis256x4(),
    }
}

#[cfg(target_arch = "aarch64")]
fn is_hw_accelerated(cipher: Cipher) -> bool {
    use std::arch::is_aarch64_feature_detected as supports;

    match cipher {
        Cipher::ChaCha20Poly1305 => true,
        Cipher::Aegis256 | Cipher::Aegis256X2 => supports!("aes"),
        Cipher::Aegis256X4 => false,
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn is_hw_accelerated(cipher: Cipher) -> bool {
    cipher == Cipher::ChaCha20Poly1305
}

/// Evaluates the ciphersuites supported by the hardware on which NepTUN is running
pub fn hardware_supported_ciphers() -> BTreeSet<Cipher> {
    Cipher::ALL
        .iter()
        .copied()
        .filter(|&c| is_hw_accelerated(c))
        .collect()
}

/// Selects the cipher suite to be used for the connection
///
/// The selected value is the highest cipher suite available for both peers
///
/// ChaCha20Poly1305 is always supported
pub fn select_cipher(
    peer_supported: &BTreeSet<Cipher>,
    hardware_supported: &BTreeSet<Cipher>,
) -> Cipher {
    peer_supported
        .intersection(hardware_supported)
        .max()
        .copied()
        .unwrap_or(Cipher::ChaCha20Poly1305)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::noise::cipher::Cipher::*;

    // yields a set of all ciphers from ChaCha20Poly1305 to the specified highest
    fn up_to(highest: Cipher) -> BTreeSet<Cipher> {
        Cipher::ALL
            .iter()
            .copied()
            .filter(|c| *c <= highest)
            .collect()
    }

    #[test]
    fn ciphers_are_defined_in_preference_order() {
        for &cipher in Cipher::ALL {
            // least to most preferred
            let rank = match cipher {
                ChaCha20Poly1305 => 0,
                Aegis256 => 1,
                Aegis256X2 => 2,
                Aegis256X4 => 3,
            };
            // check that the position in the enum matches the expected preference rank
            assert_eq!(
                cipher as usize, rank,
                "{cipher:?} is declared at position {}, but its preference rank is {rank}",
                cipher as usize,
            );
        }
    }

    #[test]
    fn selects_highest_available_cipher() {
        // in case of nested sets, the expected result is always the lower of the two maxima
        for &peer_max in Cipher::ALL {
            for &hw_max in Cipher::ALL {
                let expected = peer_max.min(hw_max);
                assert_eq!(
                    select_cipher(&up_to(peer_max), &up_to(hw_max)),
                    expected,
                    "peer highest supported cipher: {peer_max:?}, \
                    hardware highest supported cipher: {hw_max:?}, expected: {expected:?}"
                );
            }
        }

        // non-nested cases (peer, hardware, expected)
        let cases: &[(&[Cipher], &[Cipher], Cipher)] = &[
            (
                &[ChaCha20Poly1305, Aegis256X4],
                &[ChaCha20Poly1305, Aegis256, Aegis256X2],
                ChaCha20Poly1305,
            ),
            (&[Aegis256, Aegis256X2], &[Aegis256, Aegis256X4], Aegis256),
            // falls back to ChaCha20Poly1305 on empty intersection
            (&[Aegis256X2], &[Aegis256], ChaCha20Poly1305),
            (&[], &[], ChaCha20Poly1305),
            (Cipher::ALL, &[], ChaCha20Poly1305),
            (&[], Cipher::ALL, ChaCha20Poly1305),
        ];
        for &(peer, hw, expected) in cases {
            let (p, h) = (peer.iter().copied().collect(), hw.iter().copied().collect());
            assert_eq!(
                select_cipher(&p, &h),
                expected,
                "peer supported ciphers: {peer:?}, \
                hardware supported ciphers: {hw:?}, expected: {expected:?}"
            );
        }
    }

    #[test]
    fn ciphers_map_to_iana_names() {
        let names = [
            (Cipher::ChaCha20Poly1305, "AEAD_CHACHA20_POLY1305"),
            (Cipher::Aegis256, "AEAD_AEGIS256"),
            (Cipher::Aegis256X2, "AEAD_AEGIS256X2"),
            (Cipher::Aegis256X4, "AEAD_AEGIS256X4"),
        ];
        assert_eq!(
            names.len(),
            Cipher::ALL.len(),
            "each cipher has a corresponding IANA name"
        );

        for (cipher, name) in names {
            assert_eq!(cipher.as_str(), name);
            assert_eq!(name.parse::<Cipher>(), Ok(cipher));
        }
    }

    #[test]
    fn unknown_cipher_names_are_rejected() {
        for name in ["", " AEAD_AEGIS256 ", "anything_else"] {
            assert_eq!(name.parse::<Cipher>(), Err(()), "{name:?}");
        }
    }

    #[test]
    fn ciphers_map_to_wire_ids() {
        for &cipher in Cipher::ALL {
            // the id a cipher is encoded to on the wire
            let id: u8 = match cipher {
                ChaCha20Poly1305 => 0,
                Aegis256 => 1,
                Aegis256X2 => 2,
                Aegis256X4 => 3,
            };
            assert_eq!(
                cipher.wire_id(),
                id,
                "{cipher:?}'s wire_id is {}, but it is expected to be {id}",
                cipher.wire_id(),
            );
            assert_eq!(Cipher::try_from(id), Ok(cipher));
        }
    }

    #[test]
    fn unknown_wire_ids_are_rejected() {
        for id in Cipher::ALL.len() as u8..=u8::MAX {
            assert_eq!(Cipher::try_from(id), Err(()), "{id}");
        }
    }
}

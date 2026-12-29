// Copyright (c) 2024 Nord Security. All rights reserved.
// Copyright (c) 2019-2024 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::PacketData;
use crate::noise::{
    errors::WireGuardError,
    obfuscation::{mask_header, max_padding, random_padding_len, ObfuscationKey},
};
use parking_lot::Mutex;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct Session {
    pub(crate) receiving_index: u32,
    sending_index: u32,
    receiver: LessSafeKey,
    sender: LessSafeKey,
    sending_key_counter: AtomicUsize,
    receiving_key_counter: Mutex<ReceivingKeyCounterValidator>,
    obfuscation_key: Option<ObfuscationKey>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "Session: {}<- ->{}",
            self.receiving_index, self.sending_index
        )
    }
}

/// Where encrypted data resides in a data packet
pub(crate) const DATA_OFFSET: usize = 16;
/// The overhead of the AEAD
const AEAD_SIZE: usize = 16;
/// IP packets never start with this byte, because their first four bits are the version
const KEEPALIVE_PADDING: u8 = 0;

// Receiving buffer constants
const WORD_SIZE: u64 = 64;
const N_WORDS: u64 = 16; // Suffice to reorder 64*16 = 1024 packets; can be increased at will
const N_BITS: u64 = WORD_SIZE * N_WORDS;

#[derive(Debug, Clone, Default)]
struct ReceivingKeyCounterValidator {
    /// In order to avoid replays while allowing for some reordering of the packets, we keep a
    /// bitmap of received packets, and the value of the highest counter
    next: u64,
    /// Used to estimate packet loss
    receive_cnt: u64,
    bitmap: [u64; N_WORDS as usize],
}

impl ReceivingKeyCounterValidator {
    #[allow(clippy::indexing_slicing)]
    #[inline(always)]
    fn set_bit(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        self.bitmap[word] |= 1 << bit;
    }

    #[allow(clippy::indexing_slicing)]
    #[inline(always)]
    fn clear_bit(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        self.bitmap[word] &= !(1u64 << bit);
    }

    /// Clear the word that contains idx
    #[allow(clippy::indexing_slicing)]
    #[inline(always)]
    fn clear_word(&mut self, idx: u64) {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        self.bitmap[word] = 0;
    }

    /// Returns true if bit is set, false otherwise
    #[allow(clippy::indexing_slicing)]
    #[inline(always)]
    fn check_bit(&self, idx: u64) -> bool {
        let bit_idx = idx % N_BITS;
        let word = (bit_idx / WORD_SIZE) as usize;
        let bit = (bit_idx % WORD_SIZE) as usize;
        ((self.bitmap[word] >> bit) & 1) == 1
    }

    /// Returns true if the counter was not yet received, and is not too far back
    #[inline(always)]
    fn will_accept(&self, counter: u64) -> Result<(), WireGuardError> {
        if counter >= self.next {
            // As long as the counter is growing no replay took place for sure
            return Ok(());
        }
        if counter + N_BITS < self.next {
            // Drop if too far back
            return Err(WireGuardError::InvalidCounter);
        }
        if !self.check_bit(counter) {
            Ok(())
        } else {
            Err(WireGuardError::DuplicateCounter)
        }
    }

    /// Marks the counter as received, and returns true if it is still good (in case during
    /// decryption something changed)
    #[inline(always)]
    fn mark_did_receive(&mut self, counter: u64) -> Result<(), WireGuardError> {
        if counter + N_BITS < self.next {
            // Drop if too far back
            return Err(WireGuardError::InvalidCounter);
        }
        if counter == self.next {
            // Usually the packets arrive in order, in that case we simply mark the bit and
            // increment the counter
            self.set_bit(counter);
            self.next += 1;
            return Ok(());
        }
        if counter < self.next {
            // A packet arrived out of order, check if it is valid, and mark
            if self.check_bit(counter) {
                return Err(WireGuardError::InvalidCounter);
            }
            self.set_bit(counter);
            return Ok(());
        }
        // Packets where dropped, or maybe reordered, skip them and mark unused
        if counter - self.next >= N_BITS {
            // Too far ahead, clear all the bits
            for c in self.bitmap.iter_mut() {
                *c = 0;
            }
        } else {
            let mut i = self.next;
            while !i.is_multiple_of(WORD_SIZE) && i < counter {
                // Clear until i aligned to word size
                self.clear_bit(i);
                i += 1;
            }
            while i + WORD_SIZE < counter {
                // Clear whole word at a time
                self.clear_word(i);
                i = (i + WORD_SIZE) & 0u64.wrapping_sub(WORD_SIZE);
            }
            while i < counter {
                // Clear any remaining bits
                self.clear_bit(i);
                i += 1;
            }
        }
        self.set_bit(counter);
        self.next = counter + 1;
        Ok(())
    }
}

impl Session {
    pub(super) fn new(
        local_index: u32,
        peer_index: u32,
        receiving_key: [u8; 32],
        sending_key: [u8; 32],
        obfuscation_key: Option<ObfuscationKey>,
    ) -> Result<Session, WireGuardError> {
        Ok(Session {
            receiving_index: local_index,
            sending_index: peer_index,
            receiver: LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, &receiving_key)
                    .map_err(|_| WireGuardError::RingUnspecifiedError)?,
            ),
            sender: LessSafeKey::new(
                UnboundKey::new(&CHACHA20_POLY1305, &sending_key)
                    .map_err(|_| WireGuardError::RingUnspecifiedError)?,
            ),
            sending_key_counter: AtomicUsize::new(0),
            receiving_key_counter: Mutex::new(Default::default()),
            obfuscation_key,
        })
    }

    pub(super) fn local_index(&self) -> usize {
        self.receiving_index as usize
    }

    /// Returns true if receiving counter is good to use
    fn receiving_counter_quick_check(&self, counter: u64) -> Result<(), WireGuardError> {
        let counter_validator = self.receiving_key_counter.lock();
        counter_validator.will_accept(counter)
    }

    /// Returns true if receiving counter is good to use, and marks it as used {
    fn receiving_counter_mark(&self, counter: u64) -> Result<(), WireGuardError> {
        let mut counter_validator = self.receiving_key_counter.lock();
        let ret = counter_validator.mark_did_receive(counter);
        if ret.is_ok() {
            counter_validator.receive_cnt += 1;
        }
        ret
    }

    /// payload_len - length of data available in packet_buffer
    /// packet_buffer - pre-allocated space containing the payload, to be replaced by encrypted UDP packet to send over the network
    /// returns the size of the formatted packet
    pub(super) fn format_packet_data<'a>(
        &self,
        payload_len: usize,
        packet_buffer: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        let max_padding = match payload_len {
            0 => max_padding(self.obfuscation_key.as_ref()),
            _ => 0,
        };
        let required_len = message_data_len(payload_len + max_padding);
        if packet_buffer.len() < required_len {
            tracing::warn!(
                "Destination packet is too small: {} < {}",
                packet_buffer.len(),
                required_len
            );
            return Err(WireGuardError::IncorrectPacketLength);
        }

        let sending_key_counter = self.sending_key_counter.fetch_add(1, Ordering::Relaxed) as u64;

        let (message_type, rest) = packet_buffer.split_at_mut(4);
        let (receiver_index, rest) = rest.split_at_mut(4);
        let (counter, data) = rest.split_at_mut(8);

        message_type.copy_from_slice(&super::DATA.to_le_bytes());
        receiver_index.copy_from_slice(&self.sending_index.to_le_bytes());
        counter.copy_from_slice(&sending_key_counter.to_le_bytes());

        let padded_len = payload_len + random_padding_len(max_padding);
        data.get_mut(payload_len..padded_len)
            .ok_or(WireGuardError::InvalidLength)?
            .fill(KEEPALIVE_PADDING);

        // TODO: spec requires padding to 16 bytes, but actually works fine without it
        let n = {
            let mut nonce = [0u8; 12];
            nonce
                .get_mut(4..12)
                .ok_or(WireGuardError::InvalidIndex)?
                .copy_from_slice(&sending_key_counter.to_le_bytes());
            self.sender
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&[]),
                    data.get_mut(..padded_len)
                        .ok_or(WireGuardError::InvalidLength)?,
                )
                .map(|tag| {
                    #[allow(clippy::indexing_slicing)]
                    {
                        data[padded_len..padded_len + AEAD_SIZE].copy_from_slice(tag.as_ref());
                    }
                    padded_len + AEAD_SIZE
                })
                .map_err(|e| {
                    tracing::error!("Failed to encrypt a packet {}", e);
                    WireGuardError::CryptoFailed
                })?
        };

        let ret = packet_buffer
            .get_mut(..DATA_OFFSET + n)
            .ok_or(WireGuardError::InvalidLength)?;
        if let Some(key) = &self.obfuscation_key {
            mask_header(key, ret)?;
        }
        Ok(ret)
    }

    /// packet - a data packet we received from the network
    /// dst - pre-allocated space to hold the encapsulated IP packet, to send to the interface
    ///       dst will always take less space than src
    /// returns the decrypted buffer
    pub(super) fn receive_packet_data<'a>(
        &self,
        packet: PacketData,
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        let ct_len = packet.encrypted_encapsulated_packet.len();
        if dst.len() < ct_len {
            // This is a very incorrect use of the library, therefore panic and not error
            return Err(WireGuardError::DestinationBufferTooSmall);
        }
        if packet.receiver_idx != self.receiving_index {
            return Err(WireGuardError::WrongIndex);
        }
        // Don't reuse counters, in case this is a replay attack we want to quickly check the counter without running expensive decryption
        self.receiving_counter_quick_check(packet.counter)?;

        let ret = {
            let mut nonce = [0u8; 12];
            nonce
                .get_mut(4..12)
                .ok_or(WireGuardError::InvalidIndex)?
                .copy_from_slice(&packet.counter.to_le_bytes());
            dst.get_mut(..ct_len)
                .ok_or(WireGuardError::InvalidLength)?
                .copy_from_slice(packet.encrypted_encapsulated_packet);
            self.receiver
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&[]),
                    dst.get_mut(..ct_len).ok_or(WireGuardError::InvalidLength)?,
                )
                .map_err(|_| WireGuardError::InvalidAeadTag)?
        };

        // After decryption is done, check counter again, and mark as received
        self.receiving_counter_mark(packet.counter)?;

        if self.obfuscation_key.is_some() && ret.first() == Some(&KEEPALIVE_PADDING) {
            return Ok(&mut []);
        }
        Ok(ret)
    }

    /// Returns the estimated downstream packet loss for this session
    pub(super) fn current_packet_cnt(&self) -> (u64, u64) {
        let counter_validator = self.receiving_key_counter.lock();
        (counter_validator.next, counter_validator.receive_cnt)
    }

    #[cfg(feature = "xray")]
    pub fn is_right_session(&self, packet_recv_index: u32) -> bool {
        self.receiving_index == packet_recv_index || self.sending_index == packet_recv_index
    }

    #[cfg(feature = "xray")]
    pub fn decrypt_data_packet<'a>(
        &self,
        packet: PacketData,
        dst: &'a mut [u8],
    ) -> Result<&'a mut [u8], WireGuardError> {
        let ct_len = packet.encrypted_encapsulated_packet.len();
        if dst.len() < ct_len {
            // This is a very incorrect use of the library, therefore panic and not error
            return Err(WireGuardError::DestinationBufferTooSmall);
        }
        let decrypt_key = if packet.receiver_idx == self.receiving_index {
            &self.receiver
        } else if packet.receiver_idx == self.sending_index {
            &self.sender
        } else {
            return Err(WireGuardError::WrongIndex);
        };

        let ret = {
            let mut nonce = [0u8; 12];
            nonce
                .get_mut(4..12)
                .ok_or(WireGuardError::InvalidIndex)?
                .copy_from_slice(&packet.counter.to_le_bytes());
            dst.get_mut(..ct_len)
                .ok_or(WireGuardError::InvalidLength)?
                .copy_from_slice(packet.encrypted_encapsulated_packet);
            decrypt_key
                .open_in_place(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(&[]),
                    dst.get_mut(..ct_len).ok_or(WireGuardError::InvalidLength)?,
                )
                .map_err(|_| WireGuardError::InvalidAeadTag)?
        };

        Ok(ret)
    }
}

#[inline(always)]
pub const fn message_data_len(plain_text_len: usize) -> usize {
    // See:
    // https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/net/wireguard/messages.h?h=v6.1#n112
    plain_text_len + AEAD_SIZE + DATA_OFFSET
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::obfuscation::{Obfuscation, MAX_PADDING};
    use crate::noise::{Packet, Tunn};

    #[test]
    fn keepalive_padding_is_zeroed() {
        const KEEPALIVES: usize = 100;
        const DIRTY: u8 = 0xaa;
        const INDEX_A: u32 = 1;
        const INDEX_B: u32 = 2;
        const KEY_A: [u8; 32] = [1; 32];
        const KEY_B: [u8; 32] = [2; 32];

        let key = Obfuscation::HeaderMaskAndPadding.key(&[3; 32].into());
        let sender = Session::new(INDEX_A, INDEX_B, KEY_A, KEY_B, key).unwrap();
        let receiver = Session::new(INDEX_B, INDEX_A, KEY_B, KEY_A, key).unwrap();

        for _ in 0..KEEPALIVES {
            let mut buffer = [DIRTY; message_data_len(MAX_PADDING)];
            let packet = sender.format_packet_data(0, &mut buffer).unwrap();
            let padding_len = packet.len() - message_data_len(0);
            mask_header(&key.unwrap(), packet).unwrap();
            let Packet::PacketData(data) = Tunn::parse_incoming_packet(packet).unwrap() else {
                panic!("Expected a data packet.");
            };

            let mut decrypted = [DIRTY; message_data_len(MAX_PADDING)];
            let payload = receiver.receive_packet_data(data, &mut decrypted).unwrap();
            assert!(payload.is_empty());
            assert_eq!(decrypted[..padding_len], [0; MAX_PADDING][..padding_len]);
        }
    }

    #[test]
    fn test_replay_counter() {
        let mut c: ReceivingKeyCounterValidator = Default::default();

        assert!(c.mark_did_receive(0).is_ok());
        assert!(c.mark_did_receive(0).is_err());
        assert!(c.mark_did_receive(1).is_ok());
        assert!(c.mark_did_receive(1).is_err());
        assert!(c.mark_did_receive(63).is_ok());
        assert!(c.mark_did_receive(63).is_err());
        assert!(c.mark_did_receive(15).is_ok());
        assert!(c.mark_did_receive(15).is_err());

        for i in 64..N_BITS + 128 {
            assert!(c.mark_did_receive(i).is_ok());
            assert!(c.mark_did_receive(i).is_err());
        }

        assert!(c.mark_did_receive(N_BITS * 3).is_ok());
        for i in 0..=N_BITS * 2 {
            assert!(matches!(
                c.will_accept(i),
                Err(WireGuardError::InvalidCounter)
            ));
            assert!(c.mark_did_receive(i).is_err());
        }
        for i in N_BITS * 2 + 1..N_BITS * 3 {
            assert!(c.will_accept(i).is_ok());
        }
        assert!(matches!(
            c.will_accept(N_BITS * 3),
            Err(WireGuardError::DuplicateCounter)
        ));

        for i in (N_BITS * 2 + 1..N_BITS * 3).rev() {
            assert!(c.mark_did_receive(i).is_ok());
            assert!(c.mark_did_receive(i).is_err());
        }

        assert!(c.mark_did_receive(N_BITS * 3 + 70).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 71).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 72).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 72 + 125).is_ok());
        assert!(c.mark_did_receive(N_BITS * 3 + 63).is_ok());

        assert!(c.mark_did_receive(N_BITS * 3 + 70).is_err());
        assert!(c.mark_did_receive(N_BITS * 3 + 71).is_err());
        assert!(c.mark_did_receive(N_BITS * 3 + 72).is_err());
    }
}

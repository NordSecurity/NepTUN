// Copyright (c) 2024 Nord Security. All rights reserved.
// Copyright (c) 2019-2024 Cloudflare, Inc. All rights reserved.
// SPDX-License-Identifier: BSD-3-Clause

use super::PacketData;
use crate::noise::{
    aead::{AeadKey, TAG_BYTES},
    cipher::Cipher,
    errors::WireGuardError,
};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

pub struct Session {
    pub(crate) receiving_index: u32,
    sending_index: u32,
    receiver: AeadKey,
    sender: AeadKey,
    sending_key_counter: AtomicUsize,
    receiving_key_counter: Mutex<ReceivingKeyCounterValidator>,
    cipher: Cipher,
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
const AEAD_SIZE: usize = TAG_BYTES;

// Receiving buffer constants
const WORD_SIZE: u64 = 64;
const N_WORDS: u64 = 128; // Suffice to reorder 64*128 = 8192 packets
const N_BITS: u64 = WORD_SIZE * N_WORDS;

impl Default for ReceivingKeyCounterValidator {
    fn default() -> Self {
        Self {
            next: Default::default(),
            receive_cnt: Default::default(),
            bitmap: [0; N_WORDS as usize],
        }
    }
}

#[derive(Debug, Clone)]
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
        cipher: Cipher,
    ) -> Result<Session, WireGuardError> {
        Ok(Session {
            receiving_index: local_index,
            sending_index: peer_index,
            receiver: AeadKey::new(cipher, receiving_key)?,
            sender: AeadKey::new(cipher, sending_key)?,
            sending_key_counter: AtomicUsize::new(0),
            receiving_key_counter: Mutex::new(Default::default()),
            cipher,
        })
    }

    pub(super) fn local_index(&self) -> usize {
        self.receiving_index as usize
    }

    pub(super) fn cipher(&self) -> Cipher {
        self.cipher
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
        if packet_buffer.len() < payload_len + super::DATA_OVERHEAD_SZ as usize {
            tracing::warn!(
                "Destination packet is too small: {} < {}",
                packet_buffer.len(),
                payload_len + super::DATA_OVERHEAD_SZ as usize
            );
            return Err(WireGuardError::IncorrectPacketLength);
        }

        let sending_key_counter = self.sending_key_counter.fetch_add(1, Ordering::Relaxed) as u64;

        let (message_type, rest) = packet_buffer.split_at_mut(4);
        let (receiver_index, rest) = rest.split_at_mut(4);
        let (counter, data) = rest.split_at_mut(8);

        message_type.copy_from_slice(&[super::DATA, 0, 0, 0]);
        receiver_index.copy_from_slice(&self.sending_index.to_le_bytes());
        counter.copy_from_slice(&sending_key_counter.to_le_bytes());

        // TODO: spec requires padding to 16 bytes, but actually works fine without it
        let (payload, rest) = data
            .split_at_mut_checked(payload_len)
            .ok_or(WireGuardError::InvalidLength)?;
        let tag = rest
            .first_chunk_mut::<TAG_BYTES>()
            .ok_or(WireGuardError::InvalidLength)?;
        *tag = self
            .sender
            .seal_in_place(sending_key_counter, &[], payload)
            .map_err(|e| {
                tracing::error!("Failed to encrypt a packet {:?}", e);
                e
            })?;

        packet_buffer
            .get_mut(..DATA_OFFSET + payload_len + AEAD_SIZE)
            .ok_or(WireGuardError::InvalidLength)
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

        let (ciphertext, tag) = packet
            .encrypted_encapsulated_packet
            .split_last_chunk::<TAG_BYTES>()
            .ok_or(WireGuardError::InvalidLength)?;
        let plaintext = dst
            .get_mut(..ciphertext.len())
            .ok_or(WireGuardError::InvalidLength)?;
        plaintext.copy_from_slice(ciphertext);
        self.receiver
            .open_in_place(packet.counter, &[], plaintext, tag)?;

        // After decryption is done, check counter again, and mark as received
        self.receiving_counter_mark(packet.counter)?;
        Ok(plaintext)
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

        let (ciphertext, tag) = packet
            .encrypted_encapsulated_packet
            .split_last_chunk::<TAG_BYTES>()
            .ok_or(WireGuardError::InvalidLength)?;
        let plaintext = dst
            .get_mut(..ciphertext.len())
            .ok_or(WireGuardError::InvalidLength)?;
        plaintext.copy_from_slice(ciphertext);
        decrypt_key.open_in_place(packet.counter, &[], plaintext, tag)?;

        Ok(plaintext)
    }
}

#[inline(always)]
pub fn message_data_len(plain_text_len: usize) -> usize {
    // See:
    // https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/drivers/net/wireguard/messages.h?h=v6.1#n112
    plain_text_len + AEAD_SIZE + DATA_OFFSET
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::aead::KEY_LEN;
    use std::convert::TryInto;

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

    #[test]
    fn aegis256_transport_data_test_vector() {
        const RECEIVER_INDEX: u32 = 0x22222222;
        const SENDING_KEY: &str =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const RECEIVING_KEY: &str =
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const PLAINTEXT: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        const EXPECTED_PACKET: &str = concat!(
            "04000000222222220000000000000000",
            "1cb0e09d45125f7acf8d62332be7d454e5a7ddc64df078fe1b239e6d1d21d7fb",
            "4e99a10951e08ab353f5c4f5dfc178cc",
        );

        let sending_key: [u8; KEY_LEN] = hex::decode(SENDING_KEY).unwrap().try_into().unwrap();
        let receiving_key: [u8; KEY_LEN] = hex::decode(RECEIVING_KEY).unwrap().try_into().unwrap();
        let sender = Session::new(
            0,
            RECEIVER_INDEX,
            receiving_key,
            sending_key,
            Cipher::Aegis256,
        )
        .unwrap();

        let plaintext = hex::decode(PLAINTEXT).unwrap();
        let mut buffer = vec![0u8; DATA_OFFSET + plaintext.len() + TAG_BYTES];
        buffer[DATA_OFFSET..][..plaintext.len()].copy_from_slice(&plaintext);
        let packet = sender
            .format_packet_data(plaintext.len(), &mut buffer)
            .unwrap();
        assert_eq!(hex::encode(packet), EXPECTED_PACKET);
    }
}

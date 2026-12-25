// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The five block ciphers of VeraCrypt (all 256-bit keys, 128-bit blocks) and XTS over a cascade of them.
//!
//! XTS is IEEE 1619 with a 512-byte data unit (VeraCrypt's unit is 512 bytes whatever the volume's sector size is). A
//! cascade is a list of ciphers in encryption order; each stage has its own data key and its own tweak key, and the
//! whole data unit goes through stage 1 and then through stage 2 and so on; decryption runs the stages backwards.

use aes::cipher::{Block, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};

type B = Block<aes::Aes256>;

/// One of the five ciphers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cipher {
    /// AES-256.
    Aes,
    /// Serpent with a 256-bit key.
    Serpent,
    /// Twofish with a 256-bit key.
    Twofish,
    /// Camellia-256.
    Camellia,
    /// Kuznyechik, the GOST R 34.12-2015 cipher.
    Kuznyechik,
}

impl Cipher {
    /// VeraCrypt's name of the cipher.
    pub fn name(self) -> &'static str {
        match self {
            Self::Aes => "AES",
            Self::Serpent => "Serpent",
            Self::Twofish => "Twofish",
            Self::Camellia => "Camellia",
            Self::Kuznyechik => "Kuznyechik",
        }
    }
}

/// A key schedule of one cipher. The schedules wipe themselves when dropped (the crates' `zeroize` feature).
#[allow(clippy::large_enum_variant)]
enum Key {
    Aes(aes::Aes256),
    Serpent(serpent::Serpent),
    Twofish(twofish::Twofish),
    Camellia(camellia::Camellia256),
    Kuznyechik(kuznyechik::Kuznyechik),
}

impl Key {
    fn new(cipher: Cipher, key: &[u8]) -> Option<Self> {
        match cipher {
            Cipher::Aes => aes::Aes256::new_from_slice(key).ok().map(Self::Aes),
            Cipher::Serpent => serpent::Serpent::new_from_slice(key)
                .ok()
                .map(Self::Serpent),
            Cipher::Twofish => twofish::Twofish::new_from_slice(key)
                .ok()
                .map(Self::Twofish),
            Cipher::Camellia => camellia::Camellia256::new_from_slice(key)
                .ok()
                .map(Self::Camellia),
            Cipher::Kuznyechik => kuznyechik::Kuznyechik::new_from_slice(key)
                .ok()
                .map(Self::Kuznyechik),
        }
    }

    fn encrypt_one(&self, block: &mut [u8; 16]) {
        let Ok(b) = <&mut B>::try_from(&mut block[..]) else {
            return;
        };
        match self {
            Self::Aes(k) => k.encrypt_block(b),
            Self::Serpent(k) => k.encrypt_block(b),
            Self::Twofish(k) => k.encrypt_block(b),
            Self::Camellia(k) => k.encrypt_block(b),
            Self::Kuznyechik(k) => k.encrypt_block(b),
        }
    }

    fn encrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        let b = B::cast_slice_from_core_mut(blocks);
        match self {
            Self::Aes(k) => k.encrypt_blocks(b),
            Self::Serpent(k) => k.encrypt_blocks(b),
            Self::Twofish(k) => k.encrypt_blocks(b),
            Self::Camellia(k) => k.encrypt_blocks(b),
            Self::Kuznyechik(k) => k.encrypt_blocks(b),
        }
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; 16]]) {
        let b = B::cast_slice_from_core_mut(blocks);
        match self {
            Self::Aes(k) => k.decrypt_blocks(b),
            Self::Serpent(k) => k.decrypt_blocks(b),
            Self::Twofish(k) => k.decrypt_blocks(b),
            Self::Camellia(k) => k.decrypt_blocks(b),
            Self::Kuznyechik(k) => k.decrypt_blocks(b),
        }
    }
}

/// Bytes of key one stage takes from each half (data and tweak).
pub const KEY_BYTES: usize = 32;

/// XTS over a cascade, for data units of 512 bytes.
pub struct Xts {
    /// In encryption order: (data key, tweak key).
    stages: Vec<(Key, Key)>,
}

/// The data unit size.
pub const UNIT: usize = 512;
const BATCH: usize = UNIT / 16;

impl Xts {
    /// A cascade of `ciphers` (in encryption order). `keys` is the data keys of the stages, one after another in the
    /// order of `key_order` (an index into `ciphers` for each key slot), then the tweak keys in the same layout.
    /// `None` when `keys` is not 2 × 32 bytes per stage.
    pub fn new(ciphers: &[Cipher], key_order: &[usize], keys: &[u8]) -> Option<Self> {
        let n = ciphers.len();
        if n == 0 || key_order.len() != n || keys.len() != 2 * n * KEY_BYTES {
            return None;
        }
        let mut stages: Vec<Option<(Key, Key)>> = (0..n).map(|_| None).collect();
        for (slot, &stage) in key_order.iter().enumerate() {
            let cipher = *ciphers.get(stage)?;
            let data = keys.get(slot * KEY_BYTES..(slot + 1) * KEY_BYTES)?;
            let tweak = keys.get((n + slot) * KEY_BYTES..(n + slot + 1) * KEY_BYTES)?;
            *stages.get_mut(stage)? = Some((Key::new(cipher, data)?, Key::new(cipher, tweak)?));
        }
        Some(Self {
            stages: stages.into_iter().collect::<Option<Vec<_>>>()?,
        })
    }

    /// Decrypts whole 512-byte data units in place; `unit` numbers the first.
    pub fn decrypt(&self, unit: u64, data: &mut [u8]) {
        for (i, chunk) in data.chunks_mut(UNIT).enumerate() {
            let u = unit.wrapping_add(i as u64);
            for (d, t) in self.stages.iter().rev() {
                apply(d, t, u, chunk, Key::decrypt_blocks);
            }
        }
    }

    /// Encrypts whole 512-byte data units in place; `unit` numbers the first.
    pub fn encrypt(&self, unit: u64, data: &mut [u8]) {
        for (i, chunk) in data.chunks_mut(UNIT).enumerate() {
            let u = unit.wrapping_add(i as u64);
            for (d, t) in &self.stages {
                apply(d, t, u, chunk, Key::encrypt_blocks);
            }
        }
    }
}

/// One data unit through one stage: tweak = E_tweak(unit as 16 little-endian bytes), doubled per block.
fn apply(
    data_key: &Key,
    tweak_key: &Key,
    unit: u64,
    chunk: &mut [u8],
    cipher: fn(&Key, &mut [[u8; 16]]),
) {
    let mut t = [0u8; 16];
    t[..8].copy_from_slice(&unit.to_le_bytes());
    tweak_key.encrypt_one(&mut t);
    let mut tweaks = [[0u8; 16]; BATCH];
    for batch in chunk.as_chunks_mut::<16>().0.chunks_mut(BATCH) {
        for (block, slot) in batch.iter_mut().zip(tweaks.iter_mut()) {
            *slot = t;
            xor16(block, &t);
            t = double(t);
        }
        cipher(data_key, batch);
        for (block, slot) in batch.iter_mut().zip(tweaks.iter()) {
            xor16(block, slot);
        }
    }
}

fn xor16(block: &mut [u8; 16], t: &[u8; 16]) {
    for (b, k) in block.iter_mut().zip(t) {
        *b ^= *k;
    }
}

/// Multiplication by x in GF(2^128) with the XTS polynomial, little-endian.
fn double(t: [u8; 16]) -> [u8; 16] {
    let v = u128::from_le_bytes(t);
    let carry = v.rotate_left(1) & 1;
    let shifted = v.wrapping_shl(1);
    (if carry == 1 { shifted ^ 0x87 } else { shifted }).to_le_bytes()
}

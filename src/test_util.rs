// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Volume builders for tests and fuzz targets (feature `test-util`): a TrueCrypt volume (RIPEMD-160, AES-XTS,
//! 2000 iterations: cheap to derive) whose header body comes from the caller, with the magic and both CRCs
//! made right, so a fuzzer reaches the header checks and everything behind them.

use crate::cipher::{Cipher, Xts};
use crate::header::{KEYS_AT, SALT};
use crate::kdf::{Prf, crc32};

/// The password the builders use.
pub const PASSWORD: &[u8] = b"atlas-test";

/// A volume of `size` bytes (at least 262,144): `salt` and the encrypted header at 0, the data area from 128 KiB
/// to `size` - 128 KiB filled with `data` (repeated, not encrypted). `body` is the 448 bytes after the salt before the magic and
/// CRCs are put in (fields beyond its end are zero); with `sane` the data-area fields of the header are set to the
/// area itself, otherwise they are what `body` says (a hostile header).
pub fn truecrypt_volume(salt: &[u8], body: &[u8], data: &[u8], size: usize, sane: bool) -> Vec<u8> {
    let size = size.max(262_144).next_multiple_of(512);
    let mut image = vec![0u8; size];
    for (i, b) in image[131_072..size - 131_072].iter_mut().enumerate() {
        *b = data.get(i % data.len().max(1)).copied().unwrap_or(0);
    }
    let mut h = vec![0u8; 512];
    for (d, s) in h[..SALT].iter_mut().zip(salt) {
        *d = *s;
    }
    for (d, s) in h[SALT..].iter_mut().zip(body) {
        *d = *s;
    }
    h[64..68].copy_from_slice(b"TRUE");
    if sane {
        let area = (size - 262_144) as u64;
        h[100..108].copy_from_slice(&area.to_be_bytes());
        h[108..116].copy_from_slice(&131_072u64.to_be_bytes());
        h[116..124].copy_from_slice(&area.to_be_bytes());
        h[128..132].copy_from_slice(&512u32.to_be_bytes());
    }
    let keys = crc32(&h[KEYS_AT..KEYS_AT + 256]);
    h[72..76].copy_from_slice(&keys.to_be_bytes());
    let head = crc32(&h[64..252]);
    h[252..256].copy_from_slice(&head.to_be_bytes());
    let mut dk = vec![0u8; 192];
    Prf::Ripemd160.derive(PASSWORD, &h[..SALT], 2000, &mut dk);
    if let Some(xts) = Xts::new(&[Cipher::Aes], &[0], &dk[..64]) {
        xts.encrypt(0, &mut h[SALT..]);
    }
    // The data area is `data` as it is: what it decrypts to is noise, which is all a parser test needs.
    image[..512].copy_from_slice(&h);
    image
}

/// A drive of `size` bytes (at least 2 MiB, whole sectors) with system encryption: an MBR sector, the header at
/// [`crate::SYSTEM_HEADER_AT`] (VeraCrypt family, flag bit 0, AES-XTS, SHA-512 with PIM 1), and the partition from
/// 1 MiB to the end holding `data` (repeated) encrypted with the data unit counted from the start of the drive. The
/// password is [`PASSWORD`].
pub fn system_drive(data: &[u8], size: usize) -> Vec<u8> {
    system_drive_with(data, size, 1 << 20, None)
}

/// [`system_drive`] with the header's encrypted-area start (`start`, a multiple of 512) and, when given, a volume
/// size different from the encrypted area's (a drive whose encryption is paused).
pub fn system_drive_with(
    data: &[u8],
    size: usize,
    start: usize,
    volume_size: Option<u64>,
) -> Vec<u8> {
    let size = size.max(2 << 20).next_multiple_of(512);
    let area = size - start;
    let mut image = vec![0u8; size];
    image[510] = 0x55;
    image[511] = 0xAA;
    for (i, b) in image[start..].iter_mut().enumerate() {
        *b = data.get(i % data.len().max(1)).copied().unwrap_or(0);
    }
    let mut keys = vec![0u8; 64];
    for (i, k) in keys.iter_mut().enumerate() {
        *k = (i as u8).wrapping_mul(7).wrapping_add(13);
    }
    if let Some(xts) = Xts::new(&[Cipher::Aes], &[0], &keys) {
        xts.encrypt((start / 512) as u64, &mut image[start..]);
    }
    let mut h = vec![0u8; 512];
    for (i, b) in h[..SALT].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(3).wrapping_add(1);
    }
    h[64..68].copy_from_slice(b"VERA");
    h[68..70].copy_from_slice(&5u16.to_be_bytes());
    h[70..72].copy_from_slice(&0x010bu16.to_be_bytes());
    h[100..108].copy_from_slice(&volume_size.unwrap_or(area as u64).to_be_bytes());
    h[108..116].copy_from_slice(&(start as u64).to_be_bytes());
    h[116..124].copy_from_slice(&(area as u64).to_be_bytes());
    h[124..128].copy_from_slice(&1u32.to_be_bytes());
    h[128..132].copy_from_slice(&512u32.to_be_bytes());
    h[KEYS_AT..KEYS_AT + 64].copy_from_slice(&keys);
    let k = crc32(&h[KEYS_AT..KEYS_AT + 256]);
    h[72..76].copy_from_slice(&k.to_be_bytes());
    let c = crc32(&h[64..252]);
    h[252..256].copy_from_slice(&c.to_be_bytes());
    let mut dk = vec![0u8; 192];
    Prf::Sha512.derive(PASSWORD, &h[..SALT], 16_000, &mut dk);
    if let Some(xts) = Xts::new(&[Cipher::Aes], &[0], &dk[..64]) {
        xts.encrypt(0, &mut h[SALT..]);
    }
    let at = crate::SYSTEM_HEADER_AT as usize;
    image[at..at + 512].copy_from_slice(&h);
    image
}

/// A system-encryption drive of `size` bytes (at least 2 MiB) whose header, at [`crate::SYSTEM_HEADER_AT`], has the
/// caller's `body` (as for [`truecrypt_volume`], the magic, the system flag and both CRCs made right; `sane` sets
/// the area fields to the partition from 1 MiB). The password is [`PASSWORD`] with PIM 1 (SHA-512, AES).
pub fn system_volume(salt: &[u8], body: &[u8], size: usize, sane: bool) -> Vec<u8> {
    let size = size.max(2 << 20).next_multiple_of(512);
    let mut image = vec![0u8; size];
    image[510] = 0x55;
    image[511] = 0xAA;
    let mut h = vec![0u8; 512];
    for (d, s) in h[..SALT].iter_mut().zip(salt) {
        *d = *s;
    }
    for (d, s) in h[SALT..].iter_mut().zip(body) {
        *d = *s;
    }
    h[64..68].copy_from_slice(b"VERA");
    h[71] |= 1;
    if sane {
        let area = (size - (1 << 20)) as u64;
        h[100..108].copy_from_slice(&area.to_be_bytes());
        h[108..116].copy_from_slice(&(1u64 << 20).to_be_bytes());
        h[116..124].copy_from_slice(&area.to_be_bytes());
        h[128..132].copy_from_slice(&512u32.to_be_bytes());
    }
    let keys = crc32(&h[KEYS_AT..KEYS_AT + 256]);
    h[72..76].copy_from_slice(&keys.to_be_bytes());
    let head = crc32(&h[64..252]);
    h[252..256].copy_from_slice(&head.to_be_bytes());
    let mut dk = vec![0u8; 192];
    Prf::Sha512.derive(PASSWORD, &h[..SALT], 16_000, &mut dk);
    if let Some(xts) = Xts::new(&[Cipher::Aes], &[0], &dk[..64]) {
        xts.encrypt(0, &mut h[SALT..]);
    }
    let at = crate::SYSTEM_HEADER_AT as usize;
    image[at..at + 512].copy_from_slice(&h);
    image
}

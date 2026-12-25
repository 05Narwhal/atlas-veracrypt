// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The 512-byte volume header: salt, then 448 encrypted bytes.

use crate::kdf::crc32;

/// Which family a header belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// A VeraCrypt volume (header magic `VERA`).
    VeraCrypt,
    /// A TrueCrypt volume (header magic `TRUE`).
    TrueCrypt,
}

impl Family {
    pub(crate) fn magic(self) -> [u8; 4] {
        match self {
            Self::VeraCrypt => *b"VERA",
            Self::TrueCrypt => *b"TRUE",
        }
    }
}

/// Bytes of the header: 64 of salt, 448 encrypted.
pub const HEADER: usize = 512;
/// The salt.
pub const SALT: usize = 64;
/// Where the master keys are in the decrypted header.
pub const KEYS_AT: usize = 256;
/// Size of the key area.
pub const KEYS_LEN: usize = 256;

/// A decrypted, checked header (the fields the volume does not use yet are kept for the writer and the hidden-volume protection).
#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct Parsed {
    pub family: Family,
    pub version: u16,
    pub min_program: u16,
    /// Size of the hidden volume (its own header) or 0.
    pub hidden_size: u64,
    /// Size of the volume as the header says.
    pub volume_size: u64,
    /// Where the encrypted area starts, in bytes from the start of the host.
    pub area_start: u64,
    /// Its size.
    pub area_len: u64,
    pub flags: u32,
    /// 0 for TrueCrypt and old VeraCrypt headers (512).
    pub sector_size: u32,
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}
fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}
fn be64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// Checks a decrypted header (all 512 bytes, the salt untouched) for its magic and its two CRCs.
pub fn parse(h: &[u8], family: Family) -> Option<Parsed> {
    if h.len() != HEADER || h.get(64..68)? != family.magic() {
        return None;
    }
    if be32(h, 72)? != crc32(h.get(KEYS_AT..KEYS_AT + KEYS_LEN)?)
        || be32(h, 252)? != crc32(h.get(64..252)?)
    {
        return None;
    }
    Some(Parsed {
        family,
        version: be16(h, 68)?,
        min_program: be16(h, 70)?,
        hidden_size: be64(h, 92)?,
        volume_size: be64(h, 100)?,
        area_start: be64(h, 108)?,
        area_len: be64(h, 116)?,
        flags: be32(h, 124)?,
        sector_size: be32(h, 128)?,
    })
}

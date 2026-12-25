// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Header key derivation: PBKDF2 with the hashes of VeraCrypt and TrueCrypt, the iteration counts (with PIM), the
//! keyfile pool, and CRC-32.

use hmac::Hmac;
use zeroize::Zeroizing;

/// The pseudo-random function (HMAC over this hash) of the header key derivation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Prf {
    /// HMAC-SHA-512.
    Sha512,
    /// HMAC-Whirlpool.
    Whirlpool,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-BLAKE2s-256.
    Blake2s,
    /// HMAC-Streebog (512 bits).
    Streebog,
    /// HMAC-RIPEMD-160, used by TrueCrypt.
    Ripemd160,
    /// Argon2id (VeraCrypt 1.26.8 and later; not for system encryption). Its "iteration count" is the PIM.
    Argon2,
}

impl Prf {
    /// The name VeraCrypt gives it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha512 => "HMAC-SHA-512",
            Self::Whirlpool => "HMAC-Whirlpool",
            Self::Sha256 => "HMAC-SHA-256",
            Self::Blake2s => "HMAC-BLAKE2s-256",
            Self::Streebog => "HMAC-Streebog",
            Self::Ripemd160 => "HMAC-RIPEMD-160",
            Self::Argon2 => "Argon2id",
        }
    }

    /// VeraCrypt's PRFs in the order it tries them.
    pub const VERACRYPT: [Prf; 6] = [
        Self::Sha512,
        Self::Whirlpool,
        Self::Sha256,
        Self::Blake2s,
        Self::Streebog,
        Self::Argon2,
    ];
    /// TrueCrypt's.
    pub const TRUECRYPT: [Prf; 3] = [Self::Ripemd160, Self::Sha512, Self::Whirlpool];

    /// PBKDF2 iterations for `pim` (0: the default). `truecrypt`: the fixed counts of TrueCrypt (a PIM does not
    /// exist there). `system`: a system-encryption header (VeraCrypt's own, smaller counts).
    ///
    /// For [`Prf::Argon2`] the number returned is the PIM itself (12 for the default), which [`Prf::derive`]
    /// turns into memory and passes.
    pub fn iterations(self, pim: u32, truecrypt: bool, system: bool) -> u32 {
        if self == Self::Argon2 {
            return if pim == 0 { 12 } else { pim };
        }
        if truecrypt {
            return match (self, system) {
                (Self::Ripemd160, false) => 2000,
                (Self::Ripemd160, true) => 1000,
                _ => 1000,
            };
        }
        match (pim, system) {
            (0, false) => 500_000,
            (0, true) => match self {
                Self::Sha512 | Self::Whirlpool => 500_000,
                _ => 200_000,
            },
            (p, false) => 15_000u32.saturating_add(p.saturating_mul(1000)),
            // System encryption: SHA-512 and Whirlpool count as a container does, the others 2048 a step (the
            // documentation's rule; `veracrypt --mount-options=system` opens a SHA-512, PIM 1 header with 16,000).
            (p, true) => match self {
                Self::Sha512 | Self::Whirlpool => 15_000u32.saturating_add(p.saturating_mul(1000)),
                _ => p.saturating_mul(2048),
            },
        }
    }

    /// Argon2id's memory (KiB) and passes for a PIM, from VeraCrypt's documentation: 64 MiB + 32 MiB per PIM
    /// step after the first, at most 1 GiB; 3 + (PIM - 1) / 3 passes up to PIM 31, then 13 + (PIM - 31).
    pub fn argon2_cost(pim: u32) -> (u32, u32) {
        let pim = pim.max(1);
        let mib = 64u64
            .saturating_add(u64::from(pim - 1).saturating_mul(32))
            .min(1024);
        let passes = if pim <= 31 {
            3 + (pim - 1) / 3
        } else {
            13u32.saturating_add(pim - 31)
        };
        (u32::try_from(mib * 1024).unwrap_or(u32::MAX), passes)
    }

    /// How much work a header try costs, in the unit [`crate::Options::max_iterations`] counts (PBKDF2
    /// iterations; for Argon2, 256 per pass per MiB).
    pub fn work(self, pim: u32, truecrypt: bool, system: bool) -> u64 {
        if self == Self::Argon2 {
            let (kib, passes) = Self::argon2_cost(self.iterations(pim, truecrypt, system));
            return u64::from(kib / 1024) * u64::from(passes) * 256;
        }
        u64::from(self.iterations(pim, truecrypt, system))
    }

    /// Fills `out` with PBKDF2-HMAC of this PRF (or Argon2id, with `iterations` the PIM).
    pub fn derive(self, password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
        let rounds = iterations.max(1);
        match self {
            Self::Argon2 => {
                let (kib, passes) = Self::argon2_cost(iterations);
                if let Ok(params) = argon2::Params::new(kib, passes, 1, Some(out.len())) {
                    let a = argon2::Argon2::new(
                        argon2::Algorithm::Argon2id,
                        argon2::Version::V0x13,
                        params,
                    );
                    let _ = a.hash_password_into(password, salt, out);
                }
                return;
            }
            Self::Sha512 => pbkdf2::pbkdf2::<Hmac<sha2::Sha512>>(password, salt, rounds, out),
            Self::Sha256 => pbkdf2::pbkdf2::<Hmac<sha2::Sha256>>(password, salt, rounds, out),
            Self::Whirlpool => {
                pbkdf2::pbkdf2::<Hmac<whirlpool::Whirlpool>>(password, salt, rounds, out)
            }
            Self::Blake2s => pbkdf2_lazy::<blake2::Blake2s256>(64, password, salt, rounds, out),
            Self::Streebog => {
                pbkdf2::pbkdf2::<Hmac<streebog::Streebog512>>(password, salt, rounds, out)
            }
            Self::Ripemd160 => {
                pbkdf2::pbkdf2::<Hmac<ripemd::Ripemd160>>(password, salt, rounds, out)
            }
        }
        .ok();
    }
}

/// PBKDF2-HMAC over a hash whose block buffer is lazy (BLAKE2s), which the \`hmac\` crate does not take.
fn pbkdf2_lazy<D: blake2::Digest + Clone>(
    block: usize,
    password: &[u8],
    salt: &[u8],
    rounds: u32,
    out: &mut [u8],
) -> Result<(), hmac::digest::InvalidLength> {
    let mut key = Zeroizing::new(vec![0u8; block]);
    if password.len() > block {
        let h = D::digest(password);
        key[..h.len()].copy_from_slice(&h);
    } else {
        key[..password.len()].copy_from_slice(password);
    }
    let pad = |x: u8| Zeroizing::new(key.iter().map(|b| b ^ x).collect::<Vec<u8>>());
    let inner = D::new().chain_update(&*pad(0x36));
    let outer = D::new().chain_update(&*pad(0x5c));
    let mac = |data: &[&[u8]]| -> Vec<u8> {
        let mut i = inner.clone();
        for d in data {
            i.update(d);
        }
        outer.clone().chain_update(i.finalize()).finalize().to_vec()
    };
    for (n, chunk) in out
        .chunks_mut(<D as blake2::Digest>::output_size())
        .enumerate()
    {
        let index = (n as u32 + 1).to_be_bytes();
        let mut u = mac(&[salt, &index]);
        let mut t = u.clone();
        for _ in 1..rounds {
            u = mac(&[&u]);
            for (a, b) in t.iter_mut().zip(&u) {
                *a ^= *b;
            }
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
    Ok(())
}

/// The password the header key is derived from: the bytes as they are, or, with keyfiles, VeraCrypt's keyfile pool
/// added to the password (zero padded or cut to 64 bytes).
pub fn password_with_keyfiles(password: &[u8], keyfiles: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    if keyfiles.is_empty() {
        return Zeroizing::new(password.to_vec());
    }
    const POOL: usize = 64;
    /// Only the first megabyte of a keyfile counts.
    const MAX_READ: usize = 1 << 20;
    let mut pool = Zeroizing::new([0u8; POOL]);
    for file in keyfiles {
        let mut crc = 0xFFFF_FFFFu32;
        let mut at = 0usize;
        for &byte in file.iter().take(MAX_READ) {
            crc = crc32_update(crc, byte);
            for shift in [24, 16, 8, 0] {
                let slot = at % POOL;
                pool[slot] = pool[slot].wrapping_add((crc >> shift) as u8);
                at += 1;
            }
        }
    }
    let mut out = Zeroizing::new(vec![0u8; POOL]);
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = pool[i].wrapping_add(password.get(i).copied().unwrap_or(0));
    }
    out
}

const fn crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

static CRC: [u32; 256] = crc_table();

fn crc32_update(crc: u32, byte: u8) -> u32 {
    CRC[usize::from((crc as u8) ^ byte)] ^ (crc >> 8)
}

/// CRC-32 (the zlib one).
pub fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(0xFFFF_FFFFu32, |c, &b| crc32_update(c, b))
}

// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! VeraCrypt and TrueCrypt volumes: a container file, a partition or a whole disk.
//!
//! [`open`] takes the bytes of the volume; [`VeraCrypt::unlock_source`] tries the header at the start (a normal
//! volume) and the one at 64 KiB (a hidden volume) with every PRF and every cipher and cascade of VeraCrypt (and of
//! TrueCrypt), and gives a [`Decrypted`] [`BlockSource`] for the file system inside.
#![doc = include_str!("../docs/guide.md")]

use std::sync::Arc;

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};
use zeroize::Zeroizing;

mod cipher;
mod header;
mod kdf;
mod source;
#[cfg(feature = "test-util")]
pub mod test_util;

pub use cipher::Cipher;
pub use header::Family;
pub use kdf::Prf;
pub use source::Decrypted;

use cipher::Xts;
use header::{HEADER, KEYS_AT, SALT};

/// The size of each of the two header regions (the normal header at 0 and the hidden one at 64 KiB share the first).
pub const HEADER_REGION: u64 = 131_072;

/// Where a system-encryption header is: the last 512 bytes of the first 63-sector track of the drive (sector 62;
/// VeraCrypt's volume-format documentation says "the last 512 bytes of the first logical drive track", and
/// `veracrypt --mount-options=system` reads this sector of a 512-byte-sector drive image).
pub const SYSTEM_HEADER_AT: u64 = 62 * 512;

/// What the person gives: password, PIM and keyfiles (their bytes).
pub struct Credentials<'a> {
    /// The password bytes, as they were typed.
    pub password: &'a [u8],
    /// The personal iterations multiplier; 0: VeraCrypt's default.
    pub pim: u32,
    /// The contents of each keyfile; empty when none is used.
    pub keyfiles: &'a [&'a [u8]],
}

/// How to look for the header.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Only this family; `None`: VeraCrypt first, then TrueCrypt.
    pub family: Option<Family>,
    /// A system-encrypted drive: the header is at [`SYSTEM_HEADER_AT`] of the host (the whole drive), not at 0, with
    /// its own iteration counts and no hidden or backup header, and the data is the encrypted area the header
    /// names (the system partition or the drive after the boot track). The XTS data unit is the sector counted
    /// from the start of the drive, as for a container. Argon2 is not used.
    pub system: bool,
    /// Also try the backup headers at the end of the volume.
    pub backup: bool,
    /// Most PBKDF2 iterations a header may ask for (a PIM is the person's input, and 15000 + 1000 x PIM can
    /// run for hours); a larger count is refused before any work is done. 0: the default, 10 million (about
    /// ten seconds for SHA-512).
    pub max_iterations: u32,
}

/// What \`Options::max_iterations\` of 0 means.
const DEFAULT_MAX_ITERATIONS: u32 = 10_000_000;

/// What was unlocked.
#[derive(Clone, Debug)]
pub struct Info {
    /// Whether the header is a VeraCrypt or a TrueCrypt one.
    pub family: Family,
    /// The hash of the header key derivation that opened it.
    pub prf: Prf,
    /// The cipher or the cascade, VeraCrypt's way of writing it.
    pub cipher: String,
    /// The header of a hidden volume opened.
    pub hidden: bool,
    /// A system-encryption header (flag bit 0).
    pub system: bool,
    /// Opened by a backup header.
    pub backup: bool,
    /// The version number of the header format.
    pub version: u16,
    /// The sector size of the volume in bytes; 512 when the header does not say.
    pub sector_size: u32,
}

/// A volume that has not been unlocked.
pub struct VeraCrypt {
    source: Arc<dyn BlockSource>,
    target: Option<Arc<dyn BlockTarget>>,
}

/// Opens the bytes of a volume (nothing is checked until it is unlocked: a VeraCrypt volume looks like noise).
pub fn open(source: Arc<dyn BlockSource>) -> Result<VeraCrypt> {
    if source.len() < 2 * HEADER_REGION {
        return Err(Error::unsupported("too small to hold a VeraCrypt volume"));
    }
    Ok(VeraCrypt {
        source,
        target: None,
    })
}

/// As [`open`], over a medium that can be written.
pub fn open_writable(target: Arc<dyn BlockTarget>) -> Result<VeraCrypt> {
    let source: Arc<dyn BlockSource> = Arc::clone(&target) as Arc<dyn BlockSource>;
    let mut v = open(source)?;
    v.target = Some(target);
    Ok(v)
}

/// A cipher or cascade: names in VeraCrypt's order of writing.
const VERA_CIPHERS: [&[Cipher]; 15] = {
    use Cipher::*;
    [
        &[Aes],
        &[Serpent],
        &[Twofish],
        &[Camellia],
        &[Kuznyechik],
        &[Aes, Twofish],
        &[Aes, Twofish, Serpent],
        &[Camellia, Kuznyechik],
        &[Camellia, Serpent],
        &[Kuznyechik, Aes],
        &[Kuznyechik, Serpent, Camellia],
        &[Kuznyechik, Twofish],
        &[Serpent, Aes],
        &[Serpent, Twofish, Aes],
        &[Twofish, Serpent],
    ]
};
const TRUE_CIPHERS: [&[Cipher]; 8] = {
    use Cipher::*;
    [
        &[Aes],
        &[Serpent],
        &[Twofish],
        &[Aes, Twofish],
        &[Aes, Twofish, Serpent],
        &[Serpent, Aes],
        &[Serpent, Twofish, Aes],
        &[Twofish, Serpent],
    ]
};

fn cascade_name(names: &[Cipher]) -> String {
    names.iter().map(|c| c.name()).collect::<Vec<_>>().join("-")
}

/// The ciphers of a name in encryption order and the stage each key slot belongs to. Measured on C0's containers
/// (every cascade): the name lists the outermost cipher first, so the last name encrypts first, and the key area
/// holds the keys in encryption order, then the tweak keys the same way.
fn layout(names: &[Cipher]) -> (Vec<Cipher>, Vec<usize>) {
    (
        names.iter().rev().copied().collect(),
        (0..names.len()).collect(),
    )
}

struct Found {
    info: Info,
    xts: Xts,
    start: u64,
    len: u64,
}

impl VeraCrypt {
    /// Unlocks for reading.
    pub fn unlock_source(&self, c: &Credentials<'_>, o: &Options) -> Result<Arc<Decrypted>> {
        let f = self.find(c, o)?;
        Ok(Arc::new(Decrypted::new(
            Arc::clone(&self.source),
            None,
            f.xts,
            f.start,
            f.len,
            f.info,
        )))
    }

    /// Unlocks for reading and writing (`Error::ReadOnly` when the volume was opened with [`open`]).
    pub fn unlock_target(&self, c: &Credentials<'_>, o: &Options) -> Result<Arc<Decrypted>> {
        let Some(target) = &self.target else {
            return Err(Error::ReadOnly {
                reason: "this encrypted volume was opened for reading only".into(),
            });
        };
        let f = self.find(c, o)?;
        Ok(Arc::new(Decrypted::new(
            Arc::clone(&self.source),
            Some(Arc::clone(target)),
            f.xts,
            f.start,
            f.len,
            f.info,
        )))
    }

    /// Unlocks the outer volume for reading and writing with its hidden volume protected: `outer` opens the
    /// normal header, `hidden` the hidden one, and every write that touches the hidden volume's bytes is
    /// refused (the first one also closes the volume to writing). Wrong hidden credentials are an error: the
    /// protection is never silently dropped.
    pub fn unlock_target_protecting(
        &self,
        outer: &Credentials<'_>,
        hidden: &Credentials<'_>,
        o: &Options,
    ) -> Result<Arc<Decrypted>> {
        let Some(target) = &self.target else {
            return Err(Error::ReadOnly {
                reason: "this encrypted volume was opened for reading only".into(),
            });
        };
        let normal = self.find_in(outer, o, Some(false))?;
        let inner = self.find_in(hidden, o, Some(true))?;
        // The hidden volume's bytes, from the start of the outer data area (the hidden header sits at 64 KiB,
        // outside it).
        let from = inner.start.saturating_sub(normal.start);
        let to = inner
            .start
            .checked_add(inner.len)
            .ok_or_else(|| Error::unsupported("the hidden volume's range is too large"))?
            .saturating_sub(normal.start);
        if inner.start < normal.start || to > normal.len {
            return Err(Error::unsupported(
                "the hidden volume does not lie inside this volume",
            ));
        }
        Ok(Arc::new(
            Decrypted::new(
                Arc::clone(&self.source),
                Some(Arc::clone(target)),
                normal.xts,
                normal.start,
                normal.len,
                normal.info,
            )
            .protect((from, to)),
        ))
    }

    fn find(&self, c: &Credentials<'_>, o: &Options) -> Result<Found> {
        self.find_in(c, o, None)
    }

    /// `only`: `Some(false)` the normal headers, `Some(true)` the hidden ones, `None` both.
    fn find_in(&self, c: &Credentials<'_>, o: &Options, only: Option<bool>) -> Result<Found> {
        let size = self.source.len();
        let mut places: Vec<(u64, bool, bool)> = vec![(0, false, false), (65_536, true, false)];
        if o.system {
            // One header, in the boot track: no hidden volume, no backup (the volume format omits them).
            if size < SYSTEM_HEADER_AT + HEADER as u64 {
                return Err(Error::unsupported(
                    "too small to hold a system-encryption header",
                ));
            }
            places = vec![(SYSTEM_HEADER_AT, false, false)];
        } else if o.backup {
            places.push((size - HEADER_REGION, false, true));
            places.push((size - 65_536, true, true));
        }
        places.retain(|p| only.is_none_or(|h| p.1 == h));
        let families: Vec<Family> = match o.family {
            Some(f) => vec![f],
            None => vec![Family::VeraCrypt, Family::TrueCrypt],
        };
        let password = kdf::password_with_keyfiles(c.password, c.keyfiles);
        let cap = if o.max_iterations == 0 {
            DEFAULT_MAX_ITERATIONS
        } else {
            o.max_iterations
        };
        for &family in &families {
            let prfs: &[Prf] = if family == Family::VeraCrypt {
                &Prf::VERACRYPT
            } else {
                &Prf::TRUECRYPT
            };
            if prfs
                .iter()
                .any(|p| p.work(c.pim, family == Family::TrueCrypt, o.system) > u64::from(cap))
            {
                return Err(Error::unsupported(
                    "key derivation too expensive (the PIM is too large)",
                ));
            }
        }
        let mut jobs = Vec::new();
        let mut slow = Vec::new();
        for &family in &families {
            let prfs: &[Prf] = if family == Family::VeraCrypt {
                &Prf::VERACRYPT
            } else {
                &Prf::TRUECRYPT
            };
            for &(at, hidden, backup) in &places {
                for &prf in prfs {
                    // Argon2 is not used for system encryption, and is tried last (below).
                    if prf == Prf::Argon2 {
                        if !o.system {
                            slow.push((family, prf, at, hidden, backup));
                        }
                        continue;
                    }
                    jobs.push((family, prf, at, hidden, backup));
                }
            }
        }
        // Reading the headers first: a header that cannot be read is an error, not "wrong password".
        let mut headers = std::collections::BTreeMap::new();
        for &(_, _, at, _, _) in jobs.iter().chain(&slow) {
            if let std::collections::btree_map::Entry::Vacant(e) = headers.entry(at) {
                let mut h = vec![0u8; HEADER];
                self.source.read_at(at, &mut h)?;
                e.insert(h);
            }
        }
        let threads = std::thread::available_parallelism()
            .map_or(2, |n| n.get())
            .clamp(1, 8);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let hit: std::sync::Mutex<Option<(usize, Found)>> = std::sync::Mutex::new(None);
        // A header that opened but names a data area this crate does not take (and why).
        let refused: std::sync::Mutex<Option<&'static str>> = std::sync::Mutex::new(None);
        std::thread::scope(|s| {
            for _ in 0..threads {
                s.spawn(|| {
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        let Some(&(family, prf, at, hidden, backup)) = jobs.get(i) else {
                            return;
                        };
                        // An earlier job in the order that already matched wins; later ones need not run.
                        if hit
                            .lock()
                            .ok()
                            .is_some_and(|h| h.as_ref().is_some_and(|(j, _)| *j < i))
                        {
                            return;
                        }
                        let Some(raw) = headers.get(&at) else {
                            continue;
                        };
                        if let Some(f) = self.try_header(
                            &password, c.pim, o, family, prf, raw, size, hidden, backup, &refused,
                        ) && let Ok(mut h) = hit.lock()
                            && h.as_ref().is_none_or(|(j, _)| i < *j)
                        {
                            *h = Some((i, f));
                        }
                    }
                });
            }
        });
        if let Some((_, f)) = hit.into_inner().ok().flatten() {
            return Ok(f);
        }
        // Argon2id last and one derivation at a time: each takes 64 MiB to 1 GiB, and a volume that
        // PBKDF2 opened never pays for it.
        for (family, prf, at, hidden, backup) in slow {
            let Some(raw) = headers.get(&at) else {
                continue;
            };
            if let Some(f) = self.try_header(
                &password, c.pim, o, family, prf, raw, size, hidden, backup, &refused,
            ) {
                return Ok(f);
            }
        }
        match refused.into_inner().ok().flatten() {
            Some(why) => Err(Error::unsupported(why)),
            None => Err(Error::WrongPassword),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_header(
        &self,
        password: &[u8],
        pim: u32,
        o: &Options,
        family: Family,
        prf: Prf,
        raw: &[u8],
        size: u64,
        hidden: bool,
        backup: bool,
        refused: &std::sync::Mutex<Option<&'static str>>,
    ) -> Option<Found> {
        let salt = raw.get(..SALT)?;
        let iterations = prf.iterations(pim, family == Family::TrueCrypt, o.system);
        let mut dk = Zeroizing::new(vec![0u8; 192]);
        prf.derive(password, salt, iterations, &mut dk);
        let table: &[&[Cipher]] = if family == Family::VeraCrypt {
            &VERA_CIPHERS
        } else {
            &TRUE_CIPHERS
        };
        for names in table {
            let (enc, order) = layout(names);
            let need = 2 * names.len() * cipher::KEY_BYTES;
            let Some(xts) = Xts::new(&enc, &order, dk.get(..need)?) else {
                continue;
            };
            let mut h = Zeroizing::new(raw.to_vec());
            xts.decrypt(0, &mut h[SALT..]); // the 448 bytes are one data unit's worth, from block 0
            let Some(p) = header::parse(&h, family) else {
                continue;
            };
            // A header at the system place must say so (flag bit 0), and one anywhere else must not
            // be taken for one.
            if o.system != (p.flags & 1 == 1) {
                return None;
            }
            // The data area must lie inside the host, whole sectors, and clear of the headers: writes through
            // the device must not be able to reach one.
            let end = p.area_start.checked_add(p.area_len)?;
            if p.area_len == 0 || end > size || p.area_start % 512 != 0 || p.area_len % 512 != 0 {
                return None;
            }
            let (low, high) = if o.system {
                (SYSTEM_HEADER_AT + HEADER as u64, size)
            } else if backup || o.backup {
                // The backup headers are asked for, so they are there: the data ends before them.
                (HEADER_REGION, size.saturating_sub(HEADER_REGION))
            } else {
                // Opened without the backups: the end is not guarded, as they may or may not be there.
                (HEADER_REGION, size)
            };
            if p.area_start < low || end > high {
                if let Ok(mut r) = refused.lock() {
                    *r = Some("the header names a data area over the volume's headers");
                }
                return None;
            }
            // A system drive whose encryption is paused or in progress: the encrypted area is shorter than the
            // volume, and what follows it is plaintext. Not taken (neither read nor written).
            if o.system && p.area_len != p.volume_size {
                if let Ok(mut r) = refused.lock() {
                    *r = Some(
                        "this system drive is only partly encrypted (encryption is in progress or paused)",
                    );
                }
                return None;
            }
            let keys = h.get(KEYS_AT..KEYS_AT + need)?;
            let data = Xts::new(&enc, &order, keys)?;
            let sector_size = if p.sector_size == 0 {
                512
            } else {
                p.sector_size
            };
            return Some(Found {
                info: Info {
                    family,
                    prf,
                    cipher: cascade_name(names),
                    hidden,
                    system: o.system,
                    backup,
                    version: p.version,
                    sector_size,
                },
                xts: data,
                start: p.area_start,
                len: p.area_len,
            });
        }
        None
    }
}

mod capabilities;
pub use capabilities::CAPABILITIES;

/// For the fuzz target `header`, not part of the API: makes `raw` (any bytes) into a decrypted header
/// of each family the way a valid volume has it (right magic, both CRCs) and parses it, so the fuzzer
/// reaches the field reads without a key derivation (an unlock run costs about half a second). Returns
/// how many of the two families took it.
#[doc(hidden)]
#[must_use]
pub fn fuzz_header(raw: &[u8]) -> usize {
    let mut h = vec![0u8; header::HEADER];
    let n = raw.len().min(h.len());
    h[..n].copy_from_slice(&raw[..n]);
    let mut taken = 0;
    for family in [Family::VeraCrypt, Family::TrueCrypt] {
        h[64..68].copy_from_slice(&family.magic());
        let keys = kdf::crc32(&h[header::KEYS_AT..header::KEYS_AT + header::KEYS_LEN]);
        h[72..76].copy_from_slice(&keys.to_be_bytes());
        let fields = kdf::crc32(&h[64..252]);
        h[252..256].copy_from_slice(&fields.to_be_bytes());
        if header::parse(&h, family).is_some() {
            taken += 1;
        }
    }
    taken
}

#[cfg(test)]
mod fuzz_header_tests {
    #[test]
    fn any_bytes_become_a_header_both_families_take() {
        assert_eq!(super::fuzz_header(&[]), 2);
        assert_eq!(super::fuzz_header(&[0xff; 700]), 2);
    }
}

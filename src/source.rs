// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The decrypted data area as a block device.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::io::block::{BlockSource, BlockTarget, check_range};

use crate::Info;
use crate::cipher::{UNIT, Xts};

/// Runs of at most this many bytes go through the cipher at once.
const RUN: usize = 1 << 20;
/// Runs of this size and more are split over threads.
const PARALLEL: usize = 512 << 10;
const THREADS: usize = 4;

/// The data area of an unlocked volume: reads decrypt, and over a writable host writes encrypt. The header and
/// everything outside the data area are out of reach by construction.
pub struct Decrypted {
    source: Arc<dyn BlockSource>,
    target: Option<Arc<dyn BlockTarget>>,
    xts: Xts,
    start: u64,
    len: u64,
    info: Info,
    /// Hidden-volume protection: the bytes of the data area (from its start) a hidden volume lives in.
    protected: Option<(u64, u64)>,
    /// A write reached the protected range: nothing more is written (as VeraCrypt does).
    tripped: AtomicBool,
}

impl Decrypted {
    pub(crate) fn new(
        source: Arc<dyn BlockSource>,
        target: Option<Arc<dyn BlockTarget>>,
        xts: Xts,
        start: u64,
        len: u64,
        info: Info,
    ) -> Self {
        Self {
            source,
            target,
            xts,
            start,
            len,
            info,
            protected: None,
            tripped: AtomicBool::new(false),
        }
    }

    /// Refuses every write that touches `range` (bytes from the start of the data area): the hidden volume
    /// inside this one. The first refused write also closes the volume to all later writes.
    pub(crate) fn protect(mut self, range: (u64, u64)) -> Self {
        self.protected = Some(range);
        self
    }

    /// A write reached the protected range (hidden-volume protection tripped).
    pub fn protection_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }

    /// What was unlocked and how.
    pub fn info(&self) -> &Info {
        &self.info
    }

    /// Where the data area starts in the host, in bytes.
    pub fn data_offset(&self) -> u64 {
        self.start
    }

    /// Runs `data` (whole units from host offset `host`) through the cipher, on up to four threads when it is large.
    fn crypt(&self, host: u64, data: &mut [u8], encrypt: bool) {
        let unit = host / UNIT as u64;
        let go = |first: u64, part: &mut [u8]| {
            if encrypt {
                self.xts.encrypt(first, part);
            } else {
                self.xts.decrypt(first, part);
            }
        };
        if data.len() < PARALLEL {
            go(unit, data);
            return;
        }
        let units = data.len() / UNIT;
        let per = units.div_ceil(THREADS) * UNIT;
        std::thread::scope(|s| {
            for (i, part) in data.chunks_mut(per).enumerate() {
                let first = unit + (i * per / UNIT) as u64;
                s.spawn(move || go(first, part));
            }
        });
    }
}

fn to_usize(n: u64) -> Result<usize> {
    usize::try_from(n).map_err(|_| Error::unsupported("range too large"))
}

impl BlockSource for Decrypted {
    fn len(&self) -> u64 {
        self.len
    }

    fn sector_size(&self) -> u32 {
        self.info.sector_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.len)?;
        let mut done = 0usize;
        while done < buf.len() {
            let at = self.start + offset + done as u64;
            let head = to_usize(at % UNIT as u64)?;
            let want = (buf.len() - done).min(RUN - head);
            let span = (head + want).next_multiple_of(UNIT);
            let mut raw = vec![0u8; span];
            self.source.read_at(at - head as u64, &mut raw)?;
            self.crypt(at - head as u64, &mut raw, false);
            buf[done..done + want].copy_from_slice(&raw[head..head + want]);
            done += want;
        }
        Ok(())
    }
}

impl BlockTarget for Decrypted {
    /// Encrypts and writes `buf`. A unit the range covers only in part is read, decrypted, patched and written
    /// back whole, with nothing held between the read and the write: **one writer at a time** (the file system
    /// writers of Disk Atlas each serialise their device writes behind one lock).
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        let Some(target) = &self.target else {
            return Err(Error::ReadOnly {
                reason: "this encrypted volume was opened for reading only".into(),
            });
        };
        check_range(offset, buf.len(), self.len)?;
        if self.tripped.load(Ordering::SeqCst) {
            return Err(Error::ReadOnly {
                reason: "a write reached the hidden volume: this volume is closed to writing"
                    .into(),
            });
        }
        if let Some((from, to)) = self.protected
            && offset < to
            && offset.saturating_add(buf.len() as u64) > from
        {
            self.tripped.store(true, Ordering::SeqCst);
            return Err(Error::ReadOnly {
                reason: "this write would damage the hidden volume (hidden-volume protection)"
                    .into(),
            });
        }
        let mut done = 0usize;
        while done < buf.len() {
            let at = self.start + offset + done as u64;
            let head = to_usize(at % UNIT as u64)?;
            let take = (buf.len() - done).min(RUN - head);
            let span = (head + take).next_multiple_of(UNIT);
            let base = at - head as u64;
            let mut raw = vec![0u8; span];
            // A unit that is only partly covered is read and decrypted first.
            if head != 0 || !(head + take).is_multiple_of(UNIT) {
                let edge = |p: &mut [u8], from: u64| -> Result<()> {
                    self.source.read_at(from, p)?;
                    self.crypt(from, p, false);
                    Ok(())
                };
                if head != 0 {
                    edge(&mut raw[..UNIT], base)?;
                }
                if !(head + take).is_multiple_of(UNIT) {
                    let last = span - UNIT;
                    if !(head != 0 && last == 0) {
                        edge(&mut raw[last..], base + last as u64)?;
                    }
                }
            }
            raw[head..head + take].copy_from_slice(&buf[done..done + take]);
            self.crypt(base, &mut raw, true);
            target.write_at(base, &raw)?;
            done += take;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        match &self.target {
            Some(t) => t.flush(),
            None => Ok(()),
        }
    }
}

// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Fuzzes opening a VeraCrypt or TrueCrypt volume (it looks like noise until a header decrypts)
//! with a fixed password, under a small iteration cap, then reading the plain volume.

#![no_main]

use std::sync::Arc;

use atlas_fs_core::io::block::{BlockSource, MemSource};
use atlas_veracrypt::{Credentials, Family, Options};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let source: Arc<dyn BlockSource> = Arc::new(MemSource::new(data));
    let Ok(volume) = atlas_veracrypt::open(source) else {
        return;
    };
    let credentials = Credentials {
        password: b"atlas-test",
        pim: 0,
        keyfiles: &[],
    };
    let options = Options {
        // TrueCrypt's counts are fixed (1000 and 2000) and cheap; VeraCrypt's start at 15000 + 1000 x PIM,
        // which would make every run slow. The header parsing, the cipher cascades and the checks are the same.
        family: Some(Family::TrueCrypt),
        max_iterations: 2_000,
        ..Options::default()
    };
    let Ok(plain) = volume.unlock_source(&credentials, &options) else {
        return;
    };
    let mut buf = [0u8; 512];
    let _ = plain.read_at(0, &mut buf);
});

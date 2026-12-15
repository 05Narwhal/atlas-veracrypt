// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Fuzzes opening a VeraCrypt or TrueCrypt volume (it looks like noise until a header decrypts)
//! with a fixed password, under a small iteration cap, then reading the plain volume.

#![no_main]

use std::sync::Arc;

use atlas_fs_core::io::block::{BlockSource, MemSource};
use atlas_veracrypt::{Credentials, Options};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let source: Arc<dyn BlockSource> = Arc::new(MemSource::new(data));
    let Ok(volume) = atlas_veracrypt::open(source) else {
        return;
    };
    let credentials = Credentials {
        password: b"atlas-test",
        pim: 1,
        keyfiles: &[],
    };
    let options = Options {
        max_iterations: 2_000,
        ..Options::default()
    };
    let Ok(plain) = volume.unlock_source(&credentials, &options) else {
        return;
    };
    let mut buf = [0u8; 512];
    let _ = plain.read_at(0, &mut buf);
});

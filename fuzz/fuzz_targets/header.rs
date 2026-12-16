// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Fuzzes the decrypted-header parser with the magic and both CRCs fixed up, so every input reaches
//! the field reads. The `unlock` target needs a key derivation per run and cannot get here by
//! mutation (a changed byte of a real header breaks its decryption).

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = atlas_veracrypt::fuzz_header(data);
});

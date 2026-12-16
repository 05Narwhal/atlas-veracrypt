// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Seeds for the crate's own `unlock` fuzz target (`fuzz/fuzz_targets/unlock.rs`, Y5 A6).
//!
//! The target takes the whole input as a volume, so unseeded it stops at the first length check (A2's
//! 300 s run stayed at coverage 41). Each seed here is a volume the target's own credentials and
//! options unlock (TrueCrypt family, password `atlas-test`, 2000 iterations), so the run starts past
//! the header checks, with the data-area fields right or wrong in a different way per seed.

#![cfg(feature = "test-util")]

use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::block::{BlockSource, MemSource};
use atlas_veracrypt::test_util::{PASSWORD, truecrypt_volume};
use atlas_veracrypt::{Credentials, Family, Options, open};

/// The target's options (keep in step with `fuzz/fuzz_targets/unlock.rs`).
fn target_options() -> Options {
    Options {
        family: Some(Family::TrueCrypt),
        max_iterations: 2_000,
        ..Options::default()
    }
}

fn creds() -> Credentials<'static> {
    Credentials {
        password: PASSWORD,
        pim: 0,
        keyfiles: &[],
    }
}

/// The seeds: (name, image, must unlock).
fn seeds() -> Vec<(&'static str, Vec<u8>, bool)> {
    let salt: Vec<u8> = (0..64u8).collect();
    // The master keys sit 192 bytes into the encrypted part; XTS refuses two equal halves, so they differ.
    let mut keyed = vec![0u8; 448];
    for (i, b) in keyed[192..256].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(3);
    }
    let mut body = keyed.clone();
    // A body whose data-area fields are beyond the volume: the header checks must refuse it.
    body[28..36].copy_from_slice(&u64::MAX.to_be_bytes());
    body[36..44].copy_from_slice(&u64::MAX.to_be_bytes());
    vec![
        (
            "truecrypt-sane-384k",
            truecrypt_volume(&salt, &keyed, b"hello", 393_216, true),
            true,
        ),
        (
            "truecrypt-sane-768k",
            truecrypt_volume(
                &salt,
                &keyed,
                &(0..=255u8).collect::<Vec<_>>(),
                786_432,
                true,
            ),
            true,
        ),
        (
            "truecrypt-odd-salt",
            truecrypt_volume(&[0xA5; 64], &keyed, b"x", 524_288, true),
            true,
        ),
        (
            "truecrypt-hostile-fields",
            truecrypt_volume(&salt, &body, b"hello", 262_144, false),
            false,
        ),
    ]
}

/// Every seed fits the run's input limit (1 MiB), and each one the target should unlock does.
#[test]
fn seeds_are_small_and_reach_the_unlock_path() {
    for (name, image, must_unlock) in seeds() {
        assert!(image.len() <= 1 << 20, "{name}: {} bytes", image.len());
        let volume =
            open(Arc::new(MemSource::new(image))).unwrap_or_else(|e| panic!("{name}: {e}"));
        let unlocked = volume.unlock_source(&creds(), &target_options());
        assert_eq!(
            unlocked.is_ok(),
            must_unlock,
            "{name}: {:?}",
            unlocked.err().map(|e| e.to_string())
        );
        if let Ok(plain) = unlocked {
            let mut buf = [0u8; 512];
            plain
                .read_at(0, &mut buf)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        }
    }
}

/// Writes the seeds into `$DISK_ATLAS_FUZZ_SEEDS/veracrypt_unlock` (run with `-- --ignored`).
#[test]
#[ignore = "writes files; run by tools/y5/fuzz-crates.sh"]
fn write_fuzz_seeds() {
    let Some(root) = std::env::var_os("DISK_ATLAS_FUZZ_SEEDS") else {
        return;
    };
    let dir = Path::new(&root).join("veracrypt_unlock");
    std::fs::create_dir_all(&dir).expect("create the seed folder");
    for (name, image, _) in seeds() {
        std::fs::write(dir.join(name), image).expect("write a seed");
    }
}

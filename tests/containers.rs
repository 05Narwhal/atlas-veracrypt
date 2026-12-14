// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The real containers of Y4 C0 (made by `veracrypt --text` and `tcplay`), read through the crate. Needs
//! `Y4_C5_VC` (the folder `y4-c\images\vc`); without it the tests return at once.

use std::sync::Arc;

use atlas_fs_core::io::block::{BlockSource, MemSource};
use atlas_veracrypt::{Credentials, Options, open};

const PASSWORD: &[u8] = b"correct horse battery staple 42";

fn image(name: &str) -> Option<Arc<dyn BlockSource>> {
    let dir = std::env::var("Y4_C5_VC").ok()?;
    let bytes = std::fs::read(std::path::Path::new(&dir).join(name)).ok()?;
    Some(Arc::new(MemSource::new(bytes)))
}

fn boot_signature(plain: &dyn BlockSource) -> bool {
    let mut s = [0u8; 512];
    plain.read_at(0, &mut s).is_ok() && s[510] == 0x55 && s[511] == 0xAA
}

#[test]
fn every_cipher_and_cascade_opens() {
    let names = [
        "c-serpent",
        "c-twofish",
        "c-camellia",
        "c-kuznyechik",
        "c-aes-twofish",
        "c-aes-twofish-serpent",
        "c-camellia-kuznyechik",
        "c-camellia-serpent",
        "c-kuznyechik-aes",
        "c-kuznyechik-serpent-camellia",
        "c-kuznyechik-twofish",
        "c-serpent-aes",
        "c-serpent-twofish-aes",
        "c-twofish-serpent",
    ];
    for name in names {
        let Some(src) = image(&format!("{name}.hc")) else {
            return;
        };
        let v = open(src).unwrap();
        let c = Credentials {
            password: PASSWORD,
            pim: 1,
            keyfiles: &[],
        };
        let plain = v
            .unlock_source(&c, &Options::default())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(boot_signature(&*plain), "{name}: {:?}", plain.info());
    }
}

#[test]
fn every_prf_pim_and_keyfile_opens_and_the_wrong_password_does_not() {
    for (name, pim) in [
        ("h-sha256", 1),
        ("h-blake2s", 1),
        ("h-whirlpool", 1),
        ("h-streebog", 1),
        ("p-pim7", 7),
        ("h-sha512-defaultpim", 0),
        ("fs-fat32", 1),
        ("fs-exfat", 1),
        ("fs-ext4", 1),
        ("fs-ntfs", 1),
    ] {
        let Some(src) = image(&format!("{name}.hc")) else {
            return;
        };
        let v = open(src).unwrap();
        let c = Credentials {
            password: PASSWORD,
            pim,
            keyfiles: &[],
        };
        let plain = v
            .unlock_source(&c, &Options::default())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(plain.info().prf.name().starts_with("HMAC"), "{name}");
        let wrong = Credentials {
            password: b"nope",
            pim,
            keyfiles: &[],
        };
        assert!(
            v.unlock_source(&wrong, &Options::default()).is_err(),
            "{name}"
        );
    }
    let Some(src) = image("k-keyfile.hc") else {
        return;
    };
    let key = std::fs::read(
        std::path::Path::new(&std::env::var("Y4_C5_VC").unwrap()).join("keyfile.bin"),
    )
    .unwrap();
    let v = open(src).unwrap();
    let c = Credentials {
        password: PASSWORD,
        pim: 1,
        keyfiles: &[&key],
    };
    assert!(v.unlock_source(&c, &Options::default()).is_ok());
    let c = Credentials {
        password: PASSWORD,
        pim: 1,
        keyfiles: &[],
    };
    assert!(v.unlock_source(&c, &Options::default()).is_err());
}

#[test]
fn truecrypt_volumes_open_and_the_hidden_volume_by_its_own_password() {
    for name in [
        "tc-ripemd160.tc",
        "tc-sha512.tc",
        "tc-whirlpool.tc",
        "tc-cascade.tc",
    ] {
        let Some(src) = image(name) else { return };
        let v = open(src).unwrap();
        let c = Credentials {
            password: PASSWORD,
            pim: 0,
            keyfiles: &[],
        };
        let plain = v
            .unlock_source(&c, &Options::default())
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            plain.info().family,
            atlas_veracrypt::Family::TrueCrypt,
            "{name}"
        );
    }
    let Some(src) = image("hidden.hc") else {
        return;
    };
    let v = open(src).unwrap();
    let outer = Credentials {
        password: PASSWORD,
        pim: 1,
        keyfiles: &[],
    };
    let o = v.unlock_source(&outer, &Options::default()).unwrap();
    assert!(!o.info().hidden && boot_signature(&*o));
    let inner = Credentials {
        password: b"hidden horse battery staple 43",
        pim: 1,
        keyfiles: &[],
    };
    let h = v.unlock_source(&inner, &Options::default()).unwrap();
    assert!(h.info().hidden && boot_signature(&*h), "{:?}", h.info());
    assert_eq!(h.len(), (8 << 20) - 131_072); // the 8 MiB asked for, less the header regions the volume reserves
}

#[test]
fn argon2_volume_opens_by_its_pim_and_not_by_a_wrong_one() {
    let Some(src) = image("h-argon2.hc") else {
        return;
    };
    let v = open(src).unwrap();
    let c = Credentials {
        password: PASSWORD,
        pim: 1,
        keyfiles: &[],
    };
    let plain = v.unlock_source(&c, &Options::default()).unwrap();
    assert_eq!(plain.info().prf, atlas_veracrypt::Prf::Argon2);
    assert!(boot_signature(&*plain));
    // The default PIM (12) is a different key.
    let c = Credentials {
        password: PASSWORD,
        pim: 0,
        keyfiles: &[],
    };
    assert!(v.unlock_source(&c, &Options::default()).is_err());
}

/// VeraCrypt's documentation: PIM 1 is 64 MiB and 3 passes; the default (PIM 12) 416 MiB and 6; PIM 31
/// 1024 MiB and 13; PIM 32 1024 MiB and 14.
#[test]
fn argon2_cost_follows_the_documented_formula() {
    use atlas_veracrypt::Prf;
    for (pim, mib, passes) in [(1, 64, 3), (12, 416, 6), (31, 1024, 13), (32, 1024, 14)] {
        assert_eq!(Prf::argon2_cost(pim), (mib * 1024, passes), "pim {pim}");
    }
    assert_eq!(Prf::Argon2.iterations(0, false, false), 12);
}

#[test]
fn a_huge_pim_is_refused_before_any_work() {
    let Some(src) = image("c-serpent.hc") else {
        return;
    };
    let v = open(src).unwrap();
    let c = Credentials {
        password: PASSWORD,
        pim: 2_000_000,
        keyfiles: &[],
    };
    let started = std::time::Instant::now();
    assert!(matches!(
        v.unlock_source(&c, &Options::default()),
        Err(atlas_fs_core::error::Error::Unsupported(_))
    ));
    assert!(started.elapsed().as_secs() < 2);
}

#[test]
fn writes_at_every_alignment_read_back_and_leave_the_headers_alone() {
    use atlas_fs_core::io::block::{BlockTarget, MemTarget};
    let Ok(dir) = std::env::var("Y4_C5_VC") else {
        return;
    };
    let original = std::fs::read(std::path::Path::new(&dir).join("fs-fat32.hc")).unwrap();
    let target = Arc::new(MemTarget::new(original.clone()));
    let v = atlas_veracrypt::open_writable(target.clone()).unwrap();
    let c = Credentials {
        password: PASSWORD,
        pim: 1,
        keyfiles: &[],
    };
    let plain = v.unlock_target(&c, &Options::default()).unwrap();
    let mut expected = vec![0u8; plain.len() as usize];
    plain.read_at(0, &mut expected).unwrap();
    // The 1 MiB run edge, and the alignments around a 512-byte unit.
    for (at, len) in [
        (0u64, 1usize),
        (1, 511),
        (511, 2),
        (512, 512),
        (4095, 3),
        (4097, 9000),
        ((1 << 20) - 5, 20),
        (3 << 20, 1 << 20),
    ] {
        let data: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(7).wrapping_add(at as u8))
            .collect();
        plain.write_at(at, &data).unwrap();
        expected[at as usize..at as usize + len].copy_from_slice(&data);
    }
    assert!(
        plain.write_at(plain.len() - 1, &[0, 0]).is_err(),
        "past the end writes nothing"
    );
    plain.flush().unwrap();
    let after = target.snapshot();
    // The headers (the first 128 KiB, the last 128 KiB) are byte for byte as they were.
    let start = plain.data_offset() as usize;
    assert_eq!(after[..start], original[..start]);
    assert_eq!(
        after[after.len() - 131_072..],
        original[original.len() - 131_072..]
    );
    // A fresh unlock reads what was written.
    let again = atlas_veracrypt::open(Arc::new(MemSource::new(after)))
        .unwrap()
        .unlock_source(&c, &Options::default())
        .unwrap();
    let mut got = vec![0u8; expected.len()];
    again.read_at(0, &mut got).unwrap();
    assert!(
        got == expected,
        "a fresh unlock reads back what was written"
    );
}

#[test]
fn hidden_volume_protection_refuses_a_write_into_it_and_every_one_after() {
    use atlas_fs_core::io::block::{BlockTarget, MemTarget};
    let Ok(dir) = std::env::var("Y4_C5_VC") else {
        return;
    };
    let original = std::fs::read(std::path::Path::new(&dir).join("hidden.hc")).unwrap();
    let target = Arc::new(MemTarget::new(original));
    let v = atlas_veracrypt::open_writable(target.clone()).unwrap();
    let outer = Credentials {
        password: PASSWORD,
        pim: 1,
        keyfiles: &[],
    };
    let hidden = Credentials {
        password: b"hidden horse battery staple 43",
        pim: 1,
        keyfiles: &[],
    };
    let o = Options::default();
    // The hidden volume's own view, before.
    let inner = v.unlock_source(&hidden, &o).unwrap();
    let mut before = vec![0u8; 1 << 20];
    inner.read_at(0, &mut before).unwrap();
    // Wrong hidden credentials: an error, never a silently unprotected volume.
    let wrong = Credentials {
        password: b"nope",
        pim: 1,
        keyfiles: &[],
    };
    assert!(v.unlock_target_protecting(&outer, &wrong, &o).is_err());
    let plain = v.unlock_target_protecting(&outer, &hidden, &o).unwrap();
    plain.write_at(4096, &[1, 2, 3]).unwrap(); // the outer volume's own area
    // The hidden volume's bytes, from the start of the outer data area.
    let first = inner.data_offset() - plain.data_offset();
    let at = first + inner.len() - 4096;
    let e = plain.write_at(at, &[9; 16]).unwrap_err();
    assert!(e.to_string().contains("hidden"), "{e}");
    assert!(plain.protection_tripped());
    assert!(
        plain.write_at(4096, &[1]).is_err(),
        "closed after the first refusal"
    );
    // Straddling its first byte is refused too (a fresh unlock).
    let again = v.unlock_target_protecting(&outer, &hidden, &o).unwrap();
    assert!(again.write_at(first - 2, &[7; 4]).is_err());
    let after = v.unlock_source(&hidden, &o).unwrap();
    let mut now = vec![0u8; 1 << 20];
    after.read_at(0, &mut now).unwrap();
    assert!(before == now, "the hidden volume is untouched");
}

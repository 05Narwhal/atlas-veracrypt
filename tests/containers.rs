// SPDX-License-Identifier: GPL-3.0-or-later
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

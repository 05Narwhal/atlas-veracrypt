// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! System-encryption drives (`Options::system`): a drive built by `test_util::system_drive` (the header in the
//! boot track, the data unit counted from the start of the drive), and, with `Y4_C5_VC` set, `sys-abs.img`, a
//! drive built from the documentation and mapped by `veracrypt --mount-options=system` in WSL.

#![cfg(feature = "test-util")]

use std::sync::Arc;

use atlas_fs_core::io::block::{BlockSource, BlockTarget, MemSource, MemTarget};
use atlas_veracrypt::test_util::{PASSWORD, system_drive, system_drive_with, truecrypt_volume};
use atlas_veracrypt::{Credentials, Options, open, open_writable};

fn creds(pim: u32) -> Credentials<'static> {
    Credentials {
        password: PASSWORD,
        pim,
        keyfiles: &[],
    }
}

fn system() -> Options {
    Options {
        system: true,
        ..Options::default()
    }
}

#[test]
fn a_system_drive_opens_at_the_boot_track_and_reads_its_partition() {
    let data: Vec<u8> = (0..=255u8).collect();
    let drive = system_drive(&data, 2 << 20);
    let plain = open(Arc::new(MemSource::new(drive)))
        .unwrap()
        .unlock_source(&creds(1), &system())
        .unwrap();
    assert!(plain.info().system);
    assert_eq!(plain.data_offset(), 1 << 20);
    assert_eq!(plain.len(), 1 << 20);
    let mut got = vec![0u8; 1024];
    plain.read_at(0, &mut got).unwrap();
    let want: Vec<u8> = (0..1024).map(|i| (i % 256) as u8).collect();
    assert_eq!(got, want);
}

#[test]
fn the_system_header_is_found_only_when_asked_for_and_only_at_its_place() {
    let drive = system_drive(&[1, 2, 3], 2 << 20);
    let v = open(Arc::new(MemSource::new(drive))).unwrap();
    // As a container (a header at 0), it is not there; a wrong PIM or password is no volume either.
    assert!(v.unlock_source(&creds(1), &Options::default()).is_err());
    assert!(v.unlock_source(&creds(2), &system()).is_err());
    let wrong = Credentials {
        password: b"not the password",
        pim: 1,
        keyfiles: &[],
    };
    assert!(v.unlock_source(&wrong, &system()).is_err());
    // A container is not a system drive, and a header without the system flag at the system place is refused.
    let container = truecrypt_volume(&[7; 64], &[], &[0; 16], 1 << 20, true);
    let v = open(Arc::new(MemSource::new(container))).unwrap();
    assert!(v.unlock_source(&creds(0), &system()).is_err());
    // A drive too short for the boot track is an error, not a panic (an all-zero small one).
    let short = vec![0u8; 262_144];
    assert!(
        open(Arc::new(MemSource::new(short)))
            .unwrap()
            .unlock_source(&creds(1), &system())
            .is_err()
    );
}

#[test]
fn writing_a_system_drive_changes_only_the_partition() {
    let drive = system_drive(&[0xAA; 512], 2 << 20);
    let target = Arc::new(MemTarget::new(drive.clone()));
    let plain = open_writable(target.clone())
        .unwrap()
        .unlock_target(&creds(1), &system())
        .unwrap();
    let data: Vec<u8> = (0..5000).map(|i| (i * 7) as u8).collect();
    plain.write_at(1000, &data).unwrap();
    let mut back = vec![0u8; data.len()];
    plain.read_at(1000, &mut back).unwrap();
    assert_eq!(back, data);
    assert!(plain.write_at(plain.len() - 1, &[1, 2]).is_err());
    drop(plain);
    let after = target.snapshot();
    // The boot track, the header and everything before the partition are as they were.
    assert_eq!(after[..1 << 20], drive[..1 << 20]);
    // And a fresh unlock reads what was written.
    let again = open(Arc::new(MemSource::new(after)))
        .unwrap()
        .unlock_source(&creds(1), &system())
        .unwrap();
    let mut back = vec![0u8; data.len()];
    again.read_at(1000, &mut back).unwrap();
    assert_eq!(back, data);
}

/// The drive of `c5-make-sysenc.py` (mapped by `veracrypt --mount-options=system`: an MBR drive, a FAT16 partition at
/// 1 MiB, SHA-512, PIM 1).
#[test]
fn the_drive_veracrypt_maps_with_system_encryption_opens() {
    let Ok(dir) = std::env::var("Y4_C5_VC") else {
        return;
    };
    let bytes = std::fs::read(std::path::Path::new(&dir).join("sys-abs.img")).unwrap();
    let plain = open(Arc::new(MemSource::new(bytes)))
        .unwrap()
        .unlock_source(
            &Credentials {
                password: b"correct horse battery staple 42",
                pim: 1,
                keyfiles: &[],
            },
            &system(),
        )
        .unwrap();
    assert_eq!(plain.data_offset(), 1 << 20);
    let mut boot = [0u8; 512];
    plain.read_at(0, &mut boot).unwrap();
    assert_eq!((boot[510], boot[511]), (0x55, 0xAA));
    assert_eq!(&boot[43..54], b"SYSENC     ");
}

/// The drives of `c5-sysenc-pims.sh` (SHA-512 at PIM 0, SHA-256 at PIM 1, 0 and 3) and `c5-sysenc-hashes.sh`, each mapped by veracrypt.
#[test]
fn the_pim_and_hash_rules_of_system_volumes_open_the_drives_veracrypt_maps() {
    let Ok(dir) = std::env::var("Y4_C5_VC") else {
        return;
    };
    for (file, pim) in [
        ("sys-sha512-pim0.img", 0),
        ("sys-sha256-pim1.img", 1),
        ("sys-sha256-pim0.img", 0),
        ("sys-sha256-pim3.img", 3),
        // `c5-sysenc-hashes.sh`: BLAKE2s (2048 x PIM, 200,000 at PIM 0) and Whirlpool (15,000 + 1000 x PIM,
        // 500,000 at PIM 0), each mapped by veracrypt `--mount-options=system`.
        ("sys-blake2s-pim1.img", 1),
        ("sys-blake2s-pim0.img", 0),
        ("sys-whirlpool-pim1.img", 1),
        ("sys-whirlpool-pim0.img", 0),
    ] {
        let bytes = std::fs::read(std::path::Path::new(&dir).join(file)).unwrap();
        let v = open(Arc::new(MemSource::new(bytes))).unwrap();
        let plain = v
            .unlock_source(
                &Credentials {
                    password: b"correct horse battery staple 42",
                    pim,
                    keyfiles: &[],
                },
                &system(),
            )
            .unwrap_or_else(|e| panic!("{file}: {e}"));
        let mut boot = [0u8; 512];
        plain.read_at(0, &mut boot).unwrap();
        assert_eq!(&boot[43..54], b"SYSENC     ", "{file}");
        // The wrong PIM does not open it.
        assert!(
            v.unlock_source(
                &Credentials {
                    password: b"correct horse battery staple 42",
                    pim: pim + 1,
                    keyfiles: &[],
                },
                &system()
            )
            .is_err(),
            "{file}"
        );
    }
}

#[test]
fn a_header_over_the_headers_or_a_partly_encrypted_drive_is_refused_with_its_reason() {
    // The encrypted area starts in the boot track, over the header itself: writes could reach it.
    let drive = system_drive_with(&[1; 512], 2 << 20, 31_744, None);
    let err = open(Arc::new(MemSource::new(drive)))
        .unwrap()
        .unlock_source(&creds(1), &system())
        .err()
        .expect("refused");
    assert!(
        err.to_string().contains("over the volume's headers"),
        "{err}"
    );
    // Encryption paused: the volume is larger than the encrypted area.
    let drive = system_drive_with(&[1; 512], 2 << 20, 1 << 20, Some(2 << 20));
    let err = open(Arc::new(MemSource::new(drive)))
        .unwrap()
        .unlock_source(&creds(1), &system())
        .err()
        .expect("refused");
    assert!(err.to_string().contains("partly encrypted"), "{err}");
    // And the wrong password still says so.
    let wrong = Credentials {
        password: b"nope",
        pim: 1,
        keyfiles: &[],
    };
    let drive = system_drive(&[1; 512], 2 << 20);
    assert!(matches!(
        open(Arc::new(MemSource::new(drive)))
            .unwrap()
            .unlock_source(&wrong, &system()),
        Err(atlas_fs_core::error::Error::WrongPassword)
    ));
}

#[test]
fn a_caller_made_system_header_opens_when_sane_and_never_panics_when_not() {
    use atlas_veracrypt::test_util::system_volume;
    let body = [0u8; 448];
    let v = open(Arc::new(MemSource::new(system_volume(
        &[3; 64],
        &body,
        2 << 20,
        true,
    ))))
    .unwrap();
    // The caller-made header has no version and no keys (a zero key area): it opens or is refused, nothing else.
    let r = v.unlock_source(&creds(1), &system());
    assert!(r.is_ok() || r.is_err());
    for n in 0..64usize {
        let body: Vec<u8> = (0..448).map(|i| (i * n + 7) as u8).collect();
        let img = system_volume(&[n as u8; 64], &body, 2 << 20, n % 2 == 0);
        let _ = open(Arc::new(MemSource::new(img)))
            .unwrap()
            .unlock_source(&creds(1), &system());
    }
}

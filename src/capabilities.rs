// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.
//! What this crate can do, as data (Y5 A1). The README table is generated from it;
//! `tests/capabilities.rs` fails when the two drift apart.

use atlas_fs_core::capability::{Capabilities, Cell, Feature as F, Kind, Level as L};

const VERACRYPT_READ: &[Cell] = &[
    Cell::new(F::Password, L::GeneratedImages)
        .proof("release:VeraCrypt")
        .note("veracrypt --mount opens the same containers"),
    Cell::new(F::Encryption, L::GeneratedImages)
        .proof("release:VeraCrypt")
        .note("five hashes, cascades, hidden volumes"),
    Cell::new(F::Other("System-encrypted drives"), L::GeneratedImages)
        .proof("release:VeraCrypt system"),
    Cell::new(F::Other("Serpent and Twofish TrueCrypt"), L::Partial)
        .note("read back only; no outside check"),
];

const VERACRYPT_WRITE: &[Cell] = &[
    Cell::new(F::Overwrite, L::GeneratedImages)
        .proof("release:VeraCrypt")
        .note("23 containers written and opened by VeraCrypt"),
    Cell::new(F::Other("System-encrypted drives"), L::GeneratedImages)
        .proof("release:VeraCrypt system")
        .note("345 cuts, all clean"),
    Cell::new(F::CrashSafety, L::GeneratedImages)
        .proof("release:VeraCrypt")
        .note("1,483 cuts"),
    Cell::new(F::CreateNew, L::NotSupported)
        .note("creating a container is disk management, which this crate does not do"),
];

/// What this crate reads and writes, per feature, and how each is known.
pub const CAPABILITIES: &[Capabilities] = &[Capabilities::new(
    "veracrypt",
    "VeraCrypt and TrueCrypt",
    Kind::Layer,
    VERACRYPT_READ,
    VERACRYPT_WRITE,
)
.crate_name("atlas-veracrypt")
.limits(&["Fuzz inputs are at most 11 bytes, bound by key derivation."])];

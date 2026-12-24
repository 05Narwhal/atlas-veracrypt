# Changelog

## 26.2.0-a

- The crate says what it can do, as data; the README table is generated from it.
- Depends on the 26.2.0-a atlas crates.

## 26.1.1-a

- Licence: MIT OR Apache-2.0.

## 26.1.0-a

First release: VeraCrypt and TrueCrypt volumes of Disk Atlas as their own crate.

- Header unlock with password, PIM and keyfiles; normal and hidden volumes; every PRF, cipher and cascade.
- `Decrypted` reads and writes the data area (XTS, 512-byte data units, runs of 512 KiB and more on up to 4 threads).
- Argon2id as a PRF (last, one at a time), `Prf::argon2_cost`.
- Hidden-volume protection (`unlock_target_protecting`, `Decrypted::protection_tripped`).

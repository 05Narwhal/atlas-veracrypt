# atlas-veracrypt

Read VeraCrypt and TrueCrypt volumes (a container file, a partition or a whole disk) and give the file system inside as a block device.

- Unlock by password, PIM and keyfiles; the header at the start (a normal volume) and the one at 64 KiB (a hidden volume), each with every PRF VeraCrypt and TrueCrypt use (SHA-512, Whirlpool, SHA-256, BLAKE2s, Streebog, RIPEMD-160) tried in parallel, then Argon2id (VeraCrypt 1.26.8 and later; memory and passes from the PIM as the documentation gives them) one derivation at a time.
- Hidden-volume protection: `unlock_target_protecting` takes the outer and the hidden credentials; a write that touches the hidden volume is refused, and so is every write after it.
- Every cipher and cascade in XTS mode: AES, Serpent, Twofish, Camellia, Kuznyechik and VeraCrypt's ten cascades; TrueCrypt's eight.
- `Decrypted` is a `BlockSource` (and a `BlockTarget` over a writable medium); the header and everything outside the data area are out of its reach.

Part of [Disk Atlas](https://disk-atlas.julianloy.com). MIT OR Apache-2.0.

## Quick start

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::block::BlockSource;
use atlas_fs_core::io::file::FileSource;
use atlas_veracrypt::{Credentials, Options};

let source = Arc::new(FileSource::open(Path::new("container.hc"))?);
let volume = atlas_veracrypt::open(source)?;
let plain = volume.unlock_source(
    &Credentials { password: b"correct horse", pim: 0, keyfiles: &[] },
    &Options::default(),
)?;
// `plain` is a `BlockSource` of the decrypted data: hand it to a file system reader.
println!("{} bytes of plain data", plain.len());
# Ok::<(), atlas_fs_core::error::Error>(())
```

## Install

```toml
[dependencies]
atlas-veracrypt = "26.1.1-a"
```

Versions follow `26.MAJOR.MINOR-STAGE`: the year, the major and minor version, and a stage letter (`a` alpha, `b` beta, `s` stable). Cargo treats a stage suffix as a pre-release, so name the version exactly as above.


## Opening and unlocking

A VeraCrypt volume looks like random data, so there is nothing to check before a
password is given. [`open`] takes the bytes of the volume (a container file, a
partition or a whole disk) as a
[`BlockSource`](atlas_fs_core::io::block::BlockSource). It only refuses a source
under 256 KiB.

[`VeraCrypt::unlock_source`] takes [`Credentials`] and [`Options`] and returns
[`Decrypted`], a block source over the data area.

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::block::BlockSource;
use atlas_fs_core::io::file::FileSource;
use atlas_veracrypt::{Credentials, Options};

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let source = Arc::new(FileSource::open(Path::new("container.hc"))?);
let volume = atlas_veracrypt::open(source)?;
let plain = volume.unlock_source(
    &Credentials { password: b"correct horse", pim: 0, keyfiles: &[] },
    &Options::default(),
)?;

let info = plain.info();
println!("{:?}, {}, {}", info.family, info.prf.name(), info.cipher);
println!("{} bytes of plain data", plain.len());
# Ok(())
# }
```

### Credentials

- `password`: the password bytes.
- `pim`: the personal iterations multiplier, or 0 for the default.
- `keyfiles`: the contents of each keyfile. Only the first megabyte of a keyfile
  counts. With keyfiles, the password is cut to 64 bytes.

### How the header is found

The volume does not say which algorithms it uses, so the crate tries them: the
normal header at the start and the hidden volume's header at 64 KiB, each with
every hash and every cipher. VeraCrypt is tried first, then TrueCrypt. PBKDF2
attempts run on up to eight threads. Argon2id is tried last, one at a time.

Naming the family in [`Options::family`](Options) skips the other one. Set
`backup` to also try the backup headers at the end of the volume.

### Errors

- `Error::WrongPassword`: no header opened. A wrong password, PIM or keyfile all
  look the same.
- `Error::Unsupported`: the PIM asks for more work than
  `Options::max_iterations` allows, or the header names a data area that the
  crate does not accept.

## Ciphers, hashes and PIM

### Ciphers

All in XTS mode with 256-bit keys.

| | VeraCrypt | TrueCrypt |
|---|---|---|
| Single ciphers | AES, Serpent, Twofish, Camellia, Kuznyechik | AES, Serpent, Twofish |
| Cascades | ten | five |

[`Info::cipher`](Info) names a cascade the way VeraCrypt writes it, such as
`AES-Twofish-Serpent`.

### Hashes

| [`Prf`] | VeraCrypt | TrueCrypt |
|---|---|---|
| SHA-512 | yes | yes |
| Whirlpool | yes | yes |
| SHA-256 | yes | no |
| BLAKE2s-256 | yes | no |
| Streebog | yes | no |
| RIPEMD-160 | no | yes |
| Argon2id | yes | no |

Argon2id is what VeraCrypt 1.26.8 and later offer. Its memory and passes come
from the PIM: 64 MiB plus 32 MiB for each step after the first, up to 1 GiB.

### PIM

For VeraCrypt containers, a PIM of 0 means 500,000 PBKDF2 iterations, and any
other value means 15,000 plus 1,000 times the PIM. TrueCrypt has fixed counts
and ignores the PIM. [`Prf::iterations`] gives the exact number for every case.

## Hidden volumes

A hidden volume lives inside the free space of an outer volume and has its own
password. [`VeraCrypt::unlock_source`] tries both headers, so the password
decides which one opens. [`Info::hidden`](Info) says which it was.

### Protecting a hidden volume

Writing to the outer volume can destroy the hidden one, because the outer
filesystem believes that space is free.
[`VeraCrypt::unlock_target_protecting`] takes both sets of credentials:

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::file::FileTarget;
use atlas_veracrypt::{Credentials, Options};

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let target = Arc::new(FileTarget::open(Path::new("container.hc"))?);
let volume = atlas_veracrypt::open_writable(target)?;
let outer = Credentials { password: b"outer", pim: 0, keyfiles: &[] };
let hidden = Credentials { password: b"hidden", pim: 0, keyfiles: &[] };
let plain = volume.unlock_target_protecting(&outer, &hidden, &Options::default())?;

assert!(!plain.protection_tripped());
# Ok(())
# }
```

A write that touches the hidden volume is refused, and every later write is
refused too. [`Decrypted::protection_tripped`] says whether that happened. If
the hidden credentials are wrong, the call fails. It never falls back to
unprotected writing.

Without this call, a write to the outer volume has no protection.

## System-encrypted drives

A drive with VeraCrypt or TrueCrypt system encryption keeps its header in the
boot track, at [`SYSTEM_HEADER_AT`]. Pass the whole drive to [`open`] and set
`system` in [`Options`]:

```rust,no_run
# use std::path::Path;
# use std::sync::Arc;
# use atlas_fs_core::io::file::FileSource;
# use atlas_veracrypt::{Credentials, Options};
# fn main() -> Result<(), atlas_fs_core::error::Error> {
# let source = Arc::new(FileSource::open(Path::new("drive.img"))?);
# let volume = atlas_veracrypt::open(source)?;
let options = Options { system: true, ..Options::default() };
let plain = volume.unlock_source(
    &Credentials { password: b"correct horse", pim: 0, keyfiles: &[] },
    &options,
)?;
println!("the encrypted area starts at byte {}", plain.data_offset());
# Ok(())
# }
```

The result covers the encrypted area the header names, which is the system
partition or the drive after the boot track.

- There is no hidden volume and no backup header for a system drive.
- Argon2id is not used.
- A drive that is only partly encrypted is refused, for reading and writing.

## Writing

Open with [`open_writable`] and unlock with [`VeraCrypt::unlock_target`]. The
[`Decrypted`] value is then also a
[`BlockTarget`](atlas_fs_core::io::block::BlockTarget): what you write is
encrypted into the data area, and a filesystem writer can work through it.

```rust,no_run
use std::path::Path;
use std::sync::Arc;

use atlas_fs_core::io::block::BlockTarget;
use atlas_fs_core::io::file::FileTarget;
use atlas_veracrypt::{Credentials, Options};

# fn main() -> Result<(), atlas_fs_core::error::Error> {
let target = Arc::new(FileTarget::open(Path::new("container.hc"))?);
let volume = atlas_veracrypt::open_writable(target)?;
let plain = volume.unlock_target(
    &Credentials { password: b"correct horse", pim: 0, keyfiles: &[] },
    &Options::default(),
)?;
plain.write_at(0, &[0u8; 512])?; // overwrites the start of the data area
plain.flush()?;
# Ok(())
# }
```

- The headers and everything outside the data area cannot be reached.
- A write that covers part of a 512-byte unit reads and decrypts it first.
- Allow one writer at a time. Two threads writing into the same unit could lose
  one of the writes.
- `unlock_target` on a volume opened with [`open`] is `Error::ReadOnly`.

The crate does not create containers or change passwords, keyfiles or headers.
Use VeraCrypt for that.

## Limits and safety

### Work limit

A large PIM can ask for hours of work. [`Options::max_iterations`](Options) caps
it, and a volume that needs more is refused before any work is done. The default
of 0 means 10 million.

Argon2id can use up to 1 GiB of memory for one attempt. With the default PIM it
uses 416 MiB. A wrong password pays for this too, after every PBKDF2 attempt has
failed.

### Untrusted input

The data area a header names must lie inside the volume, on whole 512-byte
units, and clear of the header regions. With `Options::backup` set, the data
must also end before the backup headers.

### What has been checked

Containers written through this crate were opened by VeraCrypt, and written
system drives were opened by VeraCrypt too. TrueCrypt volumes with Serpent or
Twofish have only been read back by this crate. The capability table in the
README lists the level of each feature.

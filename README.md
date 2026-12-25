# VaultLock

A lightweight, secure, standalone Windows file and folder locker built in **Rust** with **Argon2id** key derivation and **XChaCha20-Poly1305** authenticated streaming encryption.

![Rust](https://img.shields.io/badge/Rust-1.101.0-orange?logo=rust)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows)
![Crypto](https://img.shields.io/badge/Crypto-Argon2id%20%2B%20XChaCha20--Poly1305-10B981)
![License](https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue)

<p align="center">
  <img src="docs/screenshot.png" alt="VaultLock Desktop UI" width="460" />
</p>

---

## Why VaultLock?

Simple `.bat` or `.vbs` "folder lockers" store your password in plain text and only hide files from casual glances. **VaultLock** replaces those tricks with real, audited cryptography in a single portable executable:

- **No stored passwords or backdoors.** Encryption keys are derived on the fly from your password with memory-hard **Argon2id** and a unique random 256-bit salt per vault.
- **Authenticated streaming encryption.** Encrypts and decrypts in 1 MiB **XChaCha20-Poly1305** STREAM-mode chunks — handles multi-GB files and folders with flat RAM usage.
- **Full tamper detection.** Wrong passwords, flipped bits (header, framing, ciphertext, or tag), chunk reordering, truncation, and appended trailing bytes all fail cleanly before any output is moved into place.
- **Hidden filenames.** Single files store their original filename *inside* the encrypted payload; folders are streamed into a deterministic `tar` archive inside the encrypted container.
- **Hardened extraction.** Rejects path traversal (`..`), drive prefixes, backslashes, NTFS alternate data streams (`:`), Windows reserved device names (`CON`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), trailing dots/spaces, symlinks/junctions, and duplicate entries.
- **Zero-bloat standalone binaries.**
  - `vaultlock.exe` — **6.22 MB** native desktop UI (`eframe`/`egui` + OpenGL `glow`, zero third-party DLLs).
  - `vaultlock-cli.exe` — **0.50 MB** scriptable console CLI.

---

## Features

- **Drag & drop anywhere:** Drop files/folders directly onto the window *or* onto `vaultlock.exe`. `.vlock` files automatically open on the **Unlock** tab; regular files/folders open on **Lock**.
- **Three clean modes:** **Lock**, **Unlock**, and **Verify & List** (authenticates the entire vault and browses entries without writing anything to disk).
- **Safe defaults:** Originals and `.vlock` files are **kept by default**. Destructive deletion is strictly opt-in behind a confirmation modal (and in CLI, only via `--delete`).
- **Atomic staging:** Writes go through uniquely named temp files / staging directories on the destination volume and are cleaned up automatically on error or cancellation.
- **Memory hygiene:** Passwords, derived keys, and chunk buffers are cleared with `zeroize` (`zeroize` features enabled on `argon2` and `chacha20poly1305`).
- **Snappy & responsive:** Background worker threads handle folder scanning and crypto with live progress, MB/s throughput, and cancellation.
- **Dark & Light themes** with a procedural vector shield-padlock icon and password strength meter.

---

## Usage

### Desktop App (`vaultlock.exe`)
1. Launch `vaultlock.exe` (or drag any file, folder, or `.vlock` vault onto the `.exe`).
2. Drop an item into the window or click **Choose File…** / **Choose Folder…** / **Choose Vault…**.
3. Enter your password and click **Lock File**, **Lock Folder**, **Unlock Vault**, or **Verify & List Contents**.
4. After locking or unlocking, click **Show in Explorer** to jump directly to the output file.

### Console CLI (`vaultlock-cli.exe`)
```powershell
# Lock a file or folder (keeps original by default)
vaultlock-cli.exe lock "C:\path\to\secret" [-o "C:\out\backup.vlock"] [--profile standard|high|paranoid] [--delete] [--overwrite]

# Unlock a vault
vaultlock-cli.exe unlock "C:\out\backup.vlock" [-o "C:\restore_dir"] [--delete] [--overwrite]

# Verify full integrity without writing to disk
vaultlock-cli.exe verify "C:\out\backup.vlock"

# List encrypted contents (password required, nothing written to disk)
vaultlock-cli.exe list "C:\out\backup.vlock"

# Show unencrypted header metadata (no password required)
vaultlock-cli.exe info "C:\out\backup.vlock"
```

---

## Security Presets

| Preset | Argon2id Memory | Iterations | Lanes | Typical Unlock Feel |
| --- | --- | --- | --- | --- |
| `Standard` *(default)* | 64 MiB | 3 | 1 | Fast & OWASP-grade |
| `High` | 128 MiB | 4 | 1 | Stronger GPU resistance |
| `Paranoid` | 256 MiB | 5 | 1 | Maximum defense, slower |

Parameters are stored inside each vault's authenticated header, so unlocking always matches automatically.

---

## Container Format (`.vlock` v1)

```text
[ Header — 78 bytes, big-endian, authenticated as AAD on every chunk ]
  0..4   Magic bytes: b"VLCK"
  4..6   Format version: u16 = 1
  6..7   Payload kind: u8 (1 = SingleFile, 2 = FolderArchive)
  7..8   Flags: u8 = 0 (reserved)
  8..12  Argon2id m_cost_kib: u32 (validated: 8 MiB .. 1 GiB)
 12..16  Argon2id t_cost: u32 (validated: 1 .. 32)
 16..20  Argon2id p_cost: u32 (validated: 1 .. 16)
 20..24  Chunk size: u32 (default 1 MiB; validated: 4 KiB .. 16 MiB)
 24..56  Random salt: [u8; 32] (OS CSPRNG)
 56..71  Random nonce prefix: [u8; 15] (OS CSPRNG)
 71..78  Reserved zero padding: [u8; 7]

[ Encrypted Stream — XChaCha20-Poly1305 STREAM construction ]
  Repeated for each chunk (index = 0, 1, 2, ...):
    is_last: u8          (0 = more chunks follow, 1 = final chunk)
    ct_len:  u32 BE      (ciphertext length including 16-byte Poly1305 tag)
    data:    [u8; ct_len]

  24-byte nonce = nonce_prefix (15B) || chunk_index (u64 BE) || is_last (1B)
```

- **Single-file plaintext:** `[name_len: u16 BE][utf8_filename][raw file bytes]`
- **Folder plaintext:** deterministic `tar` stream with a single sanitized root directory

---

## Project Structure

```text
vaultlock/
├── src/
│   ├── lib.rs              # Public core exports
│   ├── error.rs            # Typed VaultError enum
│   ├── format.rs           # .vlock v1 header codec & validation
│   ├── crypto.rs           # Argon2id KDF, STREAM chunk encrypt/decrypt, strength meter
│   ├── archive.rs          # Deterministic tar packer, safe extractor, path validator
│   ├── safety.rs           # Atomic temp guards, symlink/reparse detection, formatting
│   ├── engine.rs           # High-level lock / unlock / verify / inspect workflows
│   ├── main.rs             # GUI entrypoint (windows_subsystem = "windows" in release)
│   ├── ui/mod.rs           # eframe/egui desktop UI + procedural icon
│   └── bin/vaultlock-cli.rs# Scriptable console CLI
├── tests/integration.rs    # 14 security & edge-case integration tests
├── docs/screenshot.png     # Desktop UI screenshot
└── Cargo.toml
```

---

## Building from Source

```powershell
# Run tests (14 security & edge-case integration tests)
cargo +stable-x86_64-pc-windows-gnu test

# Strict linting
cargo +stable-x86_64-pc-windows-gnu clippy --all-targets -- -D warnings

# Optimized standalone release build (opt-level = 3, fat LTO, stripped)
cargo +stable-x86_64-pc-windows-gnu build --release
```

*(Built and tested with Rust `1.101.0` + MinGW-w64 GCC on Windows. Standard `cargo test` / `cargo build --release` also works on MSVC when Visual Studio Build Tools are installed.)*

---

## Honest Limitations

- **Forgotten passwords cannot be recovered.** There is no master key, cloud sync, or reset mechanism.
- **Lockbox workflow:** To edit files inside a locked folder, unlock → edit → re-lock. For a live mounted encrypted drive, use [VeraCrypt](https://www.veracrypt.fr/).
- **SSD deletion caveat:** Deleting an original file after locking bypasses the Recycle Bin, but SSD wear-leveling means user-space tools cannot guarantee erasure of old flash blocks.

---

## License

Dual-licensed under either of:
- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.

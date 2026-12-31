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

## Download Portable Windows App

1. Open [GitHub Releases](https://github.com/IMMENSE-BUILDER/vaultlock/releases) and download `vaultlock.exe` from the latest release’s **Assets**.
2. Double-click it on your Windows x64 PC. No installer or Rust setup is required.

To update an existing portable copy, close the app and replace the old `vaultlock.exe` with the new one. Keep your vault files; you do not need to move or replace them.

For the command-line tool as well, download `vaultlock-windows-x64.zip` and extract it.

---

## Why VaultLock?

Simple `.bat` or `.vbs` "folder lockers" store your password in plain text and only hide files from casual glances. **VaultLock** replaces those tricks with real, audited cryptography in a single portable executable:

- **No stored passwords or backdoors.** Encryption keys are derived on the fly from your password with memory-hard **Argon2id** and a unique random 256-bit salt per vault.
- **Authenticated streaming encryption.** Encrypts and decrypts in 1 MiB **XChaCha20-Poly1305** STREAM-mode chunks — handles multi-GB files and folders with flat RAM usage.
- **Authenticated contents.** Wrong passwords and damage to the selected encrypted layer are detected before staged output is moved into place. In a two-layer vault, verification checks only the layer that matches your password.
- **Private filenames.** Names are encrypted inside the vault. New vaults use random `.dat` filenames by default, and you can choose where to save them.
- **Hardened extraction.** Rejects path traversal (`..`), drive prefixes, backslashes, NTFS alternate data streams (`:`), Windows reserved device names (`CON`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), trailing dots/spaces, links, and attempts to overwrite a file within an archive.
- **Zero-bloat standalone binaries.**
  - `vaultlock.exe` — **6.22 MB** native desktop UI (`eframe`/`egui` + OpenGL `glow`, zero third-party DLLs).
  - `vaultlock-cli.exe` — **0.50 MB** scriptable console CLI.

---

## Features

- **Two tabs:** **Lock** and **Unlock**. Use the file picker or drag and drop. On **Unlock**, **Verify & List** checks and shows the selected layer without extracting files.
- **Clear the screen:** **Clear** removes entered passwords, selections, and results. The same clear runs after three minutes without input when no job is running.
- **Safe defaults:** Originals and `.vlock` files are **kept by default**. Destructive deletion is strictly opt-in behind a confirmation modal (and in CLI, only via `--delete`).
- **Staged writes:** Writes use temporary files or folders on the destination volume. During overwrite, the previous destination is moved aside so VaultLock can attempt to restore it if the final move fails.
- **Memory hygiene:** Passwords, derived keys, and chunk buffers are cleared with `zeroize` (`zeroize` features enabled on `argon2` and `chacha20poly1305`).
- **Snappy & responsive:** Background worker threads handle folder scanning and crypto with live progress, MB/s throughput, and cancellation.
- **Dark & Light themes** with a procedural vector shield-padlock icon and password strength meter.

---

## Usage

### Desktop App (`vaultlock.exe`, window titled **File Utility**)
1. Launch `vaultlock.exe` (or drag any file, folder, or `.vlock` vault onto the `.exe`).
2. Choose **Lock** for an ordinary file or folder, or **Unlock** for any existing vault (`.dat` or `.vlock`). Drop the item on that tab or use the picker.
3. Enter your password and use **Lock**, **Unlock**, or **Verify & List**. On Lock, **Hidden Layer (Two Passwords)** lets you add a separate item that opens with a different password.
4. Use **Clear** when you are finished. This clears the app screen; it does not delete files you restored.

### Console CLI (`vaultlock-cli.exe`)
```powershell
# Lock a file or folder (random .dat filename, keeps original by default)
vaultlock-cli.exe lock "C:\path\to\file" [-o "C:\out\backup.dat"] [--delete] [--overwrite]

# Lock two separate items in one vault, each with its own password
vaultlock-cli.exe lock "C:\path\to\first" --hidden "C:\path\to\second"

# Write a legacy v1 vault for older versions of VaultLock
vaultlock-cli.exe lock "C:\path\to\file" --legacy-v1 [--profile standard|high|paranoid]

# Unlock a vault
vaultlock-cli.exe unlock "C:\out\backup.dat" [-o "C:\restore_dir"] [--delete] [--overwrite]

# Verify the layer matching your password without writing to disk
vaultlock-cli.exe verify "C:\out\backup.dat"

# List encrypted contents (password required, nothing written to disk)
vaultlock-cli.exe list "C:\out\backup.dat"

# Show v1 public header metadata (v2 has no public header)
vaultlock-cli.exe info "C:\out\backup.vlock"
```

---

## Security Presets

Opaque v2 always uses **Standard** so the app can reopen it without storing KDF settings in a public header. The other profiles and custom Rust API KDF parameters apply only to legacy v1.

| Preset | Argon2id Memory | Iterations | Lanes | Typical Unlock Feel |
| --- | --- | --- | --- | --- |
| `Standard` *(default)* | 64 MiB | 3 | 1 | Fast & OWASP-grade |
| `High` | 128 MiB | 4 | 1 | Stronger GPU resistance |
| `Paranoid` | 256 MiB | 5 | 1 | Maximum defense, slower |

In v1, the parameters are stored in the authenticated header, so unlocking uses the same settings automatically.

## Opaque Container Format (v2)

By default, new vaults have no public magic string or filename metadata. A 272-byte envelope contains two fixed-size slots. Each populated slot holds a random salt, a random nonce, and encrypted stream metadata. That metadata identifies the payload and its byte range, and is authenticated as associated data on every chunk of the corresponding stream. An unused second slot is filled with random bytes. Each password opens only its matching slot and payload; the rest of the file is not verified by that password. File size and on-disk chunk framing are not concealed, and this design does not promise that an observer cannot detect the vault or an extra layer.

Current versions of VaultLock can still read v1. Older versions cannot read v2.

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
# Run the integration tests
cargo +stable-x86_64-pc-windows-gnu test

# Strict linting
cargo +stable-x86_64-pc-windows-gnu clippy --all-targets -- -D warnings

# Optimized standalone release build (opt-level = 3, fat LTO, stripped)
cargo +stable-x86_64-pc-windows-gnu build --release
```

*(Built and tested with Rust `1.101.0` + MinGW-w64 GCC on Windows. Standard `cargo test` / `cargo build --release` also works on MSVC when Visual Studio Build Tools are installed.)*

---

## Honest Limitations

- **VaultLock does not hide its executable or erase Windows activity.** The neutral window title and random filenames reduce what is visible at a glance. Windows, other programs, backups, sync services, thumbnails, and recent-item lists can still retain traces. The vault file itself remains visible.
- **Only data inside the vault is encrypted.** Originals remain unencrypted unless you remove them. Restored files remain on disk, and temporary plaintext used during restoration may leave traces. Use a separate Windows account and device encryption (such as BitLocker) to protect the rest of the PC; lock the screen when you step away.
- **Keep a backup.** Close apps that are modifying files before locking them, then verify the vault before removing important originals. Deleting a two-layer vault removes both layers.
- **Forgotten passwords cannot be recovered.** There is no master key, cloud sync, or reset mechanism.
- **Lockbox workflow:** To edit files inside a locked folder, unlock → edit → re-lock. For a live mounted encrypted drive, use [VeraCrypt](https://www.veracrypt.fr/).
- **SSD deletion caveat:** Deleting an original file after locking bypasses the Recycle Bin, but SSD wear-leveling means user-space tools cannot guarantee erasure of old flash blocks.

---

## License

Dual-licensed under either of:
- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

at your option.

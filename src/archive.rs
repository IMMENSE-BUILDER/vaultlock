use crate::crypto::{io_err_to_vault, vault_err_to_io};
use crate::error::{Result, VaultError};
use crate::safety::is_symlink_or_reparse;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tar::{Archive, Builder, EntryType, Header, HeaderMode};

/// Maximum allowed single-file name length inside a vault header (UTF-8 bytes).
pub const MAX_FILENAME_BYTES: usize = 1024;
/// Maximum allowed path depth inside a folder archive.
pub const MAX_ARCHIVE_DEPTH: usize = 64;

/// A single entry stored inside an encrypted folder or single-file vault.
#[derive(Debug, Clone)]
pub struct VaultEntry {
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
}

/// Returns `true` if `name` is a reserved Windows device name (case-insensitive, with or without ext).
fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Strictly validates a single path component for safe extraction on Windows and Unix.
pub fn validate_single_component(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(VaultError::UnsafePath(format!(
            "invalid component '{name}'"
        )));
    }
    if name.len() > MAX_FILENAME_BYTES {
        return Err(VaultError::UnsafePath(
            "filename exceeds maximum length".to_string(),
        ));
    }
    if name.ends_with('.') || name.ends_with(' ') {
        return Err(VaultError::UnsafePath(format!(
            "trailing dot or space not allowed: '{name}'"
        )));
    }
    for ch in name.chars() {
        if matches!(
            ch,
            '/' | '\\' | ':' | '\0' | '<' | '>' | '"' | '|' | '?' | '*'
        ) || (ch as u32) < 0x20
        {
            return Err(VaultError::UnsafePath(format!(
                "forbidden character in path component: '{name}'"
            )));
        }
    }
    if is_windows_reserved_name(name) {
        return Err(VaultError::UnsafePath(format!(
            "reserved Windows device name: '{name}'"
        )));
    }
    Ok(())
}

/// Validates a normalized relative path stored in a tar archive and returns clean components.
pub fn validate_archive_path(raw: &Path) -> Result<Vec<String>> {
    let raw_str = raw
        .to_str()
        .ok_or_else(|| VaultError::UnsafePath("non-UTF-8 path in archive".to_string()))?;

    // Reject Windows drive prefixes or backslashes explicitly even on non-Windows hosts.
    if raw_str.contains('\\') || raw_str.contains(':') || raw_str.contains('\0') {
        return Err(VaultError::UnsafePath(raw_str.to_string()));
    }

    let mut parts = Vec::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(os) => {
                let s = os
                    .to_str()
                    .ok_or_else(|| VaultError::UnsafePath(raw_str.to_string()))?;
                validate_single_component(s)?;
                parts.push(s.to_string());
            }
            Component::CurDir => {
                // Disallow stray `.` segments except if stripped cleanly? Reject for strictness.
                return Err(VaultError::UnsafePath(raw_str.to_string()));
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(VaultError::UnsafePath(raw_str.to_string()));
            }
        }
    }

    if parts.is_empty() {
        return Err(VaultError::UnsafePath("empty archive path".to_string()));
    }
    if parts.len() > MAX_ARCHIVE_DEPTH {
        return Err(VaultError::UnsafePath(format!(
            "path exceeds max depth ({MAX_ARCHIVE_DEPTH}): {raw_str}"
        )));
    }
    Ok(parts)
}

/// Writes the encrypted single-file inner metadata header (`[len: u16 BE][utf8_name]`).
pub fn write_single_file_header<W: Write>(writer: &mut W, file_name: &str) -> Result<()> {
    validate_single_component(file_name)?;
    let bytes = file_name.as_bytes();
    let len = u16::try_from(bytes.len())
        .map_err(|_| VaultError::UnsafePath("filename too long".to_string()))?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(bytes)?;
    Ok(())
}

/// Reads and strictly validates the encrypted single-file inner metadata header.
pub fn read_single_file_header<R: Read>(reader: &mut R) -> Result<String> {
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            VaultError::CorruptPayload("missing inner filename header".to_string())
        } else {
            io_err_to_vault(e)
        }
    })?;
    let name_len = u16::from_be_bytes(len_buf) as usize;
    if name_len == 0 || name_len > MAX_FILENAME_BYTES {
        return Err(VaultError::CorruptPayload(
            "invalid inner filename length".to_string(),
        ));
    }
    let mut name_bytes = vec![0u8; name_len];
    reader.read_exact(&mut name_bytes).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            VaultError::CorruptPayload("truncated inner filename header".to_string())
        } else {
            io_err_to_vault(e)
        }
    })?;
    let name = String::from_utf8(name_bytes)
        .map_err(|_| VaultError::CorruptPayload("inner filename is not valid UTF-8".to_string()))?;
    validate_single_component(&name)?;
    Ok(name)
}

fn system_time_to_unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Streams a directory recursively into a deterministic tar writer without following symlinks.
pub fn pack_folder<W: Write>(
    folder: &Path,
    writer: W,
    cancel: Option<&AtomicBool>,
) -> Result<(String, u64, u64)> {
    let mut counts = FolderCounts::default();
    let root_name = write_folder(folder, writer, cancel, &mut counts)?;
    Ok((root_name, counts.files, counts.dirs))
}

pub(crate) fn folder_stream_len(folder: &Path, cancel: Option<&AtomicBool>) -> Result<u64> {
    #[derive(Default)]
    struct SizeCounter(u64);
    impl Write for SizeCounter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(buf.len() as u64)
                .ok_or_else(|| std::io::Error::other("archive size overflow"))?;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = SizeCounter::default();
    let mut counts = FolderCounts {
        padded_file_bytes: Some(0),
        ..Default::default()
    };
    write_folder(folder, &mut counter, cancel, &mut counts)?;
    counter
        .0
        .checked_add(counts.padded_file_bytes.unwrap_or_default())
        .ok_or_else(|| VaultError::CorruptPayload("archive size overflow".into()))
}

#[derive(Default)]
struct FolderCounts {
    files: u64,
    dirs: u64,
    padded_file_bytes: Option<u64>,
}

fn write_folder<W: Write>(
    folder: &Path,
    writer: W,
    cancel: Option<&AtomicBool>,
    counts: &mut FolderCounts,
) -> Result<String> {
    let root_meta = fs::symlink_metadata(folder)?;
    if is_symlink_or_reparse(&root_meta) {
        return Err(VaultError::SymlinkNotSupported(folder.to_path_buf()));
    }
    if !root_meta.is_dir() {
        return Err(VaultError::UnsupportedInputType(folder.to_path_buf()));
    }

    let root_name = folder
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| VaultError::UnsafePath("folder name must be valid UTF-8".to_string()))?
        .to_string();
    validate_single_component(&root_name)?;

    let mut builder = Builder::new(writer);
    builder.mode(HeaderMode::Deterministic);
    builder.follow_symlinks(false);

    pack_dir_recursive(&mut builder, folder, &root_name, 0, cancel, counts)?;

    builder.finish().map_err(io_err_to_vault)?;
    Ok(root_name)
}

fn pack_dir_recursive<W: Write>(
    builder: &mut Builder<W>,
    disk_path: &Path,
    archive_rel: &str,
    depth: usize,
    cancel: Option<&AtomicBool>,
    counts: &mut FolderCounts,
) -> Result<()> {
    if depth + 1 > MAX_ARCHIVE_DEPTH {
        return Err(VaultError::UnsafePath(format!(
            "folder exceeds maximum depth ({MAX_ARCHIVE_DEPTH})"
        )));
    }
    if let Some(flag) = cancel
        && flag.load(Ordering::Relaxed)
    {
        return Err(VaultError::Cancelled);
    }

    let dir_meta = fs::symlink_metadata(disk_path)?;
    if is_symlink_or_reparse(&dir_meta) {
        return Err(VaultError::SymlinkNotSupported(disk_path.to_path_buf()));
    }

    let mut dir_hdr = Header::new_gnu();
    dir_hdr.set_entry_type(EntryType::Directory);
    dir_hdr.set_size(0);
    dir_hdr.set_mode(0o755);
    if let Ok(mtime) = dir_meta.modified() {
        dir_hdr.set_mtime(system_time_to_unix_secs(mtime));
    }
    dir_hdr.set_cksum();

    let dir_entry_path = format!("{archive_rel}/");
    builder
        .append_data(&mut dir_hdr, &dir_entry_path, std::io::empty())
        .map_err(io_err_to_vault)?;
    counts.dirs += 1;

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in fs::read_dir(disk_path)? {
        let entry = entry?;
        let child_path = entry.path();
        let child_name = entry
            .file_name()
            .into_string()
            .map_err(|_| VaultError::UnsafePath("entry name is not valid UTF-8".to_string()))?;
        validate_single_component(&child_name)?;
        entries.push((child_name, child_path));
    }
    // Deterministic ordering across runs.
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (child_name, child_path) in entries {
        if let Some(flag) = cancel
            && flag.load(Ordering::Relaxed)
        {
            return Err(VaultError::Cancelled);
        }
        let child_meta = fs::symlink_metadata(&child_path)?;
        if is_symlink_or_reparse(&child_meta) {
            return Err(VaultError::SymlinkNotSupported(child_path));
        }
        let child_rel = format!("{archive_rel}/{child_name}");
        if child_meta.is_dir() {
            pack_dir_recursive(builder, &child_path, &child_rel, depth + 1, cancel, counts)?;
        } else if child_meta.is_file() {
            validate_archive_path(Path::new(&child_rel))?;
            let mut file_hdr = Header::new_gnu();
            file_hdr.set_entry_type(EntryType::Regular);
            file_hdr.set_size(child_meta.len());
            file_hdr.set_mode(0o644);
            if let Ok(mtime) = child_meta.modified() {
                file_hdr.set_mtime(system_time_to_unix_secs(mtime));
            }
            file_hdr.set_cksum();
            if let Some(bytes) = &mut counts.padded_file_bytes {
                // Let tar emit the normal headers, including any GNU long-name entries.
                builder
                    .append_data(&mut file_hdr, &child_rel, std::io::empty())
                    .map_err(io_err_to_vault)?;
                *bytes = child_meta
                    .len()
                    .checked_next_multiple_of(512)
                    .and_then(|len| bytes.checked_add(len))
                    .ok_or_else(|| VaultError::CorruptPayload("archive size overflow".into()))?;
            } else {
                builder
                    .append_data(&mut file_hdr, &child_rel, File::open(&child_path)?)
                    .map_err(io_err_to_vault)?;
            }
            counts.files += 1;
        } else {
            return Err(VaultError::UnsupportedInputType(child_path));
        }
    }

    Ok(())
}

/// Safely extracts a tar stream into `staging_dir`, enforcing:
/// - single root folder component
/// - strict Windows/Unix path component validation
/// - regular files and directories only (rejects symlinks, hardlinks, special files)
/// - `create_new(true)` so archives cannot overwrite existing entries in staging
pub fn extract_folder<R: Read>(
    reader: R,
    staging_dir: &Path,
    cancel: Option<&AtomicBool>,
) -> Result<(String, u64, u64)> {
    let mut archive = Archive::new(reader);
    archive.set_overwrite(false);
    archive.set_preserve_permissions(false);
    archive.set_unpack_xattrs(false);

    let mut root_name: Option<String> = None;
    let mut file_count = 0u64;
    let mut dir_count = 0u64;

    let entries = archive.entries().map_err(io_err_to_vault)?;
    for entry_res in entries {
        if let Some(flag) = cancel
            && flag.load(Ordering::Relaxed)
        {
            return Err(VaultError::Cancelled);
        }
        let mut entry = entry_res.map_err(io_err_to_vault)?;
        let entry_type = entry.header().entry_type();
        if !matches!(entry_type, EntryType::Regular | EntryType::Directory) {
            return Err(VaultError::UnsafePath(format!(
                "disallowed tar entry type: {entry_type:?}"
            )));
        }

        let raw_path = entry
            .path()
            .map_err(|e| VaultError::CorruptPayload(format!("invalid tar path: {e}")))?
            .into_owned();
        let parts = validate_archive_path(&raw_path)?;

        match &root_name {
            Some(expected) if &parts[0] != expected => {
                return Err(VaultError::UnsafePath(format!(
                    "archive entry escapes root folder '{expected}': {}",
                    raw_path.display()
                )));
            }
            None => root_name = Some(parts[0].clone()),
            _ => {}
        }

        let mut target = staging_dir.to_path_buf();
        for p in &parts {
            target.push(p);
        }

        if entry_type == EntryType::Directory {
            fs::create_dir_all(&target)?;
            dir_count += 1;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)
                .map_err(|e| {
                    if e.kind() == std::io::ErrorKind::AlreadyExists {
                        VaultError::UnsafePath(format!(
                            "duplicate entry in archive: {}",
                            parts.join("/")
                        ))
                    } else {
                        VaultError::Io(e)
                    }
                })?;
            std::io::copy(&mut entry, &mut out).map_err(|e| {
                // Propagate wrapped cancellation/auth errors faithfully.
                io_err_to_vault(e)
            })?;
            out.flush()?;
            file_count += 1;
        }
    }

    let root = root_name.ok_or_else(|| {
        VaultError::CorruptPayload("folder archive contains no entries".to_string())
    })?;

    // Double-check that root path exists and isn't a symlink.
    let root_path = staging_dir.join(&root);
    let root_meta = fs::symlink_metadata(&root_path)?;
    if is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
        return Err(VaultError::CorruptPayload(
            "extracted archive root is not a valid directory".to_string(),
        ));
    }

    Ok((root, file_count, dir_count))
}

/// Lists and validates entries in a folder tar archive without writing anything to disk.
pub fn list_folder<R: Read>(
    reader: R,
    cancel: Option<&AtomicBool>,
) -> Result<(String, Vec<VaultEntry>, u64)> {
    let mut archive = Archive::new(reader);
    let mut root_name: Option<String> = None;
    let mut list = Vec::new();
    let mut total_bytes = 0u64;

    let entries = archive.entries().map_err(io_err_to_vault)?;
    for entry_res in entries {
        if let Some(flag) = cancel
            && flag.load(Ordering::Relaxed)
        {
            return Err(VaultError::Cancelled);
        }
        let mut entry = entry_res.map_err(io_err_to_vault)?;
        let entry_type = entry.header().entry_type();
        if !matches!(entry_type, EntryType::Regular | EntryType::Directory) {
            return Err(VaultError::UnsafePath(format!(
                "disallowed tar entry type: {entry_type:?}"
            )));
        }
        let raw_path = entry
            .path()
            .map_err(|e| VaultError::CorruptPayload(format!("invalid tar path: {e}")))?
            .into_owned();
        let parts = validate_archive_path(&raw_path)?;
        match &root_name {
            Some(expected) if &parts[0] != expected => {
                return Err(VaultError::UnsafePath(format!(
                    "archive entry escapes root folder '{expected}'"
                )));
            }
            None => root_name = Some(parts[0].clone()),
            _ => {}
        }

        let is_dir = entry_type == EntryType::Directory;
        let size = entry.header().size().map_err(io_err_to_vault)?;
        if !is_dir {
            total_bytes = total_bytes.saturating_add(size);
            // Stream through entry payload to ensure progress and cancellation remain snappy.
            std::io::copy(&mut entry, &mut std::io::sink()).map_err(|e| {
                let err = io_err_to_vault(e);
                match err {
                    VaultError::Io(io_e) => VaultError::Io(io_e),
                    other => other,
                }
            })?;
        }
        list.push(VaultEntry {
            path: parts.join("/"),
            is_dir,
            size,
        });
    }

    let root = root_name.ok_or_else(|| {
        VaultError::CorruptPayload("folder archive contains no entries".to_string())
    })?;
    Ok((root, list, total_bytes))
}

/// Ensures helper error wrapper stays used for callers needing explicit conversion.
#[allow(dead_code)]
pub fn _keep_error_bridge(err: VaultError) -> std::io::Error {
    vault_err_to_io(err)
}

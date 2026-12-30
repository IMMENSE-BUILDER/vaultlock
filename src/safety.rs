use crate::error::{Result, VaultError};
use std::fs::{self, File, Metadata, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// Generates lowercase hex from OS CSPRNG for unique temp file/folder names.
pub fn random_hex(num_bytes: usize) -> Result<String> {
    let mut bytes = vec![0u8; num_bytes];
    getrandom::fill(&mut bytes).map_err(|e| VaultError::Crypto(e.to_string()))?;
    let mut out = String::with_capacity(num_bytes * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

/// Returns `true` if `meta` represents a symlink or Windows NTFS reparse point (e.g. junction).
pub fn is_symlink_or_reparse(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

/// Summary statistics for a file or folder before locking.
#[derive(Debug, Clone, Copy, Default)]
pub struct PathStats {
    pub total_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub is_dir: bool,
}

/// Walks a file or directory (without following symlinks/junctions) to count bytes and entries.
pub fn measure_path(path: &Path, cancel: Option<&AtomicBool>) -> Result<PathStats> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            VaultError::InputNotFound(path.to_path_buf())
        } else {
            VaultError::Io(e)
        }
    })?;

    if is_symlink_or_reparse(&meta) {
        return Err(VaultError::SymlinkNotSupported(path.to_path_buf()));
    }
    if meta.is_file() {
        return Ok(PathStats {
            total_bytes: meta.len(),
            file_count: 1,
            dir_count: 0,
            is_dir: false,
        });
    }
    if !meta.is_dir() {
        return Err(VaultError::UnsupportedInputType(path.to_path_buf()));
    }

    let mut stats = PathStats {
        is_dir: true,
        ..PathStats::default()
    };
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if let Some(flag) = cancel
            && flag.load(Ordering::Relaxed)
        {
            return Err(VaultError::Cancelled);
        }
        stats.dir_count += 1;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let child_path = entry.path();
            let child_meta = fs::symlink_metadata(&child_path)?;
            if is_symlink_or_reparse(&child_meta) {
                return Err(VaultError::SymlinkNotSupported(child_path));
            }
            if child_meta.is_dir() {
                stack.push(child_path);
            } else if child_meta.is_file() {
                stats.file_count += 1;
                stats.total_bytes = stats.total_bytes.saturating_add(child_meta.len());
            } else {
                return Err(VaultError::UnsupportedInputType(child_path));
            }
        }
    }
    Ok(stats)
}

/// Guard for an atomic temporary output file created in the destination directory.
/// Automatically deletes the temporary file on drop unless [`Self::persist`] succeeds.
pub struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    /// Creates a new uniquely-named temporary file next to `target_parent`.
    pub fn create_in(target_parent: &Path) -> Result<(Self, File)> {
        fs::create_dir_all(target_parent)?;
        for _ in 0..16 {
            let name = format!(".vaultlock-tmp-{}", random_hex(12)?);
            let path = target_parent.join(name);
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => {
                    return Ok((Self { path, armed: true }, file));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(VaultError::Io(e)),
            }
        }
        Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary file",
        )))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Moves the completed temporary file into `dest`, backing up an overwritten file.
    pub fn persist(mut self, dest: &Path, overwrite: bool) -> Result<()> {
        replace_staged(&self.path, dest, overwrite, false)?;
        self.armed = false;
        Ok(())
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Guard for a temporary extraction staging directory on the destination volume.
/// Automatically removes the directory recursively on drop unless [`Self::disarm`] is called.
pub struct TempDirGuard {
    path: PathBuf,
    armed: bool,
}

impl TempDirGuard {
    pub fn create_in(target_parent: &Path) -> Result<Self> {
        fs::create_dir_all(target_parent)?;
        for _ in 0..16 {
            let name = format!(".vaultlock-extract-{}", random_hex(12)?);
            let path = target_parent.join(name);
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self { path, armed: true }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(VaultError::Io(e)),
            }
        }
        Err(VaultError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique staging directory",
        )))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Moves a staged file or folder into `final_dest`, refusing overwrite unless requested.
    pub fn commit_entry(&self, staged: &Path, final_dest: &Path, overwrite: bool) -> Result<()> {
        replace_staged(staged, final_dest, overwrite, true)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn replace_staged(staged: &Path, dest: &Path, overwrite: bool, allow_dir: bool) -> Result<()> {
    let meta = match fs::symlink_metadata(dest) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return fs::rename(staged, dest).map_err(Into::into);
        }
        Err(e) => return Err(e.into()),
    };
    if !overwrite || is_symlink_or_reparse(&meta) || (meta.is_dir() && !allow_dir) {
        return Err(VaultError::AlreadyExists(dest.to_path_buf()));
    }

    let backup = loop {
        let candidate = dest.with_file_name(format!(".vaultlock-backup-{}", random_hex(12)?));
        match fs::symlink_metadata(&candidate) {
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break candidate,
            Err(e) => return Err(e.into()),
        }
    };
    fs::rename(dest, &backup)?;
    if let Err(commit_error) = fs::rename(staged, dest) {
        if let Err(restore_error) = fs::rename(&backup, dest) {
            return Err(std::io::Error::other(format!(
                "could not replace {} ({commit_error}) or restore its backup at {} ({restore_error})",
                dest.display(),
                backup.display()
            ))
            .into());
        }
        return Err(commit_error.into());
    }
    if meta.is_dir() {
        let _ = fs::remove_dir_all(&backup);
    } else {
        let _ = fs::remove_file(&backup);
    }
    Ok(())
}

/// Removes a file or folder directly (bypassing the Recycle Bin).
pub fn remove_original(path: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if is_symlink_or_reparse(&meta) {
        return Err(VaultError::SymlinkNotSupported(path.to_path_buf()));
    }
    if meta.is_dir() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

/// Returns the default `.vlock` output path beside `input`.
pub fn default_lock_output(input: &Path) -> PathBuf {
    let name = input
        .file_name()
        .map(|n| format!("{}.vlock", n.to_string_lossy()))
        .unwrap_or_else(|| "vault.vlock".to_string());
    match input.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

/// Returns a neutral, randomly named output path without embedding the input name.
pub fn disguised_lock_output(input: &Path, vault_dir: Option<&Path>) -> Result<PathBuf> {
    let dir = vault_dir
        .or_else(|| input.parent())
        .unwrap_or_else(|| Path::new(""));
    for _ in 0..16 {
        let candidate = dir.join(format!("{}.dat", random_hex(6)?));
        match fs::symlink_metadata(&candidate) {
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(candidate),
            Err(e) => return Err(e.into()),
        }
    }
    Err(VaultError::AlreadyExists(dir.to_path_buf()))
}

/// Returns the default output parent directory for unlocking `vault`.
pub fn default_unlock_dir(vault: &Path) -> PathBuf {
    match vault.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Returns `true` when the path ends with `.vlock` (case-insensitive).
pub fn is_vault_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("vlock"))
}

/// Formats byte counts cleanly (`12.4 MiB`, `842 KiB`, `512 B`).
pub fn human_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

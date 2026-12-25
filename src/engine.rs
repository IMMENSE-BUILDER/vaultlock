use crate::archive::{
    VaultEntry, extract_folder, list_folder, pack_folder, read_single_file_header,
    validate_single_component, write_single_file_header,
};
use crate::crypto::{
    ChunkDecryptReader, ChunkEncryptWriter, derive_key, io_err_to_vault,
};
use crate::error::{Result, VaultError};
use crate::format::{DEFAULT_CHUNK_SIZE, KdfParams, PayloadKind, VaultHeader};
use crate::safety::{
    TempDirGuard, TempFileGuard, default_lock_output, default_unlock_dir, measure_path,
    remove_original,
};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// High-level phase reported during a background lock/unlock/verify operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationPhase {
    Scanning,
    DerivingKey,
    Encrypting,
    Decrypting,
    Finalizing,
}

impl OperationPhase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Scanning => "Scanning input…",
            Self::DerivingKey => "Deriving key (Argon2id)…",
            Self::Encrypting => "Encrypting & packing…",
            Self::Decrypting => "Decrypting & verifying…",
            Self::Finalizing => "Verifying & finalizing…",
        }
    }
}

/// Progress update emitted by engine operations.
#[derive(Debug, Clone)]
pub struct ProgressUpdate {
    pub phase: OperationPhase,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

/// Options for locking a file or folder.
#[derive(Debug, Clone)]
pub struct LockOptions {
    pub input: PathBuf,
    pub output: Option<PathBuf>,
    pub kdf: KdfParams,
    pub chunk_size: u32,
    pub overwrite: bool,
    pub delete_original: bool,
}

impl LockOptions {
    pub fn new(input: PathBuf, kdf: KdfParams) -> Self {
        Self {
            input,
            output: None,
            kdf,
            chunk_size: DEFAULT_CHUNK_SIZE,
            overwrite: false,
            delete_original: false,
        }
    }
}

/// Options for unlocking a `.vlock` vault.
#[derive(Debug, Clone)]
pub struct UnlockOptions {
    pub vault: PathBuf,
    pub output_dir: Option<PathBuf>,
    pub overwrite: bool,
    pub delete_vault: bool,
}

impl UnlockOptions {
    pub fn new(vault: PathBuf) -> Self {
        Self {
            vault,
            output_dir: None,
            overwrite: false,
            delete_vault: false,
        }
    }
}

/// Summary returned after locking, unlocking, or verifying a vault.
#[derive(Debug, Clone)]
pub struct OperationReport {
    pub payload_kind: PayloadKind,
    pub output_path: Option<PathBuf>,
    pub original_name: String,
    pub input_bytes: u64,
    pub output_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub elapsed: Duration,
    pub original_deleted: bool,
}

/// Summary returned by inspecting/listing a vault without writing to disk.
#[derive(Debug, Clone)]
pub struct VaultInspection {
    pub header: VaultHeader,
    pub file_size: u64,
    pub original_name: String,
    pub total_plaintext_bytes: u64,
    pub entries: Vec<VaultEntry>,
    pub elapsed: Duration,
}

/// Reads and validates a vault's unencrypted 78-byte header (no password required).
pub fn inspect_header(vault_path: &Path) -> Result<(VaultHeader, u64)> {
    let meta = fs::metadata(vault_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            VaultError::InputNotFound(vault_path.to_path_buf())
        } else {
            VaultError::Io(e)
        }
    })?;
    if !meta.is_file() {
        return Err(VaultError::UnsupportedInputType(vault_path.to_path_buf()));
    }
    let mut file = File::open(vault_path)?;
    let (header, _) = VaultHeader::read_from(&mut file)?;
    Ok((header, meta.len()))
}

fn check_cancelled(cancel: Option<&AtomicBool>) -> Result<()> {
    if let Some(flag) = cancel
        && flag.load(Ordering::Relaxed)
    {
        return Err(VaultError::Cancelled);
    }
    Ok(())
}

/// Locks a file or folder into an encrypted `.vlock` container using atomic temp-file output.
pub fn lock_path(
    opts: &LockOptions,
    password: &str,
    cancel: Option<&AtomicBool>,
    mut on_progress: impl FnMut(ProgressUpdate),
) -> Result<OperationReport> {
    let start = Instant::now();
    if password.is_empty() {
        return Err(VaultError::EmptyPassword);
    }

    on_progress(ProgressUpdate {
        phase: OperationPhase::Scanning,
        bytes_done: 0,
        bytes_total: 0,
    });
    let stats = measure_path(&opts.input, cancel)?;

    let output_path = opts
        .output
        .clone()
        .unwrap_or_else(|| default_lock_output(&opts.input));
    if output_path == opts.input {
        return Err(VaultError::InvalidHeader(
            "output vault path cannot be the same as the input path".to_string(),
        ));
    }
    if output_path.exists() && !opts.overwrite {
        return Err(VaultError::AlreadyExists(output_path));
    }
    let output_parent = output_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    // Prevent placing output inside the folder currently being archived.
    if stats.is_dir
        && let (Ok(in_abs), Ok(out_parent_abs)) = (
            fs::canonicalize(&opts.input),
            fs::canonicalize(output_parent),
        )
        && out_parent_abs.starts_with(&in_abs)
    {
        return Err(VaultError::InvalidHeader(
            "cannot save the .vlock file inside the folder being locked".to_string(),
        ));
    }

    let payload_kind = if stats.is_dir {
        PayloadKind::FolderArchive
    } else {
        PayloadKind::SingleFile
    };
    let header = VaultHeader::new(payload_kind, opts.kdf, opts.chunk_size)?;

    check_cancelled(cancel)?;
    on_progress(ProgressUpdate {
        phase: OperationPhase::DerivingKey,
        bytes_done: 0,
        bytes_total: stats.total_bytes,
    });
    let key = derive_key(password, &header.salt, header.kdf)?;
    check_cancelled(cancel)?;

    let (temp_guard, temp_file) = TempFileGuard::create_in(output_parent)?;
    let buf_writer = BufWriter::with_capacity(256 * 1024, temp_file);

    let mut enc_progress = |bytes_done: u64| {
        on_progress(ProgressUpdate {
            phase: OperationPhase::Encrypting,
            bytes_done,
            bytes_total: stats.total_bytes,
        });
    };
    let mut enc = ChunkEncryptWriter::new(
        buf_writer,
        &header,
        &key,
        cancel,
        Some(&mut enc_progress),
    )?;

    let (original_name, file_count, dir_count) = if stats.is_dir {
        pack_folder(&opts.input, &mut enc, cancel)?
    } else {
        let file_name = opts
            .input
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| VaultError::UnsafePath("filename must be valid UTF-8".to_string()))?
            .to_string();
        validate_single_component(&file_name)?;
        write_single_file_header(&mut enc, &file_name)?;

        let mut src = BufReader::with_capacity(256 * 1024, File::open(&opts.input)?);
        let mut scratch = vec![0u8; 256 * 1024];
        loop {
            check_cancelled(cancel)?;
            let n = src.read(&mut scratch)?;
            if n == 0 {
                break;
            }
            enc.write_all(&scratch[..n]).map_err(io_err_to_vault)?;
        }
        (file_name, 1, 0)
    };

    let mut buf_writer = enc.finish()?;
    on_progress(ProgressUpdate {
        phase: OperationPhase::Finalizing,
        bytes_done: stats.total_bytes,
        bytes_total: stats.total_bytes,
    });
    buf_writer.flush()?;
    let inner_file = buf_writer
        .into_inner()
        .map_err(|e| VaultError::Io(e.into_error()))?;
    inner_file.sync_all()?;
    drop(inner_file);

    let output_bytes = fs::metadata(temp_guard.path())?.len();
    temp_guard.persist(&output_path, opts.overwrite)?;

    let original_deleted = if opts.delete_original {
        remove_original(&opts.input)?;
        true
    } else {
        false
    };

    Ok(OperationReport {
        payload_kind,
        output_path: Some(output_path),
        original_name,
        input_bytes: stats.total_bytes,
        output_bytes,
        file_count,
        dir_count,
        elapsed: start.elapsed(),
        original_deleted,
    })
}

/// Unlocks and safely extracts a `.vlock` container after authenticating the full stream.
pub fn unlock_path(
    opts: &UnlockOptions,
    password: &str,
    cancel: Option<&AtomicBool>,
    mut on_progress: impl FnMut(ProgressUpdate),
) -> Result<OperationReport> {
    let start = Instant::now();
    if password.is_empty() {
        return Err(VaultError::EmptyPassword);
    }

    let meta = fs::metadata(&opts.vault).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            VaultError::InputNotFound(opts.vault.clone())
        } else {
            VaultError::Io(e)
        }
    })?;
    if !meta.is_file() {
        return Err(VaultError::UnsupportedInputType(opts.vault.clone()));
    }
    let vault_bytes = meta.len();

    let mut file = BufReader::with_capacity(256 * 1024, File::open(&opts.vault)?);
    let (header, header_aad) = VaultHeader::read_from(&mut file)?;

    check_cancelled(cancel)?;
    on_progress(ProgressUpdate {
        phase: OperationPhase::DerivingKey,
        bytes_done: 0,
        bytes_total: vault_bytes,
    });
    let key = derive_key(password, &header.salt, header.kdf)?;
    check_cancelled(cancel)?;

    let output_dir = opts
        .output_dir
        .clone()
        .unwrap_or_else(|| default_unlock_dir(&opts.vault));
    let staging = TempDirGuard::create_in(&output_dir)?;

    let mut dec_progress = |bytes_done: u64| {
        on_progress(ProgressUpdate {
            phase: OperationPhase::Decrypting,
            bytes_done: bytes_done.min(vault_bytes),
            bytes_total: vault_bytes,
        });
    };
    let mut dec = ChunkDecryptReader::new(
        file,
        &header,
        header_aad,
        &key,
        cancel,
        Some(&mut dec_progress),
    );

    let (original_name, file_count, dir_count, extracted_bytes) = match header.payload_kind {
        PayloadKind::SingleFile => {
            let file_name = read_single_file_header(&mut dec)?;
            let staged_path = staging.path().join(&file_name);
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&staged_path)?;
            let copied = std::io::copy(&mut dec, &mut out).map_err(io_err_to_vault)?;
            out.flush()?;
            out.sync_all()?;
            drop(out);
            dec.finish_and_verify()?;
            (file_name, 1, 0, copied)
        }
        PayloadKind::FolderArchive => {
            let (root_name, fc, dc) = extract_folder(&mut dec, staging.path(), cancel)?;
            dec.finish_and_verify()?;
            (root_name, fc, dc, dec.total_plaintext_bytes())
        }
    };
    // Close the open vault file handle before committing or deleting on Windows.
    drop(dec);

    on_progress(ProgressUpdate {
        phase: OperationPhase::Finalizing,
        bytes_done: vault_bytes,
        bytes_total: vault_bytes,
    });

    let staged_entry = staging.path().join(&original_name);
    let final_dest = output_dir.join(&original_name);
    staging.commit_entry(&staged_entry, &final_dest, opts.overwrite)?;
    drop(staging);

    let original_deleted = if opts.delete_vault {
        remove_original(&opts.vault)?;
        true
    } else {
        false
    };

    Ok(OperationReport {
        payload_kind: header.payload_kind,
        output_path: Some(final_dest),
        original_name,
        input_bytes: vault_bytes,
        output_bytes: extracted_bytes,
        file_count,
        dir_count,
        elapsed: start.elapsed(),
        original_deleted,
    })
}

/// Verifies integrity and lists the contents of a `.vlock` container without writing to disk.
pub fn inspect_vault(
    vault_path: &Path,
    password: &str,
    cancel: Option<&AtomicBool>,
    mut on_progress: impl FnMut(ProgressUpdate),
) -> Result<VaultInspection> {
    let start = Instant::now();
    if password.is_empty() {
        return Err(VaultError::EmptyPassword);
    }

    let meta = fs::metadata(vault_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            VaultError::InputNotFound(vault_path.to_path_buf())
        } else {
            VaultError::Io(e)
        }
    })?;
    if !meta.is_file() {
        return Err(VaultError::UnsupportedInputType(vault_path.to_path_buf()));
    }
    let file_size = meta.len();

    let mut file = BufReader::with_capacity(256 * 1024, File::open(vault_path)?);
    let (header, header_aad) = VaultHeader::read_from(&mut file)?;

    check_cancelled(cancel)?;
    on_progress(ProgressUpdate {
        phase: OperationPhase::DerivingKey,
        bytes_done: 0,
        bytes_total: file_size,
    });
    let key = derive_key(password, &header.salt, header.kdf)?;
    check_cancelled(cancel)?;

    let mut dec_progress = |bytes_done: u64| {
        on_progress(ProgressUpdate {
            phase: OperationPhase::Decrypting,
            bytes_done: bytes_done.min(file_size),
            bytes_total: file_size,
        });
    };
    let mut dec = ChunkDecryptReader::new(
        file,
        &header,
        header_aad,
        &key,
        cancel,
        Some(&mut dec_progress),
    );

    let (original_name, entries, total_plaintext_bytes) = match header.payload_kind {
        PayloadKind::SingleFile => {
            let file_name = read_single_file_header(&mut dec)?;
            let copied = std::io::copy(&mut dec, &mut std::io::sink()).map_err(io_err_to_vault)?;
            dec.finish_and_verify()?;
            let entries = vec![VaultEntry {
                path: file_name.clone(),
                is_dir: false,
                size: copied,
            }];
            (file_name, entries, copied)
        }
        PayloadKind::FolderArchive => {
            let (root_name, entries, total_bytes) = list_folder(&mut dec, cancel)?;
            dec.finish_and_verify()?;
            (root_name, entries, total_bytes)
        }
    };

    Ok(VaultInspection {
        header,
        file_size,
        original_name,
        total_plaintext_bytes,
        entries,
        elapsed: start.elapsed(),
    })
}

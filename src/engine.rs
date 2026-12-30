use crate::archive::{
    VaultEntry, extract_folder, folder_stream_len, list_folder, pack_folder,
    read_single_file_header, validate_single_component, write_single_file_header,
};
use crate::crypto::{
    ChunkDecryptReader, ChunkEncryptWriter, DerivedKey, decrypt_v2_slot, derive_key,
    io_err_to_vault, random_v2_slot, seal_v2_slot,
};
use crate::error::{Result, VaultError};
use crate::format::{
    DEFAULT_CHUNK_SIZE, KdfParams, MAGIC, PayloadKind, SALT_LEN, SecurityProfile, TAG_LEN,
    V2_ENVELOPE_LEN, V2_SLOT_LEN, V2_VERSION, V2SlotMeta, VaultFormat, VaultHeader,
};
use crate::safety::{
    PathStats, TempDirGuard, TempFileGuard, default_lock_output, default_unlock_dir,
    disguised_lock_output, measure_path, remove_original,
};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Take, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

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
    pub vault_dir: Option<PathBuf>,
    pub format: VaultFormat,
    pub disguise_filename: bool,
    /// Custom KDF settings apply to legacy v1 only. Opaque v2 uses Standard.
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
            vault_dir: None,
            format: VaultFormat::OpaqueV2,
            disguise_filename: true,
            kdf,
            chunk_size: DEFAULT_CHUNK_SIZE,
            overwrite: false,
            delete_original: false,
        }
    }

    pub fn with_format(mut self, format: VaultFormat) -> Self {
        self.format = format;
        self.disguise_filename = format == VaultFormat::OpaqueV2;
        self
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

/// Reads the legacy v1 public header without a password. Opaque v2 has no public header.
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
    if !has_legacy_magic(&mut file)? {
        if meta.len() < V2_ENVELOPE_LEN as u64 {
            return Err(VaultError::InvalidMagic);
        }
        return Err(VaultError::OpaqueHeader);
    }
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
    if opts.format == VaultFormat::OpaqueV2 {
        return lock_opaque(opts, password, None, cancel, &mut on_progress);
    }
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

    let output_path = lock_destination(opts)?;
    validate_lock_destination(&opts.input, stats, &output_path, opts.overwrite)?;
    let output_parent = parent_or_current(&output_path);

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

    fs::create_dir_all(output_parent)?;
    validate_lock_destination(&opts.input, stats, &output_path, opts.overwrite)?;
    let (temp_guard, temp_file) = TempFileGuard::create_in(output_parent)?;
    let buf_writer = BufWriter::with_capacity(256 * 1024, temp_file);

    let mut enc_progress = |bytes_done: u64| {
        on_progress(ProgressUpdate {
            phase: OperationPhase::Encrypting,
            bytes_done,
            bytes_total: stats.total_bytes,
        });
    };
    let mut enc =
        ChunkEncryptWriter::new(buf_writer, &header, &key, cancel, Some(&mut enc_progress))?;

    let (original_name, file_count, dir_count) =
        write_payload(&opts.input, stats, &mut enc, cancel)?;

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

fn parent_or_current(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn lock_destination(opts: &LockOptions) -> Result<PathBuf> {
    if let Some(output) = &opts.output {
        return Ok(output.clone());
    }
    if opts.format == VaultFormat::OpaqueV2 && opts.disguise_filename {
        return disguised_lock_output(&opts.input, opts.vault_dir.as_deref());
    }
    let default = default_lock_output(&opts.input);
    Ok(opts.vault_dir.as_ref().map_or_else(
        || default.clone(),
        |dir| dir.join(default.file_name().unwrap_or_default()),
    ))
}

fn validate_lock_destination(
    input: &Path,
    stats: PathStats,
    dest: &Path,
    overwrite: bool,
) -> Result<()> {
    let input_abs = input.canonicalize()?;
    if dest == input || dest.canonicalize().is_ok_and(|path| path == input_abs) {
        return Err(VaultError::InvalidHeader(
            "output vault path cannot be the same as the input path".into(),
        ));
    }
    if dest.exists() && !overwrite {
        return Err(VaultError::AlreadyExists(dest.to_path_buf()));
    }
    if stats.is_dir {
        let parent = std::path::absolute(parent_or_current(dest))?;
        for ancestor in parent.ancestors() {
            if let Ok(path) = ancestor.canonicalize() {
                if path.starts_with(&input_abs) {
                    return Err(VaultError::InvalidHeader(
                        "cannot save the vault inside the folder being locked".into(),
                    ));
                }
                break;
            }
        }
    }
    Ok(())
}

fn input_filename(path: &Path) -> Result<&str> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| VaultError::UnsafePath("filename must be valid UTF-8".into()))?;
    validate_single_component(name)?;
    Ok(name)
}

fn write_payload(
    path: &Path,
    stats: PathStats,
    mut writer: impl Write,
    cancel: Option<&AtomicBool>,
) -> Result<(String, u64, u64)> {
    if stats.is_dir {
        return pack_folder(path, writer, cancel);
    }
    let name = input_filename(path)?;
    write_single_file_header(&mut writer, name)?;
    let mut src = File::open(path)?;
    let mut scratch = Zeroizing::new(vec![0u8; 256 * 1024]);
    loop {
        check_cancelled(cancel)?;
        let n = src.read(&mut scratch)?;
        if n == 0 {
            break;
        }
        writer.write_all(&scratch[..n]).map_err(io_err_to_vault)?;
    }
    Ok((name.to_owned(), 1, 0))
}

/// Locks two independent v2 layers with distinct passwords.
pub fn lock_dual_path(
    opts: &LockOptions,
    decoy_password: &str,
    hidden_input: &Path,
    hidden_password: &str,
    cancel: Option<&AtomicBool>,
    mut on_progress: impl FnMut(ProgressUpdate),
) -> Result<OperationReport> {
    if opts.format != VaultFormat::OpaqueV2 {
        return Err(VaultError::InvalidHeader(
            "two layers require opaque v2".into(),
        ));
    }
    if decoy_password == hidden_password {
        return Err(VaultError::InvalidHeader(
            "the two layers need different passwords".into(),
        ));
    }
    lock_opaque(
        opts,
        decoy_password,
        Some((hidden_input, hidden_password)),
        cancel,
        &mut on_progress,
    )
}

struct OpaqueInput<'a> {
    path: &'a Path,
    password: &'a str,
    stats: PathStats,
    header: VaultHeader,
    plain_len: u64,
    meta: V2SlotMeta,
}

impl<'a> OpaqueInput<'a> {
    fn new(
        path: &'a Path,
        password: &'a str,
        opts: &LockOptions,
        dest: &Path,
        offset: u64,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self> {
        if password.is_empty() {
            return Err(VaultError::EmptyPassword);
        }
        let stats = measure_path(path, cancel)?;
        validate_lock_destination(path, stats, dest, opts.overwrite)?;
        let kind = if stats.is_dir {
            PayloadKind::FolderArchive
        } else {
            PayloadKind::SingleFile
        };
        let header = VaultHeader::new(kind, SecurityProfile::Standard.params(), opts.chunk_size)?;
        let plain_len = if stats.is_dir {
            folder_stream_len(path, cancel)?
        } else {
            stats
                .total_bytes
                .checked_add(2 + input_filename(path)?.len() as u64)
                .ok_or_else(|| VaultError::CorruptPayload("file size overflow".into()))?
        };
        let chunks = plain_len.div_ceil(u64::from(header.chunk_size)).max(1);
        let stream_len = chunks
            .checked_mul((5 + TAG_LEN) as u64)
            .and_then(|overhead| plain_len.checked_add(overhead))
            .filter(|len| offset.checked_add(*len).is_some())
            .ok_or_else(|| VaultError::CorruptPayload("vault size overflow".into()))?;
        let meta = V2SlotMeta {
            payload_kind: kind,
            chunk_size: header.chunk_size,
            stream_offset: offset,
            stream_len,
            nonce_prefix: header.nonce_prefix,
        };
        Ok(Self {
            path,
            password,
            stats,
            header,
            plain_len,
            meta,
        })
    }

    fn encrypt(
        &self,
        writer: &mut BufWriter<File>,
        cancel: Option<&AtomicBool>,
        on_progress: &mut impl FnMut(ProgressUpdate),
    ) -> Result<([u8; V2_SLOT_LEN], String, u64, u64)> {
        check_cancelled(cancel)?;
        on_progress(ProgressUpdate {
            phase: OperationPhase::DerivingKey,
            bytes_done: 0,
            bytes_total: self.plain_len,
        });
        let (slot, key) = seal_v2_slot(&self.meta, self.password, self.header.kdf)?;
        let mut progress = |done| {
            on_progress(ProgressUpdate {
                phase: OperationPhase::Encrypting,
                bytes_done: done,
                bytes_total: self.plain_len,
            })
        };
        let mut enc = ChunkEncryptWriter::new_stream(
            &mut *writer,
            &self.header,
            self.meta.encode(),
            &key,
            cancel,
            Some(&mut progress),
        );
        let (name, files, dirs) = write_payload(self.path, self.stats, &mut enc, cancel)?;
        if enc.bytes_written_plaintext() != self.plain_len {
            return Err(VaultError::CorruptPayload(
                "input size changed while locking".into(),
            ));
        }
        enc.finish()?;
        Ok((slot, name, files, dirs))
    }
}

fn lock_opaque(
    opts: &LockOptions,
    password: &str,
    hidden: Option<(&Path, &str)>,
    cancel: Option<&AtomicBool>,
    on_progress: &mut impl FnMut(ProgressUpdate),
) -> Result<OperationReport> {
    let start = Instant::now();
    check_cancelled(cancel)?;
    on_progress(ProgressUpdate {
        phase: OperationPhase::Scanning,
        bytes_done: 0,
        bytes_total: 0,
    });
    let dest = lock_destination(opts)?;
    let primary = OpaqueInput::new(
        &opts.input,
        password,
        opts,
        &dest,
        V2_ENVELOPE_LEN as u64,
        cancel,
    )?;
    let secondary = if let Some((path, password)) = hidden {
        let input_abs = opts.input.canonicalize()?;
        let hidden_abs = path.canonicalize()?;
        if input_abs.starts_with(&hidden_abs) || hidden_abs.starts_with(&input_abs) {
            return Err(VaultError::InvalidHeader(
                "choose two non-overlapping inputs".into(),
            ));
        }
        let offset = primary.meta.stream_offset + primary.meta.stream_len;
        Some(OpaqueInput::new(
            path, password, opts, &dest, offset, cancel,
        )?)
    } else {
        None
    };
    let output_parent = parent_or_current(&dest);
    fs::create_dir_all(output_parent)?;
    validate_lock_destination(primary.path, primary.stats, &dest, opts.overwrite)?;
    if let Some(layer) = &secondary {
        validate_lock_destination(layer.path, layer.stats, &dest, opts.overwrite)?;
    }
    let (guard, file) = TempFileGuard::create_in(output_parent)?;
    let mut writer = BufWriter::with_capacity(256 * 1024, file);
    writer.write_all(&[0; V2_ENVELOPE_LEN])?;
    let (slot, name, mut files, mut dirs) = primary.encrypt(&mut writer, cancel, on_progress)?;
    let mut input_bytes = primary.stats.total_bytes;
    let second_slot = if let Some(layer) = &secondary {
        let (slot, _, fc, dc) = layer.encrypt(&mut writer, cancel, on_progress)?;
        files += fc;
        dirs += dc;
        input_bytes = input_bytes.saturating_add(layer.stats.total_bytes);
        slot
    } else {
        random_v2_slot()?
    };
    check_cancelled(cancel)?;
    let output_bytes = writer.stream_position()?;
    on_progress(ProgressUpdate {
        phase: OperationPhase::Finalizing,
        bytes_done: input_bytes,
        bytes_total: input_bytes,
    });
    writer.seek(SeekFrom::Start(0))?;
    writer.write_all(&slot)?;
    writer.write_all(&second_slot)?;
    writer.flush()?;
    writer.get_ref().sync_all()?;
    drop(writer);
    guard.persist(&dest, opts.overwrite)?;
    if opts.delete_original {
        if let Some(layer) = secondary {
            remove_original(layer.path)?;
        }
        remove_original(&opts.input)?;
    }
    Ok(OperationReport {
        payload_kind: primary.meta.payload_kind,
        output_path: Some(dest),
        original_name: name,
        input_bytes,
        output_bytes,
        file_count: files,
        dir_count: dirs,
        elapsed: start.elapsed(),
        original_deleted: opts.delete_original,
    })
}

fn has_legacy_magic(file: &mut (impl Read + Seek)) -> Result<bool> {
    let mut magic = [0; MAGIC.len()];
    match file.read_exact(&mut magic) {
        Ok(()) => {
            file.rewind()?;
            Ok(magic == MAGIC)
        }
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Err(VaultError::InvalidMagic),
        Err(e) => Err(e.into()),
    }
}

type VaultStream = Take<BufReader<File>>;

struct OpenedVault {
    stream: VaultStream,
    header: VaultHeader,
    aad: Vec<u8>,
    key: DerivedKey,
}

fn open_vault(
    mut file: BufReader<File>,
    file_size: u64,
    password: &str,
    cancel: Option<&AtomicBool>,
) -> Result<OpenedVault> {
    if has_legacy_magic(&mut file)? {
        let (header, aad) = VaultHeader::read_from(&mut file)?;
        let key = derive_key(password, &header.salt, header.kdf)?;
        check_cancelled(cancel)?;
        return Ok(OpenedVault {
            stream: file.take(u64::MAX),
            header,
            aad: aad.to_vec(),
            key,
        });
    }

    let mut envelope = [0; V2_ENVELOPE_LEN];
    file.read_exact(&mut envelope).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            VaultError::UnexpectedEof
        } else {
            e.into()
        }
    })?;
    let kdf = SecurityProfile::Standard.params();
    for (index, slot) in envelope.as_chunks::<V2_SLOT_LEN>().0.iter().enumerate() {
        check_cancelled(cancel)?;
        let (meta, aad, key) = match decrypt_v2_slot(slot, password, kdf) {
            Err(VaultError::AuthenticationFailed) => continue,
            other => other?,
        };
        check_cancelled(cancel)?;
        let end = meta.stream_offset + meta.stream_len;
        if end > file_size {
            return Err(VaultError::UnexpectedEof);
        }
        if index == 0 && meta.stream_offset != V2_ENVELOPE_LEN as u64 {
            return Err(VaultError::InvalidHeader(
                "invalid primary stream offset".into(),
            ));
        }
        if index == 1 && end != file_size {
            return Err(VaultError::TrailingData);
        }
        file.seek(SeekFrom::Start(meta.stream_offset))?;
        let header = VaultHeader {
            version: V2_VERSION,
            payload_kind: meta.payload_kind,
            kdf,
            chunk_size: meta.chunk_size,
            salt: slot[..SALT_LEN].try_into().unwrap(),
            nonce_prefix: meta.nonce_prefix,
        };
        return Ok(OpenedVault {
            stream: file.take(meta.stream_len),
            header,
            aad: aad.to_vec(),
            key,
        });
    }
    Err(VaultError::AuthenticationFailed)
}

/// Unlocks and safely extracts the selected layer after authenticating its stream.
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

    let file = BufReader::with_capacity(256 * 1024, File::open(&opts.vault)?);

    check_cancelled(cancel)?;
    on_progress(ProgressUpdate {
        phase: OperationPhase::DerivingKey,
        bytes_done: 0,
        bytes_total: vault_bytes,
    });
    let OpenedVault {
        stream,
        header,
        aad,
        key,
    } = open_vault(file, vault_bytes, password, cancel)?;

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
    let mut dec =
        ChunkDecryptReader::new(stream, &header, aad, &key, cancel, Some(&mut dec_progress));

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
    let vault_abs = opts.vault.canonicalize()?;
    if final_dest
        .canonicalize()
        .is_ok_and(|path| vault_abs.starts_with(path))
    {
        return Err(VaultError::InvalidHeader(
            "restored path would replace the input vault".into(),
        ));
    }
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

    let file = BufReader::with_capacity(256 * 1024, File::open(vault_path)?);

    check_cancelled(cancel)?;
    on_progress(ProgressUpdate {
        phase: OperationPhase::DerivingKey,
        bytes_done: 0,
        bytes_total: file_size,
    });
    let OpenedVault {
        stream,
        header,
        aad,
        key,
    } = open_vault(file, file_size, password, cancel)?;

    let mut dec_progress = |bytes_done: u64| {
        on_progress(ProgressUpdate {
            phase: OperationPhase::Decrypting,
            bytes_done: bytes_done.min(file_size),
            bytes_total: file_size,
        });
    };
    let mut dec =
        ChunkDecryptReader::new(stream, &header, aad, &key, cancel, Some(&mut dec_progress));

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

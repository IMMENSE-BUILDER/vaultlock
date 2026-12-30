use crate::error::{Result, VaultError};
use crate::format::{
    KdfParams, MAGIC, NONCE_PREFIX_LEN, SALT_LEN, TAG_LEN, V2_META_PLAINTEXT_LEN, V2_SLOT_LEN,
    V2SlotMeta, VaultHeader,
};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    Key, XChaCha20Poly1305, XNonce,
    aead::{AeadInOut, KeyInit},
};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::Zeroizing;

/// Derived 256-bit encryption key, automatically zeroized on drop.
pub struct DerivedKey(Zeroizing<[u8; 32]>);

impl DerivedKey {
    /// Returns the raw key bytes (only for passing into cipher constructors).
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Derives a 256-bit encryption key using Argon2id.
pub fn derive_key(password: &str, salt: &[u8], kdf: KdfParams) -> Result<DerivedKey> {
    if password.is_empty() {
        return Err(VaultError::EmptyPassword);
    }
    kdf.validate()?;

    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|e| VaultError::Crypto(format!("invalid Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|e| VaultError::Crypto(format!("Argon2id derivation failed: {e}")))?;

    Ok(DerivedKey(key))
}

/// Builds the unique 24-byte XChaCha20-Poly1305 nonce for a given chunk.
#[inline]
fn build_nonce(prefix: &[u8; NONCE_PREFIX_LEN], chunk_index: u64, is_last: bool) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    nonce[0..NONCE_PREFIX_LEN].copy_from_slice(prefix);
    nonce[15..23].copy_from_slice(&chunk_index.to_be_bytes());
    nonce[23] = u8::from(is_last);
    nonce
}

fn make_cipher(key: &DerivedKey) -> XChaCha20Poly1305 {
    let key_arr = Key::from(*key.as_bytes());
    XChaCha20Poly1305::new(&key_arr)
}

pub fn random_v2_slot() -> Result<[u8; V2_SLOT_LEN]> {
    let mut slot = [0; V2_SLOT_LEN];
    getrandom::fill(&mut slot).map_err(|e| VaultError::Crypto(e.to_string()))?;
    Ok(slot)
}

const V2_SLOT_PREFIX_LEN: usize = SALT_LEN + 24;

pub fn encrypt_v2_slot(
    meta: &V2SlotMeta,
    password: &str,
    kdf: KdfParams,
) -> Result<[u8; V2_SLOT_LEN]> {
    Ok(seal_v2_slot(meta, password, kdf)?.0)
}

pub(crate) fn seal_v2_slot(
    meta: &V2SlotMeta,
    password: &str,
    kdf: KdfParams,
) -> Result<([u8; V2_SLOT_LEN], DerivedKey)> {
    let mut slot = random_v2_slot()?;
    while slot.starts_with(&MAGIC) {
        slot = random_v2_slot()?;
    }
    let (aad, data) = slot.split_at_mut(V2_SLOT_PREFIX_LEN);
    let (buf, tag_bytes) = data.split_at_mut(V2_META_PLAINTEXT_LEN);
    let key = derive_key(password, &aad[..SALT_LEN], kdf)?;
    let nonce = XNonce::try_from(&aad[SALT_LEN..]).expect("fixed nonce size");
    buf.copy_from_slice(&meta.encode());
    let tag = make_cipher(&key)
        .encrypt_inout_detached(&nonce, aad, buf.into())
        .map_err(|_| VaultError::Crypto("v2 metadata encryption failed".into()))?;
    tag_bytes.copy_from_slice(tag.as_slice());
    Ok((slot, key))
}

pub fn decrypt_v2_slot(
    slot: &[u8; V2_SLOT_LEN],
    password: &str,
    kdf: KdfParams,
) -> Result<(V2SlotMeta, [u8; V2_META_PLAINTEXT_LEN], DerivedKey)> {
    let (aad, data) = slot.split_at(V2_SLOT_PREFIX_LEN);
    let (ciphertext, tag_bytes) = data.split_at(V2_META_PLAINTEXT_LEN);
    let key = derive_key(password, &aad[..SALT_LEN], kdf)?;
    let nonce = XNonce::try_from(&aad[SALT_LEN..]).expect("fixed nonce size");
    let mut buf: [u8; V2_META_PLAINTEXT_LEN] = ciphertext.try_into().unwrap();
    let tag = chacha20poly1305::Tag::try_from(tag_bytes).expect("fixed tag size");
    make_cipher(&key)
        .decrypt_inout_detached(&nonce, aad, buf.as_mut_slice().into(), &tag)
        .map_err(|_| VaultError::AuthenticationFailed)?;
    Ok((V2SlotMeta::decode(&buf)?, buf, key))
}

/// Converts a `VaultError` into an `std::io::Error` while preserving the typed error
/// so callers can downcast cleanly when unwinding out of `std::io::copy` or `tar`.
pub fn vault_err_to_io(err: VaultError) -> std::io::Error {
    match err {
        VaultError::Io(io_err) => io_err,
        other => std::io::Error::other(other),
    }
}

/// Extracts a typed `VaultError` from an `std::io::Error` if one was wrapped inside it.
pub fn io_err_to_vault(err: std::io::Error) -> VaultError {
    if let Some(inner) = err.get_ref().and_then(|e| e.downcast_ref::<VaultError>()) {
        return match inner {
            VaultError::Cancelled => VaultError::Cancelled,
            VaultError::AuthenticationFailed => VaultError::AuthenticationFailed,
            VaultError::UnexpectedEof => VaultError::UnexpectedEof,
            VaultError::TrailingData => VaultError::TrailingData,
            VaultError::UnsafePath(s) => VaultError::UnsafePath(s.clone()),
            VaultError::SymlinkNotSupported(p) => VaultError::SymlinkNotSupported(p.clone()),
            VaultError::CorruptPayload(s) => VaultError::CorruptPayload(s.clone()),
            VaultError::InvalidHeader(s) => VaultError::InvalidHeader(s.clone()),
            VaultError::InvalidMagic => VaultError::InvalidMagic,
            VaultError::OpaqueHeader => VaultError::OpaqueHeader,
            VaultError::UnsupportedVersion(v) => VaultError::UnsupportedVersion(*v),
            VaultError::EmptyPassword => VaultError::EmptyPassword,
            VaultError::Crypto(s) => VaultError::Crypto(s.clone()),
            VaultError::InputNotFound(p) => VaultError::InputNotFound(p.clone()),
            VaultError::UnsupportedInputType(p) => VaultError::UnsupportedInputType(p.clone()),
            VaultError::AlreadyExists(p) => VaultError::AlreadyExists(p.clone()),
            VaultError::Io(_) => VaultError::Io(err),
        };
    }
    VaultError::Io(err)
}

/// Streaming STREAM-mode writer that encrypts plaintext chunks directly to an underlying writer.
///
/// Each framed chunk on disk is:
/// `[is_last: u8][ct_len: u32 BE][ciphertext + 16-byte Poly1305 tag]`.
///
/// Call [`Self::finish`] once all plaintext has been written so the final authenticated
/// chunk (`is_last = 1`) is emitted.
pub struct ChunkEncryptWriter<'a, W: Write> {
    inner: W,
    cipher: XChaCha20Poly1305,
    header_aad: Vec<u8>,
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    chunk_size: usize,
    chunk_index: u64,
    buffer: Zeroizing<Vec<u8>>,
    finished: bool,
    bytes_in: u64,
    cancel: Option<&'a AtomicBool>,
    progress: Option<&'a mut dyn FnMut(u64)>,
}

impl<'a, W: Write> ChunkEncryptWriter<'a, W> {
    /// Creates a new streaming chunk encryptor and writes the header bytes immediately.
    pub fn new(
        mut inner: W,
        header: &VaultHeader,
        key: &DerivedKey,
        cancel: Option<&'a AtomicBool>,
        progress: Option<&'a mut dyn FnMut(u64)>,
    ) -> Result<Self> {
        let header_aad = header.encode();
        inner.write_all(&header_aad)?;

        Ok(Self::new_stream(
            inner, header, header_aad, key, cancel, progress,
        ))
    }

    pub(crate) fn new_stream(
        inner: W,
        header: &VaultHeader,
        header_aad: impl Into<Vec<u8>>,
        key: &DerivedKey,
        cancel: Option<&'a AtomicBool>,
        progress: Option<&'a mut dyn FnMut(u64)>,
    ) -> Self {
        let chunk_size = header.chunk_size as usize;
        Self {
            inner,
            cipher: make_cipher(key),
            header_aad: header_aad.into(),
            nonce_prefix: header.nonce_prefix,
            chunk_size,
            chunk_index: 0,
            buffer: Zeroizing::new(Vec::with_capacity(chunk_size + TAG_LEN)),
            finished: false,
            bytes_in: 0,
            cancel,
            progress,
        }
    }

    pub fn bytes_written_plaintext(&self) -> u64 {
        self.bytes_in
    }

    fn check_cancelled(&self) -> Result<()> {
        if let Some(flag) = self.cancel
            && flag.load(Ordering::Relaxed)
        {
            return Err(VaultError::Cancelled);
        }
        Ok(())
    }

    fn flush_chunk(&mut self, is_last: bool) -> Result<()> {
        self.check_cancelled()?;

        let nonce_bytes = build_nonce(&self.nonce_prefix, self.chunk_index, is_last);
        let nonce = XNonce::from(nonce_bytes);
        self.chunk_index = self
            .chunk_index
            .checked_add(1)
            .ok_or_else(|| VaultError::Crypto("chunk index overflow".to_string()))?;

        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce, &self.header_aad, self.buffer.as_mut_slice().into())
            .map_err(|_| VaultError::Crypto("chunk encryption failed".to_string()))?;

        self.buffer.extend_from_slice(tag.as_slice());

        let ct_len = u32::try_from(self.buffer.len())
            .map_err(|_| VaultError::Crypto("chunk ciphertext exceeds u32".to_string()))?;
        self.inner.write_all(&[u8::from(is_last)])?;
        self.inner.write_all(&ct_len.to_be_bytes())?;
        self.inner.write_all(&self.buffer)?;

        self.buffer.clear();
        if let Some(cb) = self.progress.as_deref_mut() {
            cb(self.bytes_in);
        }
        Ok(())
    }

    /// Writes the final authenticated chunk (`is_last = 1`) and flushes the inner writer.
    pub fn finish(mut self) -> Result<W> {
        if !self.finished {
            self.flush_chunk(true)?;
            self.finished = true;
        }
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W: Write> Write for ChunkEncryptWriter<'_, W> {
    fn write(&mut self, mut buf: &[u8]) -> std::io::Result<usize> {
        let total = buf.len();
        while !buf.is_empty() {
            let remaining = self.chunk_size - self.buffer.len();
            if remaining == 0 {
                self.flush_chunk(false).map_err(vault_err_to_io)?;
                continue;
            }
            let take = remaining.min(buf.len());
            self.buffer.extend_from_slice(&buf[..take]);
            self.bytes_in += take as u64;
            buf = &buf[take..];

            if self.buffer.len() == self.chunk_size && !buf.is_empty() {
                self.flush_chunk(false).map_err(vault_err_to_io)?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Streaming STREAM-mode reader that authenticates and decrypts chunks sequentially.
pub struct ChunkDecryptReader<'a, R: Read> {
    inner: R,
    cipher: XChaCha20Poly1305,
    header_aad: Vec<u8>,
    nonce_prefix: [u8; NONCE_PREFIX_LEN],
    max_ct_len: usize,
    chunk_index: u64,
    buffer: Zeroizing<Vec<u8>>,
    pos: usize,
    reached_last: bool,
    eof_verified: bool,
    cancel: Option<&'a AtomicBool>,
    progress: Option<&'a mut dyn FnMut(u64)>,
    total_plaintext: u64,
}

impl<'a, R: Read> ChunkDecryptReader<'a, R> {
    /// Creates a new decrypting reader positioned immediately after the already-read header.
    pub fn new(
        inner: R,
        header: &VaultHeader,
        header_aad: impl Into<Vec<u8>>,
        key: &DerivedKey,
        cancel: Option<&'a AtomicBool>,
        progress: Option<&'a mut dyn FnMut(u64)>,
    ) -> Self {
        let max_ct_len = header.chunk_size as usize + TAG_LEN;
        Self {
            inner,
            cipher: make_cipher(key),
            header_aad: header_aad.into(),
            nonce_prefix: header.nonce_prefix,
            max_ct_len,
            chunk_index: 0,
            buffer: Zeroizing::new(Vec::with_capacity(max_ct_len)),
            pos: 0,
            reached_last: false,
            eof_verified: false,
            cancel,
            progress,
            total_plaintext: 0,
        }
    }

    pub fn total_plaintext_bytes(&self) -> u64 {
        self.total_plaintext
    }

    pub fn read_next_chunk(&mut self) -> Result<bool> {
        if self.reached_last {
            self.verify_trailing_eof()?;
            return Ok(false);
        }
        if let Some(flag) = self.cancel
            && flag.load(Ordering::Relaxed)
        {
            return Err(VaultError::Cancelled);
        }

        let mut frame_hdr = [0u8; 5];
        match self.inner.read_exact(&mut frame_hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(VaultError::UnexpectedEof);
            }
            Err(e) => return Err(VaultError::Io(e)),
        }

        let is_last = match frame_hdr[0] {
            0 => false,
            1 => true,
            _ => return Err(VaultError::AuthenticationFailed),
        };
        let ct_len =
            u32::from_be_bytes([frame_hdr[1], frame_hdr[2], frame_hdr[3], frame_hdr[4]]) as usize;
        if ct_len < TAG_LEN || ct_len > self.max_ct_len {
            return Err(VaultError::AuthenticationFailed);
        }

        self.buffer.resize(ct_len, 0);
        match self.inner.read_exact(&mut self.buffer) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(VaultError::UnexpectedEof);
            }
            Err(e) => return Err(VaultError::Io(e)),
        }

        let pt_len = ct_len - TAG_LEN;
        let nonce_bytes = build_nonce(&self.nonce_prefix, self.chunk_index, is_last);
        let nonce = XNonce::from(nonce_bytes);
        self.chunk_index = self
            .chunk_index
            .checked_add(1)
            .ok_or_else(|| VaultError::Crypto("chunk index overflow".to_string()))?;

        let (pt, tag_slice) = self.buffer.split_at_mut(pt_len);
        let tag = chacha20poly1305::Tag::try_from(&*tag_slice)
            .map_err(|_| VaultError::AuthenticationFailed)?;
        self.cipher
            .decrypt_inout_detached(&nonce, &self.header_aad, pt.into(), &tag)
            .map_err(|_| VaultError::AuthenticationFailed)?;

        self.buffer.truncate(pt_len);
        self.pos = 0;
        self.total_plaintext += pt_len as u64;
        if let Some(cb) = self.progress.as_deref_mut() {
            cb(self.total_plaintext);
        }

        if is_last {
            self.reached_last = true;
            self.verify_trailing_eof()?;
        }

        Ok(true)
    }

    /// Ensures no unauthenticated trailing bytes appear after the final chunk.
    pub fn verify_trailing_eof(&mut self) -> Result<()> {
        if self.eof_verified {
            return Ok(());
        }
        let mut extra = [0u8; 1];
        match self.inner.read(&mut extra) {
            Ok(0) => {
                self.eof_verified = true;
                Ok(())
            }
            Ok(_) => Err(VaultError::TrailingData),
            Err(e) => Err(VaultError::Io(e)),
        }
    }

    /// Drains and authenticates any remaining chunks through strict EOF.
    /// Must be called after `tar` parsing finishes because `tar` stops at zero-block trailers.
    pub fn finish_and_verify(&mut self) -> Result<()> {
        while !self.reached_last {
            self.read_next_chunk()?;
        }
        self.verify_trailing_eof()
    }
}

impl<R: Read> Read for ChunkDecryptReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.pos >= self.buffer.len() {
            if self.reached_last {
                self.verify_trailing_eof().map_err(vault_err_to_io)?;
                return Ok(0);
            }
            match self.read_next_chunk() {
                Ok(true) => {}
                Ok(false) => return Ok(0),
                Err(e) => return Err(vault_err_to_io(e)),
            }
        }
        let available = self.buffer.len() - self.pos;
        let take = available.min(out.len());
        out[..take].copy_from_slice(&self.buffer[self.pos..self.pos + take]);
        self.pos += take;
        Ok(take)
    }
}

/// Estimates password strength (0..=4) plus a concise hint.
pub fn password_strength(password: &str) -> (u8, &'static str) {
    if password.is_empty() {
        return (0, "Enter a password");
    }
    let len = password.chars().count();
    let mut classes = 0u32;
    if password.chars().any(|c| c.is_ascii_lowercase()) {
        classes += 1;
    }
    if password.chars().any(|c| c.is_ascii_uppercase()) {
        classes += 1;
    }
    if password.chars().any(|c| c.is_ascii_digit()) {
        classes += 1;
    }
    if password
        .chars()
        .any(|c| !c.is_ascii_alphanumeric() && !c.is_whitespace())
    {
        classes += 1;
    }
    if password.chars().any(char::is_whitespace) || !password.is_ascii() {
        classes += 1;
    }

    let pool: f64 = match classes {
        0..=1 => 26.0,
        2 => 52.0,
        3 => 62.0,
        _ => 95.0,
    };
    let unique_chars = {
        let mut chars: Vec<char> = password.chars().collect();
        chars.sort_unstable();
        chars.dedup();
        chars.len() as f64
    };
    let eff_len = (len as f64).min(unique_chars * 2.0);
    let entropy = eff_len * pool.log2();

    if len < 8 || entropy < 36.0 {
        (1, "Weak — use 12+ characters or a passphrase")
    } else if entropy < 56.0 {
        (2, "Fair — adding words or length helps a lot")
    } else if entropy < 80.0 {
        (3, "Good — solid protection with Argon2id")
    } else {
        (4, "Strong — very hard to crack")
    }
}

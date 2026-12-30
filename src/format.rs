use crate::error::{Result, VaultError};
use std::io::Read;

/// Magic header bytes identifying a VaultLock container file.
pub const MAGIC: [u8; 4] = *b"VLCK";
/// Legacy public-header container format version.
pub const FORMAT_VERSION: u16 = 1;
/// Exact encoded byte length of a v1 header.
pub const HEADER_LEN: usize = 78;

/// Salt length in bytes (256-bit).
pub const SALT_LEN: usize = 32;
/// Random per-vault nonce prefix length in bytes (120-bit).
/// Combined with 8-byte chunk index and 1-byte final flag = 24-byte XChaCha20 nonce.
pub const NONCE_PREFIX_LEN: usize = 15;
/// Poly1305 authentication tag length in bytes.
pub const TAG_LEN: usize = 16;

pub const V2_MAGIC: [u8; 4] = *b"VLK2";
pub const V2_VERSION: u16 = 2;
pub const V2_META_PLAINTEXT_LEN: usize = 64;
pub const V2_SLOT_LEN: usize = SALT_LEN + 24 + V2_META_PLAINTEXT_LEN + TAG_LEN;
pub const V2_ENVELOPE_LEN: usize = V2_SLOT_LEN * 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VaultFormat {
    #[default]
    OpaqueV2,
    LegacyV1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2SlotMeta {
    pub payload_kind: PayloadKind,
    pub chunk_size: u32,
    pub stream_offset: u64,
    pub stream_len: u64,
    pub nonce_prefix: [u8; NONCE_PREFIX_LEN],
}

impl V2SlotMeta {
    pub fn encode(&self) -> [u8; V2_META_PLAINTEXT_LEN] {
        let mut buf = [0; V2_META_PLAINTEXT_LEN];
        buf[..4].copy_from_slice(&V2_MAGIC);
        buf[4..6].copy_from_slice(&V2_VERSION.to_be_bytes());
        buf[6] = self.payload_kind as u8;
        buf[8..12].copy_from_slice(&self.chunk_size.to_be_bytes());
        buf[12..20].copy_from_slice(&self.stream_offset.to_be_bytes());
        buf[20..28].copy_from_slice(&self.stream_len.to_be_bytes());
        buf[28..43].copy_from_slice(&self.nonce_prefix);
        buf
    }

    pub fn decode(buf: &[u8; V2_META_PLAINTEXT_LEN]) -> Result<Self> {
        if buf[..4] != V2_MAGIC {
            return Err(VaultError::InvalidMagic);
        }
        let version = u16::from_be_bytes([buf[4], buf[5]]);
        if version != V2_VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }
        if buf[7] != 0 || buf[43..].iter().any(|&byte| byte != 0) {
            return Err(VaultError::InvalidHeader(
                "non-zero v2 reserved field".into(),
            ));
        }
        let chunk_size = u32::from_be_bytes(buf[8..12].try_into().unwrap());
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(VaultError::InvalidHeader(
                "v2 chunk size out of range".into(),
            ));
        }
        let stream_offset = u64::from_be_bytes(buf[12..20].try_into().unwrap());
        let stream_len = u64::from_be_bytes(buf[20..28].try_into().unwrap());
        if stream_offset < V2_ENVELOPE_LEN as u64
            || stream_len < (5 + TAG_LEN) as u64
            || stream_offset.checked_add(stream_len).is_none()
        {
            return Err(VaultError::InvalidHeader("invalid v2 stream range".into()));
        }
        Ok(Self {
            payload_kind: PayloadKind::from_byte(buf[6])?,
            chunk_size,
            stream_offset,
            stream_len,
            nonce_prefix: buf[28..43].try_into().unwrap(),
        })
    }
}

/// Default plaintext chunk size (1 MiB).
pub const DEFAULT_CHUNK_SIZE: u32 = 1024 * 1024;
/// Minimum allowed plaintext chunk size (4 KiB).
pub const MIN_CHUNK_SIZE: u32 = 4 * 1024;
/// Maximum allowed plaintext chunk size (16 MiB) to bound memory use.
pub const MAX_CHUNK_SIZE: u32 = 16 * 1024 * 1024;

/// Allowed Argon2id parameter bounds when decoding headers (prevents DoS OOM).
pub const MIN_M_COST_KIB: u32 = 8 * 1024;
pub const MAX_M_COST_KIB: u32 = 1024 * 1024;
pub const MIN_T_COST: u32 = 1;
pub const MAX_T_COST: u32 = 32;
pub const MIN_P_COST: u32 = 1;
pub const MAX_P_COST: u32 = 16;

/// Kind of payload encrypted inside a vault container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PayloadKind {
    SingleFile = 1,
    FolderArchive = 2,
}

impl PayloadKind {
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            1 => Ok(Self::SingleFile),
            2 => Ok(Self::FolderArchive),
            other => Err(VaultError::InvalidHeader(format!(
                "unknown payload kind byte: {other}"
            ))),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::SingleFile => "Single File",
            Self::FolderArchive => "Folder Archive",
        }
    }
}

/// Argon2id cost parameters stored in the vault header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB (e.g. 65_536 = 64 MiB).
    pub m_cost_kib: u32,
    /// Time cost (iterations).
    pub t_cost: u32,
    /// Parallelism (lanes).
    pub p_cost: u32,
}

impl KdfParams {
    /// Validates that parameters are inside safe bounds.
    pub fn validate(self) -> Result<()> {
        if !(MIN_M_COST_KIB..=MAX_M_COST_KIB).contains(&self.m_cost_kib) {
            return Err(VaultError::InvalidHeader(format!(
                "Argon2id memory cost {} KiB out of range [{MIN_M_COST_KIB}, {MAX_M_COST_KIB}]",
                self.m_cost_kib
            )));
        }
        if !(MIN_T_COST..=MAX_T_COST).contains(&self.t_cost) {
            return Err(VaultError::InvalidHeader(format!(
                "Argon2id iterations {} out of range [{MIN_T_COST}, {MAX_T_COST}]",
                self.t_cost
            )));
        }
        if !(MIN_P_COST..=MAX_P_COST).contains(&self.p_cost) {
            return Err(VaultError::InvalidHeader(format!(
                "Argon2id parallelism {} out of range [{MIN_P_COST}, {MAX_P_COST}]",
                self.p_cost
            )));
        }
        Ok(())
    }
}

/// User-facing security presets for Argon2id key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecurityProfile {
    /// 64 MiB, 3 iterations, 1 lane — strong OWASP-grade default, snappy unlock.
    #[default]
    Standard,
    /// 128 MiB, 4 iterations, 1 lane — stronger resistance against cracking.
    High,
    /// 256 MiB, 5 iterations, 1 lane — maximum protection, slower unlock.
    Paranoid,
}

impl SecurityProfile {
    pub fn params(self) -> KdfParams {
        match self {
            Self::Standard => KdfParams {
                m_cost_kib: 64 * 1024,
                t_cost: 3,
                p_cost: 1,
            },
            Self::High => KdfParams {
                m_cost_kib: 128 * 1024,
                t_cost: 4,
                p_cost: 1,
            },
            Self::Paranoid => KdfParams {
                m_cost_kib: 256 * 1024,
                t_cost: 5,
                p_cost: 1,
            },
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Standard => "Standard (64 MiB)",
            Self::High => "High (128 MiB)",
            Self::Paranoid => "Paranoid (256 MiB)",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Standard => "Recommended balance — fast unlock, strong brute-force defense",
            Self::High => "Heavier memory cost — noticeably harder for GPU cracking",
            Self::Paranoid => "Maximum protection — takes longer to lock and unlock",
        }
    }
}

/// Self-describing v1 vault header (authenticated as AAD on every encrypted chunk).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultHeader {
    pub version: u16,
    pub payload_kind: PayloadKind,
    pub kdf: KdfParams,
    pub chunk_size: u32,
    pub salt: [u8; SALT_LEN],
    pub nonce_prefix: [u8; NONCE_PREFIX_LEN],
}

impl VaultHeader {
    /// Creates a new v1 header with cryptographically random salt and nonce prefix.
    pub fn new(payload_kind: PayloadKind, kdf: KdfParams, chunk_size: u32) -> Result<Self> {
        kdf.validate()?;
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(VaultError::InvalidHeader(format!(
                "chunk size {chunk_size} out of range [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]"
            )));
        }

        let mut salt = [0u8; SALT_LEN];
        let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
        getrandom::fill(&mut salt).map_err(|e| VaultError::Crypto(e.to_string()))?;
        getrandom::fill(&mut nonce_prefix).map_err(|e| VaultError::Crypto(e.to_string()))?;

        Ok(Self {
            version: FORMAT_VERSION,
            payload_kind,
            kdf,
            chunk_size,
            salt,
            nonce_prefix,
        })
    }

    /// Encodes the header into its exact 78-byte canonical binary representation.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..4].copy_from_slice(&MAGIC);
        buf[4..6].copy_from_slice(&self.version.to_be_bytes());
        buf[6] = self.payload_kind as u8;
        buf[7] = 0; // reserved flags byte
        buf[8..12].copy_from_slice(&self.kdf.m_cost_kib.to_be_bytes());
        buf[12..16].copy_from_slice(&self.kdf.t_cost.to_be_bytes());
        buf[16..20].copy_from_slice(&self.kdf.p_cost.to_be_bytes());
        buf[20..24].copy_from_slice(&self.chunk_size.to_be_bytes());
        buf[24..56].copy_from_slice(&self.salt);
        buf[56..71].copy_from_slice(&self.nonce_prefix);
        // buf[71..78] already zeroed (reserved padding)
        buf
    }

    /// Decodes and strictly validates a 78-byte v1 header.
    pub fn decode(buf: &[u8; HEADER_LEN]) -> Result<Self> {
        if buf[0..4] != MAGIC {
            return Err(VaultError::InvalidMagic);
        }
        let version = u16::from_be_bytes([buf[4], buf[5]]);
        if version != FORMAT_VERSION {
            return Err(VaultError::UnsupportedVersion(version));
        }
        let payload_kind = PayloadKind::from_byte(buf[6])?;
        if buf[7] != 0 {
            return Err(VaultError::InvalidHeader(format!(
                "non-zero reserved flags byte: {}",
                buf[7]
            )));
        }
        let kdf = KdfParams {
            m_cost_kib: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
            t_cost: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
            p_cost: u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]),
        };
        kdf.validate()?;

        let chunk_size = u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]);
        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
            return Err(VaultError::InvalidHeader(format!(
                "chunk size {chunk_size} out of range [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]"
            )));
        }

        if buf[71..78].iter().any(|&b| b != 0) {
            return Err(VaultError::InvalidHeader(
                "non-zero reserved header padding".to_string(),
            ));
        }

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&buf[24..56]);
        let mut nonce_prefix = [0u8; NONCE_PREFIX_LEN];
        nonce_prefix.copy_from_slice(&buf[56..71]);

        Ok(Self {
            version,
            payload_kind,
            kdf,
            chunk_size,
            salt,
            nonce_prefix,
        })
    }

    /// Reads and validates a header from a stream, returning both the parsed header
    /// and the raw 78-byte slice used as AAD.
    pub fn read_from<R: Read>(reader: &mut R) -> Result<(Self, [u8; HEADER_LEN])> {
        let mut buf = [0u8; HEADER_LEN];
        match reader.read_exact(&mut buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                // Distinguish a non-vault file from a truncated vault where possible.
                return Err(VaultError::InvalidMagic);
            }
            Err(e) => return Err(VaultError::Io(e)),
        }
        let header = Self::decode(&buf)?;
        Ok((header, buf))
    }

    /// Infers the human-friendly KDF profile label from parameters.
    pub fn profile_label(&self) -> String {
        let mib = self.kdf.m_cost_kib / 1024;
        format!(
            "Argon2id ({mib} MiB, t={}, p={})",
            self.kdf.t_cost, self.kdf.p_cost
        )
    }
}

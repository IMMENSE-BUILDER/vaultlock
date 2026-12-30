use std::path::PathBuf;
use thiserror::Error;

/// Errors produced by VaultLock core operations.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("Password cannot be empty.")]
    EmptyPassword,

    #[error("Not a valid VaultLock (.vlock) file: invalid file signature.")]
    InvalidMagic,

    #[error(
        "No public vault header. If this is an opaque v2 container, use verify or list with a password."
    )]
    OpaqueHeader,

    #[error("Unsupported vault format version: {0} (this build supports versions 1 and 2).")]
    UnsupportedVersion(u16),

    #[error("Vault header is corrupted or contains invalid parameters: {0}")]
    InvalidHeader(String),

    #[error("Wrong password, or the vault file has been modified or corrupted.")]
    AuthenticationFailed,

    #[error("Vault file is truncated or incomplete.")]
    UnexpectedEof,

    #[error("Vault file has unexpected trailing data after the final chunk.")]
    TrailingData,

    #[error("Vault payload is corrupted: {0}")]
    CorruptPayload(String),

    #[error("Unsafe path detected inside vault archive: {0}")]
    UnsafePath(String),

    #[error("Refusing to lock symbolic link or junction: {0}")]
    SymlinkNotSupported(PathBuf),

    #[error("Input path does not exist: {0}")]
    InputNotFound(PathBuf),

    #[error("Unsupported input type (must be a regular file or folder): {0}")]
    UnsupportedInputType(PathBuf),

    #[error("Destination already exists: {0}")]
    AlreadyExists(PathBuf),

    #[error("Operation cancelled.")]
    Cancelled,

    #[error("Cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, VaultError>;

pub mod archive;
pub mod crypto;
pub mod engine;
pub mod error;
pub mod format;
pub mod safety;

pub use archive::VaultEntry;
pub use crypto::password_strength;
pub use engine::{
    LockOptions, OperationPhase, OperationReport, ProgressUpdate, UnlockOptions, VaultInspection,
    inspect_header, inspect_vault, lock_dual_path, lock_path, unlock_path,
};
pub use error::{Result, VaultError};
pub use format::{
    FORMAT_VERSION, KdfParams, PayloadKind, SecurityProfile, V2SlotMeta, VaultFormat, VaultHeader,
};
pub use safety::{
    PathStats, default_lock_output, default_unlock_dir, disguised_lock_output, human_bytes,
    is_vault_extension, measure_path,
};

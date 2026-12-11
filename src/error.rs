use thiserror::Error;

/// Unified fail-closed error surface for QLHE-2 v0.2.
#[derive(Debug, Error)]
pub enum Qlhe2Error {
    #[error("unsupported protocol version: expected {expected}, got {got}")]
    UnsupportedVersion { expected: u16, got: u16 },

    #[error("suite mismatch: peer offered incompatible suite identifier")]
    SuiteMismatch,

    #[error("invalid framing or wire encoding: {0}")]
    InvalidEncoding(&'static str),

    #[error("invalid cryptographic key or artifact length: {0}")]
    InvalidLength(&'static str),

    #[error("record body exceeds maximum size limit ({max} bytes)")]
    RecordTooLarge { max: usize },

    #[error("peer identity is not pinned in trust store")]
    PeerNotTrusted,

    #[error("dual post-quantum signature verification failed ({0})")]
    SignatureVerificationFailed(&'static str),

    #[error("bilateral Finished MAC verification failed")]
    FinishedMacFailed,

    #[error(".qcn code-seal attestation mismatch: peer code integrity seal rejected")]
    QcnAttestationMismatch,

    #[error("TEE confidential-computing attestation quote mismatch")]
    TeeAttestationMismatch,

    #[error("AEAD encryption or decryption failed")]
    AeadFailure,

    #[error("replay or out-of-window sequence number detected (seq={seq})")]
    ReplayDetected { seq: u64 },

    #[error("Configured confidentiality cap reached for epoch {epoch}; rekey required")]
    RekeyRequired { epoch: u32 },

    #[error("Configured integrity failure limit reached for epoch {epoch}; epoch permanently retired")]
    IntegrityLimitExceeded { epoch: u32 },

    #[error("epoch {epoch} has been permanently retired")]
    EpochRetired { epoch: u32 },

    #[error("monotonic hardware anti-rollback counter regression detected")]
    RollbackDetected,

    #[error("state persistence error: {0}")]
    StatePersistence(String),

    #[error("CSPRNG entropy generation failed: {0}")]
    EntropyFailure(String),

    #[error("cryptographic adapter error: {0}")]
    AdapterFailure(String),
}

pub type Result<T> = std::result::Result<T, Qlhe2Error>;

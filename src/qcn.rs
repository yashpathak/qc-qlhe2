use std::fs;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::error::{Qlhe2Error, Result};

/// Load and hash a QuantumChain `.qcn` manifest (`quantum_mesh.qcn`) into a 32-byte
/// domain-separated code-integrity seal digest for `HandshakeTranscript` and `RekeyTranscript`.
///
/// Any 1-byte change anywhere in `quantum_mesh.qcn` (tracked file hashes, mesh math, or Ed25519
/// signature) alters this digest and causes remote peers to reject the tunnel with
/// `Qlhe2Error::QcnAttestationMismatch`.
pub fn load_qcn_seal_digest(manifest_path: impl AsRef<Path>) -> Result<[u8; 32]> {
    let mut raw = Vec::new();
    fs::File::open(manifest_path.as_ref()).and_then(|f| f.take(16 * 1024 * 1024 + 1).read_to_end(&mut raw)).map_err(|e| {
        Qlhe2Error::StatePersistence(format!(
            "failed to read .qcn manifest '{}': {e}",
            manifest_path.as_ref().display()
        ))
    })?;
    if raw.len() > 16 * 1024 * 1024 { return Err(Qlhe2Error::InvalidEncoding("manifest too large")); }
    if raw.is_empty() {
        return Err(Qlhe2Error::InvalidEncoding("empty .qcn manifest"));
    }
    let mut hasher = Sha256::new();
    hasher.update(b"QLHE-2-QCN-SEAL-V1|");
    hasher.update(&raw);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Format a 32-byte digest as lowercase hex for status reporting.
pub fn digest_hex(digest: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

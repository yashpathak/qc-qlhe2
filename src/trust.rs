use std::collections::HashMap;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Qlhe2Error, Result};

/// Local peer identity holding dual post-quantum signing keypairs plus optional `.qcn` & TEE bindings.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LocalIdentity {
    #[zeroize(skip)]
    pub peer_id: String,
    pub mldsa_pk: Vec<u8>,
    pub mldsa_sk: Vec<u8>,
    pub slhdsa_pk: Vec<u8>,
    pub slhdsa_sk: Vec<u8>,
    /// Module 2: Caller-supplied SHA-256 manifest digest from QuantumChain `.qcn` (`quantum_mesh.qcn`).
    #[zeroize(skip)]
    pub qcn_seal_digest: Option<[u8; 32]>,
    /// Module 5: Optional confidential-computing TEE attestation quote (AMD SEV-SNP / Intel TDX).
    #[zeroize(skip)]
    pub tee_attestation_quote: Option<Vec<u8>>,
}

/// Pinned public keys and optional `.qcn` / TEE expectations for a remote peer.
#[derive(Debug, Clone)]
pub struct PinnedPeerKeys {
    pub mldsa_pk: Vec<u8>,
    pub slhdsa_pk: Vec<u8>,
    /// If set, peer MUST present this exact `.qcn` code-seal digest on handshake AND every epoch rekey.
    pub expected_qcn_seal_digest: Option<[u8; 32]>,
    /// If set, SHA-256 hash of peer's TEE attestation quote MUST match this digest.
    pub expected_tee_quote_hash: Option<[u8; 32]>,
}

/// Trust evaluation policy for peer authentication and code attestation.
pub trait TrustPolicy: Send + Sync {
    fn verify_peer_identity(
        &self,
        peer_id: &str,
        presented_mldsa_pk: &[u8],
        presented_slhdsa_pk: &[u8],
        presented_qcn_seal: &Option<[u8; 32]>,
        presented_tee_quote: &Option<Vec<u8>>,
    ) -> Result<()>;

    fn verify_peer_qcn_rekey(
        &self,
        peer_id: &str,
        presented_qcn_seal: &Option<[u8; 32]>,
    ) -> Result<()>;
}

/// Constant-time pinned trust store enforcing strict identity + `.qcn` seal + optional TEE binding.
#[derive(Default, Debug, Clone)]
pub struct PinnedTrustStore {
    peers: HashMap<String, PinnedPeerKeys>,
}

impl PinnedTrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pin_peer(&mut self, peer_id: impl Into<String>, keys: PinnedPeerKeys) {
        self.peers.insert(peer_id.into(), keys);
    }

    pub fn get(&self, peer_id: &str) -> Option<&PinnedPeerKeys> {
        self.peers.get(peer_id)
    }

    fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        bool::from(a.ct_eq(b))
    }

    fn check_qcn(expected: &Option<[u8; 32]>, presented: &Option<[u8; 32]>) -> Result<()> {
        if let Some(exp) = expected {
            match presented {
                Some(got) if bool::from(exp.ct_eq(got)) => Ok(()),
                _ => Err(Qlhe2Error::QcnAttestationMismatch),
            }
        } else {
            Ok(())
        }
    }

    fn check_tee(expected_hash: &Option<[u8; 32]>, presented_quote: &Option<Vec<u8>>) -> Result<()> {
        if let Some(exp) = expected_hash {
            match presented_quote {
                Some(raw) => {
                    let digest = Sha256::digest(raw);
                    let mut got = [0u8; 32];
                    got.copy_from_slice(&digest);
                    if bool::from(exp.ct_eq(&got)) {
                        Ok(())
                    } else {
                        Err(Qlhe2Error::TeeAttestationMismatch)
                    }
                }
                None => Err(Qlhe2Error::TeeAttestationMismatch),
            }
        } else {
            Ok(())
        }
    }
}

impl TrustPolicy for PinnedTrustStore {
    fn verify_peer_identity(
        &self,
        peer_id: &str,
        presented_mldsa_pk: &[u8],
        presented_slhdsa_pk: &[u8],
        presented_qcn_seal: &Option<[u8; 32]>,
        presented_tee_quote: &Option<Vec<u8>>,
    ) -> Result<()> {
        let pinned = self.peers.get(peer_id).ok_or(Qlhe2Error::PeerNotTrusted)?;
        if !Self::ct_eq_slice(&pinned.mldsa_pk, presented_mldsa_pk)
            || !Self::ct_eq_slice(&pinned.slhdsa_pk, presented_slhdsa_pk)
        {
            return Err(Qlhe2Error::PeerNotTrusted);
        }
        Self::check_qcn(&pinned.expected_qcn_seal_digest, presented_qcn_seal)?;
        Self::check_tee(&pinned.expected_tee_quote_hash, presented_tee_quote)?;
        Ok(())
    }

    fn verify_peer_qcn_rekey(
        &self,
        peer_id: &str,
        presented_qcn_seal: &Option<[u8; 32]>,
    ) -> Result<()> {
        let pinned = self.peers.get(peer_id).ok_or(Qlhe2Error::PeerNotTrusted)?;
        Self::check_qcn(&pinned.expected_qcn_seal_digest, presented_qcn_seal)
    }
}

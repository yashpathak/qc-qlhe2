use std::sync::Arc;
use zeroize::Zeroizing;

use crate::adapters::CryptoSuite;
use crate::encoding::{
    ClientAuth, ClientHello, HandshakeTranscript, ServerHello, SIG_CONTEXT, SUITE_ID, VERSION,
};
use crate::error::{Qlhe2Error, Result};
use crate::kdf::{EpochKeys, HybridEntropyMixer, KeySchedule};
use crate::record::{Role, SecureChannel};
use crate::state::StateStore;
use crate::trust::{LocalIdentity, TrustPolicy};

/// Client-side state machine for the 3-flight bilateral QLHE-2 v0.2 handshake.
pub struct ClientHandshake {
    local: LocalIdentity,
    kem1_ek: Vec<u8>,
    kem1_dk: Zeroizing<Vec<u8>>,
    kem2_ek: Vec<u8>,
    kem2_dk: Zeroizing<Vec<u8>>,
    transcript: HandshakeTranscript,
}

impl ClientHandshake {
    /// Flight 1: Generate ephemeral hybrid KEM keypairs and construct `ClientHello`
    /// carrying local `.qcn` code-seal digest and optional TEE attestation quote.
    pub fn start(
        suite: &CryptoSuite<'_>,
        local: LocalIdentity,
        optional_qrng: Option<&[u8]>,
    ) -> Result<(Self, ClientHello)> {
        let client_nonce = HybridEntropyMixer::fill_32(optional_qrng, b"QLHE-2-v2/client-hello-nonce")?;
        let (kem1_ek, kem1_dk) = suite.kem1.keygen()?;
        let (kem2_ek, kem2_dk) = suite.kem2.keygen()?;

        let ch = ClientHello {
            version: VERSION,
            suite_id: SUITE_ID.to_vec(),
            client_id: local.peer_id.clone(),
            client_nonce,
            kem1_ek: kem1_ek.clone(),
            kem2_ek: kem2_ek.clone(),
            qcn_seal_digest: local.qcn_seal_digest,
            tee_attestation_quote: local.tee_attestation_quote.clone(),
        };

        let mut transcript = HandshakeTranscript::new();
        transcript.absorb_client_hello(&ch)?;

        Ok((
            Self {
                local,
                kem1_ek,
                kem1_dk,
                kem2_ek,
                kem2_dk,
                transcript,
            },
            ch,
        ))
    }

    /// Flight 3: Verify ServerHello pinned identity, `.qcn` code-seal, optional TEE quote,
    /// strict AND-composition (`ML-DSA-87` + `SLH-DSA-SHA2-256s`), and `server_finished` MAC,
    /// then emit `ClientAuth` and release the client `SecureChannel`.
    pub fn finish(
        mut self,
        suite: &CryptoSuite<'_>,
        trust: &dyn TrustPolicy,
        store: Arc<dyn StateStore>,
        sh: &ServerHello,
    ) -> Result<(ClientAuth, SecureChannel)> {
        if sh.version != VERSION {
            return Err(Qlhe2Error::UnsupportedVersion {
                expected: VERSION,
                got: sh.version,
            });
        }
        if sh.suite_id.as_slice() != SUITE_ID {
            return Err(Qlhe2Error::SuiteMismatch);
        }

        // Enforce pinned peer identity + .qcn code-seal + optional TEE attestation
        trust.verify_peer_identity(
            &sh.server_id,
            &sh.server_mldsa_pk,
            &sh.server_slhdsa_pk,
            &sh.qcn_seal_digest,
            &sh.tee_attestation_quote,
        )?;

        self.transcript.absorb_server_hello_unsigned(sh)?;

        // Strict AND-composition of ML-DSA-87 AND SLH-DSA-SHA2-256s
        suite.sig1_mldsa.verify(
            &sh.server_mldsa_pk,
            self.transcript.as_bytes(),
            SIG_CONTEXT,
            &sh.sig_mldsa,
        )?;
        suite.sig2_slhdsa.verify(
            &sh.server_slhdsa_pk,
            self.transcript.as_bytes(),
            SIG_CONTEXT,
            &sh.sig_slhdsa,
        )?;

        // NIST SP 800-227 Section 4.6.3 Direct Hybrid KEM Combiner
        let kem1_ss = suite.kem1.decaps(&self.kem1_dk, &sh.kem1_ct)?;
        let kem2_ss = suite.kem2.decaps(&self.kem2_dk, &sh.kem2_ct)?;
        let combined = KeySchedule::combine_hybrid_kem(
            suite.kem1.algorithm_label(),
            &kem1_ss,
            &sh.kem1_ct,
            &self.kem1_ek,
            suite.kem2.algorithm_label(),
            &kem2_ss,
            &sh.kem2_ct,
            &self.kem2_ek,
        )?;

        let th = KeySchedule::transcript_hash(self.transcript.as_bytes());
        let keys = KeySchedule::derive_handshake_keys(&combined, &th)?;

        KeySchedule::verify_finished_mac(
            &keys.server_finished_key,
            &th,
            b"QLHE-2-v2/server-finished",
            &sh.server_finished,
        )?;

        let sig_mldsa = suite
            .sig1_mldsa
            .sign(&self.local.mldsa_sk, self.transcript.as_bytes(), SIG_CONTEXT)?;
        let sig_slhdsa = suite
            .sig2_slhdsa
            .sign(&self.local.slhdsa_sk, self.transcript.as_bytes(), SIG_CONTEXT)?;
        let client_finished = KeySchedule::compute_finished_mac(
            &keys.client_finished_key,
            &th,
            b"QLHE-2-v2/client-finished",
        );

        let auth = ClientAuth {
            client_mldsa_pk: self.local.mldsa_pk.clone(),
            client_slhdsa_pk: self.local.slhdsa_pk.clone(),
            sig_mldsa,
            sig_slhdsa,
            client_finished,
        };
        let channel = SecureChannel::new(Role::Client, sh.server_id.clone(), keys, store).bind_peer_key(&sh.server_mldsa_pk);
        Ok((auth, channel))
    }
}

/// Server-side state machine for the 3-flight bilateral QLHE-2 v0.2 handshake.
pub struct ServerHandshake {
    client_id: String,
    client_qcn_seal: Option<[u8; 32]>,
    client_tee_quote: Option<Vec<u8>>,
    transcript: HandshakeTranscript,
    transcript_hash: [u8; 48],
    keys: EpochKeys,
}

impl ServerHandshake {
    /// Flight 2: Validate `ClientHello`, perform dual KEM encapsulation + SP 800-227 combiner,
    /// sign transcript with BOTH `ML-DSA-87` and `SLH-DSA-SHA2-256s`, and compute `server_finished`.
    pub fn respond(
        suite: &CryptoSuite<'_>,
        local: &LocalIdentity,
        ch: &ClientHello,
        optional_qrng: Option<&[u8]>,
    ) -> Result<(Self, ServerHello)> {
        if ch.version != VERSION {
            return Err(Qlhe2Error::UnsupportedVersion {
                expected: VERSION,
                got: ch.version,
            });
        }
        if ch.suite_id.as_slice() != SUITE_ID {
            return Err(Qlhe2Error::SuiteMismatch);
        }

        let server_nonce = HybridEntropyMixer::fill_32(optional_qrng, b"QLHE-2-v2/server-hello-nonce")?;
        let (kem1_ct, kem1_ss) = suite.kem1.encaps(&ch.kem1_ek)?;
        let (kem2_ct, kem2_ss) = suite.kem2.encaps(&ch.kem2_ek)?;

        let mut sh = ServerHello {
            version: VERSION,
            suite_id: SUITE_ID.to_vec(),
            server_id: local.peer_id.clone(),
            server_nonce,
            kem1_ct: kem1_ct.clone(),
            kem2_ct: kem2_ct.clone(),
            server_mldsa_pk: local.mldsa_pk.clone(),
            server_slhdsa_pk: local.slhdsa_pk.clone(),
            qcn_seal_digest: local.qcn_seal_digest,
            tee_attestation_quote: local.tee_attestation_quote.clone(),
            sig_mldsa: Vec::new(),
            sig_slhdsa: Vec::new(),
            server_finished: [0u8; 48],
        };

        let mut transcript = HandshakeTranscript::new();
        transcript.absorb_client_hello(ch)?;
        transcript.absorb_server_hello_unsigned(&sh)?;

        let combined = KeySchedule::combine_hybrid_kem(
            suite.kem1.algorithm_label(),
            &kem1_ss,
            &kem1_ct,
            &ch.kem1_ek,
            suite.kem2.algorithm_label(),
            &kem2_ss,
            &kem2_ct,
            &ch.kem2_ek,
        )?;
        let th = KeySchedule::transcript_hash(transcript.as_bytes());
        let keys = KeySchedule::derive_handshake_keys(&combined, &th)?;

        sh.sig_mldsa = suite
            .sig1_mldsa
            .sign(&local.mldsa_sk, transcript.as_bytes(), SIG_CONTEXT)?;
        sh.sig_slhdsa = suite
            .sig2_slhdsa
            .sign(&local.slhdsa_sk, transcript.as_bytes(), SIG_CONTEXT)?;
        sh.server_finished = KeySchedule::compute_finished_mac(
            &keys.server_finished_key,
            &th,
            b"QLHE-2-v2/server-finished",
        );

        let state = Self {
            client_id: ch.client_id.clone(),
            client_qcn_seal: ch.qcn_seal_digest,
            client_tee_quote: ch.tee_attestation_quote.clone(),
            transcript,
            transcript_hash: th,
            keys,
        };
        Ok((state, sh))
    }

    /// Flight 3 verification: Enforce client pinned trust, `.qcn` code-seal, optional TEE quote,
    /// strict AND-composition (`ML-DSA-87` + `SLH-DSA-SHA2-256s`), and `client_finished` MAC
    /// before releasing the server `SecureChannel`.
    pub fn finish(
        self,
        suite: &CryptoSuite<'_>,
        trust: &dyn TrustPolicy,
        store: Arc<dyn StateStore>,
        auth: &ClientAuth,
    ) -> Result<SecureChannel> {
        trust.verify_peer_identity(
            &self.client_id,
            &auth.client_mldsa_pk,
            &auth.client_slhdsa_pk,
            &self.client_qcn_seal,
            &self.client_tee_quote,
        )?;

        suite.sig1_mldsa.verify(
            &auth.client_mldsa_pk,
            self.transcript.as_bytes(),
            SIG_CONTEXT,
            &auth.sig_mldsa,
        )?;
        suite.sig2_slhdsa.verify(
            &auth.client_slhdsa_pk,
            self.transcript.as_bytes(),
            SIG_CONTEXT,
            &auth.sig_slhdsa,
        )?;

        KeySchedule::verify_finished_mac(
            &self.keys.client_finished_key,
            &self.transcript_hash,
            b"QLHE-2-v2/client-finished",
            &auth.client_finished,
        )?;

        Ok(SecureChannel::new(
            Role::Server,
            self.client_id,
            self.keys,
            store,
        ).bind_peer_key(&auth.client_mldsa_pk))
    }
}

/// Module 2 Integration Hook 1: Quantum-Safe Edge-to-Origin Tunnel configuration.
///
/// Connects a QuantumChain Edge node to a customer origin server with zero public origin port
/// exposure, enforcing mutual PQ authentication and live `.qcn` code-integrity seal matching.
#[derive(Debug, Clone)]
pub struct EdgeOriginTunnelConfig {
    pub edge_node_id: String,
    pub origin_id: String,
    pub required_qcn_seal_digest: [u8; 32],
    pub require_tee_attestation: bool,
    pub experimental_research_only: bool,
}

impl EdgeOriginTunnelConfig {
    pub fn new(
        edge_node_id: impl Into<String>,
        origin_id: impl Into<String>,
        required_qcn_seal_digest: [u8; 32],
    ) -> Self {
        Self {
            edge_node_id: edge_node_id.into(),
            origin_id: origin_id.into(),
            required_qcn_seal_digest,
            require_tee_attestation: false,
            experimental_research_only: true,
        }
    }
}

/// Module 2 Integration Hook 2: Multi-Node `.qcn` Cluster Watchdog Sync payload.
///
/// Carried inside a `SecureChannel` record for replay-proof tamper-lockdown broadcast
/// and audit-ledger checkpoint sync across edge nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterSyncSignal {
    pub source_node_id: String,
    pub qcn_seal_digest: [u8; 32],
    pub lockdown_triggered: bool,
    pub audit_head_hash: [u8; 32],
}

impl ClusterSyncSignal {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.source_node_id.len() + 69);
        out.extend_from_slice(&(self.source_node_id.len() as u32).to_be_bytes());
        out.extend_from_slice(self.source_node_id.as_bytes());
        out.extend_from_slice(&self.qcn_seal_digest);
        out.push(u8::from(self.lockdown_triggered));
        out.extend_from_slice(&self.audit_head_hash);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() < 4 + 32 + 1 + 32 {
            return Err(Qlhe2Error::InvalidEncoding("truncated ClusterSyncSignal"));
        }
        let id_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        if raw.len() != 4 + id_len + 32 + 1 + 32 {
            return Err(Qlhe2Error::InvalidEncoding("invalid ClusterSyncSignal length"));
        }
        let source_node_id = String::from_utf8(raw[4..4 + id_len].to_vec())
            .map_err(|_| Qlhe2Error::InvalidEncoding("non-UTF8 node id"))?;
        let mut qcn_seal_digest = [0u8; 32];
        qcn_seal_digest.copy_from_slice(&raw[4 + id_len..4 + id_len + 32]);
        let lockdown_triggered = raw[4 + id_len + 32] != 0;
        let mut audit_head_hash = [0u8; 32];
        audit_head_hash.copy_from_slice(&raw[4 + id_len + 33..]);
        Ok(Self {
            source_node_id,
            qcn_seal_digest,
            lockdown_triggered,
            audit_head_hash,
        })
    }
}

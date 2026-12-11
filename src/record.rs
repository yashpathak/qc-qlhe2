use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroizing;

use crate::adapters::CryptoSuite;
use crate::encoding::{
    RecordHeader, RekeyAck, RekeyInit, RekeyTranscript, MAX_RECORD_BODY, SIG_CONTEXT, VERSION,
};
use crate::error::{Qlhe2Error, Result};
use crate::kdf::{EpochKeys, HybridEntropyMixer, KeySchedule};
use crate::state::{
    StateStore, DEFAULT_MAX_FAILED_AUTH_PER_EPOCH, DEFAULT_MAX_RECORDS_PER_EPOCH,
};
use crate::trust::{LocalIdentity, TrustPolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

impl Role {
    pub fn send_direction(self) -> u8 {
        match self {
            Role::Client => 0x01,
            Role::Server => 0x02,
        }
    }

    pub fn recv_direction(self) -> u8 {
        match self {
            Role::Client => 0x02,
            Role::Server => 0x01,
        }
    }
}

/// Pending ephemeral rekey state held by the initiator until `complete_rekey` finishes.
pub struct PendingRekey {
    pub new_epoch: u32,
    pub transcript: RekeyTranscript,
    pub kem1_ek: Vec<u8>,
    pub kem1_dk: Zeroizing<Vec<u8>>,
    pub kem2_ek: Vec<u8>,
    pub kem2_dk: Zeroizing<Vec<u8>>,
}

/// Authenticated, replay-protected, post-quantum AEAD channel with fast epoch rekeying.
pub struct SecureChannel {
    role: Role,
    peer_id: String,
    epoch: u32,
    keys: EpochKeys,
    store: Arc<dyn StateStore>,
    authenticated_peer_key: Option<Vec<u8>>,
    max_records_per_epoch: u64,
    max_failed_auth_per_epoch: u32,
}

impl SecureChannel {
    pub fn new(role: Role, peer_id: String, keys: EpochKeys, store: Arc<dyn StateStore>) -> Self {
        Self {
            role,
            peer_id,
            epoch: 0,
            keys,
            store,
            authenticated_peer_key: None,
            max_records_per_epoch: DEFAULT_MAX_RECORDS_PER_EPOCH,
            max_failed_auth_per_epoch: DEFAULT_MAX_FAILED_AUTH_PER_EPOCH,
        }
    }

    pub(crate) fn bind_peer_key(mut self, key: &[u8]) -> Self {
        self.authenticated_peer_key = Some(key.to_vec());
        self
    }

    fn check_rekey_peer(&self, key: &[u8]) -> Result<()> {
        if self.authenticated_peer_key.as_deref() != Some(key) { return Err(Qlhe2Error::PeerNotTrusted); }
        Ok(())
    }

    pub fn with_limits(mut self, max_records: u64, max_failed_auth: u32) -> Self {
        self.max_records_per_epoch = max_records.min(DEFAULT_MAX_RECORDS_PER_EPOCH);
        self.max_failed_auth_per_epoch = max_failed_auth.min(DEFAULT_MAX_FAILED_AUTH_PER_EPOCH);
        self
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn session_id(&self) -> &[u8; 32] {
        &self.keys.session_id
    }

    pub fn peer_id(&self) -> &str {
        &self.peer_id
    }

    fn derive_nonce(base_iv: &[u8; 12], seq: u64) -> [u8; 12] {
        let mut nonce = *base_iv;
        let seq_bytes = seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        nonce
    }

    fn send_key_iv(&self) -> (&[u8; 32], &[u8; 12]) {
        match self.role {
            Role::Client => (&self.keys.c2s_key, &self.keys.c2s_iv),
            Role::Server => (&self.keys.s2c_key, &self.keys.s2c_iv),
        }
    }

    fn recv_key_iv(&self) -> (&[u8; 32], &[u8; 12]) {
        match self.role {
            Role::Client => (&self.keys.s2c_key, &self.keys.s2c_iv),
            Role::Server => (&self.keys.c2s_key, &self.keys.c2s_iv),
        }
    }

    /// Encrypt a plaintext record under AES-256-GCM with a conservative configured record cap.
    pub fn seal(&self, plaintext: &[u8], aad_extra: &[u8]) -> Result<Vec<u8>> {
        if aad_extra.len() > 64 * 1024 { return Err(Qlhe2Error::InvalidLength("record AAD exceeds limit")); }
        if plaintext.len() > MAX_RECORD_BODY - 16 {
            return Err(Qlhe2Error::RecordTooLarge {
                max: MAX_RECORD_BODY,
            });
        }
        let seq = self.store.next_send_seq(
            &self.keys.session_id,
            self.epoch,
            self.max_records_per_epoch,
        )?;
        let header = RecordHeader {
            version: VERSION,
            epoch: self.epoch,
            direction: self.role.send_direction(),
            seq,
            body_len: (plaintext.len() + 16) as u32,
        };
        let hdr_bytes = header.to_bytes();
        let mut aad = Vec::with_capacity(hdr_bytes.len() + aad_extra.len());
        aad.extend_from_slice(&hdr_bytes);
        aad.extend_from_slice(aad_extra);

        let (key, iv) = self.send_key_iv();
        let nonce_bytes = Self::derive_nonce(iv, seq);
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Qlhe2Error::AeadFailure)?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| Qlhe2Error::AeadFailure)?;

        let mut frame = Vec::with_capacity(hdr_bytes.len() + ct.len());
        frame.extend_from_slice(&hdr_bytes);
        frame.extend_from_slice(&ct);
        Ok(frame)
    }

    /// Decrypt and authenticate a record, returning plaintext inside `Zeroizing<Vec<u8>>`.
    /// Enforces replay protection and the durable 64-failure epoch-retirement circuit breaker.
    pub fn open(&self, frame: &[u8], aad_extra: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if aad_extra.len() > 64 * 1024 { return Err(Qlhe2Error::InvalidLength("record AAD exceeds limit")); }
        if frame.len() < RecordHeader::WIRE_LEN + 16 {
            return Err(Qlhe2Error::InvalidEncoding("truncated record frame"));
        }
        let hdr_bytes = &frame[..RecordHeader::WIRE_LEN];
        let header = RecordHeader::from_bytes(hdr_bytes)?;
        if header.epoch != self.epoch {
            return Err(Qlhe2Error::EpochRetired {
                epoch: header.epoch,
            });
        }
        if header.direction != self.role.recv_direction() {
            return Err(Qlhe2Error::InvalidEncoding("wrong record direction"));
        }
        if self.store.is_epoch_retired(&self.keys.session_id, self.epoch)? {
            return Err(Qlhe2Error::EpochRetired { epoch: self.epoch });
        }

        if header.seq >= self.max_records_per_epoch { return Err(Qlhe2Error::RekeyRequired { epoch: self.epoch }); }
        let ct = &frame[RecordHeader::WIRE_LEN..];
        if ct.len() != header.body_len as usize {
            return Err(Qlhe2Error::InvalidEncoding("record body length mismatch"));
        }

        let mut aad = Vec::with_capacity(hdr_bytes.len() + aad_extra.len());
        aad.extend_from_slice(hdr_bytes);
        aad.extend_from_slice(aad_extra);

        let (key, iv) = self.recv_key_iv();
        let nonce_bytes = Self::derive_nonce(iv, header.seq);
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Qlhe2Error::AeadFailure)?;
        match cipher.decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload { msg: ct, aad: &aad },
        ) {
            Ok(pt) => {
                self.store
                    .check_and_mark_recv(&self.keys.session_id, self.epoch, header.seq)?;
                Ok(Zeroizing::new(pt))
            }
            Err(_) => {
                self.store.record_auth_failure(
                    &self.keys.session_id,
                    self.epoch,
                    self.max_failed_auth_per_epoch,
                )?;
                Err(Qlhe2Error::AeadFailure)
            }
        }
    }

    /// Initiate a fast post-quantum epoch rekey (~24.8 KiB wire budget), binding local `.qcn` digest.
    pub fn start_rekey(
        &self,
        suite: &CryptoSuite<'_>,
        local: &LocalIdentity,
        optional_qrng: Option<&[u8]>,
    ) -> Result<(RekeyInit, PendingRekey)> {
        let new_epoch = self
            .epoch
            .checked_add(1)
            .ok_or(Qlhe2Error::EpochRetired { epoch: self.epoch })?;
        let initiator_nonce = HybridEntropyMixer::fill_32(optional_qrng, b"QLHE-2-v2/rekey-init-nonce")?;
        let (kem1_ek, kem1_dk) = suite.kem1.keygen()?;
        let (kem2_ek, kem2_dk) = suite.kem2.keygen()?;

        let transcript = RekeyTranscript::from_init(
            &self.keys.session_id,
            new_epoch,
            &initiator_nonce,
            &kem1_ek,
            &kem2_ek,
            &local.qcn_seal_digest,
        )?;
        let sig_mldsa = suite
            .sig1_mldsa
            .sign(&local.mldsa_sk, transcript.as_bytes(), SIG_CONTEXT)?;

        let init = RekeyInit {
            new_epoch,
            initiator_nonce,
            kem1_ek: kem1_ek.clone(),
            kem2_ek: kem2_ek.clone(),
            qcn_seal_digest: local.qcn_seal_digest,
            sig_mldsa,
        };
        let pending = PendingRekey {
            new_epoch,
            transcript,
            kem1_ek,
            kem1_dk,
            kem2_ek,
            kem2_dk,
        };
        Ok((init, pending))
    }

    /// Respond to a peer's `RekeyInit`, re-verifying peer's pinned `.qcn` digest & ML-DSA-87 signature,
    /// chaining `rekey_chaining_key`, and permanently retiring the previous epoch.
    pub fn respond_rekey(
        &mut self,
        suite: &CryptoSuite<'_>,
        local: &LocalIdentity,
        trust: &dyn TrustPolicy,
        peer_mldsa_pk: &[u8],
        init: &RekeyInit,
        optional_qrng: Option<&[u8]>,
    ) -> Result<RekeyAck> {
        if Some(init.new_epoch) != self.epoch.checked_add(1) {
            return Err(Qlhe2Error::InvalidEncoding("unexpected rekey epoch number"));
        }
        self.check_rekey_peer(peer_mldsa_pk)?;
        trust.verify_peer_qcn_rekey(&self.peer_id, &init.qcn_seal_digest)?;

        let mut transcript = RekeyTranscript::from_init(
            &self.keys.session_id,
            init.new_epoch,
            &init.initiator_nonce,
            &init.kem1_ek,
            &init.kem2_ek,
            &init.qcn_seal_digest,
        )?;
        suite
            .sig1_mldsa
            .verify(peer_mldsa_pk, transcript.as_bytes(), SIG_CONTEXT, &init.sig_mldsa)?;

        let responder_nonce = HybridEntropyMixer::fill_32(optional_qrng, b"QLHE-2-v2/rekey-ack-nonce")?;
        let (kem1_ct, kem1_ss) = suite.kem1.encaps(&init.kem1_ek)?;
        let (kem2_ct, kem2_ss) = suite.kem2.encaps(&init.kem2_ek)?;

        transcript.absorb_ack(&responder_nonce, &kem1_ct, &kem2_ct, &local.qcn_seal_digest)?;
        let th = KeySchedule::transcript_hash(transcript.as_bytes());

        let combined = KeySchedule::combine_hybrid_kem(
            suite.kem1.algorithm_label(),
            &kem1_ss,
            &kem1_ct,
            &init.kem1_ek,
            suite.kem2.algorithm_label(),
            &kem2_ss,
            &kem2_ct,
            &init.kem2_ek,
        )?;
        let new_keys = KeySchedule::derive_rekey_keys(
            self.keys.session_id,
            init.new_epoch,
            &self.keys.rekey_chaining_key,
            &combined,
            &th,
        )?;

        let sig_mldsa = suite
            .sig1_mldsa
            .sign(&local.mldsa_sk, transcript.as_bytes(), SIG_CONTEXT)?;
        let rekey_finished = KeySchedule::compute_finished_mac(
            &new_keys.server_finished_key,
            &th,
            b"QLHE-2-v2/rekey-finished",
        );

        let old_epoch = self.epoch;
        self.store.retire_epoch(&self.keys.session_id, old_epoch)?;
        self.epoch = init.new_epoch;
        self.keys = new_keys;

        Ok(RekeyAck {
            new_epoch: init.new_epoch,
            responder_nonce,
            kem1_ct,
            kem2_ct,
            qcn_seal_digest: local.qcn_seal_digest,
            sig_mldsa,
            rekey_finished,
        })
    }

    /// Complete a pending epoch rekey after validating responder's `.qcn` digest, ML-DSA-87 signature,
    /// and `rekey_finished` MAC, then permanently retire the previous epoch.
    pub fn complete_rekey(
        &mut self,
        suite: &CryptoSuite<'_>,
        trust: &dyn TrustPolicy,
        peer_mldsa_pk: &[u8],
        mut pending: PendingRekey,
        ack: &RekeyAck,
    ) -> Result<()> {
        if ack.new_epoch != pending.new_epoch || Some(pending.new_epoch) != self.epoch.checked_add(1) {
            return Err(Qlhe2Error::InvalidEncoding("rekey ack epoch mismatch"));
        }
        self.check_rekey_peer(peer_mldsa_pk)?;
        trust.verify_peer_qcn_rekey(&self.peer_id, &ack.qcn_seal_digest)?;

        pending.transcript.absorb_ack(
            &ack.responder_nonce,
            &ack.kem1_ct,
            &ack.kem2_ct,
            &ack.qcn_seal_digest,
        )?;
        suite.sig1_mldsa.verify(
            peer_mldsa_pk,
            pending.transcript.as_bytes(),
            SIG_CONTEXT,
            &ack.sig_mldsa,
        )?;

        let kem1_ss = suite.kem1.decaps(&pending.kem1_dk, &ack.kem1_ct)?;
        let kem2_ss = suite.kem2.decaps(&pending.kem2_dk, &ack.kem2_ct)?;
        let combined = KeySchedule::combine_hybrid_kem(
            suite.kem1.algorithm_label(),
            &kem1_ss,
            &ack.kem1_ct,
            &pending.kem1_ek,
            suite.kem2.algorithm_label(),
            &kem2_ss,
            &ack.kem2_ct,
            &pending.kem2_ek,
        )?;

        let th = KeySchedule::transcript_hash(pending.transcript.as_bytes());
        let new_keys = KeySchedule::derive_rekey_keys(
            self.keys.session_id,
            pending.new_epoch,
            &self.keys.rekey_chaining_key,
            &combined,
            &th,
        )?;
        KeySchedule::verify_finished_mac(
            &new_keys.server_finished_key,
            &th,
            b"QLHE-2-v2/rekey-finished",
            &ack.rekey_finished,
        )?;

        let old_epoch = self.epoch;
        self.store.retire_epoch(&self.keys.session_id, old_epoch)?;
        self.epoch = pending.new_epoch;
        self.keys = new_keys;
        Ok(())
    }
}

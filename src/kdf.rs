use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha384};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::encoding::{Encoder, SUITE_ID};
use crate::error::{Qlhe2Error, Result};

type HmacSha384 = Hmac<Sha384>;

/// Epoch key material, automatically zeroized from RAM on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EpochKeys {
    pub session_id: [u8; 32],
    pub c2s_key: [u8; 32],
    pub s2c_key: [u8; 32],
    pub c2s_iv: [u8; 12],
    pub s2c_iv: [u8; 12],
    pub server_finished_key: [u8; 48],
    pub client_finished_key: [u8; 48],
    pub rekey_chaining_key: [u8; 48],
}

/// NIST SP 800-227 Section 4.6.3 Direct IND-CCA Hybrid KEM Combiner + HKDF-SHA-384 Key Schedule.
pub struct KeySchedule;

impl KeySchedule {
    /// Direct NIST SP 800-227 Section 4.6.3 hybrid KEM combiner.
    ///
    /// Binds `SUITE_ID`, `"sp800-227-kem-combiner"`, both algorithm labels, both shared
    /// secrets, both ciphertexts, and both encapsulation keys using `SHA-384` + `HKDF-SHA-384`.
    /// All intermediate secret buffers are wrapped in `Zeroizing<...>`.
    #[allow(clippy::too_many_arguments)]
    pub fn combine_hybrid_kem(
        kem1_label: &[u8],
        kem1_ss: &[u8],
        kem1_ct: &[u8],
        kem1_ek: &[u8],
        kem2_label: &[u8],
        kem2_ss: &[u8],
        kem2_ct: &[u8],
        kem2_ek: &[u8],
    ) -> Result<Zeroizing<[u8; 48]>> {
        if kem1_ss.is_empty() || kem2_ss.is_empty() {
            return Err(Qlhe2Error::InvalidLength("KEM shared secret cannot be empty"));
        }

        // Canonical binding context hashed with SHA-384
        let mut ctx_enc = Encoder::new();
        ctx_enc.push_bytes(SUITE_ID)?;
        ctx_enc.push_bytes(b"sp800-227-kem-combiner")?;
        ctx_enc.push_bytes(kem1_label)?;
        ctx_enc.push_bytes(kem1_ct)?;
        ctx_enc.push_bytes(kem1_ek)?;
        ctx_enc.push_bytes(kem2_label)?;
        ctx_enc.push_bytes(kem2_ct)?;
        ctx_enc.push_bytes(kem2_ek)?;
        let ctx_hash = Sha384::digest(ctx_enc.finish());

        // Secret input buffer: ss1 || ss2 wrapped in Zeroizing
        let mut ikm = Zeroizing::new(Vec::with_capacity(kem1_ss.len() + kem2_ss.len()));
        ikm.extend_from_slice(kem1_ss);
        ikm.extend_from_slice(kem2_ss);

        let hk = Hkdf::<Sha384>::new(Some(ctx_hash.as_slice()), &ikm);
        let mut combined = Zeroizing::new([0u8; 48]);
        hk.expand(b"QLHE-2-v2/SP800-227/combined-shared-secret", &mut *combined)
            .map_err(|_| Qlhe2Error::AdapterFailure("HKDF-SHA-384 expand failed".into()))?;
        Ok(combined)
    }

    pub fn transcript_hash(transcript: &[u8]) -> [u8; 48] {
        let digest = Sha384::digest(transcript);
        let mut out = [0u8; 48];
        out.copy_from_slice(&digest);
        out
    }

    /// Derive initial epoch 0 keys from the SP 800-227 combined secret and handshake transcript.
    pub fn derive_handshake_keys(
        combined_ss: &[u8; 48],
        transcript_hash: &[u8; 48],
    ) -> Result<EpochKeys> {
        let hk = Hkdf::<Sha384>::new(Some(transcript_hash), combined_ss);
        Self::expand_epoch_keys(&hk, 0, None)
    }

    /// Chain previous `rekey_chaining_key` with fresh ephemeral SP 800-227 combined secret.
    pub fn derive_rekey_keys(
        session_id: [u8; 32],
        new_epoch: u32,
        prev_chaining_key: &[u8; 48],
        fresh_combined_ss: &[u8; 48],
        rekey_transcript_hash: &[u8; 48],
    ) -> Result<EpochKeys> {
        let mut ikm = Zeroizing::new(Vec::with_capacity(96));
        ikm.extend_from_slice(prev_chaining_key);
        ikm.extend_from_slice(fresh_combined_ss);

        let hk = Hkdf::<Sha384>::new(Some(rekey_transcript_hash), &ikm);
        Self::expand_epoch_keys(&hk, new_epoch, Some(session_id))
    }

    fn expand_epoch_keys(
        hk: &Hkdf<Sha384>,
        epoch: u32,
        existing_session_id: Option<[u8; 32]>,
    ) -> Result<EpochKeys> {
        let expand = |label: &[u8], out: &mut [u8]| -> Result<()> {
            let mut info = Vec::with_capacity(label.len() + 4);
            info.extend_from_slice(label);
            info.extend_from_slice(&epoch.to_be_bytes());
            hk.expand(&info, out)
                .map_err(|_| Qlhe2Error::AdapterFailure("HKDF epoch expansion failed".into()))
        };

        let session_id = match existing_session_id {
            Some(id) => id,
            None => {
                let mut id = [0u8; 32];
                expand(b"QLHE-2-v2/session-id", &mut id)?;
                id
            }
        };

        let mut c2s_key = [0u8; 32];
        let mut s2c_key = [0u8; 32];
        let mut c2s_iv = [0u8; 12];
        let mut s2c_iv = [0u8; 12];
        let mut server_finished_key = [0u8; 48];
        let mut client_finished_key = [0u8; 48];
        let mut rekey_chaining_key = [0u8; 48];

        expand(b"QLHE-2-v2/c2s-key", &mut c2s_key)?;
        expand(b"QLHE-2-v2/s2c-key", &mut s2c_key)?;
        expand(b"QLHE-2-v2/c2s-iv", &mut c2s_iv)?;
        expand(b"QLHE-2-v2/s2c-iv", &mut s2c_iv)?;
        expand(b"QLHE-2-v2/server-finished", &mut server_finished_key)?;
        expand(b"QLHE-2-v2/client-finished", &mut client_finished_key)?;
        expand(b"QLHE-2-v2/rekey-chaining", &mut rekey_chaining_key)?;

        Ok(EpochKeys {
            session_id,
            c2s_key,
            s2c_key,
            c2s_iv,
            s2c_iv,
            server_finished_key,
            client_finished_key,
            rekey_chaining_key,
        })
    }

    pub fn compute_finished_mac(key: &[u8; 48], transcript_hash: &[u8; 48], label: &[u8]) -> [u8; 48] {
        let mut mac = <HmacSha384 as Mac>::new_from_slice(key).expect("HMAC-SHA384 accepts any key size");
        mac.update(label);
        mac.update(transcript_hash);
        let tag = mac.finalize().into_bytes();
        let mut out = [0u8; 48];
        out.copy_from_slice(&tag);
        out
    }

    pub fn verify_finished_mac(
        key: &[u8; 48],
        transcript_hash: &[u8; 48],
        label: &[u8],
        received: &[u8; 48],
    ) -> Result<()> {
        let expected = Self::compute_finished_mac(key, transcript_hash, label);
        if bool::from(expected.ct_eq(received)) {
            Ok(())
        } else {
            Err(Qlhe2Error::FinishedMacFailed)
        }
    }
}

/// Module 5: Domain-Separated Hybrid Entropy Mixer (`OS CSPRNG || optional QRNG`).
///
/// Conditions OS CSPRNG bytes with optional external QRNG bytes via HKDF-SHA-384 so
/// output entropy never degrades even if the external QRNG source is all-zeros, stuck,
/// or adversarially controlled.
pub struct HybridEntropyMixer;

impl HybridEntropyMixer {
    pub fn mix_bytes(
        out_len: usize,
        optional_qrng: Option<&[u8]>,
        domain_label: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        if out_len > 255 * 48 || optional_qrng.is_some_and(|q| q.len() > 1024 * 1024) {
            return Err(Qlhe2Error::InvalidLength("entropy mixer input/output exceeds limit"));
        }
        let mut os_seed = Zeroizing::new([0u8; 48]);
        getrandom::getrandom(&mut *os_seed)
            .map_err(|e| Qlhe2Error::EntropyFailure(e.to_string()))?;

        let mut ikm = Zeroizing::new(Vec::with_capacity(
            os_seed.len() + optional_qrng.map_or(0, |q| q.len()),
        ));
        ikm.extend_from_slice(&*os_seed);
        if let Some(qrng) = optional_qrng {
            ikm.extend_from_slice(qrng);
        }

        let hk = Hkdf::<Sha384>::new(Some(b"QLHE-2-v2/hybrid-entropy-salt"), &ikm);
        let mut out = Zeroizing::new(vec![0u8; out_len]);
        hk.expand(domain_label, &mut *out)
            .map_err(|_| Qlhe2Error::EntropyFailure("HKDF entropy expansion failed".into()))?;
        Ok(out)
    }

    pub fn fill_32(optional_qrng: Option<&[u8]>, domain_label: &[u8]) -> Result<[u8; 32]> {
        let buf = Self::mix_bytes(32, optional_qrng, domain_label)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(&buf);
        Ok(out)
    }
}

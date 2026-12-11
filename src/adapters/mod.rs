use zeroize::Zeroizing;

use crate::error::{Qlhe2Error, Result};

/// Post-Quantum Key Encapsulation Mechanism (KEM) adapter trait.
pub trait KemAdapter: Send + Sync {
    fn algorithm_label(&self) -> &'static [u8];
    fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)>;
    fn encaps(&self, ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)>;
    fn decaps(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>>;
}

/// Post-Quantum Digital Signature adapter trait.
pub trait SignatureAdapter: Send + Sync {
    fn algorithm_label(&self) -> &'static [u8];
    fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)>;
    fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>>;
    fn verify(&self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()>;
}

/// Constant-time real `X25519` KEM adapter (`x25519-dalek` v2).
///
/// Paired with `FipsMlKem1024` (NIST FIPS 203) in live `--features fips-pqc` mode so there is
/// zero mock cryptography in the active hybrid tunnel while awaiting NIST FIPS 207 (HQC-256).
pub struct X25519KemAdapter;

impl KemAdapter for X25519KemAdapter {
    fn algorithm_label(&self) -> &'static [u8] {
        b"X25519"
    }

    fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *seed)
            .map_err(|e| Qlhe2Error::EntropyFailure(e.to_string()))?;
        let sk = x25519_dalek::StaticSecret::from(*seed);
        let pk = x25519_dalek::PublicKey::from(&sk);
        Ok((pk.as_bytes().to_vec(), Zeroizing::new(sk.to_bytes().to_vec())))
    }

    fn encaps(&self, ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
        let peer_pk_bytes: [u8; 32] = ek
            .try_into()
            .map_err(|_| Qlhe2Error::InvalidLength("X25519 encapsulation key length"))?;
        let peer_pk = x25519_dalek::PublicKey::from(peer_pk_bytes);

        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(&mut *seed)
            .map_err(|e| Qlhe2Error::EntropyFailure(e.to_string()))?;
        let eph_sk = x25519_dalek::StaticSecret::from(*seed);
        let eph_pk = x25519_dalek::PublicKey::from(&eph_sk);

        let ss = eph_sk.diffie_hellman(&peer_pk);
        if !ss.was_contributory() {
            return Err(Qlhe2Error::AdapterFailure(
                "X25519 non-contributory peer key".into(),
            ));
        }
        Ok((
            eph_pk.as_bytes().to_vec(),
            Zeroizing::new(ss.as_bytes().to_vec()),
        ))
    }

    fn decaps(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let sk_bytes: [u8; 32] = dk
            .try_into()
            .map_err(|_| Qlhe2Error::InvalidLength("X25519 decapsulation key length"))?;
        let ct_bytes: [u8; 32] = ct
            .try_into()
            .map_err(|_| Qlhe2Error::InvalidLength("X25519 ciphertext length"))?;
        let sk = x25519_dalek::StaticSecret::from(sk_bytes);
        let peer_pk = x25519_dalek::PublicKey::from(ct_bytes);

        let ss = sk.diffie_hellman(&peer_pk);
        if !ss.was_contributory() {
            return Err(Qlhe2Error::AdapterFailure(
                "X25519 non-contributory ciphertext".into(),
            ));
        }
        Ok(Zeroizing::new(ss.as_bytes().to_vec()))
    }
}

/// Isolated, zeroized, length-validated HQC-256 trait boundary.
///
/// Unmaintained `pqcrypto-hqc` is intentionally forbidden. Plug in an audited `liboqs`/`oqs`
/// wrapper or a finalized NIST FIPS 207 crate here.
pub trait Hqc256Adapter: KemAdapter {
    const EK_LEN: usize = 7245;
    const CT_LEN: usize = 14421;
    const SS_LEN: usize = 64;

    fn validate_hqc_lengths(ek: &[u8], ct: &[u8], ss: &[u8]) -> Result<()> {
        if ek.len() != Self::EK_LEN {
            return Err(Qlhe2Error::InvalidLength("HQC-256 encapsulation key length mismatch"));
        }
        if ct.len() != Self::CT_LEN {
            return Err(Qlhe2Error::InvalidLength("HQC-256 ciphertext length mismatch"));
        }
        if ss.len() != Self::SS_LEN {
            return Err(Qlhe2Error::InvalidLength("HQC-256 shared secret length mismatch"));
        }
        Ok(())
    }
}

/// Bundle of dual KEMs + dual signatures required by QLHE-2.
pub struct CryptoSuite<'a> {
    pub kem1: &'a dyn KemAdapter,
    pub kem2: &'a dyn KemAdapter,
    pub sig1_mldsa: &'a dyn SignatureAdapter,
    pub sig2_slhdsa: &'a dyn SignatureAdapter,
}

/// Pure-Rust NIST FIPS 203 / 204 / 205 adapters (`--features fips-pqc`, zero OpenSSL dependency).
#[cfg(feature = "fips-pqc")]
pub mod fips_pqc {
    use super::*;
    use fips203::ml_kem_1024;
    use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
    use fips204::ml_dsa_87;
    use fips204::traits::{SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
    use fips205::slh_dsa_sha2_256s;
    use fips205::traits::{SerDes as SlhSerDes, Signer as SlhSigner, Verifier as SlhVerifier};

    pub struct FipsMlKem1024;

    impl KemAdapter for FipsMlKem1024 {
        fn algorithm_label(&self) -> &'static [u8] {
            b"ML-KEM-1024"
        }

        fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            let (ek, dk) = ml_kem_1024::KG::try_keygen()
                .map_err(|e| Qlhe2Error::AdapterFailure(format!("ML-KEM-1024 keygen: {e}")))?;
            Ok((ek.into_bytes().to_vec(), Zeroizing::new(dk.into_bytes().to_vec())))
        }

        fn encaps(&self, ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            let ek_arr: [u8; ml_kem_1024::EK_LEN] = ek
                .try_into()
                .map_err(|_| Qlhe2Error::InvalidLength("ML-KEM-1024 ek length"))?;
            let ek_obj = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr)
                .map_err(|e| Qlhe2Error::AdapterFailure(format!("ML-KEM-1024 ek parse: {e}")))?;
            let (ss, ct) = ek_obj
                .try_encaps()
                .map_err(|e| Qlhe2Error::AdapterFailure(format!("ML-KEM-1024 encaps: {e}")))?;
            Ok((ct.into_bytes().to_vec(), Zeroizing::new(ss.into_bytes().to_vec())))
        }

        fn decaps(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            let dk_arr: [u8; ml_kem_1024::DK_LEN] = dk
                .try_into()
                .map_err(|_| Qlhe2Error::InvalidLength("ML-KEM-1024 dk length"))?;
            let ct_arr: [u8; ml_kem_1024::CT_LEN] = ct
                .try_into()
                .map_err(|_| Qlhe2Error::InvalidLength("ML-KEM-1024 ct length"))?;
            let dk_obj = ml_kem_1024::DecapsKey::try_from_bytes(dk_arr)
                .map_err(|e| Qlhe2Error::AdapterFailure(format!("ML-KEM-1024 dk parse: {e}")))?;
            let ct_obj = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
                .map_err(|e| Qlhe2Error::AdapterFailure(format!("ML-KEM-1024 ct parse: {e}")))?;
            let ss = dk_obj
                .try_decaps(&ct_obj)
                .map_err(|e| Qlhe2Error::AdapterFailure(format!("ML-KEM-1024 decaps: {e}")))?;
            Ok(Zeroizing::new(ss.into_bytes().to_vec()))
        }
    }

    pub struct FipsMlDsa87;

    impl SignatureAdapter for FipsMlDsa87 {
        fn algorithm_label(&self) -> &'static [u8] {
            b"ML-DSA-87"
        }

        fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            let (pk, sk) = ml_dsa_87::try_keygen()
                .map_err(|e| Qlhe2Error::AdapterFailure(format!("ML-DSA-87 keygen: {e}")))?;
            Ok((pk.into_bytes().to_vec(), Zeroizing::new(sk.into_bytes().to_vec())))
        }

        fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
            let sk_arr: [u8; ml_dsa_87::SK_LEN] = sk
                .try_into()
                .map_err(|_| Qlhe2Error::InvalidLength("ML-DSA-87 sk length"))?;
            let sk_obj = ml_dsa_87::PrivateKey::try_from_bytes(sk_arr)
                .map_err(|e| Qlhe2Error::AdapterFailure(format!("ML-DSA-87 sk parse: {e}")))?;
            let sig = sk_obj
                .try_sign(msg, ctx)
                .map_err(|e| Qlhe2Error::AdapterFailure(format!("ML-DSA-87 sign: {e}")))?;
            Ok(sig.to_vec())
        }

        fn verify(&self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
            let pk_arr: [u8; ml_dsa_87::PK_LEN] = pk
                .try_into()
                .map_err(|_| Qlhe2Error::InvalidLength("ML-DSA-87 pk length"))?;
            let sig_arr: [u8; ml_dsa_87::SIG_LEN] = sig
                .try_into()
                .map_err(|_| Qlhe2Error::InvalidLength("ML-DSA-87 sig length"))?;
            let pk_obj = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
                .map_err(|e| Qlhe2Error::AdapterFailure(format!("ML-DSA-87 pk parse: {e}")))?;
            if pk_obj.verify(msg, &sig_arr, ctx) {
                Ok(())
            } else {
                Err(Qlhe2Error::SignatureVerificationFailed("ML-DSA-87"))
            }
        }
    }

    pub struct FipsSlhDsaSha2_256s;

    impl SignatureAdapter for FipsSlhDsaSha2_256s {
        fn algorithm_label(&self) -> &'static [u8] {
            b"SLH-DSA-SHA2-256s"
        }

        fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            let (pk, sk) = slh_dsa_sha2_256s::try_keygen()
                .map_err(|e| Qlhe2Error::AdapterFailure(format!("SLH-DSA keygen: {e}")))?;
            Ok((pk.into_bytes().to_vec(), Zeroizing::new(sk.into_bytes().to_vec())))
        }

        fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
            let sk_arr: [u8; slh_dsa_sha2_256s::SK_LEN] = sk
                .try_into()
                .map_err(|_| Qlhe2Error::InvalidLength("SLH-DSA sk length"))?;
            let sk_obj = slh_dsa_sha2_256s::PrivateKey::try_from_bytes(sk_arr)
                .map_err(|e| Qlhe2Error::AdapterFailure(format!("SLH-DSA sk parse: {e}")))?;
            let sig = sk_obj
                .try_sign(msg, ctx, true)
                .map_err(|e| Qlhe2Error::AdapterFailure(format!("SLH-DSA sign: {e}")))?;
            Ok(sig.to_vec())
        }

        fn verify(&self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
            let pk_arr: [u8; slh_dsa_sha2_256s::PK_LEN] = pk
                .try_into()
                .map_err(|_| Qlhe2Error::InvalidLength("SLH-DSA pk length"))?;
            let sig_arr: [u8; slh_dsa_sha2_256s::SIG_LEN] = sig
                .try_into()
                .map_err(|_| Qlhe2Error::InvalidLength("SLH-DSA sig length"))?;
            let pk_obj = slh_dsa_sha2_256s::PublicKey::try_from_bytes(pk_arr)
                .map_err(|e| Qlhe2Error::AdapterFailure(format!("SLH-DSA pk parse: {e}")))?;
            if pk_obj.verify(msg, &sig_arr, ctx) {
                Ok(())
            } else {
                Err(Qlhe2Error::SignatureVerificationFailed("SLH-DSA-SHA2-256s"))
            }
        }
    }
}

/// Deterministic research-only mock adapters strictly for fast local unit tests.
/// NEVER use in production modes.
pub mod research_mock {
    use super::*;
    use sha2::{Digest, Sha384};
    use subtle::ConstantTimeEq;

    pub struct MockKem {
        pub label: &'static [u8],
    }

    impl KemAdapter for MockKem {
        fn algorithm_label(&self) -> &'static [u8] {
            self.label
        }

        fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            let mut dk = Zeroizing::new(vec![0u8; 32]);
            getrandom::getrandom(&mut *dk)
                .map_err(|e| Qlhe2Error::EntropyFailure(e.to_string()))?;
            let mut h = Sha384::new();
            h.update(b"MOCK-KEM-EK");
            h.update(self.label);
            h.update(&*dk);
            let ek = h.finalize()[..32].to_vec();
            Ok((ek, dk))
        }

        fn encaps(&self, ek: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            let mut nonce = [0u8; 32];
            getrandom::getrandom(&mut nonce)
                .map_err(|e| Qlhe2Error::EntropyFailure(e.to_string()))?;
            let mut ss_h = Sha384::new();
            ss_h.update(b"MOCK-KEM-SS");
            ss_h.update(self.label);
            ss_h.update(ek);
            ss_h.update(nonce);
            let ss = Zeroizing::new(ss_h.finalize()[..32].to_vec());
            Ok((nonce.to_vec(), ss))
        }

        fn decaps(&self, dk: &[u8], ct: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
            let mut ek_h = Sha384::new();
            ek_h.update(b"MOCK-KEM-EK");
            ek_h.update(self.label);
            ek_h.update(dk);
            let ek = &ek_h.finalize()[..32];

            let mut ss_h = Sha384::new();
            ss_h.update(b"MOCK-KEM-SS");
            ss_h.update(self.label);
            ss_h.update(ek);
            ss_h.update(ct);
            Ok(Zeroizing::new(ss_h.finalize()[..32].to_vec()))
        }
    }

    pub struct MockSignature {
        pub label: &'static [u8],
    }

    impl SignatureAdapter for MockSignature {
        fn algorithm_label(&self) -> &'static [u8] {
            self.label
        }

        fn keygen(&self) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
            let mut sk = Zeroizing::new(vec![0u8; 32]);
            getrandom::getrandom(&mut *sk)
                .map_err(|e| Qlhe2Error::EntropyFailure(e.to_string()))?;
            let mut h = Sha384::new();
            h.update(b"MOCK-SIG-PK");
            h.update(self.label);
            h.update(&*sk);
            let pk = h.finalize()[..32].to_vec();
            Ok((pk, sk))
        }

        fn sign(&self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
            let mut pk_h = Sha384::new();
            pk_h.update(b"MOCK-SIG-PK");
            pk_h.update(self.label);
            pk_h.update(sk);
            let pk = &pk_h.finalize()[..32];

            let mut sig_h = Sha384::new();
            sig_h.update(b"MOCK-SIG");
            sig_h.update(self.label);
            sig_h.update(pk);
            sig_h.update(ctx);
            sig_h.update(msg);
            Ok(sig_h.finalize().to_vec())
        }

        fn verify(&self, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
            let mut sig_h = Sha384::new();
            sig_h.update(b"MOCK-SIG");
            sig_h.update(self.label);
            sig_h.update(pk);
            sig_h.update(ctx);
            sig_h.update(msg);
            let expected = sig_h.finalize();
            if sig.len() == expected.len() && bool::from(sig.ct_eq(&expected)) {
                Ok(())
            } else {
                Err(Qlhe2Error::SignatureVerificationFailed("research_mock"))
            }
        }
    }
}

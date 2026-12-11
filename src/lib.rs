#![forbid(unsafe_code)]

//! # `qc-qlhe2` (v0.4.0) — Code-Attested Post-Quantum Edge-to-Origin Reverse Tunnel
//!
//! **HONESTY BOUNDARY:** Public browser traffic on QuantumChain AegisQC remains protected by
//! standardized **TLS 1.3 hybrid (`X25519MLKEM768`) + Aegis Edge WAF + `.qcn`**.
//! `qc-qlhe2` (`production_tls_replacement = false`, `client-ready-beta-edge-origin-tunnel`)
//! provides a Cloudflare-Tunnel-style outbound reverse tunnel (`edge` + `origin` + `keygen`)
//! with real NIST FIPS 203/204/205 + X25519 hybrid crypto and live `.qcn` code-seal interlocking.

pub mod adapters;
pub mod encoding;
pub mod error;
pub mod handshake;
pub mod kdf;
pub mod keyfile;
pub mod qcn;
pub mod record;
pub mod state;
pub mod trust;
pub mod tunnel;

pub const PROTOCOL_STATUS: &str = "experimental-research-only";
pub const MODULE_STAGE: &str = "client-ready-beta-edge-origin-tunnel";
pub const PRODUCTION_TLS_REPLACEMENT: bool = false;
pub const BILATERAL_HANDSHAKE_BUDGET_BYTES: usize = 93_840;
pub const REKEY_BUDGET_BYTES: usize = 25_395;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use sha2::{Digest, Sha256};

    use crate::adapters::research_mock::{MockKem, MockSignature};
    use crate::adapters::{CryptoSuite, KemAdapter, SignatureAdapter, X25519KemAdapter};
    use crate::error::Qlhe2Error;
    use crate::handshake::{ClientHandshake, ClusterSyncSignal, ServerHandshake};
    use crate::kdf::HybridEntropyMixer;
    use crate::keyfile::{
        load_identity_file, load_peer_pin_file, save_identity_file, save_peer_pin_file,
    };
    use crate::qcn::load_qcn_seal_digest;
    use crate::state::{FileStateStore, MemoryStateStore, StateStore};
    use crate::trust::{LocalIdentity, PinnedPeerKeys, PinnedTrustStore};
    use crate::tunnel::{run_reverse_tunnel_http_selftest, run_tcp_loopback_selftest};

    fn make_mock_suite() -> (MockKem, MockKem, MockSignature, MockSignature) {
        (
            MockKem { label: b"ML-KEM-1024-MOCK" },
            MockKem { label: b"HQC-256-MOCK" },
            MockSignature { label: b"ML-DSA-87-MOCK" },
            MockSignature { label: b"SLH-DSA-SHA2-256s-MOCK" },
        )
    }

    fn make_identity(
        peer_id: &str,
        sig1: &dyn SignatureAdapter,
        sig2: &dyn SignatureAdapter,
        qcn_seal: Option<[u8; 32]>,
        tee_quote: Option<Vec<u8>>,
    ) -> LocalIdentity {
        let (mldsa_pk, mldsa_sk) = sig1.keygen().unwrap();
        let (slhdsa_pk, slhdsa_sk) = sig2.keygen().unwrap();
        LocalIdentity {
            peer_id: peer_id.to_string(),
            mldsa_pk,
            mldsa_sk: mldsa_sk.to_vec(),
            slhdsa_pk,
            slhdsa_sk: slhdsa_sk.to_vec(),
            qcn_seal_digest: qcn_seal,
            tee_attestation_quote: tee_quote,
        }
    }

    #[test]
    fn bilateral_handshake_qcn_interlock_and_rekey_succeed() {
        let (k1, k2, s1, s2) = make_mock_suite();
        let suite = CryptoSuite {
            kem1: &k1,
            kem2: &k2,
            sig1_mldsa: &s1,
            sig2_slhdsa: &s2,
        };

        let qcn_seal = [0xA5u8; 32];
        let tee_quote = b"AMD-SEV-SNP-QUOTE-SAMPLE-V1".to_vec();
        let tee_hash: [u8; 32] = Sha256::digest(&tee_quote).into();

        let client_id = make_identity("edge-ahmedabad-01", &s1, &s2, Some(qcn_seal), Some(tee_quote.clone()));
        let server_id = make_identity("origin-mumbai-01", &s1, &s2, Some(qcn_seal), Some(tee_quote));

        let mut client_trust = PinnedTrustStore::new();
        client_trust.pin_peer(
            "origin-mumbai-01",
            PinnedPeerKeys {
                mldsa_pk: server_id.mldsa_pk.clone(),
                slhdsa_pk: server_id.slhdsa_pk.clone(),
                expected_qcn_seal_digest: Some(qcn_seal),
                expected_tee_quote_hash: Some(tee_hash),
            },
        );
        let mut server_trust = PinnedTrustStore::new();
        server_trust.pin_peer(
            "edge-ahmedabad-01",
            PinnedPeerKeys {
                mldsa_pk: client_id.mldsa_pk.clone(),
                slhdsa_pk: client_id.slhdsa_pk.clone(),
                expected_qcn_seal_digest: Some(qcn_seal),
                expected_tee_quote_hash: Some(tee_hash),
            },
        );

        let c_store = Arc::new(MemoryStateStore::new());
        let s_store = Arc::new(MemoryStateStore::new());

        let (c_hs, ch) = ClientHandshake::start(&suite, client_id.clone(), Some(b"qrng-seed")).unwrap();
        let (s_hs, sh) = ServerHandshake::respond(&suite, &server_id, &ch, None).unwrap();
        let (auth, mut c_chan) = c_hs.finish(&suite, &client_trust, c_store, &sh).unwrap();
        let mut s_chan = s_hs.finish(&suite, &server_trust, s_store, &auth).unwrap();

        let signal = ClusterSyncSignal {
            source_node_id: "edge-ahmedabad-01".into(),
            qcn_seal_digest: qcn_seal,
            lockdown_triggered: false,
            audit_head_hash: [0x11u8; 32],
        };
        let ct = c_chan.seal(&signal.encode(), b"cluster-sync").unwrap();
        let pt = s_chan.open(&ct, b"cluster-sync").unwrap();
        assert_eq!(ClusterSyncSignal::decode(&pt).unwrap(), signal);

        assert!(matches!(
            s_chan.open(&ct, b"cluster-sync"),
            Err(Qlhe2Error::ReplayDetected { .. })
        ));

        let (init, pending) = c_chan.start_rekey(&suite, &client_id, None).unwrap();
        let ack = s_chan
            .respond_rekey(&suite, &server_id, &server_trust, &client_id.mldsa_pk, &init, None)
            .unwrap();
        c_chan
            .complete_rekey(&suite, &client_trust, &server_id.mldsa_pk, pending, &ack)
            .unwrap();
        assert_eq!(c_chan.epoch(), 1);
        assert_eq!(s_chan.epoch(), 1);

        let ct2 = s_chan.seal(b"post-rekey-payload", b"").unwrap();
        let pt2 = c_chan.open(&ct2, b"").unwrap();
        assert_eq!(&*pt2, b"post-rekey-payload");
    }

    #[test]
    fn one_byte_qcn_tamper_isolates_node_immediately() {
        let (k1, k2, s1, s2) = make_mock_suite();
        let suite = CryptoSuite {
            kem1: &k1,
            kem2: &k2,
            sig1_mldsa: &s1,
            sig2_slhdsa: &s2,
        };

        let expected_seal = [0xA5u8; 32];
        let mut tampered_seal = expected_seal;
        tampered_seal[31] ^= 0x01;

        let client_id = make_identity("edge-tampered", &s1, &s2, Some(tampered_seal), None);
        let server_id = make_identity("origin-clean", &s1, &s2, Some(expected_seal), None);

        let mut client_trust = PinnedTrustStore::new();
        client_trust.pin_peer(
            "origin-clean",
            PinnedPeerKeys {
                mldsa_pk: server_id.mldsa_pk.clone(),
                slhdsa_pk: server_id.slhdsa_pk.clone(),
                expected_qcn_seal_digest: Some(expected_seal),
                expected_tee_quote_hash: None,
            },
        );
        let mut server_trust = PinnedTrustStore::new();
        server_trust.pin_peer(
            "edge-tampered",
            PinnedPeerKeys {
                mldsa_pk: client_id.mldsa_pk.clone(),
                slhdsa_pk: client_id.slhdsa_pk.clone(),
                expected_qcn_seal_digest: Some(expected_seal),
                expected_tee_quote_hash: None,
            },
        );

        let (c_hs, ch) = ClientHandshake::start(&suite, client_id, None).unwrap();
        let (s_hs, sh) = ServerHandshake::respond(&suite, &server_id, &ch, None).unwrap();
        let (auth, _c_chan) = c_hs
            .finish(&suite, &client_trust, Arc::new(MemoryStateStore::new()), &sh)
            .unwrap();

        let err = s_hs
            .finish(&suite, &server_trust, Arc::new(MemoryStateStore::new()), &auth)
            .err()
            .expect("expected QcnAttestationMismatch");
        assert!(matches!(err, Qlhe2Error::QcnAttestationMismatch));
    }

    #[test]
    fn file_state_store_survives_restart_and_retires_after_64_failures() {
        let dir = tempfile::tempdir().unwrap();
        let sid = [0x42u8; 32];

        {
            let store = FileStateStore::open(dir.path()).unwrap();
            assert_eq!(store.next_send_seq(&sid, 0, 100).unwrap(), 0);
            assert_eq!(store.next_send_seq(&sid, 0, 100).unwrap(), 1);
            for _ in 0..63 {
                store.record_auth_failure(&sid, 0, 64).unwrap();
            }
        }

        let reopened = FileStateStore::open(dir.path()).unwrap();
        assert_eq!(reopened.next_send_seq(&sid, 0, 100).unwrap(), 2);
        let err = reopened.record_auth_failure(&sid, 0, 64).unwrap_err();
        assert!(matches!(err, Qlhe2Error::IntegrityLimitExceeded { epoch: 0 }));
        assert!(reopened.is_epoch_retired(&sid, 0).unwrap());
    }

    #[test]
    fn hybrid_entropy_mixer_tolerates_zero_qrng() {
        let a = HybridEntropyMixer::fill_32(Some(&[0u8; 32]), b"test-domain").unwrap();
        let b = HybridEntropyMixer::fill_32(Some(&[0u8; 32]), b"test-domain").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn keyfile_roundtrip_and_reverse_tunnel_http_succeed() {
        let (_k1, _k2, s1, s2) = make_mock_suite();
        let id = make_identity("tenant-demo-01", &s1, &s2, Some([0x77u8; 32]), None);

        let dir = tempfile::tempdir().unwrap();
        let id_path = dir.path().join("tenant.key");
        let pub_path = dir.path().join("tenant.pub");
        save_identity_file(&id_path, &id).unwrap();
        save_peer_pin_file(&pub_path, &id.peer_id, &id.mldsa_pk, &id.slhdsa_pk).unwrap();

        let loaded_id = load_identity_file(&id_path, Some([0x77u8; 32])).unwrap();
        assert_eq!(loaded_id.peer_id, id.peer_id);
        assert_eq!(loaded_id.mldsa_pk, id.mldsa_pk);
        assert_eq!(loaded_id.slhdsa_sk, id.slhdsa_sk);

        let (peer_id, pin) = load_peer_pin_file(&pub_path, Some([0x77u8; 32])).unwrap();
        assert_eq!(peer_id, "tenant-demo-01");
        assert_eq!(pin.mldsa_pk, id.mldsa_pk);

        // Full Edge <-> Origin HTTP reverse tunnel over real TCP
        run_reverse_tunnel_http_selftest(
            || {
                (
                    Box::new(MockKem { label: b"ML-KEM-1024-MOCK" }),
                    Box::new(X25519KemAdapter),
                    Box::new(MockSignature { label: b"ML-DSA-87-MOCK" }),
                    Box::new(MockSignature { label: b"SLH-DSA-SHA2-256s-MOCK" }),
                )
            },
            [0x77u8; 32],
        )
        .unwrap();
    }

    #[test]
    fn tcp_tunnel_loopback_and_x25519_hybrid_succeed() {
        let x25519 = X25519KemAdapter;
        let (ek, dk) = x25519.keygen().unwrap();
        let (ct, ss1) = x25519.encaps(&ek).unwrap();
        let ss2 = x25519.decaps(&dk, &ct).unwrap();
        assert_eq!(&*ss1, &*ss2);

        let dir = tempfile::tempdir().unwrap();
        let qcn_path = dir.path().join("quantum_mesh.qcn");
        std::fs::write(&qcn_path, br#"{"schema":"qcn-v1","root":"test"}"#).unwrap();
        let seal = load_qcn_seal_digest(&qcn_path).unwrap();

        run_tcp_loopback_selftest(
            || {
                (
                    Box::new(MockKem { label: b"ML-KEM-1024-MOCK" }),
                    Box::new(X25519KemAdapter),
                    Box::new(MockSignature { label: b"ML-DSA-87-MOCK" }),
                    Box::new(MockSignature { label: b"SLH-DSA-SHA2-256s-MOCK" }),
                )
            },
            seal,
        )
        .unwrap();
    }

    #[cfg(feature = "fips-pqc")]
    #[test]
    fn pure_rust_fips_pqc_adapters_roundtrip() {
        use crate::adapters::fips_pqc::{FipsMlDsa87, FipsMlKem1024, FipsSlhDsaSha2_256s};

        let kem = FipsMlKem1024;
        let (ek, dk) = kem.keygen().unwrap();
        let (ct, ss1) = kem.encaps(&ek).unwrap();
        let ss2 = kem.decaps(&dk, &ct).unwrap();
        assert_eq!(&*ss1, &*ss2);

        let x25519 = X25519KemAdapter;
        let (xek, xdk) = x25519.keygen().unwrap();
        let (xct, xss1) = x25519.encaps(&xek).unwrap();
        let xss2 = x25519.decaps(&xdk, &xct).unwrap();
        assert_eq!(&*xss1, &*xss2);

        let dsa = FipsMlDsa87;
        let (pk, sk) = dsa.keygen().unwrap();
        let sig = dsa.sign(&sk, b"qlhe2-fips-test", b"ctx").unwrap();
        dsa.verify(&pk, b"qlhe2-fips-test", b"ctx", &sig).unwrap();

        let slh = FipsSlhDsaSha2_256s;
        let (spk, ssk) = slh.keygen().unwrap();
        let ssig = slh.sign(&ssk, b"qlhe2-slh-test", b"ctx").unwrap();
        slh.verify(&spk, b"qlhe2-slh-test", b"ctx", &ssig).unwrap();
    }
}

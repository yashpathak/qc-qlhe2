#![forbid(unsafe_code)]

use std::sync::Arc;

use qc_qlhe2::adapters::research_mock::{MockKem, MockSignature};
use qc_qlhe2::adapters::{CryptoSuite, SignatureAdapter};
use qc_qlhe2::handshake::{ClientHandshake, EdgeOriginTunnelConfig, ServerHandshake};
use qc_qlhe2::state::MemoryStateStore;
use qc_qlhe2::trust::{LocalIdentity, PinnedPeerKeys, PinnedTrustStore};
use qc_qlhe2::{PRODUCTION_TLS_REPLACEMENT, PROTOCOL_STATUS};

fn main() {
    println!(
        "QuantumChain AegisQC :: qc-qlhe2 v0.4.0 RESEARCH MOCK [status={}, production_tls_replacement={}]",
        PROTOCOL_STATUS, PRODUCTION_TLS_REPLACEMENT
    );
    println!("Production traffic remains on TLS 1.3 hybrid (X25519MLKEM768) + Aegis Edge WAF + .qcn.");

    let k1 = MockKem { label: b"ML-KEM-1024-DEMO" };
    let k2 = MockKem { label: b"HQC-256-DEMO" };
    let s1 = MockSignature { label: b"ML-DSA-87-DEMO" };
    let s2 = MockSignature { label: b"SLH-DSA-SHA2-256s-DEMO" };
    let suite = CryptoSuite {
        kem1: &k1,
        kem2: &k2,
        sig1_mldsa: &s1,
        sig2_slhdsa: &s2,
    };

    let qcn_seal = [0x9Cu8; 32];
    let _cfg = EdgeOriginTunnelConfig::new("edge-in-amd-01", "origin-prod-01", qcn_seal);

    let (c_mpk, c_msk) = s1.keygen().expect("client mldsa keygen");
    let (c_spk, c_ssk) = s2.keygen().expect("client slhdsa keygen");
    let (s_mpk, s_msk) = s1.keygen().expect("server mldsa keygen");
    let (s_spk, s_ssk) = s2.keygen().expect("server slhdsa keygen");

    let client = LocalIdentity {
        peer_id: "edge-in-amd-01".into(),
        mldsa_pk: c_mpk.clone(),
        mldsa_sk: c_msk.to_vec(),
        slhdsa_pk: c_spk.clone(),
        slhdsa_sk: c_ssk.to_vec(),
        qcn_seal_digest: Some(qcn_seal),
        tee_attestation_quote: None,
    };
    let server = LocalIdentity {
        peer_id: "origin-prod-01".into(),
        mldsa_pk: s_mpk.clone(),
        mldsa_sk: s_msk.to_vec(),
        slhdsa_pk: s_spk.clone(),
        slhdsa_sk: s_ssk.to_vec(),
        qcn_seal_digest: Some(qcn_seal),
        tee_attestation_quote: None,
    };

    let mut c_trust = PinnedTrustStore::new();
    c_trust.pin_peer(
        "origin-prod-01",
        PinnedPeerKeys {
            mldsa_pk: s_mpk,
            slhdsa_pk: s_spk,
            expected_qcn_seal_digest: Some(qcn_seal),
            expected_tee_quote_hash: None,
        },
    );
    let mut s_trust = PinnedTrustStore::new();
    s_trust.pin_peer(
        "edge-in-amd-01",
        PinnedPeerKeys {
            mldsa_pk: c_mpk,
            slhdsa_pk: c_spk,
            expected_qcn_seal_digest: Some(qcn_seal),
            expected_tee_quote_hash: None,
        },
    );

    let (c_hs, ch) = ClientHandshake::start(&suite, client.clone(), None).expect("ClientHello");
    let (s_hs, sh) = ServerHandshake::respond(&suite, &server, &ch, None).expect("ServerHello");
    let (auth, mut c_chan) = c_hs
        .finish(&suite, &c_trust, Arc::new(MemoryStateStore::new()), &sh)
        .expect("Client finish");
    let mut s_chan = s_hs
        .finish(&suite, &s_trust, Arc::new(MemoryStateStore::new()), &auth)
        .expect("Server finish");

    let wire = c_chan
        .seal(b"Code-Attested Post-Quantum Tunnel OK", b"aegisqc-v10.4")
        .expect("seal");
    let plain = s_chan.open(&wire, b"aegisqc-v10.4").expect("open");
    println!(
        "Handshake & AEAD verified: {}",
        String::from_utf8_lossy(&plain)
    );

    let (init, pending) = c_chan.start_rekey(&suite, &client, None).expect("rekey init");
    let ack = s_chan
        .respond_rekey(&suite, &server, &s_trust, &client.mldsa_pk, &init, None)
        .expect("rekey ack");
    c_chan
        .complete_rekey(&suite, &c_trust, &server.mldsa_pk, pending, &ack)
        .expect("rekey complete");
    println!("Epoch rotation verified: now on epoch {}", c_chan.epoch());
}

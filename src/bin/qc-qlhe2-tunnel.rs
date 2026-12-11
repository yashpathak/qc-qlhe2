#![forbid(unsafe_code)]

use std::env;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process;
use std::sync::Arc;

use qc_qlhe2::adapters::{KemAdapter, SignatureAdapter, X25519KemAdapter};
use qc_qlhe2::keyfile::{
    load_identity_file, load_peer_pin_file, save_identity_file, save_peer_pin_file,
};
use qc_qlhe2::qcn::{digest_hex, load_qcn_seal_digest};
use qc_qlhe2::state::{FileStateStore, MemoryStateStore, StateStore};
use qc_qlhe2::trust::{LocalIdentity, PinnedTrustStore};
use qc_qlhe2::tunnel::{
    run_edge_daemon, run_origin_daemon, run_reverse_tunnel_http_selftest,
    run_tcp_loopback_selftest,
};
use qc_qlhe2::{MODULE_STAGE, PRODUCTION_TLS_REPLACEMENT};

#[cfg(feature = "fips-pqc")]
fn build_suite() -> (
    Box<dyn KemAdapter>,
    Box<dyn KemAdapter>,
    Box<dyn SignatureAdapter>,
    Box<dyn SignatureAdapter>,
) {
    use qc_qlhe2::adapters::fips_pqc::{FipsMlDsa87, FipsMlKem1024, FipsSlhDsaSha2_256s};
    (
        Box::new(FipsMlKem1024),
        Box::new(X25519KemAdapter),
        Box::new(FipsMlDsa87),
        Box::new(FipsSlhDsaSha2_256s),
    )
}

#[cfg(not(feature = "fips-pqc"))]
fn build_suite() -> (
    Box<dyn KemAdapter>,
    Box<dyn KemAdapter>,
    Box<dyn SignatureAdapter>,
    Box<dyn SignatureAdapter>,
) {
    use qc_qlhe2::adapters::research_mock::{MockKem, MockSignature};
    (
        Box::new(MockKem { label: b"ML-KEM-1024-MOCK" }),
        Box::new(X25519KemAdapter),
        Box::new(MockSignature { label: b"ML-DSA-87-MOCK" }),
        Box::new(MockSignature { label: b"SLH-DSA-SHA2-256s-MOCK" }),
    )
}

fn suite_mode() -> &'static str {
    if cfg!(feature = "fips-pqc") {
        "FIPS-PQC-REAL (ML-KEM-1024 + X25519 / ML-DSA-87 + SLH-DSA-SHA2-256s)"
    } else {
        "RESEARCH-MOCK-PQC + REAL-X25519 (build with --features fips-pqc for live PQC)"
    }
}

fn flag_val(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn require_flag(args: &[String], name: &str) -> String {
    match flag_val(args, name) {
        Some(v) => v,
        None => {
            eprintln!("[qc-qlhe2-tunnel] Missing required flag: {name}");
            process::exit(2);
        }
    }
}

fn open_state_store(args: &[String]) -> Arc<dyn StateStore> {
    match flag_val(args, "--state-dir") {
        Some(dir) => match FileStateStore::open(&dir) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                eprintln!("[qc-qlhe2-tunnel] Failed to open state dir '{dir}': {e}");
                process::exit(2);
            }
        },
        None => Arc::new(MemoryStateStore::new()),
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("status");

    if !cfg!(feature = "fips-pqc") && matches!(cmd, "keygen" | "edge" | "origin") {
        eprintln!("Network deployment and key generation require --features fips-pqc");
        process::exit(2);
    }
    match cmd {
        "status" => {
            println!("{{");
            println!("  \"module\": \"qc-qlhe2-tunnel\",");
            println!("  \"version\": \"0.4.0\",");
            println!("  \"stage\": \"{}\",", MODULE_STAGE);
            println!("  \"production_tls_replacement\": {},", PRODUCTION_TLS_REPLACEMENT);
            println!("  \"fips_pqc_compiled\": {},", cfg!(feature = "fips-pqc"));
            println!("  \"commands\": [\"status\", \"selftest\", \"keygen\", \"edge\", \"origin\"],");
            println!("  \"crypto_suite\": \"{}\"", suite_mode());
            println!("}}");
        }
        "keygen" => {
            let peer_id = require_flag(&args, "--peer-id");
            let out_id = PathBuf::from(require_flag(&args, "--out-identity"));
            let out_pub = PathBuf::from(require_flag(&args, "--out-pub"));

            let (_k1, _k2, s1, s2) = build_suite();
            let (mldsa_pk, mldsa_sk) = s1.keygen().unwrap_or_else(|e| {
                eprintln!("[qc-qlhe2-tunnel] ML-DSA-87 keygen failed: {e}");
                process::exit(1);
            });
            let (slhdsa_pk, slhdsa_sk) = s2.keygen().unwrap_or_else(|e| {
                eprintln!("[qc-qlhe2-tunnel] SLH-DSA-SHA2-256s keygen failed: {e}");
                process::exit(1);
            });

            let id = LocalIdentity {
                peer_id: peer_id.clone(),
                mldsa_pk: mldsa_pk.clone(),
                mldsa_sk: mldsa_sk.to_vec(),
                slhdsa_pk: slhdsa_pk.clone(),
                slhdsa_sk: slhdsa_sk.to_vec(),
                qcn_seal_digest: None,
                tee_attestation_quote: None,
            };

            if let Err(e) = save_identity_file(&out_id, &id) {
                eprintln!("[qc-qlhe2-tunnel] Failed to save identity: {e}");
                process::exit(1);
            }
            if let Err(e) = save_peer_pin_file(&out_pub, &peer_id, &mldsa_pk, &slhdsa_pk) {
                eprintln!("[qc-qlhe2-tunnel] Failed to save public pin: {e}");
                process::exit(1);
            }
            println!(
                "[qc-qlhe2-tunnel] KEYGEN OK peer_id={} identity={} pub={}",
                peer_id,
                out_id.display(),
                out_pub.display()
            );
        }
        "edge" => {
            let control_bind = require_flag(&args, "--control-bind");
            let http_bind = require_flag(&args, "--http-bind");
            let id_path = PathBuf::from(require_flag(&args, "--identity"));
            let peer_pub_path = PathBuf::from(require_flag(&args, "--peer-pub"));
            let qcn_seal = flag_val(&args, "--qcn").map(|p| {
                load_qcn_seal_digest(p).unwrap_or_else(|e| {
                    eprintln!("[qc-qlhe2-tunnel] Failed to load .qcn: {e}");
                    process::exit(2);
                })
            });

            let local_id = load_identity_file(&id_path, qcn_seal).unwrap_or_else(|e| {
                eprintln!("[qc-qlhe2-tunnel] Failed to load edge identity: {e}");
                process::exit(2);
            });
            let (peer_id, peer_keys) = load_peer_pin_file(&peer_pub_path, qcn_seal).unwrap_or_else(|e| {
                eprintln!("[qc-qlhe2-tunnel] Failed to load client pub pin: {e}");
                process::exit(2);
            });

            let mut trust = PinnedTrustStore::new();
            trust.pin_peer(peer_id.clone(), peer_keys);

            let control_listener = TcpListener::bind(&control_bind).unwrap_or_else(|e| {
                eprintln!("[qc-qlhe2-tunnel] Failed to bind control {control_bind}: {e}");
                process::exit(1);
            });
            let http_listener = TcpListener::bind(&http_bind).unwrap_or_else(|e| {
                eprintln!("[qc-qlhe2-tunnel] Failed to bind http {http_bind}: {e}");
                process::exit(1);
            });
            let store = open_state_store(&args);

            println!(
                "[qc-qlhe2-edge] Listening control={} http={} pinned_client={} suite={}",
                control_bind,
                http_bind,
                peer_id,
                suite_mode()
            );
            if let Err(e) = run_edge_daemon(
                control_listener,
                http_listener,
                Arc::new(build_suite),
                local_id,
                Arc::new(trust),
                store,
                None,
            ) {
                eprintln!("[qc-qlhe2-edge] Fatal error: {e}");
                process::exit(1);
            }
        }
        "origin" => {
            let edge_addr = require_flag(&args, "--edge");
            let upstream_addr = require_flag(&args, "--upstream");
            let id_path = PathBuf::from(require_flag(&args, "--identity"));
            let peer_pub_path = PathBuf::from(require_flag(&args, "--peer-pub"));
            let qcn_seal = flag_val(&args, "--qcn").map(|p| {
                load_qcn_seal_digest(p).unwrap_or_else(|e| {
                    eprintln!("[qc-qlhe2-tunnel] Failed to load .qcn: {e}");
                    process::exit(2);
                })
            });

            let local_id = load_identity_file(&id_path, qcn_seal).unwrap_or_else(|e| {
                eprintln!("[qc-qlhe2-tunnel] Failed to load origin identity: {e}");
                process::exit(2);
            });
            let (peer_id, peer_keys) = load_peer_pin_file(&peer_pub_path, qcn_seal).unwrap_or_else(|e| {
                eprintln!("[qc-qlhe2-tunnel] Failed to load edge pub pin: {e}");
                process::exit(2);
            });

            let mut trust = PinnedTrustStore::new();
            trust.pin_peer(peer_id.clone(), peer_keys);
            let store = open_state_store(&args);

            println!(
                "[qc-qlhe2-origin] Connecting edge={} upstream={} pinned_edge={} suite={}",
                edge_addr,
                upstream_addr,
                peer_id,
                suite_mode()
            );
            if let Err(e) = run_origin_daemon(
                &edge_addr,
                &upstream_addr,
                Arc::new(build_suite),
                local_id,
                Arc::new(trust),
                store,
                None,
            ) {
                eprintln!("[qc-qlhe2-origin] Fatal error: {e}");
                process::exit(1);
            }
        }
        "selftest" => {
            let qcn_path = flag_val(&args, "--qcn").map(PathBuf::from);
            let seal = match qcn_path {
                Some(ref p) => match load_qcn_seal_digest(p) {
                    Ok(d) => d,
                    Err(e) => {
                        eprintln!("[qc-qlhe2-tunnel] FAILED to load .qcn manifest: {e}");
                        process::exit(2);
                    }
                },
                None => [0xA5u8; 32],
            };

            println!("[qc-qlhe2-tunnel] Suite : {}", suite_mode());
            println!("[qc-qlhe2-tunnel] QCN   : {}", digest_hex(&seal));
            if let Err(e) = run_tcp_loopback_selftest(build_suite, seal) {
                eprintln!("[qc-qlhe2-tunnel] LOOPBACK SELFTEST FAILED: {e}");
                process::exit(1);
            }
            println!("[qc-qlhe2-tunnel] TCP LOOPBACK HANDSHAKE + AEAD + .QCN INTERLOCK: PASS");
            if let Err(e) = run_reverse_tunnel_http_selftest(build_suite, seal) {
                eprintln!("[qc-qlhe2-tunnel] REVERSE HTTP TUNNEL SELFTEST FAILED: {e}");
                process::exit(1);
            }
            println!("[qc-qlhe2-tunnel] END-TO-END EDGE <-> ORIGIN HTTP REVERSE TUNNEL: PASS");
        }
        _ => {
            eprintln!("Usage:");
            eprintln!("  qc-qlhe2-tunnel status");
            eprintln!("  qc-qlhe2-tunnel selftest [--qcn /path/to/quantum_mesh.qcn]");
            eprintln!("  qc-qlhe2-tunnel keygen --peer-id <id> --out-identity <identity.key> --out-pub <peer.pub>");
            eprintln!("  qc-qlhe2-tunnel edge --control-bind <0.0.0.0:9443> --http-bind <127.0.0.1:9080> --identity <edge.key> --peer-pub <client.pub> [--qcn <file>] [--state-dir <dir>]");
            eprintln!("  qc-qlhe2-tunnel origin --edge <edge_ip:9443> --upstream <127.0.0.1:3000> --identity <client.key> --peer-pub <edge.pub> [--qcn <file>] [--state-dir <dir>]");
            process::exit(2);
        }
    }
}

# `qc-qlhe2` — Code-Attested Post-Quantum Reverse Tunnel (Pure Rust)

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)
[![Zero Unsafe Code](https://img.shields.io/badge/unsafe-forbid-brightgreen.svg)](#security-design)

`qc-qlhe2` is a **pure-Rust (`#![forbid(unsafe_code)]`, zero OpenSSL)** Edge-to-Origin reverse tunnel combining **NIST Level 5 Post-Quantum Cryptography** with **live `.qcn` cryptographic code-integrity interlocking**.

Created by **Yash K Pathak** as the open-source tunnel core of [QuantumChain AegisQC](https://quantumchain.uk).

---

## Why `qc-qlhe2`?
- **Hybrid Dual-KEM Key Exchange (NIST SP 800-227):** `ML-KEM-1024` (NIST FIPS 203, Module-Lattice) + constant-time `X25519` (`x25519-dalek` v2 with `was_contributory()` check), with an isolated `Hqc256Adapter` trait ready for NIST FIPS 207.
- **Strict AND-Composition Dual Signatures:** Every handshake is authenticated by **both** `ML-DSA-87` (NIST FIPS 204, Lattice) **and** `SLH-DSA-SHA2-256s` (NIST FIPS 205, Stateless Hash-Based). Breaking one mathematical family does not break peer authentication.
- **Live `.qcn` Code-Seal Interlock:** Peers bind a SHA-256 code-integrity manifest digest into the handshake and rekey transcripts. A changed manifest digest is rejected when pinned. This does not verify the manifest signature, tracked files, or running code.
- **Zero Open Origin Ports:** Outbound `origin` agent connects from behind NAT/firewall to your `edge` listener and forwards authenticated AES-256-GCM traffic to your local app.
- **Crash-Safe Replay Protection:** Persistent monotonic sequence & auth-failure state store (`FileStateStore`) retires an epoch after 64 AEAD failures.

> **Honesty Boundary:** `qc-qlhe2` is an opt-in Edge-to-Origin / Cluster reverse tunnel (`production_tls_replacement = false`). Keep public browser traffic on standardized **TLS 1.3 Hybrid (`X25519MLKEM768`)**.

---

## Quickstart

### 1. Build & Verify (Real NIST FIPS PQC)
```bash
git clone https://github.com/yashpathak/qc-qlhe2.git
cd qc-qlhe2

# Run unit tests + FIPS 203/204/205 + X25519 roundtrip
cargo test --features fips-pqc --release

# Build the CLI binary
cargo build --release --features fips-pqc --bin qc-qlhe2-tunnel

# Run live TCP loopback + End-to-End Edge <-> Origin HTTP reverse-tunnel self-test
./target/release/qc-qlhe2-tunnel selftest
```

### 2. Generate Pinned PQ Keypairs (Edge & Origin)
```bash
# On Edge server (creates 0600 edge.key + shareable edge.pub)
./target/release/qc-qlhe2-tunnel keygen \
  --peer-id edge-01 \
  --out-identity edge.key \
  --out-pub edge.pub

# For Client Origin (creates 0600 client.key + shareable client.pub)
./target/release/qc-qlhe2-tunnel keygen \
  --peer-id client-01 \
  --out-identity client.key \
  --out-pub client.pub
```

### 3. Run Edge Listener (VPS) & Origin Agent (Client Behind NAT)
```bash
# On VPS Edge (accepts outbound Origin on :9443, exposes local HTTP proxy on 127.0.0.1:9080)
./target/release/qc-qlhe2-tunnel edge \
  --control-bind 0.0.0.0:9443 \
  --http-bind 127.0.0.1:9080 \
  --identity edge.key \
  --peer-pub client.pub \
  --state-dir ./edge_state

# On Client Origin (zero inbound ports needed; forwards to local app on 127.0.0.1:3000)
./target/release/qc-qlhe2-tunnel origin \
  --edge YOUR_VPS_IP:9443 \
  --upstream 127.0.0.1:3000 \
  --identity client.key \
  --peer-pub edge.pub \
  --state-dir ./origin_state
```

Optional: pass `--qcn /path/to/quantum_mesh.qcn` on both sides to bind a startup manifest digest. Default builds cannot run network daemons or generate deployment keys. Key files are create-only; use new paths for rotation.

---

## Documentation
- Protocol specification: [`SPEC.md`](SPEC.md)
- Security & disclosure policy: [`SECURITY.md`](SECURITY.md)
- Managed Edge WAF & SaaS Platform: [https://quantumchain.uk](https://quantumchain.uk)


## Security Audit Transparency
We publish our internal static audit logs openly so engineers and cryptographers can inspect both resolved mitigations and open architectural work:
- [`AUDIT_REPORT.md`](AUDIT_REPORT.md) — Rounds 1–2 (14 initial hardening patches)
- [`DEEP_AUDIT.md`](DEEP_AUDIT.md) — Rounds 3–4 (5 additional mitigations: bounded handshake frames, total `DeadlineReader`, 1024-record epoch cap, 64 KiB AAD cap, fail-closed state open)
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Contribution & dual-license terms

## License
Dual-licensed under **Apache-2.0** or **MIT** at your option.

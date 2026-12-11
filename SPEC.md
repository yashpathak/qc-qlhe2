# `qc-qlhe2` Protocol Specification (v0.4.0)

## 1. Overview
`qc-qlhe2` defines a mutually authenticated, code-attested, post-quantum TCP tunnel designed for Edge-to-Origin reverse proxying and cluster state synchronization.

## 2. Cryptographic Suite (`--features fips-pqc`)
| Component | Algorithm | Standard |
|---|---|---|
| Primary KEM | `ML-KEM-1024` | NIST FIPS 203 (Level 5) |
| Secondary KEM | `X25519` (`was_contributory()` enforced) | RFC 7748 |
| Future Secondary KEM Slot | `Hqc256Adapter` trait boundary | NIST FIPS 207 (pending) |
| Primary Signature | `ML-DSA-87` | NIST FIPS 204 (Level 5) |
| Secondary Signature | `SLH-DSA-SHA2-256s` | NIST FIPS 205 (Level 5) |
| Hybrid KEM Combiner | Direct Hybrid Combiner (`HKDF-SHA384`) | NIST SP 800-227 §4.6.3 |
| Record AEAD | `AES-256-GCM` with 96-bit deterministic nonce | NIST SP 800-38D |

## 3. Wire Framing
Every handshake and record message is framed over TCP as:
```text
u32_be(payload_len) || payload_bytes
```
Maximum single frame size is strictly bounded to `16 MiB + 4096` bytes (`MAX_WIRE_FRAME_BYTES`) to prevent memory-exhaustion DoS.

## 4. Three-Flight Bilateral Handshake
1. **Flight 1 (`ClientHello`):** Ephemeral `kem1_ek`, `kem2_ek`, 32-byte `client_nonce` (mixed via `HybridEntropyMixer`), `client_id`, optional 32-byte `.qcn` code-seal digest (`SHA256("QLHE-2-QCN-SEAL-V1|" || manifest_bytes)`), and optional TEE attestation quote.
2. **Flight 2 (`ServerHello`):** Dual KEM ciphertexts (`kem1_ct`, `kem2_ct`), `server_nonce`, pinned server public keys, server `.qcn` digest, dual signatures (`sig_mldsa` AND `sig_slhdsa`) over canonical `HandshakeTranscript`, and 48-byte `server_finished` HMAC-SHA384.
3. **Flight 3 (`ClientAuth`):** Client public keys, dual signatures (`sig_mldsa` AND `sig_slhdsa`) over full transcript, and 48-byte `client_finished` HMAC-SHA384.

Both sides verify:
- Exact pinned peer identity (`PinnedTrustStore`)
- Exact `.qcn` seal digest match (when configured)
- Strict AND verification of **both** `ML-DSA-87` and `SLH-DSA-SHA2-256s`
- Constant-time `Finished` MAC verification

## 5. Record Layer & Replay Protection
- Each encrypted record carries a 19-byte big-endian `RecordHeader` (`version || epoch || direction || seq || body_len`) authenticated as AAD.
- Monotonic sequence numbers and anti-replay windows are tracked in `StateStore` (`FileStateStore` persists across crashes/restarts).
- Exceeding `64` AEAD authentication failures permanently retires the epoch (`IntegrityLimitExceeded`).

## 6. Security Goals & Non-Goals
- **Goals:** Post-quantum confidentiality (hybrid lattice + classical), post-quantum mutual authentication (lattice AND hash-based), live code-integrity binding (`.qcn`), zero `unsafe` Rust code, zero inbound client ports.
- **Non-Goals:** Replacing TLS 1.3 in public web browsers (`production_tls_replacement = false`).

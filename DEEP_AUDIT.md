# Round 3–4 targeted deep audit — QC-QLHE2 v0.4.0

Input: previous audit candidate. The user checked 15 verification items; logs and independent evidence were not supplied. No Rust toolchain is available here. Patches are uncompiled. This is not a clean audit or production approval. References below refer to the input snapshot.

## Round 3 findings
| ID | Severity | Input location | Evidence / consequence | Disposition |
|---|---|---|---|---|
| D1 | High | src/state.rs:9–10; src/encoding.rs:7; src/record.rs:128–150 | QUIC-style record count extrapolated to 16 MiB records, up to 128 TiB per direction; no block accounting. | Conservative 1024-record stopgap; formal bound remains open. |
| D2 | Medium | src/record.rs:128–150, 174–190 | Unbounded caller AAD allocated on seal/open. | Limit extra AAD to 64 KiB, subtraction-based plaintext length check. |
| D3 | High | src/tunnel.rs:49–64, 82, 102, 108 | Handshake can allocate a general-purpose 16 MiB frame before authentication. | Separate bounded handshake frame readers, 160/512/272 KiB. |
| D4 | High | src/tunnel.rs:76–108, 286–289, 155–166 | Socket inactivity timeout is not a total message deadline; serial listeners vulnerable to slow traffic. | Total read deadlines per handshake flight, HTTP request and upstream response; serial scheduling remains open. |
| D5 | High | src/state.rs:328–336 | Path::exists suppresses metadata errors, potentially treating inaccessible state as new. | Distinguish NotFound from other open errors. Missing-file rollback remains open. |
| D6 | High | src/state.rs:85–118 | Hardware floor check and update are separate, and receive/retirement state is not protected. | Open: require atomic reservation API and authenticated rollback-resistant receive state. |
| D7 | High | src/record.rs:332–345 | Responder retires epoch before acknowledgement delivery; lost ACK and competing rekeys can desynchronize. | Open: negotiated commit or close and fresh handshake; wire redesign needed. |
| D8 | High | src/qcn.rs:15–33; src/trust.rs:91–108 | Manifest hash and static TEE quote hash do not prove executing code or fresh hardware attestation. | Open: signed measured evidence, nonce/key binding, endorsement verification. |
| D9 | High | src/tunnel.rs:240–275, 281–315; src/handshake.rs:183–227 | Serial control handshake performs costly signing before client authentication; serial data plane holds shared mutex during network IO. | Open: bounded concurrent admission, rate limits and authenticated prefilter. |
| D10 | Medium | src/state.rs:306–366, 390–392 | Read-only retirement checks rewrite/fsync state; persistent state grows without lifecycle policy. | Open: read-only transaction and safe retention policy. |
| D11 | Medium | src/keyfile.rs:115–149 | Loading identity does not enforce file permissions; plaintext secrets and temporary hex copies. | Open: protected key storage and descriptor-based checks. |
| D12 | Medium | src/tunnel.rs:303–306; src/record.rs:229–345 | Daemon does not drive rekey protocol; record-cap exhaustion disconnects and reconnects rather than negotiating rekey. | Open: document and test reconnection, design authenticated rekey transport. |
| D13 | Medium | Cargo.toml; .github/workflows/ci.yml | No lockfile in archive, dependency scan evidence absent, moving CI references. | Open: generate reviewed lockfile, audit dependencies, pin actions. |
| D14 | Medium | src/record.rs:61–74; src/kdf.rs:11–23 | Public raw channel/key constructors and cloneable key material permit application misuse, including independent sequence stores. | Open: restrict construction and establish unique key ownership. |

## Round 4 targeted re-review
The added handshake caps exceed the encoded field limits for the three messages (including fixed fields). DeadlineReader recomputes remaining duration before each read, not an entire handshake or write deadline. Upstream response and HTTP request use a total read deadline. The general record reader is still unchanged because idle tunnel semantics need explicit treatment. A new unit test checks rejection of an oversized handshake frame before reading the payload; it has not been executed. Existing test suite remains unmodified.

The new 1024-record cap permits at most 16 GiB ciphertext body per direction per epoch; it is a conservative operational decision, not a proof of AES-GCM advantage or standards compliance. Earlier peers may have larger limits; a fresh handshake/reconnect is necessary when the lower cap is reached. This may reduce throughput and interrupt active sessions. Do not deploy without testing this behavior. A rigorous byte/block budget and multi-user analysis remain needed.

No new critical issue was demonstrated in this targeted pass; this is not evidence of absence. Five findings have source mitigations, nine are wholly open, and D1/D4 retain substantial residual risks. No claim of zero high or medium findings. No verified FIPS module certification.

## Verification required
Run cargo fmt --check, cargo test --all-features --release, cargo test --release, cargo clippy --all-targets --all-features -- -D warnings, cargo audit (after generating and reviewing Cargo.lock), real loopback selftest. Add adversarial tests for dropped rekey acknowledgement, concurrent rekeys, hardware counter concurrent reservation, restored receive state, missing state files, slow drip traffic, per-IP quotas, untrusted handshake CPU load, maximum AAD and record budget. Run crash injection and multi-process tests. Obtain independent protocol review before production.

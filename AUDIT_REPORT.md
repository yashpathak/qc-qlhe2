# qc-qlhe2 v0.4.0 — static audit and patch candidate

Source: qc-qlhe2-v0.4.0-OPEN-SOURCE-GITHUB-READY.zip. 22 original files. No frontend, database, JavaScript, PWA or deployment scripts are present. This is a Rust library, CLI, tests, CI and documentation. No Cargo.lock supplied. Original line references below refer to the input, not patched files.

## Round 1 — findings and changes

| ID | Severity | Original location | Defect / consequence | Patch status |
|---|---|---|---|---|
| 1 | Critical | src/bin/qc-qlhe2-tunnel.rs:39,93; src/adapters/mod.rs:349 | Default network CLI used mock signatures computed from public data, defeating authentication | CLI keygen/edge/origin now require fips-pqc; library mock use still possible |
| 2 | High | src/keyfile.rs:65–90 | Private keys written before chmod; existing files and symlinks could be overwritten | Create-only open with Unix 0600 at creation; public pins create-only |
| 3 | High | src/record.rs:258,336 | Caller-supplied rekey verification key was not tied to authenticated handshake peer | Store authenticated ML-DSA key in channel; reject mismatched key; direct constructor cannot rekey without authenticated binding |
| 4 | High | src/record.rs:336 | Pending rekey not checked against current epoch; stale completion can desynchronize state | Require exact checked successor on both sides |
| 5 | High | src/tunnel.rs:245 | One TCP read does not equal one HTTP request, enabling truncation and ambiguous framing | Bounded single-request Content-Length parsing; reject ambiguous/unsupported framing |
| 6 | High | src/state.rs:353 | Directory fsync error ignored, undermining crash durability claims | Propagate directory sync errors on Unix |
| 7 | Medium | src/keyfile.rs:47,93,106 | Duplicate fields accepted, format ignored, peer IDs allow line injection, unbounded reads | Reject duplicates, validate format and IDs, cap read at 1 MiB |
| 8 | Medium | src/state.rs:278,320 | Corrupt epoch and retirement flag accepted; state read unbounded | Validate epoch/flag and bound read |
| 9 | Medium | src/state.rs:87 | Hardware counter namespace reused across epochs, causing false rollback on valid rekey | Derive per-session/epoch namespace; hardware counter atomicity still unresolved |
| 10 | Medium | src/record.rs:74,160 | Caller could raise default limits; receive path did not enforce sequence cap | Clamp limits and reject out-of-range received sequences |
| 11 | Medium | src/tunnel.rs:160–164 | Partial response silently treated as success on read error or size cap | Reject oversized response and propagate read errors |
| 12 | Medium | src/qcn.rs:15 | Unbounded manifest read | Limit to 16 MiB |
| 13 | Medium | src/kdf.rs: HybridEntropyMixer::mix_bytes | Unbounded caller-controlled allocation before HKDF validation | Limit output to HKDF maximum and QRNG input to 1 MiB |
| 14 | Low | src/main.rs:14 | Stale version banner, mock demo not explicitly identified in banner | Correct banner |

All 14 changes are static patch candidates, not verified fixes. Full updated source files are in the ZIP. Key buffers read from disk and assembled output now use Zeroizing, but temporary formatted hex strings and dependency internals can still retain secret copies.

## Round 2 — targeted static re-review and residual risks

| Severity | Location | Remaining issue / required work |
|---|---|---|
| High | src/state.rs: AntiRollbackStateStore | Nonatomic read/advance and unchecked returned counter; receive replay and retirement state not hardware protected; per-epoch change requires migration/new sessions. Noop backend is not rollback protection. |
| High | src/qcn.rs; src/trust.rs; README/SPEC | Hash of supplied manifest/quote is not verification of running code, manifest signatures, TEE trust chain or freshness. Documentation clarified, underlying feature incomplete. |
| High | src/tunnel.rs: run_edge_daemon | Serial unauthenticated handshakes permit resource starvation; per-read timeouts do not impose absolute deadlines. Use authenticated outer transport, rate limits, bounded workers. |
| High | src/encoding.rs:7; src/state.rs: DEFAULT_MAX_RECORDS_PER_EPOCH | QUIC record-count limit cannot simply be transferred to 16 MiB records; derive byte/block and AAD limits for GCM or adopt standard record protocol. |
| High | src/record.rs: rekey methods | Simultaneous initiators and lost acknowledgements can desynchronize peers; no authenticated rekey transport or acknowledgement commit protocol. Rekey uses ML-DSA only; not dual signatures. |
| Medium | src/tunnel.rs: origin/edge loops | HTTP subset not complete: no chunked/streaming support, absolute deadlines, response framing or full HTTP semantic validation; half-close behavior must be tested against upstreams. Serial data plane and idle reconnect behavior need work. |
| Medium | src/state.rs: FileStateStore | Trusted private state directory required; fixed temporary filename, symlink/local modification and unbounded state retention remain risks; Windows crash durability unverified. |
| Medium | Cargo.toml, CI | No lockfile or current dependency vulnerability scan, toolchain not pinned in CI, actions not pinned to commits. |
| Medium | src/adapters/mod.rs; src/lib.rs | Research mock adapters publicly available; arbitrary caller-supplied suites can bypass production guarantees. CLI guard is not a library-wide guarantee. |
| Medium | src/keyfile.rs | Existing key permission checks, encrypted key storage, atomic keypair publication and complete secret-memory hygiene not implemented. Windows ACLs not enforced. |
| Medium | src/handshake.rs; src/kdf.rs | No formal security proof, interoperability vectors or independent cryptanalysis; custom transcript and hybrid construction need review. |

Round 1: 14 findings addressed in source (1 Critical, 5 High, 7 Medium, 1 Low). Round 2: 11 unresolved risk groups (5 High, 6 Medium); no zero-issue claim. Some groups are partially addressed Round 1 findings, so counts are not additive. No full clean re-audit achieved.

## Validation
- Archive extraction succeeded; original and patched files compared and ZIP integrity tested.
- Cargo command unavailable (exit 127); no Rust compilation, rustfmt, Clippy, runtime tests, dependency scan, fuzzing, or performance measurements executed.
- Added two regression test functions (key file create-only/duplicates and HTTP framing). Existing tests retained.
- Run on Rust 1.89+ with dependencies available:
  - `cargo generate-lockfile` (review and commit lockfile)
  - `cargo test --locked --release`
  - `cargo test --locked --release --all-features`
  - `cargo clippy --locked --all-targets --all-features -- -D warnings`
  - `cargo build --locked --release --features fips-pqc --bin qc-qlhe2-tunnel`
  - `./target/release/qc-qlhe2-tunnel selftest`
  - `cargo audit` (install cargo-audit first)
  - Test default-build network CLI rejection, key mode 0600, wrong rekey key, stale rekey, partial HTTP request, duplicate Content-Length, transfer encoding rejection, oversized response, corrupt persisted state, crash/restart and concurrent sessions.

## Release decision
NOT production-ready. Retain standardized TLS 1.3 for production traffic. The patched source is an engineering candidate for further testing. Do not claim FIPS module validation, formal security, live code attestation, or completed audit based on this report. Operational changes: deployment CLI requires real PQ feature, key paths must not exist, HTTP support is explicitly restricted, rekey keys must match handshake pins, hardware namespaces changed.

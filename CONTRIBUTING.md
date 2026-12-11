# Contributing to `qc-qlhe2`

Thank you for helping harden post-quantum tunneling!

## Guidelines
1. **Zero `unsafe` Code:** All crates and binaries in this repository enforce `#![forbid(unsafe_code)]`.
2. **Test Both Modes Before Submitting a PR:**
   ```bash
   cargo test --release
   cargo test --features fips-pqc --release
   cargo build --release --features fips-pqc --bin qc-qlhe2-tunnel
   ./target/release/qc-qlhe2-tunnel selftest
   ```
3. **Security Issues:** Please report vulnerabilities privately per [`SECURITY.md`](SECURITY.md) rather than opening a public issue.

## Licensing & Contribution Terms
Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `qc-qlhe2` by you, as defined in the Apache-2.0 license, shall be dual-licensed under **Apache-2.0 OR MIT**, without any additional terms or conditions.

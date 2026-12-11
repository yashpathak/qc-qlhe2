# Security Policy — `qc-qlhe2`

## Honesty Boundary
`qc-qlhe2` is a **beta, opt-in Edge-to-Origin & Cluster reverse tunnel** (`production_tls_replacement = false`).
Public browser traffic should continue to use standardized **TLS 1.3 Hybrid (`X25519MLKEM768`)**.
Before deploying `qc-qlhe2` in high-assurance regulated environments, independent third-party cryptographic and side-channel audits are recommended.

## Reporting a Vulnerability
Please report security issues privately to **pathaky69@gmail.com** with:
- Affected version and build flags (`--features fips-pqc` vs default)
- Minimal reproduction steps or proof-of-concept
- Expected vs. actual behavior

We acknowledge reports within 48 hours and coordinate responsible disclosure.

## Audit limitations
This patched snapshot is uncompiled and is not production-approved. Manifest digest matching is not measured attestation. TEE quote hash matching does not validate freshness or manufacturer trust. The experimental anti-rollback wrapper does not protect receive state or guarantee atomic hardware updates. Do not expose the control listener publicly without additional protection. HTTP forwarding supports a limited single-request HTTP/1.x subset, not general proxy semantics.

Round 3 candidate limits handshake frames by flight, applies total read deadlines to selected paths, and lowers the record cap to 1024 per epoch as a temporary conservative engineering choice. It is not a formal AEAD security bound. This may cause more frequent daemon reconnections. See DEEP_AUDIT.md; new tests are unexecuted.

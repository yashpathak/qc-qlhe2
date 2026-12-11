use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use zeroize::Zeroizing;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use crate::error::{Qlhe2Error, Result};
use crate::trust::{LocalIdentity, PinnedPeerKeys};

/// Encode bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Decode a hexadecimal string into raw bytes.
pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let trimmed = s.trim();
    if trimmed.len() % 2 != 0 {
        return Err(Qlhe2Error::InvalidEncoding("odd-length hex string"));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Qlhe2Error::InvalidEncoding("invalid hex character")),
    }
}

fn validate_peer_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 256 || id.chars().any(|c| c.is_control()) || id.trim() != id {
        return Err(Qlhe2Error::InvalidEncoding("invalid peer id"));
    }
    Ok(())
}

fn parse_kv_file(path: &Path) -> Result<HashMap<String, Zeroizing<String>>> {
    let mut raw = Zeroizing::new(String::new());
    fs::File::open(path).and_then(|f| f.take(1024 * 1024 + 1).read_to_string(&mut *raw)).map_err(|e| {
        Qlhe2Error::StatePersistence(format!("failed to read '{}': {e}", path.display()))
    })?;
    if raw.len() > 1024 * 1024 { return Err(Qlhe2Error::InvalidEncoding("key file too large")); }
    let mut map = HashMap::new();
    for line in raw.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let (k, v) = l
            .split_once('=')
            .ok_or(Qlhe2Error::InvalidEncoding("malformed key=value line"))?;
        if map.insert(k.trim().to_string(), Zeroizing::new(v.trim().to_string())).is_some() {
            return Err(Qlhe2Error::InvalidEncoding("duplicate key field"));
        }
    }
    Ok(map)
}

fn write_file_secure(path: &Path, content: &str, mode_0600: bool) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                Qlhe2Error::StatePersistence(format!(
                    "failed to create directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(if mode_0600 { 0o600 } else { 0o644 });
    let _ = mode_0600;
    opts.open(path).and_then(|mut f| { f.write_all(content.as_bytes())?; f.sync_all() }).map_err(|e| {
        Qlhe2Error::StatePersistence(format!("failed to write '{}': {e}", path.display()))
    })?;
    Ok(())
}

/// Save a local node's dual-PQ identity (`ML-DSA-87` + `SLH-DSA-SHA2-256s`) with `0600` permissions.
pub fn save_identity_file(path: impl AsRef<Path>, id: &LocalIdentity) -> Result<()> {
    validate_peer_id(&id.peer_id)?;
    let mut body = Zeroizing::new(String::new());
    body.push_str("# QuantumChain AegisQC qc-qlhe2 Identity Key (KEEP SECRET - chmod 0600)\n");
    body.push_str("format=qlhe2-identity-v1\n");
    body.push_str(&format!("peer_id={}\n", id.peer_id));
    body.push_str(&format!("mldsa_pk={}\n", hex_encode(&id.mldsa_pk)));
    body.push_str(&format!("mldsa_sk={}\n", hex_encode(&id.mldsa_sk)));
    body.push_str(&format!("slhdsa_pk={}\n", hex_encode(&id.slhdsa_pk)));
    body.push_str(&format!("slhdsa_sk={}\n", hex_encode(&id.slhdsa_sk)));
    write_file_secure(path.as_ref(), &body, true)
}

/// Load a local node's dual-PQ identity file and attach an optional live `.qcn` seal digest.
pub fn load_identity_file(
    path: impl AsRef<Path>,
    qcn_seal_digest: Option<[u8; 32]>,
) -> Result<LocalIdentity> {
    let kv = parse_kv_file(path.as_ref())?;
    if kv.get("format").map(|v| v.as_str()) != Some("qlhe2-identity-v1") { return Err(Qlhe2Error::InvalidEncoding("wrong identity format")); }
    let peer_id = kv
        .get("peer_id")
        .ok_or(Qlhe2Error::InvalidEncoding("missing peer_id in identity file"))?
        .to_string();
    validate_peer_id(&peer_id)?;
    let mldsa_pk = hex_decode(
        kv.get("mldsa_pk")
            .ok_or(Qlhe2Error::InvalidEncoding("missing mldsa_pk"))?,
    )?;
    let mldsa_sk = hex_decode(
        kv.get("mldsa_sk")
            .ok_or(Qlhe2Error::InvalidEncoding("missing mldsa_sk"))?,
    )?;
    let slhdsa_pk = hex_decode(
        kv.get("slhdsa_pk")
            .ok_or(Qlhe2Error::InvalidEncoding("missing slhdsa_pk"))?,
    )?;
    let slhdsa_sk = hex_decode(
        kv.get("slhdsa_sk")
            .ok_or(Qlhe2Error::InvalidEncoding("missing slhdsa_sk"))?,
    )?;
    Ok(LocalIdentity {
        peer_id,
        mldsa_pk,
        mldsa_sk,
        slhdsa_pk,
        slhdsa_sk,
        qcn_seal_digest,
        tee_attestation_quote: None,
    })
}

/// Save a peer's public pinning file (`peer.pub`, safe to share with the remote side).
pub fn save_peer_pin_file(
    path: impl AsRef<Path>,
    peer_id: &str,
    mldsa_pk: &[u8],
    slhdsa_pk: &[u8],
) -> Result<()> {
    validate_peer_id(peer_id)?;
    let mut body = Zeroizing::new(String::new());
    body.push_str("# QuantumChain AegisQC qc-qlhe2 Public Peer Pin (SAFE TO SHARE)\n");
    body.push_str("format=qlhe2-peer-pub-v1\n");
    body.push_str(&format!("peer_id={peer_id}\n"));
    body.push_str(&format!("mldsa_pk={}\n", hex_encode(mldsa_pk)));
    body.push_str(&format!("slhdsa_pk={}\n", hex_encode(slhdsa_pk)));
    write_file_secure(path.as_ref(), &body, false)
}

/// Load a remote peer's public pinning file into `(peer_id, PinnedPeerKeys)`.
pub fn load_peer_pin_file(
    path: impl AsRef<Path>,
    expected_qcn_seal_digest: Option<[u8; 32]>,
) -> Result<(String, PinnedPeerKeys)> {
    let kv = parse_kv_file(path.as_ref())?;
    if kv.get("format").map(|v| v.as_str()) != Some("qlhe2-peer-pub-v1") { return Err(Qlhe2Error::InvalidEncoding("wrong pin format")); }
    let peer_id = kv
        .get("peer_id")
        .ok_or(Qlhe2Error::InvalidEncoding("missing peer_id in peer pub file"))?
        .to_string();
    validate_peer_id(&peer_id)?;
    let mldsa_pk = hex_decode(
        kv.get("mldsa_pk")
            .ok_or(Qlhe2Error::InvalidEncoding("missing mldsa_pk in peer pub file"))?,
    )?;
    let slhdsa_pk = hex_decode(
        kv.get("slhdsa_pk")
            .ok_or(Qlhe2Error::InvalidEncoding("missing slhdsa_pk in peer pub file"))?,
    )?;
    Ok((
        peer_id,
        PinnedPeerKeys {
            mldsa_pk,
            slhdsa_pk,
            expected_qcn_seal_digest,
            expected_tee_quote_hash: None,
        },
    ))
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    #[test]
    fn files_are_create_only_and_duplicate_fields_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peer.pub");
        save_peer_pin_file(&path, "peer", &[1], &[2]).unwrap();
        assert!(save_peer_pin_file(&path, "other", &[3], &[4]).is_err());
        assert_eq!(load_peer_pin_file(&path, None).unwrap().0, "peer");
        fs::write(&path, "format=qlhe2-peer-pub-v1\npeer_id=a\npeer_id=b\nmldsa_pk=01\nslhdsa_pk=02\n").unwrap();
        assert!(load_peer_pin_file(&path, None).is_err());
    }
}

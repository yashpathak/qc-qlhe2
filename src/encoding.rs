use crate::error::{Qlhe2Error, Result};

pub const VERSION: u16 = 2;
pub const SUITE_ID: &[u8] =
    b"QLHE-2-v2/ML-KEM-1024+HQC-256/ML-DSA-87+SLH-DSA-SHA2-256s/SP800-227-HKDF-SHA384/AES-256-GCM";
pub const SIG_CONTEXT: &[u8] = b"QLHE-2-v2-handshake-auth";
pub const MAX_RECORD_BODY: usize = 16 * 1024 * 1024;
pub const MAX_TEE_QUOTE_BYTES: usize = 16 * 1024;
pub const MAX_HANDSHAKE_FIELD: usize = 64 * 1024;

/// Canonical length-prefixed encoder (big-endian u16/u32/u64).
#[derive(Default, Debug, Clone)]
pub struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    pub fn push_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn push_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn push_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn push_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn push_fixed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        let len: u32 = bytes
            .len()
            .try_into()
            .map_err(|_| Qlhe2Error::InvalidEncoding("byte slice exceeds u32 length"))?;
        self.push_u32(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub fn push_opt_digest32(&mut self, opt: &Option<[u8; 32]>) {
        match opt {
            Some(d) => {
                self.push_u8(1);
                self.push_fixed(d);
            }
            None => self.push_u8(0),
        }
    }

    pub fn push_opt_bytes(&mut self, opt: &Option<Vec<u8>>) -> Result<()> {
        match opt {
            Some(v) => {
                self.push_u8(1);
                self.push_bytes(v)?;
            }
            None => self.push_u8(0),
        }
        Ok(())
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

/// Canonical length-prefixed decoder with strict trailing-byte rejection.
pub struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        if self.pos >= self.data.len() {
            return Err(Qlhe2Error::InvalidEncoding("unexpected EOF reading u8"));
        }
        let v = self.data[self.pos];
        self.pos += 1;
        Ok(v)
    }

    pub fn read_u16(&mut self) -> Result<u16> {
        let bytes = self.read_fixed(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    pub fn read_u32(&mut self) -> Result<u32> {
        let bytes = self.read_fixed(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    pub fn read_u64(&mut self) -> Result<u64> {
        let bytes = self.read_fixed(8)?;
        Ok(u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]))
    }

    pub fn read_fixed(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(Qlhe2Error::InvalidEncoding("integer overflow in decoder"))?;
        if end > self.data.len() {
            return Err(Qlhe2Error::InvalidEncoding("unexpected EOF reading fixed slice"));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_fixed_32(&mut self) -> Result<[u8; 32]> {
        let s = self.read_fixed(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(s);
        Ok(out)
    }

    pub fn read_fixed_48(&mut self) -> Result<[u8; 48]> {
        let s = self.read_fixed(48)?;
        let mut out = [0u8; 48];
        out.copy_from_slice(s);
        Ok(out)
    }

    pub fn read_bytes(&mut self, max_len: usize) -> Result<Vec<u8>> {
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err(Qlhe2Error::InvalidEncoding("field exceeds maximum allowed length"));
        }
        Ok(self.read_fixed(len)?.to_vec())
    }

    pub fn read_opt_digest32(&mut self) -> Result<Option<[u8; 32]>> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_fixed_32()?)),
            _ => Err(Qlhe2Error::InvalidEncoding("invalid option tag for digest32")),
        }
    }

    pub fn read_opt_bytes(&mut self, max_len: usize) -> Result<Option<Vec<u8>>> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_bytes(max_len)?)),
            _ => Err(Qlhe2Error::InvalidEncoding("invalid option tag for bytes")),
        }
    }

    pub fn finish(&self) -> Result<()> {
        if self.pos != self.data.len() {
            return Err(Qlhe2Error::InvalidEncoding("unexpected trailing bytes"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordHeader {
    pub version: u16,
    pub epoch: u32,
    pub direction: u8,
    pub seq: u64,
    pub body_len: u32,
}

impl RecordHeader {
    pub const WIRE_LEN: usize = 2 + 4 + 1 + 8 + 4;

    pub fn to_bytes(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0..2].copy_from_slice(&self.version.to_be_bytes());
        out[2..6].copy_from_slice(&self.epoch.to_be_bytes());
        out[6] = self.direction;
        out[7..15].copy_from_slice(&self.seq.to_be_bytes());
        out[15..19].copy_from_slice(&self.body_len.to_be_bytes());
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() != Self::WIRE_LEN {
            return Err(Qlhe2Error::InvalidEncoding("invalid record header length"));
        }
        let version = u16::from_be_bytes([raw[0], raw[1]]);
        if version != VERSION {
            return Err(Qlhe2Error::UnsupportedVersion {
                expected: VERSION,
                got: version,
            });
        }
        let epoch = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]);
        let direction = raw[6];
        let seq = u64::from_be_bytes([
            raw[7], raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14],
        ]);
        let body_len = u32::from_be_bytes([raw[15], raw[16], raw[17], raw[18]]);
        if (body_len as usize) > MAX_RECORD_BODY {
            return Err(Qlhe2Error::RecordTooLarge {
                max: MAX_RECORD_BODY,
            });
        }
        Ok(Self {
            version,
            epoch,
            direction,
            seq,
            body_len,
        })
    }
}

/// Flight 1: Client -> Server
#[derive(Debug, Clone)]
pub struct ClientHello {
    pub version: u16,
    pub suite_id: Vec<u8>,
    pub client_id: String,
    pub client_nonce: [u8; 32],
    pub kem1_ek: Vec<u8>,
    pub kem2_ek: Vec<u8>,
    /// Module 2: Live verified `.qcn` code-integrity root seal digest.
    pub qcn_seal_digest: Option<[u8; 32]>,
    /// Module 5: Optional confidential-computing TEE attestation quote (SEV-SNP / TDX).
    pub tee_attestation_quote: Option<Vec<u8>>,
}

impl ClientHello {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut enc = Encoder::new();
        enc.push_u16(self.version);
        enc.push_bytes(&self.suite_id)?;
        enc.push_bytes(self.client_id.as_bytes())?;
        enc.push_fixed(&self.client_nonce);
        enc.push_bytes(&self.kem1_ek)?;
        enc.push_bytes(&self.kem2_ek)?;
        enc.push_opt_digest32(&self.qcn_seal_digest);
        enc.push_opt_bytes(&self.tee_attestation_quote)?;
        Ok(enc.finish())
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        let mut dec = Decoder::new(raw);
        let version = dec.read_u16()?;
        let suite_id = dec.read_bytes(256)?;
        let client_id_bytes = dec.read_bytes(256)?;
        let client_id = String::from_utf8(client_id_bytes)
            .map_err(|_| Qlhe2Error::InvalidEncoding("non-UTF8 client_id"))?;
        let client_nonce = dec.read_fixed_32()?;
        let kem1_ek = dec.read_bytes(MAX_HANDSHAKE_FIELD)?;
        let kem2_ek = dec.read_bytes(MAX_HANDSHAKE_FIELD)?;
        let qcn_seal_digest = dec.read_opt_digest32()?;
        let tee_attestation_quote = dec.read_opt_bytes(MAX_TEE_QUOTE_BYTES)?;
        dec.finish()?;
        Ok(Self {
            version,
            suite_id,
            client_id,
            client_nonce,
            kem1_ek,
            kem2_ek,
            qcn_seal_digest,
            tee_attestation_quote,
        })
    }
}

/// Flight 2: Server -> Client
#[derive(Debug, Clone)]
pub struct ServerHello {
    pub version: u16,
    pub suite_id: Vec<u8>,
    pub server_id: String,
    pub server_nonce: [u8; 32],
    pub kem1_ct: Vec<u8>,
    pub kem2_ct: Vec<u8>,
    pub server_mldsa_pk: Vec<u8>,
    pub server_slhdsa_pk: Vec<u8>,
    pub qcn_seal_digest: Option<[u8; 32]>,
    pub tee_attestation_quote: Option<Vec<u8>>,
    pub sig_mldsa: Vec<u8>,
    pub sig_slhdsa: Vec<u8>,
    pub server_finished: [u8; 48],
}

impl ServerHello {
    pub fn to_transcript_bytes_unsigned(&self) -> Result<Vec<u8>> {
        let mut enc = Encoder::new();
        enc.push_u16(self.version);
        enc.push_bytes(&self.suite_id)?;
        enc.push_bytes(self.server_id.as_bytes())?;
        enc.push_fixed(&self.server_nonce);
        enc.push_bytes(&self.kem1_ct)?;
        enc.push_bytes(&self.kem2_ct)?;
        enc.push_bytes(&self.server_mldsa_pk)?;
        enc.push_bytes(&self.server_slhdsa_pk)?;
        enc.push_opt_digest32(&self.qcn_seal_digest);
        enc.push_opt_bytes(&self.tee_attestation_quote)?;
        Ok(enc.finish())
    }

    pub fn to_wire_bytes(&self) -> Result<Vec<u8>> {
        let mut enc = Encoder::new();
        enc.push_u16(self.version);
        enc.push_bytes(&self.suite_id)?;
        enc.push_bytes(self.server_id.as_bytes())?;
        enc.push_fixed(&self.server_nonce);
        enc.push_bytes(&self.kem1_ct)?;
        enc.push_bytes(&self.kem2_ct)?;
        enc.push_bytes(&self.server_mldsa_pk)?;
        enc.push_bytes(&self.server_slhdsa_pk)?;
        enc.push_opt_digest32(&self.qcn_seal_digest);
        enc.push_opt_bytes(&self.tee_attestation_quote)?;
        enc.push_bytes(&self.sig_mldsa)?;
        enc.push_bytes(&self.sig_slhdsa)?;
        enc.push_fixed(&self.server_finished);
        Ok(enc.finish())
    }

    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self> {
        let mut dec = Decoder::new(raw);
        let version = dec.read_u16()?;
        let suite_id = dec.read_bytes(256)?;
        let server_id_bytes = dec.read_bytes(256)?;
        let server_id = String::from_utf8(server_id_bytes)
            .map_err(|_| Qlhe2Error::InvalidEncoding("non-UTF8 server_id"))?;
        let server_nonce = dec.read_fixed_32()?;
        let kem1_ct = dec.read_bytes(MAX_HANDSHAKE_FIELD)?;
        let kem2_ct = dec.read_bytes(MAX_HANDSHAKE_FIELD)?;
        let server_mldsa_pk = dec.read_bytes(MAX_HANDSHAKE_FIELD)?;
        let server_slhdsa_pk = dec.read_bytes(MAX_HANDSHAKE_FIELD)?;
        let qcn_seal_digest = dec.read_opt_digest32()?;
        let tee_attestation_quote = dec.read_opt_bytes(MAX_TEE_QUOTE_BYTES)?;
        let sig_mldsa = dec.read_bytes(MAX_HANDSHAKE_FIELD)?;
        let sig_slhdsa = dec.read_bytes(MAX_HANDSHAKE_FIELD)?;
        let server_finished = dec.read_fixed_48()?;
        dec.finish()?;
        Ok(Self {
            version,
            suite_id,
            server_id,
            server_nonce,
            kem1_ct,
            kem2_ct,
            server_mldsa_pk,
            server_slhdsa_pk,
            qcn_seal_digest,
            tee_attestation_quote,
            sig_mldsa,
            sig_slhdsa,
            server_finished,
        })
    }
}

/// Flight 3: Client -> Server (Mutual PQ Auth + Bilateral Finished MAC)
#[derive(Debug, Clone)]
pub struct ClientAuth {
    pub client_mldsa_pk: Vec<u8>,
    pub client_slhdsa_pk: Vec<u8>,
    pub sig_mldsa: Vec<u8>,
    pub sig_slhdsa: Vec<u8>,
    pub client_finished: [u8; 48],
}

impl ClientAuth {
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>> {
        let mut enc = Encoder::new();
        enc.push_bytes(&self.client_mldsa_pk)?;
        enc.push_bytes(&self.client_slhdsa_pk)?;
        enc.push_bytes(&self.sig_mldsa)?;
        enc.push_bytes(&self.sig_slhdsa)?;
        enc.push_fixed(&self.client_finished);
        Ok(enc.finish())
    }

    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self> {
        let mut dec = Decoder::new(raw);
        let client_mldsa_pk = dec.read_bytes(MAX_HANDSHAKE_FIELD)?;
        let client_slhdsa_pk = dec.read_bytes(MAX_HANDSHAKE_FIELD)?;
        let sig_mldsa = dec.read_bytes(MAX_HANDSHAKE_FIELD)?;
        let sig_slhdsa = dec.read_bytes(MAX_HANDSHAKE_FIELD)?;
        let client_finished = dec.read_fixed_48()?;
        dec.finish()?;
        Ok(Self {
            client_mldsa_pk,
            client_slhdsa_pk,
            sig_mldsa,
            sig_slhdsa,
            client_finished,
        })
    }
}

/// Domain-separated handshake transcript builder binding ClientHello + ServerHello + `.qcn` + TEE.
#[derive(Debug, Clone, Default)]
pub struct HandshakeTranscript {
    buf: Vec<u8>,
}

impl HandshakeTranscript {
    pub fn new() -> Self {
        let mut enc = Encoder::new();
        enc.push_fixed(b"QLHE-2-TRANSCRIPT-v2");
        Self { buf: enc.finish() }
    }

    pub fn absorb_client_hello(&mut self, ch: &ClientHello) -> Result<()> {
        let raw = ch.to_bytes()?;
        let mut enc = Encoder::new();
        enc.push_fixed(b"CH");
        enc.push_bytes(&raw)?;
        self.buf.extend_from_slice(&enc.finish());
        Ok(())
    }

    pub fn absorb_server_hello_unsigned(&mut self, sh: &ServerHello) -> Result<()> {
        let raw = sh.to_transcript_bytes_unsigned()?;
        let mut enc = Encoder::new();
        enc.push_fixed(b"SH");
        enc.push_bytes(&raw)?;
        self.buf.extend_from_slice(&enc.finish());
        Ok(())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }
}

/// Fast epoch rekey initiation (Client/Initiator -> Responder, ~24.8 KiB wire budget).
#[derive(Debug, Clone)]
pub struct RekeyInit {
    pub new_epoch: u32,
    pub initiator_nonce: [u8; 32],
    pub kem1_ek: Vec<u8>,
    pub kem2_ek: Vec<u8>,
    pub qcn_seal_digest: Option<[u8; 32]>,
    pub sig_mldsa: Vec<u8>,
}

/// Fast epoch rekey response (Responder -> Initiator).
#[derive(Debug, Clone)]
pub struct RekeyAck {
    pub new_epoch: u32,
    pub responder_nonce: [u8; 32],
    pub kem1_ct: Vec<u8>,
    pub kem2_ct: Vec<u8>,
    pub qcn_seal_digest: Option<[u8; 32]>,
    pub sig_mldsa: Vec<u8>,
    pub rekey_finished: [u8; 48],
}

/// Domain-separated transcript for epoch rekeying, binding `.qcn` code-seal digests on every rotation.
#[derive(Debug, Clone)]
pub struct RekeyTranscript {
    buf: Vec<u8>,
}

impl RekeyTranscript {
    pub fn from_init(
        session_id: &[u8; 32],
        new_epoch: u32,
        initiator_nonce: &[u8; 32],
        kem1_ek: &[u8],
        kem2_ek: &[u8],
        qcn_seal_digest: &Option<[u8; 32]>,
    ) -> Result<Self> {
        let mut enc = Encoder::new();
        enc.push_fixed(b"QLHE-2-REKEY-v2");
        enc.push_fixed(session_id);
        enc.push_u32(new_epoch);
        enc.push_fixed(initiator_nonce);
        enc.push_bytes(kem1_ek)?;
        enc.push_bytes(kem2_ek)?;
        enc.push_opt_digest32(qcn_seal_digest);
        Ok(Self { buf: enc.finish() })
    }

    pub fn absorb_ack(
        &mut self,
        responder_nonce: &[u8; 32],
        kem1_ct: &[u8],
        kem2_ct: &[u8],
        qcn_seal_digest: &Option<[u8; 32]>,
    ) -> Result<()> {
        let mut enc = Encoder::new();
        enc.push_fixed(b"REKEY-ACK");
        enc.push_fixed(responder_nonce);
        enc.push_bytes(kem1_ct)?;
        enc.push_bytes(kem2_ct)?;
        enc.push_opt_digest32(qcn_seal_digest);
        self.buf.extend_from_slice(&enc.finish());
        Ok(())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }
}

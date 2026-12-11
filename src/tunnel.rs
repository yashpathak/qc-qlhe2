use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::adapters::{CryptoSuite, KemAdapter, SignatureAdapter};
use crate::encoding::{ClientAuth, ClientHello, ServerHello};
use crate::error::{Qlhe2Error, Result};
use crate::handshake::{ClientHandshake, ServerHandshake};
use crate::record::SecureChannel;
use crate::state::{MemoryStateStore, StateStore};
use crate::trust::{LocalIdentity, PinnedPeerKeys, PinnedTrustStore, TrustPolicy};

/// Maximum single wire frame size (16 MiB + header headroom) to prevent OOM DoS.
pub const MAX_WIRE_FRAME_BYTES: usize = 16 * 1024 * 1024 + 4096;
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);
pub const TUNNEL_HTTP_AAD: &[u8] = b"qc-qlhe2-edge-origin-http-v1";

pub type SuiteFactory = dyn Fn() -> (
        Box<dyn KemAdapter>,
        Box<dyn KemAdapter>,
        Box<dyn SignatureAdapter>,
        Box<dyn SignatureAdapter>,
    ) + Send
    + Sync;

/// Write a length-prefixed frame (`u32 big-endian || payload`) over a TCP stream.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_WIRE_FRAME_BYTES {
        return Err(Qlhe2Error::RecordTooLarge {
            max: MAX_WIRE_FRAME_BYTES,
        });
    }
    let len = payload.len() as u32;
    writer
        .write_all(&len.to_be_bytes())
        .map_err(|e| Qlhe2Error::StatePersistence(format!("wire write len: {e}")))?;
    writer
        .write_all(payload)
        .map_err(|e| Qlhe2Error::StatePersistence(format!("wire write payload: {e}")))?;
    writer
        .flush()
        .map_err(|e| Qlhe2Error::StatePersistence(format!("wire flush: {e}")))?;
    Ok(())
}

/// Read a length-prefixed frame (`u32 big-endian || payload`) from a TCP stream.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Vec<u8>> {
    read_frame_limited(reader, MAX_WIRE_FRAME_BYTES)
}

fn read_frame_limited<R: Read>(reader: &mut R, limit: usize) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| Qlhe2Error::StatePersistence(format!("wire read len: {e}")))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > limit {
        return Err(Qlhe2Error::RecordTooLarge {
            max: limit,
        });
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .map_err(|e| Qlhe2Error::StatePersistence(format!("wire read payload: {e}")))?;
    Ok(buf)
}

// A socket timeout alone is not a total message deadline.
struct DeadlineReader<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}
impl<'a> DeadlineReader<'a> {
    fn new(stream: &'a mut TcpStream, timeout: Duration) -> Self {
        Self { stream, deadline: Instant::now() + timeout }
    }
}
impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "message deadline exceeded"));
        }
        self.stream.set_read_timeout(Some(remaining))?;
        self.stream.read(buf)
    }
}

/// Execute the 3-flight bilateral QLHE-2 + `.qcn` handshake as the TCP client (Origin Agent).
pub fn client_handshake_over_tcp(
    stream: &mut TcpStream,
    suite: &CryptoSuite<'_>,
    local: LocalIdentity,
    trust: &dyn TrustPolicy,
    store: Arc<dyn StateStore>,
    optional_qrng: Option<&[u8]>,
) -> Result<SecureChannel> {
    let _ = stream.set_read_timeout(Some(DEFAULT_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(DEFAULT_IO_TIMEOUT));

    let (c_hs, ch) = ClientHandshake::start(suite, local, optional_qrng)?;
    write_frame(stream, &ch.to_bytes()?)?;

    let sh_raw = read_frame_limited(&mut DeadlineReader::new(stream, DEFAULT_IO_TIMEOUT), 512 * 1024)?;
    let sh = ServerHello::from_wire_bytes(&sh_raw)?;

    let (auth, channel) = c_hs.finish(suite, trust, store, &sh)?;
    write_frame(stream, &auth.to_wire_bytes()?)?;
    Ok(channel)
}

/// Execute the 3-flight bilateral QLHE-2 + `.qcn` handshake as the TCP server (Edge Listener).
pub fn server_handshake_over_tcp(
    stream: &mut TcpStream,
    suite: &CryptoSuite<'_>,
    local: &LocalIdentity,
    trust: &dyn TrustPolicy,
    store: Arc<dyn StateStore>,
    optional_qrng: Option<&[u8]>,
) -> Result<SecureChannel> {
    let _ = stream.set_read_timeout(Some(DEFAULT_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(DEFAULT_IO_TIMEOUT));

    let ch_raw = read_frame_limited(&mut DeadlineReader::new(stream, DEFAULT_IO_TIMEOUT), 160 * 1024)?;
    let ch = ClientHello::from_bytes(&ch_raw)?;

    let (s_hs, sh) = ServerHandshake::respond(suite, local, &ch, optional_qrng)?;
    write_frame(stream, &sh.to_wire_bytes()?)?;

    let auth_raw = read_frame_limited(&mut DeadlineReader::new(stream, DEFAULT_IO_TIMEOUT), 272 * 1024)?;
    let auth = ClientAuth::from_wire_bytes(&auth_raw)?;

    s_hs.finish(suite, trust, store, &auth)
}

/// Send one AEAD-encrypted application record over TCP.
pub fn send_encrypted_record(
    stream: &mut TcpStream,
    channel: &SecureChannel,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<()> {
    let frame = channel.seal(plaintext, aad)?;
    write_frame(stream, &frame)
}

/// Receive and authenticate one AEAD-encrypted application record over TCP.
pub fn recv_encrypted_record(
    stream: &mut TcpStream,
    channel: &SecureChannel,
    aad: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let frame = read_frame(stream)?;
    channel.open(&frame, aad)
}

/// Forward one encrypted tunnel request to a local upstream origin TCP address and send back
/// the encrypted response over `SecureChannel`.
pub fn handle_origin_tunnel_request(
    tunnel_stream: &mut TcpStream,
    upstream_addr: &str,
    channel: &SecureChannel,
    aad: &[u8],
) -> Result<()> {
    let req = recv_encrypted_record(tunnel_stream, channel, aad)?;
    let mut upstream = TcpStream::connect(upstream_addr)
        .map_err(|e| Qlhe2Error::StatePersistence(format!("connect upstream {upstream_addr}: {e}")))?;
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = upstream.set_write_timeout(Some(Duration::from_secs(15)));
    upstream
        .write_all(&req)
        .map_err(|e| Qlhe2Error::StatePersistence(format!("write upstream: {e}")))?;
    upstream.flush().map_err(|e| Qlhe2Error::StatePersistence(format!("flush upstream: {e}")))?;
    upstream.shutdown(std::net::Shutdown::Write).map_err(|e| Qlhe2Error::StatePersistence(format!("shutdown upstream write: {e}")))?;

    let mut upstream_reader = DeadlineReader::new(&mut upstream, Duration::from_secs(15));
    let mut resp = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match upstream_reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&chunk[..n]);
                if resp.len() > 4 * 1024 * 1024 {
                    return Err(Qlhe2Error::RecordTooLarge { max: 4 * 1024 * 1024 });
                }
            }
            Err(e) => return Err(Qlhe2Error::StatePersistence(format!("upstream read failed: {e}"))),
        }
    }
    send_encrypted_record(tunnel_stream, channel, &resp, aad)?;
    Ok(())
}

// Deliberately restricted HTTP/1.x framing: one request, bounded Content-Length,
// no transfer encoding, no pipelining, and no ambiguous framing.
fn read_http_request<R: Read>(reader: &mut R) -> Result<Vec<u8>> {
    const LIMIT: usize = 64 * 1024;
    let invalid = || Qlhe2Error::InvalidEncoding("unsupported or malformed HTTP request");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut target = None;
    loop {
        let n = reader.read(&mut chunk).map_err(|e| Qlhe2Error::StatePersistence(format!("HTTP read: {e}")))?;
        if n == 0 { return Err(invalid()); }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > LIMIT { return Err(invalid()); }
        if target.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let header = std::str::from_utf8(&buf[..pos]).map_err(|_| invalid())?;
                let mut lines = header.split("\r\n");
                let request = lines.next().ok_or_else(invalid)?;
                let parts: Vec<_> = request.split(' ').collect();
                if parts.len() != 3 || parts[0].is_empty() || !parts[1].starts_with('/') || !matches!(parts[2], "HTTP/1.0" | "HTTP/1.1") || request.bytes().any(|b| b.is_ascii_control()) { return Err(invalid()); }
                let mut length = None;
                for line in lines {
                    let (name, value) = line.split_once(':').ok_or_else(invalid)?;
                    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)) || value.bytes().any(|b| b.is_ascii_control() && b != b'\t') { return Err(invalid()); }
                    if name.eq_ignore_ascii_case("transfer-encoding") || name.eq_ignore_ascii_case("upgrade") || name.eq_ignore_ascii_case("expect") { return Err(invalid()); }
                    if name.eq_ignore_ascii_case("content-length") {
                        let v = value.trim();
                        if length.is_some() || v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) { return Err(invalid()); }
                        length = Some(v.parse::<usize>().map_err(|_| invalid())?);
                    }
                }
                let end = (pos + 4).checked_add(length.unwrap_or(0)).ok_or_else(invalid)?;
                if end > LIMIT { return Err(invalid()); }
                target = Some(end);
            }
        }
        if let Some(end) = target {
            if buf.len() > end { return Err(invalid()); }
            if buf.len() == end { return Ok(buf); }
        }
    }
}

/// Run the VPS Edge reverse-tunnel daemon (`qc-qlhe2-tunnel edge`).
///
/// - Listens on `control_listener` for the client's outbound `origin` agent connection.
/// - Performs mutual PQ + `.qcn` handshake against `trust`.
/// - Accepts local HTTP requests on `http_listener` (from AegisQC SaaS Portal / Nginx),
///   forwards them encrypted over `SecureChannel`, and streams back the decrypted HTTP response.
/// - Pass `max_requests = None` for infinite production daemon mode, or `Some(n)` for tests.
pub fn run_edge_daemon(
    control_listener: TcpListener,
    http_listener: TcpListener,
    suite_factory: Arc<SuiteFactory>,
    local_id: LocalIdentity,
    trust: Arc<PinnedTrustStore>,
    store: Arc<dyn StateStore>,
    max_requests: Option<usize>,
) -> Result<()> {
    let active_tunnel: Arc<Mutex<Option<(TcpStream, SecureChannel)>>> = Arc::new(Mutex::new(None));

    // Control-plane thread: accepts outbound connections from the client's Origin Agent
    let ctrl_tunnel = Arc::clone(&active_tunnel);
    let ctrl_sf = Arc::clone(&suite_factory);
    let ctrl_trust = Arc::clone(&trust);
    let ctrl_store = Arc::clone(&store);
    let single_shot = max_requests.is_some();

    let _ctrl_thread = thread::spawn(move || {
        for incoming in control_listener.incoming() {
            let mut sock = match incoming {
                Ok(s) => s,
                Err(_) => continue,
            };
            let (k1, k2, s1, s2) = ctrl_sf();
            let suite = CryptoSuite {
                kem1: k1.as_ref(),
                kem2: k2.as_ref(),
                sig1_mldsa: s1.as_ref(),
                sig2_slhdsa: s2.as_ref(),
            };
            match server_handshake_over_tcp(
                &mut sock,
                &suite,
                &local_id,
                ctrl_trust.as_ref(),
                Arc::clone(&ctrl_store),
                None,
            ) {
                Ok(chan) => {
                    let _ = sock.set_read_timeout(Some(Duration::from_secs(60)));
                    let _ = sock.set_write_timeout(Some(Duration::from_secs(60)));
                    if let Ok(mut guard) = ctrl_tunnel.lock() {
                        *guard = Some((sock, chan));
                    }
                    eprintln!("[qc-qlhe2-edge] Client origin authenticated via PQ + .qcn tunnel");
                    if single_shot {
                        break;
                    }
                }
                Err(e) => {
                    eprintln!("[qc-qlhe2-edge] Rejected unauthenticated control peer: {e}");
                }
            }
        }
    });

    // Data-plane loop: accepts local HTTP requests and proxies them through the active PQ tunnel
    let mut handled: usize = 0;
    for incoming in http_listener.incoming() {
        let mut plain_client = match incoming {
            Ok(s) => s,
            Err(_) => continue,
        };
        let _ = plain_client.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = plain_client.set_write_timeout(Some(Duration::from_secs(15)));

        let req_buf = match read_http_request(&mut DeadlineReader::new(&mut plain_client, Duration::from_secs(10))) {
            Ok(req) => req,
            Err(_) => {
                let _ = plain_client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                continue;
            }
        };

        // Wait up to 30s for origin agent bilateral FIPS-PQC (SLH-DSA-256s) handshake
        let mut response_result: Option<Result<Vec<u8>>> = None;
        for _ in 0..300 {
            let mut guard = active_tunnel
                .lock()
                .map_err(|_| Qlhe2Error::StatePersistence("tunnel lock poisoned".into()))?;
            if let Some((ref mut t_sock, ref t_chan)) = *guard {
                let res = send_encrypted_record(t_sock, t_chan, &req_buf, TUNNEL_HTTP_AAD)
                    .and_then(|()| recv_encrypted_record(t_sock, t_chan, TUNNEL_HTTP_AAD))
                    .map(|z| z.to_vec());
                if res.is_err() {
                    *guard = None; // Drop dead tunnel so client can reconnect
                }
                response_result = Some(res);
                break;
            }
            drop(guard);
            thread::sleep(Duration::from_millis(100));
        }

        match response_result {
            Some(Ok(resp)) => {
                let _ = plain_client.write_all(&resp);
                let _ = plain_client.flush();
            }
            _ => {
                let body = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 27\r\nConnection: close\r\n\r\nQLHE-2 Origin Not Connected";
                let _ = plain_client.write_all(body);
                let _ = plain_client.flush();
            }
        }

        handled += 1;
        if let Some(limit) = max_requests {
            if handled >= limit {
                break;
            }
        }
    }

    Ok(())
}

/// Run the Client Origin Agent (`qc-qlhe2-tunnel origin`).
///
/// Connects outbound from the client's server (zero inbound ports required!) to the VPS Edge,
/// authenticates with mutual PQ + `.qcn`, and forwards decrypted requests to `upstream_addr`.
/// Pass `max_requests = None` for infinite auto-reconnecting daemon mode, or `Some(n)` for tests.
pub fn run_origin_daemon(
    edge_addr: &str,
    upstream_addr: &str,
    suite_factory: Arc<SuiteFactory>,
    local_id: LocalIdentity,
    trust: Arc<PinnedTrustStore>,
    store: Arc<dyn StateStore>,
    max_requests: Option<usize>,
) -> Result<()> {
    let mut handled: usize = 0;

    loop {
        let mut sock = match TcpStream::connect(edge_addr) {
            Ok(s) => s,
            Err(e) => {
                if max_requests.is_some() {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
                eprintln!("[qc-qlhe2-origin] Edge {edge_addr} unreachable ({e}); retrying in 3s...");
                thread::sleep(Duration::from_secs(3));
                continue;
            }
        };

        let (k1, k2, s1, s2) = suite_factory();
        let suite = CryptoSuite {
            kem1: k1.as_ref(),
            kem2: k2.as_ref(),
            sig1_mldsa: s1.as_ref(),
            sig2_slhdsa: s2.as_ref(),
        };

        let chan = match client_handshake_over_tcp(
            &mut sock,
            &suite,
            local_id.clone(),
            trust.as_ref(),
            Arc::clone(&store),
            None,
        ) {
            Ok(c) => {
                eprintln!(
                    "[qc-qlhe2-origin] Connected & PQ-authenticated to {edge_addr} -> forwarding to {upstream_addr}"
                );
                c
            }
            Err(e) => {
                if max_requests.is_some() {
                    return Err(e);
                }
                eprintln!("[qc-qlhe2-origin] Handshake failed ({e}); retrying in 3s...");
                thread::sleep(Duration::from_secs(3));
                continue;
            }
        };

        // Keep read timeout generous while waiting for incoming HTTP requests from Edge
        let _ = sock.set_read_timeout(None);
        loop {
            match handle_origin_tunnel_request(&mut sock, upstream_addr, &chan, TUNNEL_HTTP_AAD) {
                Ok(()) => {
                    handled += 1;
                    if let Some(limit) = max_requests {
                        if handled >= limit {
                            return Ok(());
                        }
                    }
                }
                Err(e) => {
                    if max_requests.is_some() {
                        return Err(e);
                    }
                    eprintln!("[qc-qlhe2-origin] Tunnel stream closed ({e}); reconnecting in 3s...");
                    thread::sleep(Duration::from_secs(3));
                    break;
                }
            }
        }
    }
}

/// Run a real localhost TCP loopback Edge-to-Origin tunnel self-test using the active `CryptoSuite`.
pub fn run_tcp_loopback_selftest(
    suite_factory: impl Fn() -> (
        Box<dyn KemAdapter>,
        Box<dyn KemAdapter>,
        Box<dyn SignatureAdapter>,
        Box<dyn SignatureAdapter>,
    ) + Send
        + Sync
        + 'static,
    qcn_seal: [u8; 32],
) -> Result<()> {
    let suite_factory: Arc<SuiteFactory> = Arc::new(suite_factory);
    let (_k1, _k2, s1, s2) = suite_factory();

    let (c_mpk, c_msk) = s1.keygen()?;
    let (c_spk, c_ssk) = s2.keygen()?;
    let (s_mpk, s_msk) = s1.keygen()?;
    let (s_spk, s_ssk) = s2.keygen()?;

    let client_id = LocalIdentity {
        peer_id: "edge-local-01".into(),
        mldsa_pk: c_mpk.clone(),
        mldsa_sk: c_msk.to_vec(),
        slhdsa_pk: c_spk.clone(),
        slhdsa_sk: c_ssk.to_vec(),
        qcn_seal_digest: Some(qcn_seal),
        tee_attestation_quote: None,
    };
    let server_id = LocalIdentity {
        peer_id: "origin-local-01".into(),
        mldsa_pk: s_mpk.clone(),
        mldsa_sk: s_msk.to_vec(),
        slhdsa_pk: s_spk.clone(),
        slhdsa_sk: s_ssk.to_vec(),
        qcn_seal_digest: Some(qcn_seal),
        tee_attestation_quote: None,
    };

    let mut c_trust = PinnedTrustStore::new();
    c_trust.pin_peer(
        "origin-local-01",
        PinnedPeerKeys {
            mldsa_pk: s_mpk,
            slhdsa_pk: s_spk,
            expected_qcn_seal_digest: Some(qcn_seal),
            expected_tee_quote_hash: None,
        },
    );
    let mut s_trust = PinnedTrustStore::new();
    s_trust.pin_peer(
        "edge-local-01",
        PinnedPeerKeys {
            mldsa_pk: c_mpk,
            slhdsa_pk: c_spk,
            expected_qcn_seal_digest: Some(qcn_seal),
            expected_tee_quote_hash: None,
        },
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| Qlhe2Error::StatePersistence(format!("bind loopback: {e}")))?;
    let addr = listener
        .local_addr()
        .map_err(|e| Qlhe2Error::StatePersistence(format!("local_addr: {e}")))?;

    let sf_srv = Arc::clone(&suite_factory);
    let server_handle = thread::spawn(move || -> Result<Vec<u8>> {
        let (mut sock, _) = listener
            .accept()
            .map_err(|e| Qlhe2Error::StatePersistence(format!("accept: {e}")))?;
        let (k1, k2, s1, s2) = sf_srv();
        let suite = CryptoSuite {
            kem1: k1.as_ref(),
            kem2: k2.as_ref(),
            sig1_mldsa: s1.as_ref(),
            sig2_slhdsa: s2.as_ref(),
        };
        let store = Arc::new(MemoryStateStore::new());
        let chan = server_handshake_over_tcp(&mut sock, &suite, &server_id, &s_trust, store, None)?;
        let req = recv_encrypted_record(&mut sock, &chan, b"edge-origin-tcp")?;
        send_encrypted_record(
            &mut sock,
            &chan,
            b"HTTP/1.1 200 OK\r\n\r\nAEGIS-TUNNEL-OK",
            b"edge-origin-tcp",
        )?;
        Ok(req.to_vec())
    });

    let mut client_sock = TcpStream::connect(addr)
        .map_err(|e| Qlhe2Error::StatePersistence(format!("connect loopback: {e}")))?;
    let (k1, k2, s1, s2) = suite_factory();
    let suite = CryptoSuite {
        kem1: k1.as_ref(),
        kem2: k2.as_ref(),
        sig1_mldsa: s1.as_ref(),
        sig2_slhdsa: s2.as_ref(),
    };
    let c_store = Arc::new(MemoryStateStore::new());
    let c_chan = client_handshake_over_tcp(&mut client_sock, &suite, client_id, &c_trust, c_store, None)?;
    send_encrypted_record(&mut client_sock, &c_chan, b"GET /healthz HTTP/1.1\r\n\r\n", b"edge-origin-tcp")?;
    let resp = recv_encrypted_record(&mut client_sock, &c_chan, b"edge-origin-tcp")?;
    if &*resp != b"HTTP/1.1 200 OK\r\n\r\nAEGIS-TUNNEL-OK" {
        return Err(Qlhe2Error::AeadFailure);
    }

    let got_req = server_handle
        .join()
        .map_err(|_| Qlhe2Error::StatePersistence("server thread panicked".into()))??;
    if got_req != b"GET /healthz HTTP/1.1\r\n\r\n" {
        return Err(Qlhe2Error::AeadFailure);
    }
    Ok(())
}

/// Full end-to-end HTTP reverse-tunnel self-test:
/// `HTTP Client -> Edge (http_bind) -> [QLHE-2 PQ Encrypted Tunnel] -> Origin Agent -> Local App`.
pub fn run_reverse_tunnel_http_selftest(
    suite_factory: impl Fn() -> (
        Box<dyn KemAdapter>,
        Box<dyn KemAdapter>,
        Box<dyn SignatureAdapter>,
        Box<dyn SignatureAdapter>,
    ) + Send
        + Sync
        + 'static,
    qcn_seal: [u8; 32],
) -> Result<()> {
    let sf: Arc<SuiteFactory> = Arc::new(suite_factory);
    let (_k1, _k2, s1, s2) = sf();

    let (e_mpk, e_msk) = s1.keygen()?;
    let (e_spk, e_ssk) = s2.keygen()?;
    let (o_mpk, o_msk) = s1.keygen()?;
    let (o_spk, o_ssk) = s2.keygen()?;

    let edge_id = LocalIdentity {
        peer_id: "edge-vps-01".into(),
        mldsa_pk: e_mpk.clone(),
        mldsa_sk: e_msk.to_vec(),
        slhdsa_pk: e_spk.clone(),
        slhdsa_sk: e_ssk.to_vec(),
        qcn_seal_digest: Some(qcn_seal),
        tee_attestation_quote: None,
    };
    let origin_id = LocalIdentity {
        peer_id: "client-origin-01".into(),
        mldsa_pk: o_mpk.clone(),
        mldsa_sk: o_msk.to_vec(),
        slhdsa_pk: o_spk.clone(),
        slhdsa_sk: o_ssk.to_vec(),
        qcn_seal_digest: Some(qcn_seal),
        tee_attestation_quote: None,
    };

    let mut edge_trust = PinnedTrustStore::new();
    edge_trust.pin_peer(
        "client-origin-01",
        PinnedPeerKeys {
            mldsa_pk: o_mpk,
            slhdsa_pk: o_spk,
            expected_qcn_seal_digest: Some(qcn_seal),
            expected_tee_quote_hash: None,
        },
    );
    let mut origin_trust = PinnedTrustStore::new();
    origin_trust.pin_peer(
        "edge-vps-01",
        PinnedPeerKeys {
            mldsa_pk: e_mpk,
            slhdsa_pk: e_spk,
            expected_qcn_seal_digest: Some(qcn_seal),
            expected_tee_quote_hash: None,
        },
    );

    // 1. Mock local customer app (behind NAT, only listens on 127.0.0.1)
    let app_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| Qlhe2Error::StatePersistence(format!("bind app: {e}")))?;
    let app_addr = app_listener.local_addr().unwrap().to_string();
    let app_thread = thread::spawn(move || {
        if let Ok((mut s, _)) = app_listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 21\r\nConnection: close\r\n\r\nCLIENT-ORIGIN-LIVE-OK");
            let _ = s.flush();
        }
    });

    // 2. Edge daemon listeners (control plane + local HTTP ingress)
    let ctrl_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| Qlhe2Error::StatePersistence(format!("bind ctrl: {e}")))?;
    let ctrl_addr = ctrl_listener.local_addr().unwrap().to_string();
    let http_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| Qlhe2Error::StatePersistence(format!("bind http: {e}")))?;
    let http_addr = http_listener.local_addr().unwrap().to_string();

    let sf_edge = Arc::clone(&sf);
    let edge_thread = thread::spawn(move || {
        run_edge_daemon(
            ctrl_listener,
            http_listener,
            sf_edge,
            edge_id,
            Arc::new(edge_trust),
            Arc::new(MemoryStateStore::new()),
            Some(1),
        )
    });

    // 3. Origin agent connecting outbound to Edge
    let sf_origin = Arc::clone(&sf);
    let origin_thread = thread::spawn(move || {
        run_origin_daemon(
            &ctrl_addr,
            &app_addr,
            sf_origin,
            origin_id,
            Arc::new(origin_trust),
            Arc::new(MemoryStateStore::new()),
            Some(1),
        )
    });

    // 4. Plain HTTP client sends request to Edge HTTP bind -> receives response from Client Origin!
    let mut http_client = TcpStream::connect(&http_addr)
        .map_err(|e| Qlhe2Error::StatePersistence(format!("connect http_bind: {e}")))?;
    http_client
        .write_all(b"GET / HTTP/1.1\r\nHost: client.quantumchain.uk\r\nConnection: close\r\n\r\n")
        .map_err(|e| Qlhe2Error::StatePersistence(format!("write http req: {e}")))?;
    let _ = http_client.flush();

    let mut resp = Vec::new();
    http_client
        .read_to_end(&mut resp)
        .map_err(|e| Qlhe2Error::StatePersistence(format!("read http resp: {e}")))?;
    let resp_str = String::from_utf8_lossy(&resp);
    if !resp_str.contains("CLIENT-ORIGIN-LIVE-OK") {
        return Err(Qlhe2Error::StatePersistence(format!(
            "unexpected reverse-tunnel HTTP response: {resp_str}"
        )));
    }

    let _ = app_thread.join();
    edge_thread
        .join()
        .map_err(|_| Qlhe2Error::StatePersistence("edge thread panicked".into()))??;
    origin_thread
        .join()
        .map_err(|_| Qlhe2Error::StatePersistence("origin thread panicked".into()))??;
    Ok(())
}

#[cfg(test)]
mod audit_http_tests {
    use super::*;
    #[test]
    fn accepts_complete_body_and_rejects_ambiguous_framing() {
        let req = b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\ndata";
        assert_eq!(read_http_request(&mut std::io::Cursor::new(req)).unwrap(), req.to_vec());
        for bad in [
            &b"POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"[..],
            &b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
            &b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nx"[..],
        ] { assert!(read_http_request(&mut std::io::Cursor::new(bad)).is_err()); }
    }
}

#[cfg(test)]
mod deep_audit_tests {
    use super::*;
    #[test]
    fn handshake_frame_limit_rejects_before_payload_read() {
        let mut input = std::io::Cursor::new((160u32 * 1024 + 1).to_be_bytes());
        assert!(matches!(read_frame_limited(&mut input, 160 * 1024), Err(Qlhe2Error::RecordTooLarge { .. })));
        assert_eq!(input.position(), 4);
    }
}

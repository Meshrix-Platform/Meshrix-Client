//! WebSocket wake waiter for idle managed endpoints.
//!
//! Parks on `GET /api/endpoints/worker/wake` (`Upgrade: websocket`) with
//! periodic `"ping"` keepalives and wakes on server notifications. Falls back
//! to `Unsupported` when a server or test harness only implements HTTP
//! long-polling.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use rand::RngCore as _;
use rustls::pki_types::{pem::PemObject as _, CertificateDer, ServerName};
use url::Url;

use crate::error::{entry_error, Result};

use super::wire::{ManagedErrorBody, DEVICE_CREDENTIAL_HEADER};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const POLL_READ_SLICE: Duration = Duration::from_millis(250);
const PING_INTERVAL: Duration = Duration::from_secs(45);
const PONG_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_FRAME_PAYLOAD: usize = 4 * 1024;
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeWaitOutcome {
    Woken,
    Stopped,
    Disconnected,
    Unsupported,
}

#[derive(Clone)]
pub(crate) struct WakeConfig {
    pub origin: String,
    pub device_credential: Option<String>,
    pub tls_config: Arc<rustls::ClientConfig>,
    pub allow_loopback_http: bool,
}

pub(crate) fn build_tls_config(private_ca_pem: Option<&str>) -> Result<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    if let Some(pem) = private_ca_pem {
        let mut added = false;
        for item in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            let cert = item.map_err(|e| {
                entry_error(
                    "managed_tls_ca_invalid",
                    "The managed private CA could not be parsed.",
                )
                .caused_by(e)
            })?;
            roots.add(cert).map_err(|e| {
                entry_error(
                    "managed_tls_ca_invalid",
                    "The managed private CA could not be trusted.",
                )
                .caused_by(e)
            })?;
            added = true;
        }
        if !added {
            return Err(entry_error(
                "managed_tls_ca_invalid",
                "The managed private CA contained no certificate.",
            ));
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            entry_error("managed_tls_ca_invalid", "TLS configuration failed.").caused_by(e)
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
    // RFC 6455 Upgrade requires HTTP/1.1 negotiation over TLS.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

trait ReadWriteTimeout: Read + Write {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()>;
}

impl ReadWriteTimeout for TcpStream {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, dur)
    }
}

impl ReadWriteTimeout for rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        self.sock.set_read_timeout(dur)
    }
}

fn connect_addr(host: &str, port: u16) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no socket address")))
}

fn bypasses_proxy(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = host.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
        if ip.is_loopback() {
            return true;
        }
    }
    let raw = std::env::var("NO_PROXY")
        .or_else(|_| std::env::var("no_proxy"))
        .unwrap_or_default();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if entry == "*" || host.eq_ignore_ascii_case(entry) {
            return true;
        }
        let suffix = entry.strip_prefix('.').unwrap_or(entry);
        if host.len() > suffix.len()
            && host.to_ascii_lowercase().ends_with(&format!(".{}", suffix.to_ascii_lowercase()))
        {
            return true;
        }
    }
    false
}

fn connect_https_tcp(host: &str, port: u16) -> io::Result<TcpStream> {
    if !bypasses_proxy(host) {
        if let Ok(proxy_raw) = std::env::var("HTTPS_PROXY").or_else(|_| std::env::var("https_proxy"))
        {
            if let Ok(proxy_url) = Url::parse(proxy_raw.trim()) {
                if proxy_url.scheme() == "http" {
                    if let Some(proxy_host) = proxy_url.host_str() {
                        let proxy_port = proxy_url.port_or_known_default().unwrap_or(8080);
                        if let Ok(mut tunnel) = connect_addr(proxy_host, proxy_port) {
                            let _ = tunnel.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
                            let _ = tunnel.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
                            let authority = if host.contains(':') && !host.starts_with('[') {
                                format!("[{host}]:{port}")
                            } else {
                                format!("{host}:{port}")
                            };
                            let req = format!(
                                "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
                            );
                            if tunnel.write_all(req.as_bytes()).is_ok() && tunnel.flush().is_ok() {
                                let mut buf = Vec::with_capacity(512);
                                let mut byte = [0u8; 1];
                                while buf.len() < MAX_HEADER_BYTES {
                                    match tunnel.read(&mut byte) {
                                        Ok(1) => {
                                            buf.push(byte[0]);
                                            if buf.ends_with(b"\r\n\r\n") {
                                                let head = String::from_utf8_lossy(&buf);
                                                if head.starts_with("HTTP/1.1 200 ")
                                                    || head.starts_with("HTTP/1.0 200 ")
                                                {
                                                    return Ok(tunnel);
                                                }
                                                break;
                                            }
                                        }
                                        _ => break,
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    connect_addr(host, port)
}

/// Minimal RFC 3174 SHA-1 used exclusively for RFC 6455 `Sec-WebSocket-Accept`.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn expected_accept(ws_key: &str) -> String {
    let mut input = Vec::with_capacity(ws_key.len() + WS_GUID.len());
    input.extend_from_slice(ws_key.as_bytes());
    input.extend_from_slice(WS_GUID);
    base64::engine::general_purpose::STANDARD.encode(sha1_digest(&input))
}

fn write_masked_frame(stream: &mut dyn ReadWriteTimeout, opcode: u8, payload: &[u8]) -> io::Result<()> {
    let mut header = Vec::with_capacity(14 + payload.len());
    header.push(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        header.push(0x80 | (payload.len() as u8));
    } else {
        header.push(0x80 | 126);
        header.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    let mut mask = [0u8; 4];
    rand::rng().fill_bytes(&mut mask);
    header.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        header.push(b ^ mask[i & 3]);
    }
    stream.write_all(&header)?;
    stream.flush()
}

struct BufferedSocket {
    stream: Box<dyn ReadWriteTimeout>,
    buf: Vec<u8>,
    pos: usize,
}

impl BufferedSocket {
    fn fill_at_least(&mut self, needed: usize) -> io::Result<()> {
        while self.buf.len() - self.pos < needed {
            if self.pos > 0 && self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            } else if self.pos > 4096 {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
            let mut chunk = [0u8; 1024];
            let n = self.stream.read(&mut chunk)?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "socket closed"));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
        Ok(())
    }

    /// Reads one complete WebSocket frame if available, returning `WouldBlock`/`TimedOut`
    /// without losing buffered prefix bytes when no bytes arrive in the slice.
    fn read_frame(&mut self) -> io::Result<(u8, Vec<u8>)> {
        self.fill_at_least(2)?;
        // Once the frame header starts arriving, allow short completion reads.
        let b0 = self.buf[self.pos];
        let b1 = self.buf[self.pos + 1];
        let opcode = b0 & 0x0f;
        let masked = (b1 & 0x80) != 0;
        let mut header_len = 2usize;
        let mut payload_len = (b1 & 0x7f) as usize;
        if payload_len == 126 {
            header_len += 2;
            self.fill_at_least(header_len)?;
            payload_len = u16::from_be_bytes([
                self.buf[self.pos + 2],
                self.buf[self.pos + 3],
            ]) as usize;
        } else if payload_len == 127 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "oversized frame"));
        }
        if payload_len > MAX_FRAME_PAYLOAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "frame exceeds cap"));
        }
        let mask_len = if masked { 4 } else { 0 };
        let total = header_len + mask_len + payload_len;
        self.fill_at_least(total)?;
        let start = self.pos + header_len;
        let mut payload = self.buf[start + mask_len..start + mask_len + payload_len].to_vec();
        if masked {
            let mask = &self.buf[start..start + 4];
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
        self.pos += total;
        Ok((opcode, payload))
    }
}

pub(crate) fn wait_for_wake_blocking(cfg: &WakeConfig, stop: &AtomicBool) -> Result<WakeWaitOutcome> {
    if stop.load(Ordering::SeqCst) {
        return Ok(WakeWaitOutcome::Stopped);
    }
    let Some(credential) = cfg.device_credential.as_deref() else {
        return Ok(WakeWaitOutcome::Unsupported);
    };
    let parsed = Url::parse(&cfg.origin).map_err(|e| {
        entry_error("managed_origin_invalid", "Invalid managed origin.").caused_by(e)
    })?;
    let host = parsed.host_str().ok_or_else(|| {
        entry_error("managed_origin_invalid", "Managed origin has no host.")
    })?;
    let port = parsed.port_or_known_default().ok_or_else(|| {
        entry_error("managed_origin_invalid", "Managed origin has no port.")
    })?;

    let mut stream: Box<dyn ReadWriteTimeout> = match parsed.scheme() {
        "https" => {
            let tcp = connect_https_tcp(host, port).map_err(|e| {
                entry_error(
                    "managed_transport_unavailable",
                    "The managed wake connection failed.",
                )
                .caused_by(e)
            })?;
            let _ = tcp.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
            let _ = tcp.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
            let clean_host = host.trim_matches(|c| c == '[' || c == ']').to_string();
            let server_name = ServerName::try_from(clean_host).map_err(|e| {
                entry_error("managed_origin_invalid", "Invalid TLS server name.").caused_by(e)
            })?;
            let conn = rustls::ClientConnection::new(cfg.tls_config.clone(), server_name).map_err(|e| {
                entry_error("managed_transport_unavailable", "TLS initialization failed.")
                    .caused_by(e)
            })?;
            Box::new(rustls::StreamOwned::new(conn, tcp))
        }
        "http" if cfg.allow_loopback_http => {
            let tcp = connect_addr(host, port).map_err(|e| {
                entry_error(
                    "managed_transport_unavailable",
                    "The managed wake connection failed.",
                )
                .caused_by(e)
            })?;
            let _ = tcp.set_read_timeout(Some(HANDSHAKE_TIMEOUT));
            let _ = tcp.set_write_timeout(Some(HANDSHAKE_TIMEOUT));
            Box::new(tcp)
        }
        _ => return Ok(WakeWaitOutcome::Unsupported),
    };

    let mut key_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut key_bytes);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
    let authority = match parsed.port() {
        Some(explicit) => format!("{host}:{explicit}"),
        None => host.to_string(),
    };
    let req = format!(
        "GET /api/endpoints/worker/wake HTTP/1.1\r\n\
         Host: {authority}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Cache-Control: no-store\r\n\
         {DEVICE_CREDENTIAL_HEADER}: {credential}\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).map_err(|e| {
        entry_error("managed_transport_unavailable", "Failed to send wake upgrade.").caused_by(e)
    })?;
    stream.flush().map_err(|e| {
        entry_error("managed_transport_unavailable", "Failed to flush wake upgrade.").caused_by(e)
    })?;

    let mut raw = Vec::with_capacity(512);
    let header_end = loop {
        let mut chunk = [0u8; 512];
        let n = stream.read(&mut chunk).map_err(|e| {
            entry_error("managed_transport_unavailable", "Failed reading wake upgrade.")
                .caused_by(e)
        })?;
        if n == 0 {
            return Err(entry_error(
                "managed_transport_unavailable",
                "Wake upgrade closed before response.",
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(idx) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break idx + 4;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(entry_error(
                "managed_response_invalid",
                "Wake upgrade headers exceeded limit.",
            ));
        }
    };

    let head_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    if status == 404 || status == 405 {
        return Ok(WakeWaitOutcome::Unsupported);
    }
    if status != 101 {
        let mut content_len = 0usize;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0).min(4096);
                }
            }
        }
        let mut body = raw[header_end..].to_vec();
        while body.len() < content_len {
            let mut tmp = [0u8; 512];
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => body.extend_from_slice(&tmp[..n]),
            }
        }
        if status == 401 {
            return Err(entry_error(
                "managed_device_credential_invalid",
                "The managed device credential is not valid.",
            ));
        }
        if status == 403 {
            if let Ok(parsed_err) = serde_json::from_slice::<ManagedErrorBody>(&body) {
                if let Some(code) = parsed_err.code {
                    if code == "managed_device_credential_invalid"
                        || code == "managed_endpoint_revoked"
                    {
                        return Err(entry_error(
                            code,
                            parsed_err
                                .error
                                .unwrap_or_else(|| "Managed endpoint credential rejected.".into()),
                        ));
                    }
                }
            }
            return Ok(WakeWaitOutcome::Unsupported);
        }
        return Err(entry_error(
            "managed_transport_unavailable",
            "The managed wake endpoint is temporarily unavailable.",
        ));
    }

    let mut saw_upgrade = false;
    let mut saw_accept = false;
    let want_accept = expected_accept(&ws_key);
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket") {
                saw_upgrade = true;
            } else if k.eq_ignore_ascii_case("sec-websocket-accept") && v == want_accept {
                saw_accept = true;
            }
        }
    }
    if !saw_upgrade || !saw_accept {
        return Err(entry_error(
            "managed_response_invalid",
            "The WebSocket upgrade handshake was invalid.",
        ));
    }

    let trailing = raw[header_end..].to_vec();
    let _ = stream.set_read_timeout(Some(POLL_READ_SLICE));
    let mut sock = BufferedSocket {
        stream,
        buf: trailing,
        pos: 0,
    };

    let mut last_ping = Instant::now();
    let mut awaiting_pong_since: Option<Instant> = None;

    loop {
        if stop.load(Ordering::SeqCst) {
            let _ = write_masked_frame(&mut *sock.stream, 0x8, &1000u16.to_be_bytes());
            return Ok(WakeWaitOutcome::Stopped);
        }

        match sock.read_frame() {
            Ok((opcode, payload)) => {
                awaiting_pong_since = None;
                match opcode {
                    0x1 => {
                        let text = String::from_utf8_lossy(&payload);
                        if text == "pong" {
                            continue;
                        }
                        if text.contains("\"revoked\"") {
                            return Err(entry_error(
                                "managed_endpoint_revoked",
                                "The managed endpoint was revoked.",
                            ));
                        }
                        if text.contains("\"wake\"") {
                            let _ = write_masked_frame(&mut *sock.stream, 0x8, &1000u16.to_be_bytes());
                            return Ok(WakeWaitOutcome::Woken);
                        }
                    }
                    0x8 => {
                        if payload.len() >= 2 {
                            let code = u16::from_be_bytes([payload[0], payload[1]]);
                            if code == 4003 {
                                return Err(entry_error(
                                    "managed_endpoint_revoked",
                                    "The managed endpoint was revoked.",
                                ));
                            }
                        }
                        return Ok(WakeWaitOutcome::Disconnected);
                    }
                    0x9 if payload.len() <= 125 => {
                        let _ = write_masked_frame(&mut *sock.stream, 0xA, &payload);
                    }
                    0xA => {}
                    _ => {}
                }
            }
            Err(err)
                if err.kind() == io::ErrorKind::WouldBlock
                    || err.kind() == io::ErrorKind::TimedOut =>
            {
                if let Some(since) = awaiting_pong_since {
                    if since.elapsed() >= PONG_TIMEOUT {
                        return Ok(WakeWaitOutcome::Disconnected);
                    }
                } else if last_ping.elapsed() >= PING_INTERVAL {
                    if write_masked_frame(&mut *sock.stream, 0x1, b"ping").is_err() {
                        return Ok(WakeWaitOutcome::Disconnected);
                    }
                    last_ping = Instant::now();
                    awaiting_pong_since = Some(Instant::now());
                }
            }
            Err(_) => {
                return Ok(WakeWaitOutcome::Disconnected);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn test_cfg(origin: String) -> WakeConfig {
        WakeConfig {
            origin,
            device_credential: Some("mdev_test_credential".to_string()),
            tls_config: build_tls_config(None).unwrap(),
            allow_loopback_http: true,
        }
    }

    fn read_http_upgrade_key(stream: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).unwrap();
            buf.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&buf);
        for line in head.split("\r\n") {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                    return v.trim().to_string();
                }
            }
        }
        panic!("missing Sec-WebSocket-Key");
    }

    fn write_unmasked_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) {
        let mut frame = vec![0x80 | opcode, payload.len() as u8];
        frame.extend_from_slice(payload);
        stream.write_all(&frame).unwrap();
        stream.flush().unwrap();
    }

    #[test]
    fn websocket_wake_handles_pong_and_wakes_on_push() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let key = read_http_upgrade_key(&mut stream);
            let accept = expected_accept(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
            write_unmasked_frame(&mut stream, 0x1, b"pong");
            thread::sleep(Duration::from_millis(40));
            write_unmasked_frame(&mut stream, 0x1, br#"{"wake":1}"#);
        });

        let stop = AtomicBool::new(false);
        let out = wait_for_wake_blocking(&test_cfg(format!("http://{addr}")), &stop).unwrap();
        assert_eq!(out, WakeWaitOutcome::Woken);
        handle.join().unwrap();
    }

    #[test]
    fn websocket_wake_reads_coalesced_frame_in_upgrade_packet() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let key = read_http_upgrade_key(&mut stream);
            let accept = expected_accept(&key);
            let mut packet = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .into_bytes();
            let payload = br#"{"wake":1}"#;
            packet.push(0x81);
            packet.push(payload.len() as u8);
            packet.extend_from_slice(payload);
            stream.write_all(&packet).unwrap();
            stream.flush().unwrap();
        });

        let stop = AtomicBool::new(false);
        let out = wait_for_wake_blocking(&test_cfg(format!("http://{addr}")), &stop).unwrap();
        assert_eq!(out, WakeWaitOutcome::Woken);
        handle.join().unwrap();
    }

    #[test]
    fn websocket_wake_maps_4003_close_to_revocation_and_404_to_unsupported() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let key = read_http_upgrade_key(&mut stream);
            let accept = expected_accept(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            stream.write_all(resp.as_bytes()).unwrap();
            let mut close_payload = 4003u16.to_be_bytes().to_vec();
            close_payload.extend_from_slice(b"managed_endpoint_revoked");
            write_unmasked_frame(&mut stream, 0x8, &close_payload);

            let (mut stream2, _) = listener.accept().unwrap();
            let _ = read_http_upgrade_key(&mut stream2);
            stream2
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}")
                .unwrap();
        });

        let stop = AtomicBool::new(false);
        let err = wait_for_wake_blocking(&test_cfg(format!("http://{addr}")), &stop).unwrap_err();
        assert_eq!(err.code, "managed_endpoint_revoked");

        let out = wait_for_wake_blocking(&test_cfg(format!("http://{addr}")), &stop).unwrap();
        assert_eq!(out, WakeWaitOutcome::Unsupported);
        handle.join().unwrap();
    }
}

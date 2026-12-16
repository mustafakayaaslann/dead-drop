//! Tor ControlPort v3 ephemeral onion service management & strict SOCKS5 routing.
//!
//! Guarantees zero IP leakage by enforcing loopback-only local ControlPort, listener,
//! and SOCKS5 proxy addresses, and rejecting any non-`.onion` destination.

use crate::token::decode_v3_service_id;
use std::fmt;
use std::fs::OpenOptions;
use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_socks::tcp::Socks5Stream;
use zeroize::{Zeroize, Zeroizing};

/// Streams one Tor circuit may open to the room's onion service. Tor closes a circuit that
/// exceeds it (`MaxStreamsCloseCircuit`), so a single client cannot flood the host.
const MAX_STREAMS_PER_CIRCUIT: u32 = 8;

const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const TEARDOWN_TIMEOUT: Duration = Duration::from_millis(250);
const SOCKS_CONNECT_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Debug)]
pub enum TorError {
    NonLoopbackAddress {
        role: &'static str,
        addr: SocketAddr,
    },
    NonOnionDestination(String),
    ControlConnectFailed(std::io::Error),
    ControlTimeout,
    ProtocolError(String),
    AuthUnavailable(String),
    AuthRejected(String),
    OnionCreateFailed(String),
    SocksConnectFailed(String),
}

impl fmt::Display for TorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonLoopbackAddress { role, addr } => write!(
                f,
                "ZERO-IP-LEAK GUARD: {role} must be loopback (127.0.0.1 / ::1), refused {addr}"
            ),
            Self::NonOnionDestination(host) => write!(
                f,
                "ZERO-IP-LEAK GUARD: refused non-v3-onion destination '{host}'"
            ),
            Self::ControlConnectFailed(e) => {
                write!(f, "failed to reach Tor ControlPort: {e}")
            }
            Self::ControlTimeout => write!(f, "timed out communicating with Tor daemon"),
            Self::ProtocolError(msg) => write!(f, "Tor ControlPort protocol error: {msg}"),
            Self::AuthUnavailable(msg) => write!(f, "Tor ControlPort auth unavailable: {msg}"),
            Self::AuthRejected(msg) => write!(f, "Tor ControlPort authentication failed: {msg}"),
            Self::OnionCreateFailed(msg) => write!(f, "ADD_ONION failed: {msg}"),
            Self::SocksConnectFailed(msg) => write!(f, "Tor SOCKS5 connection failed: {msg}"),
        }
    }
}

impl std::error::Error for TorError {}

/// Ensures a socket address is strictly loopback (`127.0.0.1` or `::1`).
pub fn ensure_loopback(addr: SocketAddr, role: &'static str) -> Result<(), TorError> {
    if !addr.ip().is_loopback() {
        return Err(TorError::NonLoopbackAddress { role, addr });
    }
    Ok(())
}

/// Active ephemeral v3 onion service owned by the running process.
/// Keeping `control_stream` open ties the onion service's lifetime to this process.
pub struct TorHiddenService {
    service_id: Zeroizing<String>,
    control_stream: Option<TcpStream>,
}

impl TorHiddenService {
    /// Connects to the local Tor ControlPort, authenticates, and spins up a RAM-only
    /// ephemeral ED25519-V3 onion service forwarding `virtual_port` -> `127.0.0.1:<local_port>`.
    pub async fn create(
        control_addr: SocketAddr,
        local_listener_port: u16,
        virtual_port: u16,
        password: Option<&str>,
    ) -> Result<Self, TorError> {
        ensure_loopback(control_addr, "Tor ControlPort")?;
        if virtual_port == 0 || local_listener_port == 0 {
            return Err(TorError::OnionCreateFailed(
                "listener and virtual ports must be non-zero".into(),
            ));
        }

        let stream = timeout(CONTROL_TIMEOUT, TcpStream::connect(control_addr))
            .await
            .map_err(|_| TorError::ControlTimeout)?
            .map_err(TorError::ControlConnectFailed)?;

        let mut reader = BufReader::new(stream);

        // 1. Query PROTOCOLINFO to discover supported auth methods & cookie path.
        send_control_cmd(&mut reader, "PROTOCOLINFO 1\r\n").await?;
        let proto_lines = read_control_reply(&mut reader).await?;
        let proto_info = parse_protocol_info(&proto_lines)?;

        // 2. Authenticate (explicit password > NULL > COOKIE).
        let auth_cmd = build_auth_command(&proto_info, password)?;
        send_control_cmd(&mut reader, &auth_cmd).await?;
        drop(auth_cmd);
        let auth_reply = read_control_reply(&mut reader).await?;
        ensure_250_ok(&auth_reply).map_err(TorError::AuthRejected)?;

        // 3. Spin up ephemeral v3 onion service (private key discarded by Tor, never persisted).
        let add_cmd = format!(
            "ADD_ONION NEW:ED25519-V3 Flags=DiscardPK,MaxStreamsCloseCircuit MaxStreams={MAX_STREAMS_PER_CIRCUIT} Port={virtual_port},127.0.0.1:{local_listener_port}\r\n"
        );
        send_control_cmd(&mut reader, &add_cmd).await?;
        let add_reply = read_control_reply(&mut reader).await?;
        ensure_250_ok(&add_reply).map_err(TorError::OnionCreateFailed)?;

        let service_id = extract_service_id(&add_reply)?;
        if decode_v3_service_id(&service_id).is_err() {
            return Err(TorError::OnionCreateFailed(format!(
                "Tor returned invalid v3 ServiceID '{service_id}'"
            )));
        }

        let stream = reader.into_inner();
        Ok(Self {
            service_id: Zeroizing::new(service_id),
            control_stream: Some(stream),
        })
    }

    /// Returns the `<56-chars>.onion` hostname for this ephemeral room.
    pub fn onion_host(&self) -> String {
        format!("{}.onion", self.service_id.as_str())
    }

    /// Sends `DEL_ONION` and closes the ControlPort socket so Tor immediately tears down the service.
    pub async fn teardown(&mut self) {
        if let Some(mut stream) = self.control_stream.take() {
            let service_id = self.service_id.as_str().to_string();
            let _ = timeout(TEARDOWN_TIMEOUT, async {
                let del = format!("DEL_ONION {service_id}\r\nQUIT\r\n");
                let _ = stream.write_all(del.as_bytes()).await;
                let _ = stream.flush().await;
            })
            .await;
            drop(stream);
        }
        self.service_id.zeroize();
    }
}

impl Drop for TorHiddenService {
    fn drop(&mut self) {
        // Closing `control_stream` on drop causes Tor to immediately destroy non-detached ADD_ONION services.
        self.control_stream.take();
        self.service_id.zeroize();
    }
}

/// Connects to a `.onion` room strictly through the local Tor SOCKS5 proxy (no local DNS).
pub async fn connect_via_socks5(
    socks_addr: SocketAddr,
    onion_host: &str,
    virtual_port: u16,
) -> Result<TcpStream, TorError> {
    ensure_loopback(socks_addr, "Tor SOCKS5 proxy")?;

    let normalized = onion_host.trim().to_ascii_lowercase();
    if !normalized.ends_with(".onion") || decode_v3_service_id(&normalized).is_err() {
        return Err(TorError::NonOnionDestination(onion_host.to_string()));
    }

    let socks_stream = timeout(
        SOCKS_CONNECT_TIMEOUT,
        Socks5Stream::connect(socks_addr, (normalized.as_str(), virtual_port)),
    )
    .await
    .map_err(|_| TorError::ControlTimeout)?
    .map_err(|e| TorError::SocksConnectFailed(e.to_string()))?;

    Ok(socks_stream.into_inner())
}

#[derive(Default)]
struct ProtocolInfo {
    allows_null: bool,
    allows_cookie: bool,
    cookie_file: Option<String>,
}

async fn send_control_cmd(reader: &mut BufReader<TcpStream>, cmd: &str) -> Result<(), TorError> {
    timeout(CONTROL_TIMEOUT, async {
        reader.get_mut().write_all(cmd.as_bytes()).await?;
        reader.get_mut().flush().await
    })
    .await
    .map_err(|_| TorError::ControlTimeout)?
    .map_err(|e| TorError::ProtocolError(e.to_string()))
}

async fn read_control_reply(reader: &mut BufReader<TcpStream>) -> Result<Vec<String>, TorError> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        let bytes = timeout(CONTROL_TIMEOUT, reader.read_line(&mut line))
            .await
            .map_err(|_| TorError::ControlTimeout)?
            .map_err(|e| TorError::ProtocolError(e.to_string()))?;

        if bytes == 0 {
            return Err(TorError::ProtocolError(
                "ControlPort closed connection unexpectedly".into(),
            ));
        }

        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
        if trimmed.len() < 4 {
            return Err(TorError::ProtocolError(format!(
                "malformed ControlPort line: '{trimmed}'"
            )));
        }

        let sep = trimmed.as_bytes()[3];
        lines.push(trimmed);
        if sep == b' ' {
            break;
        }
    }
    Ok(lines)
}

fn ensure_250_ok(lines: &[String]) -> Result<(), String> {
    if let Some(last) = lines.last() {
        if last.starts_with("250 ") {
            return Ok(());
        }
    }
    Err(lines.join(" | "))
}

fn parse_protocol_info(lines: &[String]) -> Result<ProtocolInfo, TorError> {
    ensure_250_ok(lines).map_err(TorError::ProtocolError)?;

    let mut info = ProtocolInfo::default();
    for line in lines {
        if let Some(rest) = line.strip_prefix("250-AUTH ") {
            if let Some(methods_part) = rest.split_whitespace().find(|t| t.starts_with("METHODS="))
            {
                let methods = methods_part.trim_start_matches("METHODS=");
                for method in methods.split(',') {
                    match method {
                        "NULL" => info.allows_null = true,
                        "COOKIE" | "SAFECOOKIE" => info.allows_cookie = true,
                        _ => {}
                    }
                }
            }
            if let Some(idx) = rest.find("COOKIEFILE=\"") {
                let after = &rest[idx + "COOKIEFILE=\"".len()..];
                info.cookie_file = Some(unescape_quoted(after));
            }
        }
    }
    Ok(info)
}

fn unescape_quoted(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            '"' => break,
            other => out.push(other),
        }
    }
    out
}

fn build_auth_command(
    info: &ProtocolInfo,
    password: Option<&str>,
) -> Result<Zeroizing<String>, TorError> {
    if let Some(pw) = password {
        let mut escaped = Zeroizing::new(String::with_capacity(pw.len() + 20));
        escaped.push_str("AUTHENTICATE \"");
        for ch in pw.chars() {
            if ch == '\\' || ch == '"' {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
        escaped.push_str("\"\r\n");
        return Ok(escaped);
    }

    if info.allows_null {
        return Ok(Zeroizing::new("AUTHENTICATE\r\n".to_string()));
    }

    if info.allows_cookie {
        if let Some(cookie_path) = &info.cookie_file {
            match read_cookie_hex(Path::new(cookie_path)) {
                Ok(hex) => {
                    let mut cmd = Zeroizing::new(String::with_capacity(16 + hex.len()));
                    cmd.push_str("AUTHENTICATE ");
                    cmd.push_str(&hex);
                    cmd.push_str("\r\n");
                    return Ok(cmd);
                }
                Err(e) => {
                    return Err(TorError::AuthUnavailable(format!(
                        "failed reading Tor cookie '{cookie_path}': {e}. Add your user to 'debian-tor' (or pass --tor-password)."
                    )));
                }
            }
        }
    }

    Err(TorError::AuthUnavailable(
        "Tor ControlPort requires cookie permissions (add user to 'debian-tor') or --tor-password"
            .into(),
    ))
}

fn read_cookie_hex(path: &Path) -> Result<Zeroizing<String>, std::io::Error> {
    let mut file = OpenOptions::new().read(true).open(path)?;
    let mut raw = Zeroizing::new(Vec::with_capacity(32));
    file.read_to_end(&mut raw)?;

    let mut hex = Zeroizing::new(String::with_capacity(raw.len() * 2));
    for byte in raw.iter() {
        hex.push(hex_nibble(byte >> 4));
        hex.push(hex_nibble(byte & 0x0F));
    }
    Ok(hex)
}

fn hex_nibble(n: u8) -> char {
    match n {
        0..=9 => (b'0' + n) as char,
        10..=15 => (b'a' + (n - 10)) as char,
        _ => '0',
    }
}

fn extract_service_id(lines: &[String]) -> Result<String, TorError> {
    for line in lines {
        if let Some(id) = line.strip_prefix("250-ServiceID=") {
            return Ok(id.trim().to_ascii_lowercase());
        }
    }
    Err(TorError::OnionCreateFailed(
        "Tor reply did not include 250-ServiceID".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    const MOCK_ID: &str = "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd";

    #[test]
    fn loopback_guard_rejects_public_and_wildcard_addrs() {
        assert!(ensure_loopback("127.0.0.1:9050".parse().unwrap(), "SOCKS5").is_ok());
        assert!(ensure_loopback("[::1]:9051".parse().unwrap(), "ControlPort").is_ok());
        assert!(ensure_loopback("8.8.8.8:9050".parse().unwrap(), "SOCKS5").is_err());
        assert!(ensure_loopback("0.0.0.0:9051".parse().unwrap(), "ControlPort").is_err());
    }

    #[tokio::test]
    async fn socks5_rejects_clearnet_hosts() {
        let socks: SocketAddr = "127.0.0.1:9050".parse().unwrap();
        let err = connect_via_socks5(socks, "example.com", 80)
            .await
            .unwrap_err();
        assert!(matches!(err, TorError::NonOnionDestination(_)));
    }

    #[tokio::test]
    async fn mock_control_port_add_and_del_onion() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(sock);
            let mut line = String::new();

            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, "PROTOCOLINFO 1\r\n");
            reader
                .get_mut()
                .write_all(b"250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250 OK\r\n")
                .await
                .unwrap();

            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, "AUTHENTICATE\r\n");
            reader.get_mut().write_all(b"250 OK\r\n").await.unwrap();

            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert!(line
                .starts_with(
                    "ADD_ONION NEW:ED25519-V3 Flags=DiscardPK,MaxStreamsCloseCircuit MaxStreams=8 Port=9735,127.0.0.1:42000"
                ));
            let reply = format!("250-ServiceID={MOCK_ID}\r\n250 OK\r\n");
            reader.get_mut().write_all(reply.as_bytes()).await.unwrap();

            line.clear();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, format!("DEL_ONION {MOCK_ID}\r\n"));
        });

        let mut svc = TorHiddenService::create(addr, 42000, 9735, None)
            .await
            .unwrap();
        assert_eq!(svc.onion_host(), format!("{MOCK_ID}.onion"));
        svc.teardown().await;

        server.await.unwrap();
    }
}

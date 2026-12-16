//! Tor ControlPort v3 ephemeral onion service management & strict SOCKS5 routing.
//!
//! Guarantees zero IP leakage by enforcing loopback-only local ControlPort, listener,
//! and SOCKS5 proxy addresses, and rejecting any non-`.onion` destination.

use crate::token::decode_v3_service_id;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use std::fmt;
use std::fs::File;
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

/// Tor's control cookie is always exactly 32 bytes.
const COOKIE_LEN: usize = 32;
const SAFECOOKIE_SERVER_KEY: &[u8] = b"Tor safe cookie authentication server-to-controller hash";
const SAFECOOKIE_CLIENT_KEY: &[u8] = b"Tor safe cookie authentication controller-to-server hash";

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

        // 2. Authenticate (SAFECOOKIE > explicit password > NULL).
        authenticate(&mut reader, &proto_info, password).await?;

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
    allows_safecookie: bool,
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
                        // Plain COOKIE sends the cookie itself to whoever is listening, so a
                        // fake ControlPort could steal it (or any file it names). Only the
                        // challenge-response SAFECOOKIE method is used.
                        "SAFECOOKIE" => info.allows_safecookie = true,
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

/// Authenticates to the ControlPort.
///
/// SAFECOOKIE is preferred: the ControlPort must first prove that it can read the cookie
/// (by sending the right server hash), and only then do we send our own hash. A program
/// impersonating Tor on the port therefore learns nothing about the cookie file, and a
/// `COOKIEFILE` pointing at some other file is refused unless it is exactly 32 bytes.
async fn authenticate(
    reader: &mut BufReader<TcpStream>,
    info: &ProtocolInfo,
    password: Option<&str>,
) -> Result<(), TorError> {
    let mut cookie_err = None;
    if info.allows_safecookie {
        match info
            .cookie_file
            .as_deref()
            .map(|p| read_cookie(Path::new(p)))
        {
            Some(Ok(cookie)) => return safecookie_auth(reader, &cookie).await,
            Some(Err(e)) => {
                cookie_err = Some(format!(
                    "cannot use Tor cookie '{}': {e}",
                    info.cookie_file.as_deref().unwrap_or_default()
                ))
            }
            None => {}
        }
    }

    let cmd = if let Some(pw) = password {
        let mut escaped = Zeroizing::new(String::with_capacity(pw.len() + 20));
        escaped.push_str("AUTHENTICATE \"");
        for ch in pw.chars() {
            if ch == '\\' || ch == '"' {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
        escaped.push_str("\"\r\n");
        escaped
    } else if info.allows_null {
        Zeroizing::new("AUTHENTICATE\r\n".to_string())
    } else {
        let hint = cookie_err.map(|e| format!("{e}. ")).unwrap_or_default();
        return Err(TorError::AuthUnavailable(format!(
            "{hint}Tor ControlPort needs SAFECOOKIE (add your user to the Tor group, e.g. 'debian-tor') or --ask-tor-password"
        )));
    };
    send_control_cmd(reader, &cmd).await?;
    drop(cmd);
    let reply = read_control_reply(reader).await?;
    ensure_250_ok(&reply).map_err(TorError::AuthRejected)
}

fn safecookie_hmac(
    key: &[u8],
    cookie: &[u8; COOKIE_LEN],
    client: &[u8],
    server: &[u8],
) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(cookie);
    mac.update(client);
    mac.update(server);
    mac
}

async fn safecookie_auth(
    reader: &mut BufReader<TcpStream>,
    cookie: &[u8; COOKIE_LEN],
) -> Result<(), TorError> {
    let mut client_nonce = [0u8; 32];
    OsRng.fill_bytes(&mut client_nonce);
    send_control_cmd(
        reader,
        &format!("AUTHCHALLENGE SAFECOOKIE {}\r\n", hex_encode(&client_nonce)),
    )
    .await?;
    let reply = read_control_reply(reader).await?;
    ensure_250_ok(&reply).map_err(TorError::AuthRejected)?;

    let line = reply.last().map(String::as_str).unwrap_or_default();
    let field = |name: &str| -> Option<Vec<u8>> {
        line.split_whitespace()
            .find_map(|t| t.strip_prefix(name))
            .and_then(hex_decode)
    };
    let (Some(server_hash), Some(server_nonce)) = (field("SERVERHASH="), field("SERVERNONCE="))
    else {
        return Err(TorError::ProtocolError(
            "malformed AUTHCHALLENGE reply".into(),
        ));
    };
    if server_nonce.len() != 32 {
        return Err(TorError::ProtocolError("bad SERVERNONCE length".into()));
    }

    // The ControlPort proves it knows the cookie before we reveal anything derived from it.
    safecookie_hmac(SAFECOOKIE_SERVER_KEY, cookie, &client_nonce, &server_nonce)
        .verify_slice(&server_hash)
        .map_err(|_| {
            TorError::AuthRejected(
                "ControlPort failed the SAFECOOKIE server check: it is not the Tor that owns this cookie"
                    .into(),
            )
        })?;

    let client_hash = Zeroizing::new(
        safecookie_hmac(SAFECOOKIE_CLIENT_KEY, cookie, &client_nonce, &server_nonce)
            .finalize()
            .into_bytes()
            .to_vec(),
    );
    let mut cmd = Zeroizing::new(String::with_capacity(80));
    cmd.push_str("AUTHENTICATE ");
    cmd.push_str(&hex_encode(&client_hash));
    cmd.push_str("\r\n");
    send_control_cmd(reader, &cmd).await?;
    let reply = read_control_reply(reader).await?;
    ensure_250_ok(&reply).map_err(TorError::AuthRejected)
}

/// Reads Tor's control cookie, refusing anything that is not a regular file of exactly 32
/// bytes, and never reading more than 33 bytes (so `/dev/zero` or a FIFO cannot hang us).
fn read_cookie(path: &Path) -> Result<Zeroizing<[u8; COOKIE_LEN]>, std::io::Error> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() != COOKIE_LEN as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a 32-byte regular file",
        ));
    }
    let mut raw = Zeroizing::new(Vec::with_capacity(COOKIE_LEN + 1));
    file.take(COOKIE_LEN as u64 + 1).read_to_end(&mut raw)?;
    if raw.len() != COOKIE_LEN {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "cookie is not 32 bytes",
        ));
    }
    let mut cookie = Zeroizing::new([0u8; COOKIE_LEN]);
    cookie.copy_from_slice(&raw);
    Ok(cookie)
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0F) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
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

    fn temp_cookie(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("dd-test-{}-{name}", std::process::id()));
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// Runs a fake ControlPort that offers SAFECOOKIE with `cookie_path` and answers the
    /// challenge using `server_cookie`. Returns what the client sent after AUTHCHALLENGE.
    async fn run_safecookie_mock(
        cookie_path: &Path,
        server_cookie: [u8; 32],
    ) -> (Result<TorHiddenService, TorError>, Vec<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let proto = format!(
            "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=COOKIE,SAFECOOKIE COOKIEFILE=\"{}\"\r\n250 OK\r\n",
            cookie_path.display().to_string().replace('\\', "\\\\")
        );
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(sock);
            let mut seen = Vec::new();
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            reader.get_mut().write_all(proto.as_bytes()).await.unwrap();

            line.clear();
            if reader.read_line(&mut line).await.unwrap() == 0 {
                return seen;
            }
            let client_nonce = hex_decode(line.trim().rsplit(' ').next().unwrap()).unwrap();
            seen.push(line.clone());
            let server_nonce = [0x5A; 32];
            let hash = safecookie_hmac(
                SAFECOOKIE_SERVER_KEY,
                &server_cookie,
                &client_nonce,
                &server_nonce,
            )
            .finalize()
            .into_bytes();
            let reply = format!(
                "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
                hex_encode(&hash),
                hex_encode(&server_nonce)
            );
            reader.get_mut().write_all(reply.as_bytes()).await.unwrap();

            loop {
                line.clear();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return seen;
                }
                seen.push(line.clone());
                if line.starts_with("AUTHENTICATE ") {
                    let expected = safecookie_hmac(
                        SAFECOOKIE_CLIENT_KEY,
                        &server_cookie,
                        &client_nonce,
                        &server_nonce,
                    )
                    .finalize()
                    .into_bytes();
                    assert_eq!(
                        line.trim(),
                        format!("AUTHENTICATE {}", hex_encode(&expected))
                    );
                    reader.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                } else if line.starts_with("ADD_ONION") {
                    let reply = format!("250-ServiceID={MOCK_ID}\r\n250 OK\r\n");
                    reader.get_mut().write_all(reply.as_bytes()).await.unwrap();
                }
            }
        });
        let res = TorHiddenService::create(addr, 42000, 9735, None).await;
        let res = res.map(|mut s| {
            s.control_stream.take();
            s
        });
        (res, server.await.unwrap())
    }

    #[tokio::test]
    async fn safecookie_authenticates_with_genuine_tor() {
        let cookie = [0x42; 32];
        let path = temp_cookie("good", &cookie);
        let (res, seen) = run_safecookie_mock(&path, cookie).await;
        std::fs::remove_file(&path).unwrap();
        assert!(res.is_ok(), "{:?}", res.err());
        assert!(seen[0].starts_with("AUTHCHALLENGE SAFECOOKIE "));
        assert!(seen.iter().any(|l| l.starts_with("AUTHENTICATE ")));
    }

    /// A program impersonating Tor cannot produce the server hash, so it never gets ours.
    #[tokio::test]
    async fn safecookie_refuses_fake_control_port() {
        let path = temp_cookie("fake", &[0x42; 32]);
        let (res, seen) = run_safecookie_mock(&path, [0x00; 32]).await;
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(res, Err(TorError::AuthRejected(_))));
        assert!(!seen.iter().any(|l| l.starts_with("AUTHENTICATE")));
    }

    /// A COOKIEFILE that names some other file (wrong size) is never read or sent.
    #[tokio::test]
    async fn cookie_file_must_be_exactly_32_bytes() {
        let path = temp_cookie("big", &[0x42; 400]);
        let (res, seen) = run_safecookie_mock(&path, [0x42; 32]).await;
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(res, Err(TorError::AuthUnavailable(_))));
        assert!(seen.is_empty());
        assert!(read_cookie(Path::new("/dev/zero")).is_err() || cfg!(windows));
    }

    #[test]
    fn plain_cookie_method_is_not_used() {
        let info = parse_protocol_info(&[
            "250-PROTOCOLINFO 1".into(),
            "250-AUTH METHODS=COOKIE COOKIEFILE=\"/home/u/.ssh/id_ed25519\"".into(),
            "250 OK".into(),
        ])
        .unwrap();
        assert!(!info.allows_safecookie && !info.allows_null);
    }
}

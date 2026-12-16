//! Compact Room Key bundling for offline handoff (Base58, terminal ASCII QR, USB `.key` file).
//!
//! Binary layout (74 bytes total -> ~101 Base58 chars):
//! - `[0]`      version (`0x01`)
//! - `[1..36]`  35-byte raw v3 `.onion` service ID (56 RFC 4648 Base32 chars)
//! - `[36..38]` virtual onion port (`u16` big-endian)
//! - `[38..70]` 32-byte `RoomSecret`
//! - `[70..74]` 4-byte SHA-256 checksum over bytes `0..70`

use crate::crypto::{RoomSecret, KEY_LEN};
use qrcode::render::unicode;
use qrcode::{EcLevel, QrCode};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_ONION_PORT: u16 = 9735;
const TOKEN_VERSION: u8 = 0x01;
const ONION_RAW_LEN: usize = 35;
const ONION_B32_LEN: usize = 56;
const TOKEN_BIN_LEN: usize = 1 + ONION_RAW_LEN + 2 + KEY_LEN + 4; // 74 bytes
const MAX_KEY_FILE_BYTES: u64 = 4096;

#[derive(Debug)]
pub enum TokenError {
    InvalidOnionAddress(String),
    InvalidBase58,
    InvalidTokenLength(usize),
    UnsupportedVersion(u8),
    InvalidPort,
    ChecksumMismatch,
    QrRenderFailed(String),
    FileTooLarge,
    FileExists,
    NotRegularFile,
    ClipboardUnavailable(String),
    Io(std::io::Error),
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOnionAddress(msg) => write!(f, "invalid v3 .onion address: {msg}"),
            Self::InvalidBase58 => write!(f, "invalid Base58 Room Key token"),
            Self::InvalidTokenLength(n) => {
                write!(
                    f,
                    "invalid Room Key byte length ({n}, expected {TOKEN_BIN_LEN})"
                )
            }
            Self::UnsupportedVersion(v) => write!(f, "unsupported Room Key version: 0x{v:02x}"),
            Self::InvalidPort => write!(f, "Room Key virtual port cannot be 0"),
            Self::ChecksumMismatch => write!(f, "Room Key checksum failed (corrupted token)"),
            Self::QrRenderFailed(e) => write!(f, "QR generation failed: {e}"),
            Self::FileTooLarge => write!(f, "key file exceeds maximum expected size"),
            Self::FileExists => write!(
                f,
                "file already exists (refusing to overwrite; pick a new file name)"
            ),
            Self::NotRegularFile => write!(f, "not a regular file"),
            Self::ClipboardUnavailable(msg) => write!(f, "clipboard unavailable: {msg}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for TokenError {}

impl From<std::io::Error> for TokenError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Decodes a 56-character RFC 4648 Base32 v3 `.onion` service ID into 35 raw bytes.
pub fn decode_v3_service_id(onion_or_id: &str) -> Result<[u8; ONION_RAW_LEN], TokenError> {
    let trimmed = onion_or_id.trim().to_ascii_lowercase();
    let id = trimmed.strip_suffix(".onion").unwrap_or(&trimmed);

    if id.len() != ONION_B32_LEN {
        return Err(TokenError::InvalidOnionAddress(format!(
            "expected {ONION_B32_LEN}-char v3 service ID, got {} chars",
            id.len()
        )));
    }

    let mut out = [0u8; ONION_RAW_LEN];
    let mut bit_buf: u16 = 0;
    let mut bit_count: u8 = 0;
    let mut out_idx: usize = 0;

    for ch in id.bytes() {
        let val: u8 = match ch {
            b'a'..=b'z' => ch - b'a',
            b'2'..=b'7' => 26 + (ch - b'2'),
            _ => {
                return Err(TokenError::InvalidOnionAddress(format!(
                    "invalid base32 character '{}'",
                    ch as char
                )))
            }
        };
        bit_buf = (bit_buf << 5) | u16::from(val);
        bit_count += 5;
        while bit_count >= 8 {
            bit_count -= 8;
            out[out_idx] = ((bit_buf >> bit_count) & 0xFF) as u8;
            out_idx += 1;
        }
    }

    debug_assert_eq!(bit_count, 0);
    debug_assert_eq!(out_idx, ONION_RAW_LEN);
    Ok(out)
}

/// Encodes 35 raw bytes into a 56-character lowercase RFC 4648 Base32 v3 service ID.
pub fn encode_v3_service_id(raw: &[u8; ONION_RAW_LEN]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity(ONION_B32_LEN);
    let mut bit_buf: u16 = 0;
    let mut bit_count: u8 = 0;

    for &byte in raw {
        bit_buf = (bit_buf << 8) | u16::from(byte);
        bit_count += 8;
        while bit_count >= 5 {
            bit_count -= 5;
            let idx = ((bit_buf >> bit_count) & 0x1F) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    debug_assert_eq!(bit_count, 0);
    debug_assert_eq!(out.len(), ONION_B32_LEN);
    out
}

/// Bundle holding an ephemeral `.onion` address, virtual port, and 256-bit `RoomSecret`.
#[derive(Clone)]
pub struct RoomToken {
    pub onion_host: String,
    pub virtual_port: u16,
    pub room_secret: RoomSecret,
}

impl RoomToken {
    /// Creates and validates a `RoomToken` for a v3 onion host.
    pub fn new(
        onion_or_id: &str,
        virtual_port: u16,
        room_secret: RoomSecret,
    ) -> Result<Self, TokenError> {
        if virtual_port == 0 {
            return Err(TokenError::InvalidPort);
        }
        let raw = decode_v3_service_id(onion_or_id)?;
        let normalized = encode_v3_service_id(&raw);
        Ok(Self {
            onion_host: format!("{normalized}.onion"),
            virtual_port,
            room_secret,
        })
    }

    /// Returns a shoulder-surf-resistant masked onion identifier for the status bar.
    pub fn masked_onion(&self) -> String {
        let id = self
            .onion_host
            .strip_suffix(".onion")
            .unwrap_or(&self.onion_host);
        if id.len() >= 8 {
            format!("{}..{}.onion", &id[..4], &id[id.len() - 4..])
        } else {
            self.onion_host.clone()
        }
    }

    /// Encodes the bundle into a compact Base58 string kept in a zeroizing buffer.
    pub fn encode_base58(&self) -> Result<Zeroizing<String>, TokenError> {
        let raw_onion = decode_v3_service_id(&self.onion_host)?;
        let mut buf = Zeroizing::new([0u8; TOKEN_BIN_LEN]);

        buf[0] = TOKEN_VERSION;
        buf[1..36].copy_from_slice(&raw_onion);
        buf[36..38].copy_from_slice(&self.virtual_port.to_be_bytes());
        buf[38..70].copy_from_slice(self.room_secret.as_bytes());

        let digest = Sha256::digest(&buf[0..70]);
        buf[70..74].copy_from_slice(&digest[0..4]);

        Ok(Zeroizing::new(bs58::encode(&*buf).into_string()))
    }

    /// Decodes a Base58 Room Key bundle and verifies its version and SHA-256 checksum.
    pub fn decode_base58(token_str: &str) -> Result<Self, TokenError> {
        let cleaned = token_str.trim();
        let decoded = Zeroizing::new(
            bs58::decode(cleaned)
                .into_vec()
                .map_err(|_| TokenError::InvalidBase58)?,
        );

        if decoded.len() != TOKEN_BIN_LEN {
            return Err(TokenError::InvalidTokenLength(decoded.len()));
        }
        if decoded[0] != TOKEN_VERSION {
            return Err(TokenError::UnsupportedVersion(decoded[0]));
        }

        let expected_digest = Sha256::digest(&decoded[0..70]);
        if decoded[70..74] != expected_digest[0..4] {
            return Err(TokenError::ChecksumMismatch);
        }

        let mut raw_onion = [0u8; ONION_RAW_LEN];
        raw_onion.copy_from_slice(&decoded[1..36]);
        let service_id = encode_v3_service_id(&raw_onion);

        let virtual_port = u16::from_be_bytes([decoded[36], decoded[37]]);
        if virtual_port == 0 {
            return Err(TokenError::InvalidPort);
        }

        let mut secret_bytes = [0u8; KEY_LEN];
        secret_bytes.copy_from_slice(&decoded[38..70]);
        let room_secret = RoomSecret::from_bytes(secret_bytes);
        secret_bytes.zeroize();

        Ok(Self {
            onion_host: format!("{service_id}.onion"),
            virtual_port,
            room_secret,
        })
    }

    /// Generates the Base58 string and compact Unicode `Dense1x2` QR lines for terminal display.
    pub fn render_qr(&self) -> Result<(Zeroizing<String>, Vec<String>), TokenError> {
        let b58 = self.encode_base58()?;
        let code = QrCode::with_error_correction_level(b58.as_bytes(), EcLevel::L)
            .map_err(|e| TokenError::QrRenderFailed(e.to_string()))?;

        // On a dark terminal with green foreground text, inverted module polarity puts
        // bright ink on the quiet-zone / light modules and black on dark modules.
        let rendered = code
            .render::<unicode::Dense1x2>()
            .dark_color(unicode::Dense1x2::Light)
            .light_color(unicode::Dense1x2::Dark)
            .quiet_zone(true)
            .build();

        let lines = rendered.lines().map(ToString::to_string).collect();
        Ok((b58, lines))
    }

    /// Explicitly exports the Room Key to a `.key` file (e.g. USB stick).
    /// This is the ONLY operation that touches the filesystem.
    ///
    /// The file must not exist yet (`O_EXCL`): that refuses symlinks and files someone else
    /// created in a shared directory, and guarantees the 0600 mode is applied on Unix.
    pub fn export_to_file(&self, path: &Path) -> Result<(), TokenError> {
        let b58 = self.encode_base58()?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                TokenError::FileExists
            } else {
                TokenError::Io(e)
            }
        })?;
        file.write_all(b58.as_bytes())?;
        file.write_all(b"\n")?;
        file.flush()?;
        Ok(())
    }

    /// Loads a Room Key from a `.key` file into a zeroizing buffer.
    ///
    /// Only regular files are accepted (checked before opening, so a FIFO cannot block us),
    /// and at most `MAX_KEY_FILE_BYTES + 1` bytes are ever read (so `/dev/zero` cannot
    /// exhaust memory even if the file changes between the check and the read).
    pub fn load_from_file(path: &Path) -> Result<Self, TokenError> {
        if !fs::metadata(path)?.is_file() {
            return Err(TokenError::NotRegularFile);
        }
        let file = OpenOptions::new().read(true).open(path)?;
        if !file.metadata()?.is_file() {
            return Err(TokenError::NotRegularFile);
        }
        let mut buf = Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE_BYTES as usize + 1));
        file.take(MAX_KEY_FILE_BYTES + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_KEY_FILE_BYTES {
            return Err(TokenError::FileTooLarge);
        }

        let text = std::str::from_utf8(&buf).map_err(|_| TokenError::InvalidBase58)?;
        Self::decode_base58(text)
    }
}

/// Copies `text` to the system clipboard by piping via `stdin` (never via CLI args).
/// Returns the name of the clipboard backend used.
pub fn set_system_clipboard(text: &str) -> Result<&'static str, TokenError> {
    #[cfg(target_os = "windows")]
    {
        if run_clipboard_cmd("clip", &[], text) {
            return Ok("clip.exe");
        }
        Err(TokenError::ClipboardUnavailable(
            "clip.exe failed".to_string(),
        ))
    }

    #[cfg(not(target_os = "windows"))]
    {
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            if text.is_empty() && run_clipboard_cmd("wl-copy", &["--clear"], "") {
                return Ok("wl-copy");
            }
            if run_clipboard_cmd("wl-copy", &[], text) {
                return Ok("wl-copy");
            }
        }
        if run_clipboard_cmd("xclip", &["-selection", "clipboard"], text) {
            return Ok("xclip");
        }
        if text.is_empty() && run_clipboard_cmd("xsel", &["--clipboard", "--clear"], "") {
            return Ok("xsel");
        }
        if run_clipboard_cmd("xsel", &["--clipboard", "--input"], text) {
            return Ok("xsel");
        }
        if run_clipboard_cmd("wl-copy", &[], text) {
            return Ok("wl-copy");
        }
        if run_clipboard_cmd("pbcopy", &[], text) {
            return Ok("pbcopy");
        }
        Err(TokenError::ClipboardUnavailable(
            "no clipboard tool found (install xclip, xsel, or wl-clipboard on Kali)".to_string(),
        ))
    }
}

/// Best-effort overwrite & clear of the system clipboard to defeat clipboard history caches.
pub fn wipe_system_clipboard() {
    let _ = set_system_clipboard("---");
    let _ = set_system_clipboard("");
}

fn run_clipboard_cmd(program: &str, args: &[&str], input: &str) -> bool {
    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return false,
    };

    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(input.as_bytes()).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
        let _ = stdin.flush();
    }

    let deadline = Instant::now() + Duration::from_millis(400);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    // Selection managers like xclip may fork/stay alive if stdout wasn't closed early;
                    // treat a live spawned process whose stdin wrote cleanly as success.
                    return true;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => return false,
        }
    }
}

impl Zeroize for RoomToken {
    fn zeroize(&mut self) {
        self.onion_host.zeroize();
        self.virtual_port.zeroize();
        self.room_secret.zeroize();
    }
}

impl Drop for RoomToken {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for RoomToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomToken")
            .field("onion_host", &self.masked_onion())
            .field("virtual_port", &self.virtual_port)
            .field("room_secret", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_ID: &str = "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd";

    #[test]
    fn v3_base32_roundtrip_and_validation() {
        let raw = decode_v3_service_id(&format!("{SAMPLE_ID}.onion")).unwrap();
        let reencoded = encode_v3_service_id(&raw);
        assert_eq!(reencoded, SAMPLE_ID);

        assert!(decode_v3_service_id("short.onion").is_err());
        assert!(decode_v3_service_id(&format!("{}1.onion", &SAMPLE_ID[..55])).is_err());
    }

    #[test]
    fn base58_bundle_roundtrip_and_checksum() {
        let secret = RoomSecret::generate();
        let token = RoomToken::new(SAMPLE_ID, DEFAULT_ONION_PORT, secret.clone()).unwrap();
        let b58 = token.encode_base58().unwrap();

        let decoded = RoomToken::decode_base58(&b58).unwrap();
        assert_eq!(decoded.onion_host, format!("{SAMPLE_ID}.onion"));
        assert_eq!(decoded.virtual_port, DEFAULT_ONION_PORT);
        assert_eq!(decoded.room_secret, secret);

        // Corrupt one character to trigger checksum failure.
        let mut tampered = b58.as_str().to_string();
        let last = tampered.pop().unwrap();
        tampered.push(if last == '1' { '2' } else { '1' });
        assert!(RoomToken::decode_base58(&tampered).is_err());
    }

    #[test]
    fn qr_render_produces_lines() {
        let secret = RoomSecret::generate();
        let token = RoomToken::new(SAMPLE_ID, DEFAULT_ONION_PORT, secret).unwrap();
        let (b58, lines) = token.render_qr().unwrap();
        assert!(!b58.is_empty());
        assert!(lines.len() > 10);
    }

    #[test]
    fn export_and_load_file_roundtrip() {
        let mut temp_path = std::env::temp_dir();
        temp_path.push(format!("dead-drop-test-{}.key", std::process::id()));

        let secret = RoomSecret::generate();
        let token = RoomToken::new(SAMPLE_ID, 9740, secret.clone()).unwrap();
        token.export_to_file(&temp_path).unwrap();

        let loaded = RoomToken::load_from_file(&temp_path).unwrap();
        let _ = fs::remove_file(&temp_path);

        assert_eq!(loaded.onion_host, format!("{SAMPLE_ID}.onion"));
        assert_eq!(loaded.virtual_port, 9740);
        assert_eq!(loaded.room_secret, secret);
    }

    #[test]
    fn export_refuses_to_overwrite_and_load_rejects_bad_files() {
        let dir = std::env::temp_dir();
        let existing = dir.join(format!("dead-drop-test-exists-{}.key", std::process::id()));
        fs::write(&existing, b"someone else's file").unwrap();
        let token = RoomToken::new(SAMPLE_ID, 9740, RoomSecret::generate()).unwrap();
        assert!(matches!(
            token.export_to_file(&existing),
            Err(TokenError::FileExists)
        ));
        assert_eq!(fs::read(&existing).unwrap(), b"someone else's file");
        let _ = fs::remove_file(&existing);

        // Directories and oversized files are refused.
        assert!(matches!(
            RoomToken::load_from_file(&dir),
            Err(TokenError::NotRegularFile)
        ));
        let big = dir.join(format!("dead-drop-test-big-{}.key", std::process::id()));
        fs::write(&big, vec![b'1'; 10_000]).unwrap();
        assert!(matches!(
            RoomToken::load_from_file(&big),
            Err(TokenError::FileTooLarge)
        ));
        let _ = fs::remove_file(&big);

        #[cfg(unix)]
        assert!(matches!(
            RoomToken::load_from_file(Path::new("/dev/zero")),
            Err(TokenError::NotRegularFile)
        ));
    }
}

//! In-RAM TUI application state, OpSec timers (TTL & Dead Man's Switch),
//! slash command dispatcher, Decoy Mode (`Ctrl+B`), and `Ctrl+Q` Panic Wipe.

use crate::room::{
    sanitize_display_text, start_client_room, start_host_room, RoomCommand, RoomEvent,
    MAX_CHAT_BYTES,
};
use crate::token::{set_system_clipboard, wipe_system_clipboard, RoomToken};
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zeroize::{Zeroize, Zeroizing};

const MAX_SCROLLBACK: usize = 2000;
const CLIPBOARD_WIPE_SECS: u64 = 15;
/// Input box capacity. The buffer is allocated once at this size and never grows, so typing
/// a passphrase or Room Key never leaves reallocated copies of it in freed memory.
pub const MAX_INPUT_BYTES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    ChatOwn,
    ChatPeer,
    System,
    Security,
    Error,
    QrLine,
    TokenLine,
}

impl EntryKind {
    fn is_ephemeral_secret(self) -> bool {
        matches!(
            self,
            Self::ChatOwn | Self::ChatPeer | Self::QrLine | Self::TokenLine
        )
    }
}

/// Overwrites `slot` with `value`, zeroizing the old contents first.
fn replace_zeroizing(slot: &mut String, value: String) {
    slot.zeroize();
    *slot = value;
}

/// Like [`replace_zeroizing`], for optional strings.
fn replace_zeroizing_opt(slot: &mut Option<String>, value: Option<String>) {
    if let Some(old) = slot.as_mut() {
        old.zeroize();
    }
    *slot = value;
}

/// A room event tagged with the generation of the room that sent it.
pub type TaggedRoomEvent = (u64, RoomEvent);

/// Generation for events that are not tied to a room (e.g. the clipboard wipe notice).
const ANY_ROOM_GENERATION: u64 = u64::MAX;

/// A wall-clock jump this much larger than the monotonic clock's is treated as a suspend.
const SUSPEND_DETECT_SLACK: Duration = Duration::from_secs(2);

/// Single in-RAM chat or log entry; zeroized immediately when evicted, expired, or wiped.
pub struct ChatEntry {
    pub time: String,
    pub author: String,
    pub body: String,
    pub kind: EntryKind,
    pub expires_at: Option<Instant>,
}

impl ChatEntry {
    fn new(
        kind: EntryKind,
        author: impl Into<String>,
        body: impl Into<String>,
        expires_at: Option<Instant>,
    ) -> Self {
        Self {
            time: utc_hms_now(),
            author: author.into(),
            body: body.into(),
            kind,
            expires_at,
        }
    }
}

impl Zeroize for ChatEntry {
    fn zeroize(&mut self) {
        self.time.zeroize();
        self.author.zeroize();
        self.body.zeroize();
        self.expires_at = None;
    }
}

impl Drop for ChatEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppMode {
    Standby,
    Hosting,
    Connecting,
    Joined,
    Decoy,
}

pub struct AppConfig {
    pub control_addr: SocketAddr,
    pub socks_addr: SocketAddr,
    pub tor_password: Option<Zeroizing<String>>,
    pub passphrase: Option<Zeroizing<String>>,
    pub max_peers: Option<usize>,
    pub chaff_interval_ms: u64,
    pub ttl_secs: u64,
    pub idle_timeout_secs: u64,
}

pub struct AppState {
    pub control_addr: SocketAddr,
    pub socks_addr: SocketAddr,
    pub tor_password: Option<Zeroizing<String>>,
    pub passphrase: Option<Zeroizing<String>>,
    pub max_peers: Option<usize>,
    pub chaff_interval_ms: u64,
    pub ttl_secs: u64,
    pub idle_timeout_secs: u64,

    pub mode: AppMode,
    pub alias: String,
    pub masked_onion: Option<String>,
    pub active_token: Option<RoomToken>,
    pub locked: bool,
    pub peer_count: usize,
    pub has_passphrase: bool,
    pub tor_status: String,
    pub peer_sas: Vec<(String, String)>,

    pub input: String,
    pub cursor_char_idx: usize,
    pub chat_entries: VecDeque<ChatEntry>,
    pub scroll_from_bottom: usize,

    pub last_real_activity: Instant,
    pub decoy_tick: u64,
    /// Random per-activation seed so the fake process list is not the same every time.
    pub decoy_seed: u64,
    /// Highlighted row in the fake process list (moved with the arrow keys).
    pub decoy_selected: usize,

    pub should_quit: bool,
    pub panic_wiped: bool,

    room_cmd_tx: Option<mpsc::UnboundedSender<RoomCommand>>,
    room_task: Option<JoinHandle<()>>,
    room_evt_tx: mpsc::UnboundedSender<TaggedRoomEvent>,
    /// Bumped for every new room and every teardown; events from older rooms are ignored,
    /// so a late `Closed` from a previous room cannot tear down the current one.
    room_generation: u64,
    /// Last (monotonic, wall-clock) reading, used to notice time spent suspended.
    last_clock_check: Option<(Instant, SystemTime)>,
    /// Suspended time since the last key press, added to the idle time.
    idle_credit: Duration,
    clipboard_wipe_task: Option<JoinHandle<()>>,
    clipboard_dirty: bool,
}

impl AppState {
    pub fn new(config: AppConfig, room_evt_tx: mpsc::UnboundedSender<TaggedRoomEvent>) -> Self {
        let has_passphrase = config.passphrase.as_ref().is_some_and(|p| !p.is_empty());

        let mut app = Self {
            control_addr: config.control_addr,
            socks_addr: config.socks_addr,
            tor_password: config.tor_password,
            passphrase: config.passphrase,
            max_peers: config.max_peers,
            chaff_interval_ms: config.chaff_interval_ms,
            ttl_secs: config.ttl_secs,
            idle_timeout_secs: config.idle_timeout_secs,
            mode: AppMode::Standby,
            alias: "standby".to_string(),
            masked_onion: None,
            active_token: None,
            locked: false,
            peer_count: 0,
            has_passphrase,
            tor_status: "STANDBY".to_string(),
            peer_sas: Vec::new(),
            input: String::with_capacity(MAX_INPUT_BYTES),
            cursor_char_idx: 0,
            chat_entries: VecDeque::with_capacity(256),
            scroll_from_bottom: 0,
            last_real_activity: Instant::now(),
            decoy_tick: 0,
            decoy_seed: 0,
            decoy_selected: 0,
            should_quit: false,
            panic_wiped: false,
            room_cmd_tx: None,
            room_task: None,
            room_evt_tx,
            room_generation: 0,
            last_clock_check: None,
            idle_credit: Duration::ZERO,
            clipboard_wipe_task: None,
            clipboard_dirty: false,
        };

        app.push_entry(
            EntryKind::System,
            "SYS",
            "DEAD-DROP RAM-ONLY TERMINAL // X25519 PFS + RATCHET + CHAFF // STRICT TOR",
        );
        app.push_entry(
            EntryKind::System,
            "SYS",
            "Commands: /token [--copy] | /copy | /sas | /ttl <sec> | /export <path> | /lock | /unlock | /clear | Ctrl+B DECOY | Ctrl+Q WIPE",
        );
        app
    }

    pub fn push_entry(
        &mut self,
        kind: EntryKind,
        author: impl Into<String>,
        body: impl Into<String>,
    ) {
        self.push_entry_at(kind, author, body, Instant::now());
    }

    pub(crate) fn push_entry_at(
        &mut self,
        kind: EntryKind,
        author: impl Into<String>,
        body: impl Into<String>,
        now: Instant,
    ) {
        if self.chat_entries.len() >= MAX_SCROLLBACK {
            if let Some(mut old) = self.chat_entries.pop_front() {
                old.zeroize();
            }
        }
        let expires_at = if self.ttl_secs > 0 && kind.is_ephemeral_secret() {
            // checked_add: a huge TTL must not overflow `Instant` and panic.
            now.checked_add(Duration::from_secs(self.ttl_secs))
        } else {
            None
        };
        self.chat_entries
            .push_back(ChatEntry::new(kind, author, body, expires_at));
        if self.scroll_from_bottom > 0 {
            self.scroll_from_bottom = self.scroll_from_bottom.saturating_add(1);
        }
    }

    /// Formats the active Short Authentication String badge for the top status bar.
    pub fn status_bar_sas(&self) -> String {
        if self.peer_sas.is_empty() {
            "[NONE]".to_string()
        } else if self.peer_sas.len() == 1 {
            format!("[{}]", self.peer_sas[0].1)
        } else {
            format!("[{} +{}]", self.peer_sas[0].1, self.peer_sas.len() - 1)
        }
    }

    /// Spins up a fresh ephemeral v3 `.onion` room on local Tor ControlPort.
    pub async fn start_host(&mut self) {
        self.teardown_active_room(false).await;
        self.mode = AppMode::Connecting;
        replace_zeroizing(&mut self.alias, "anon-1".to_string());
        self.last_real_activity = Instant::now();
        replace_zeroizing(
            &mut self.tor_status,
            format!("BOOTING v3 ONION ({})...", self.control_addr),
        );
        self.push_entry(
            EntryKind::System,
            "TOR",
            format!(
                "Requesting ephemeral ED25519-V3 onion service via {}...",
                self.control_addr
            ),
        );

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let handle = start_host_room(
            self.control_addr,
            self.tor_password.clone(),
            self.passphrase.clone(),
            self.max_peers,
            self.chaff_interval_ms,
            cmd_rx,
            self.new_room_event_sender(),
        )
        .await;

        let _ = cmd_tx.send(RoomCommand::SetMessageTtl(self.ttl_secs));
        self.room_cmd_tx = Some(cmd_tx);
        self.room_task = Some(handle);
    }

    /// Starts a new room generation and returns the event sender for that room. Its events
    /// reach the UI tagged with the generation, so stale events can be recognised.
    fn new_room_event_sender(&mut self) -> mpsc::UnboundedSender<RoomEvent> {
        self.room_generation = self.room_generation.wrapping_add(1) % ANY_ROOM_GENERATION;
        let generation = self.room_generation;
        let outer = self.room_evt_tx.clone();
        let (tx, mut rx) = mpsc::unbounded_channel::<RoomEvent>();
        tokio::spawn(async move {
            while let Some(ev) = rx.recv().await {
                if outer.send((generation, ev)).is_err() {
                    break;
                }
            }
        });
        tx
    }

    /// Joins an ephemeral `.onion` room strictly via Tor SOCKS5 using a `RoomToken`.
    pub async fn start_join(&mut self, token: RoomToken) {
        self.teardown_active_room(false).await;
        self.mode = AppMode::Connecting;
        replace_zeroizing(&mut self.alias, "anon-?".to_string());
        self.last_real_activity = Instant::now();
        replace_zeroizing_opt(&mut self.masked_onion, Some(token.masked_onion()));
        replace_zeroizing(
            &mut self.tor_status,
            format!("SOCKS5 -> {}", token.masked_onion()),
        );
        self.active_token = Some(token.clone());

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let handle = start_client_room(
            self.socks_addr,
            token,
            self.passphrase.clone(),
            self.chaff_interval_ms,
            cmd_rx,
            self.new_room_event_sender(),
        )
        .await;

        let _ = cmd_tx.send(RoomCommand::SetMessageTtl(self.ttl_secs));
        self.room_cmd_tx = Some(cmd_tx);
        self.room_task = Some(handle);
    }

    /// Loads a `.key` file from disk/USB into RAM and joins via Tor SOCKS5.
    pub async fn start_join_file(&mut self, path: &Path) {
        match RoomToken::load_from_file(path) {
            Ok(token) => {
                self.push_entry(
                    EntryKind::System,
                    "USB",
                    format!("Loaded Room Key into RAM from '{}'.", path.display()),
                );
                self.start_join(token).await;
            }
            Err(e) => {
                self.push_entry(
                    EntryKind::Error,
                    "ERR",
                    format!("Failed to load Room Key '{}': {e}", path.display()),
                );
            }
        }
    }

    /// Processes a room event from the shared channel, ignoring events from rooms that have
    /// since been replaced or torn down.
    pub fn handle_tagged_room_event(&mut self, (generation, event): TaggedRoomEvent) {
        if generation == ANY_ROOM_GENERATION || generation == self.room_generation {
            self.handle_room_event(event);
        }
    }

    /// Processes async room lifecycle and chat events.
    pub fn handle_room_event(&mut self, event: RoomEvent) {
        if self.mode == AppMode::Decoy {
            return;
        }
        match event {
            RoomEvent::HostingStarted {
                token,
                alias,
                locked,
                peer_count,
                has_passphrase,
            } => {
                self.mode = AppMode::Hosting;
                replace_zeroizing(&mut self.alias, alias);
                self.locked = locked;
                self.peer_count = peer_count;
                self.has_passphrase = has_passphrase;
                self.clear_peer_sas();
                replace_zeroizing_opt(&mut self.masked_onion, Some(token.masked_onion()));
                replace_zeroizing(
                    &mut self.tor_status,
                    format!("HOST {}", token.masked_onion()),
                );
                self.active_token = Some(token);
                self.last_real_activity = Instant::now();

                self.push_entry(
                    EntryKind::Security,
                    "TOR",
                    format!(
                        "Ephemeral v3 room live at {}. Run /token (or /copy) to share key.",
                        self.masked_onion.as_deref().unwrap_or("?.onion")
                    ),
                );
            }
            RoomEvent::Joined {
                alias,
                masked_onion,
                locked,
                peer_count,
                has_passphrase,
                sas,
            } => {
                self.mode = AppMode::Joined;
                replace_zeroizing(&mut self.alias, alias.clone());
                replace_zeroizing_opt(&mut self.masked_onion, Some(masked_onion.clone()));
                self.locked = locked;
                self.peer_count = peer_count;
                self.has_passphrase = has_passphrase;
                self.clear_peer_sas();
                self.peer_sas.push(("host".to_string(), sas.clone()));
                replace_zeroizing(&mut self.tor_status, format!("TOR {masked_onion}"));
                self.last_real_activity = Instant::now();

                self.push_entry(
                    EntryKind::Security,
                    "ROOM",
                    format!(
                        "Connected via Tor as {alias} ({peer_count} in room). Verify SAS: {sas}"
                    ),
                );
            }
            RoomEvent::PeerSasList { peers } => {
                self.clear_peer_sas();
                self.peer_sas = peers;
            }
            RoomEvent::Chat { sender, text } => {
                // Incoming messages deliberately do NOT reset the Dead Man's Switch: other
                // participants chatting must not keep an unattended session alive.
                let kind = if sender == self.alias {
                    EntryKind::ChatOwn
                } else {
                    EntryKind::ChatPeer
                };
                // Last line of defence before the terminal: strip escapes and control chars.
                let safe_sender = sanitize_display_text(&sender);
                let safe_text = Zeroizing::new(sanitize_display_text(&text));
                self.push_entry(kind, safe_sender, safe_text.as_str());
            }
            RoomEvent::RoomState {
                locked,
                peer_count,
                notice,
            } => {
                self.locked = locked;
                self.peer_count = peer_count;
                if let Some(msg) = notice {
                    self.push_entry(EntryKind::Security, "LOCK", msg);
                }
            }
            RoomEvent::Notice { is_error, text } => {
                if text.starts_with("[CLIP]") {
                    self.clipboard_dirty = false;
                }
                let kind = if is_error {
                    EntryKind::Error
                } else {
                    EntryKind::System
                };
                let tag = if is_error { "ERR" } else { "NET" };
                self.push_entry(kind, tag, text);
            }
            RoomEvent::Closed { reason } => {
                let was_connecting_host =
                    self.mode == AppMode::Connecting && self.masked_onion.is_none();
                self.mode = AppMode::Standby;
                replace_zeroizing(&mut self.alias, "standby".to_string());
                self.locked = false;
                self.peer_count = 0;
                self.clear_peer_sas();
                replace_zeroizing(&mut self.tor_status, "STANDBY".to_string());
                self.room_cmd_tx = None;
                self.room_task = None;
                if let Some(mut tok) = self.active_token.take() {
                    tok.zeroize();
                }
                replace_zeroizing_opt(&mut self.masked_onion, None);

                self.push_entry(EntryKind::Error, "CLOSED", reason);
                if was_connecting_host {
                    self.push_entry(
                        EntryKind::System,
                        "TIP",
                        "Tor ControlPort unavailable for hosting? Use /join <TOKEN> or /join-file <path> via SOCKS5, or /host after enabling ControlPort 9051.",
                    );
                }
            }
        }
    }

    /// Records that the local user is present (any key press). Only this resets the
    /// Dead Man's Switch.
    pub fn note_local_activity(&mut self) {
        self.last_real_activity = Instant::now();
        self.idle_credit = Duration::ZERO;
    }

    /// Expires TTL-elapsed messages (zeroizing their RAM) and enforces the Dead Man's Switch.
    /// Returns `true` if the idle timeout triggered `panic_wipe()`.
    pub async fn check_timers(&mut self, now: Instant) -> bool {
        self.check_timers_at(now, SystemTime::now()).await
    }

    /// [`Self::check_timers`] with an explicit wall-clock reading.
    ///
    /// `Instant` does not advance while the machine is suspended on Linux and macOS, so a
    /// laptop closed with 25 s of TTL left would otherwise show the messages again hours
    /// later. Time the wall clock gained over the monotonic clock is counted as elapsed:
    /// message deadlines are pulled forward by it and it is added to the idle time.
    pub async fn check_timers_at(&mut self, now: Instant, wall: SystemTime) -> bool {
        if self.mode == AppMode::Decoy {
            self.decoy_tick = self.decoy_tick.wrapping_add(1);
            return false;
        }

        if let Some((last_mono, last_wall)) = self.last_clock_check {
            let mono = now.saturating_duration_since(last_mono);
            if let Some(gap) = wall
                .duration_since(last_wall)
                .ok()
                .and_then(|w| w.checked_sub(mono))
                .filter(|gap| *gap > SUSPEND_DETECT_SLACK)
            {
                self.apply_suspend_gap(now, gap);
            }
        }
        self.last_clock_check = Some((now, wall));

        self.purge_expired_messages(now);

        if self.idle_timeout_secs > 0
            && now
                .saturating_duration_since(self.last_real_activity)
                .saturating_add(self.idle_credit)
                >= Duration::from_secs(self.idle_timeout_secs)
        {
            self.panic_wipe().await;
            return true;
        }
        false
    }

    /// Counts `gap` of suspended time as elapsed for TTLs and the idle timer.
    fn apply_suspend_gap(&mut self, now: Instant, gap: Duration) {
        self.idle_credit = self.idle_credit.saturating_add(gap);
        for entry in &mut self.chat_entries {
            if let Some(exp) = entry.expires_at {
                let remaining = exp.saturating_duration_since(now);
                entry.expires_at = Some(if remaining <= gap {
                    now
                } else {
                    now + (remaining - gap)
                });
            }
        }
    }

    /// Zeroizes and removes all expired entries whose TTL has elapsed at `now`.
    pub fn purge_expired_messages(&mut self, now: Instant) -> usize {
        let mut removed = 0usize;
        let mut kept = VecDeque::with_capacity(self.chat_entries.len());

        while let Some(mut entry) = self.chat_entries.pop_front() {
            if entry.expires_at.is_some_and(|exp| now >= exp) {
                entry.zeroize();
                removed += 1;
            } else {
                kept.push_back(entry);
            }
        }

        self.chat_entries = kept;
        if removed > 0 {
            self.scroll_from_bottom = self.scroll_from_bottom.saturating_sub(removed);
        }
        removed
    }

    /// Submits the current input box as a slash command or encrypted chat message.
    pub async fn submit_input(&mut self) {
        let raw = Zeroizing::new(std::mem::replace(
            &mut self.input,
            String::with_capacity(MAX_INPUT_BYTES),
        ));
        self.cursor_char_idx = 0;

        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return;
        }

        if trimmed.starts_with('/') {
            self.execute_command(trimmed).await;
            return;
        }

        match self.mode {
            AppMode::Hosting | AppMode::Joined => {
                let chunks = split_utf8_chunks(trimmed, MAX_CHAT_BYTES);
                if let Some(tx) = self.room_cmd_tx.clone() {
                    let mut sent_any = false;
                    for chunk in chunks {
                        let msg = Zeroizing::new(chunk);
                        if tx.send(RoomCommand::SendChat(msg.clone())).is_ok() {
                            let own_alias = self.alias.clone();
                            self.push_entry(EntryKind::ChatOwn, own_alias, msg.as_str());
                            sent_any = true;
                        } else {
                            self.push_entry(EntryKind::Error, "ERR", "Room channel closed.");
                            break;
                        }
                    }
                    if sent_any {
                        self.last_real_activity = Instant::now();
                        self.scroll_from_bottom = 0;
                    }
                }
            }
            AppMode::Connecting => {
                self.push_entry(
                    EntryKind::Error,
                    "WAIT",
                    "Tor circuit / room handshake still in progress...",
                );
            }
            AppMode::Standby => {
                self.push_entry(
                    EntryKind::Error,
                    "SYS",
                    "Not in a room. Use /host, /join <BASE58_TOKEN>, or /join-file <path>.",
                );
            }
            AppMode::Decoy => {}
        }
    }

    async fn execute_command(&mut self, cmd_line: &str) {
        let mut parts = cmd_line.splitn(2, char::is_whitespace);
        let cmd = parts.next().unwrap_or("");
        let arg = parts.next().unwrap_or("").trim();

        match cmd {
            "/help" => {
                self.push_entry(
                    EntryKind::System,
                    "HELP",
                    "/token [--copy]      Display Base58 Room Key + QR (opt: auto-wiping copy)",
                );
                self.push_entry(
                    EntryKind::System,
                    "HELP",
                    "/copy                Copy Room Key to clipboard & auto-wipe in 15s",
                );
                self.push_entry(
                    EntryKind::System,
                    "HELP",
                    "/sas                 List all connected peers with 3-word SAS codes",
                );
                self.push_entry(
                    EntryKind::System,
                    "HELP",
                    "/ttl [seconds|off]   Show or set self-destructing message TTL",
                );
                self.push_entry(
                    EntryKind::System,
                    "HELP",
                    "/export <path>       Write Room Key .key file (e.g. USB stick)",
                );
                self.push_entry(
                    EntryKind::System,
                    "HELP",
                    "/join <token> [psk]  Join room via Base58 token (+ optional passphrase)",
                );
                self.push_entry(
                    EntryKind::System,
                    "HELP",
                    "/join-file <p> [psk] Join room from .key file (+ optional passphrase)",
                );
                self.push_entry(
                    EntryKind::System,
                    "HELP",
                    "/host | /lock | /unlock | /passphrase [psk] | /clear | /quit",
                );
                self.push_entry(
                    EntryKind::System,
                    "HELP",
                    "Ctrl+B: Decoy Mode (wipe & fake htop) | Ctrl+Q: Panic Wipe & exit",
                );
            }
            "/token" => {
                let copy_also = matches!(arg, "--copy" | "-c");
                if !arg.is_empty() && !copy_also {
                    self.push_entry(EntryKind::Error, "ERR", "Usage: /token [--copy]");
                    return;
                }
                let Some(token) = self.active_token.clone() else {
                    self.push_entry(
                        EntryKind::Error,
                        "ERR",
                        "No active Room Key yet. Wait for Tor room startup or /host.",
                    );
                    return;
                };

                match token.render_qr() {
                    Ok((b58, qr_lines)) => {
                        self.push_entry(
                            EntryKind::Security,
                            "KEY",
                            "--- ROOM KEY BUNDLE (Base58 + QR) --- Run /clear after handoff ---",
                        );
                        self.push_entry(EntryKind::TokenLine, "B58", b58.as_str());
                        for line in qr_lines {
                            self.push_entry(EntryKind::QrLine, "QR", line);
                        }
                        if self.has_passphrase {
                            self.push_entry(
                                EntryKind::Security,
                                "PSK",
                                "Verbal passphrase active: peers must also enter the matching passphrase.",
                            );
                        }
                        self.scroll_from_bottom = 0;
                    }
                    Err(e) => {
                        self.push_entry(
                            EntryKind::Error,
                            "ERR",
                            format!("Failed rendering Room Key QR: {e}"),
                        );
                    }
                }
                if copy_also {
                    self.copy_token_to_clipboard().await;
                }
            }
            "/copy" => {
                self.copy_token_to_clipboard().await;
            }
            "/sas" => {
                if self.peer_sas.is_empty() {
                    self.push_entry(
                        EntryKind::Security,
                        "SAS",
                        "No connected peers (SAS: NONE).",
                    );
                } else {
                    let entries = self.peer_sas.clone();
                    for (peer_label, sas) in entries {
                        self.push_entry(
                            EntryKind::Security,
                            "SAS",
                            format!("Verify out-of-band -> {peer_label}: {sas}"),
                        );
                    }
                }
            }
            "/ttl" => {
                if arg.is_empty() {
                    if self.ttl_secs == 0 {
                        self.push_entry(
                            EntryKind::Security,
                            "TTL",
                            "Self-destructing message TTL is disabled (0). Usage: /ttl <seconds>",
                        );
                    } else {
                        self.push_entry(
                            EntryKind::Security,
                            "TTL",
                            format!(
                                "Active message TTL: {}s (use /ttl 0 to disable).",
                                self.ttl_secs
                            ),
                        );
                    }
                    return;
                }
                let parsed = if arg.eq_ignore_ascii_case("off") {
                    Ok(0u64)
                } else {
                    arg.parse::<u64>()
                };
                match parsed {
                    Ok(secs) => {
                        self.ttl_secs = secs;
                        if let Some(tx) = &self.room_cmd_tx {
                            let _ = tx.send(RoomCommand::SetMessageTtl(secs));
                        }
                        let now = Instant::now();
                        for entry in &mut self.chat_entries {
                            if entry.kind.is_ephemeral_secret() {
                                if secs == 0 {
                                    entry.expires_at = None;
                                } else {
                                    if let Some(cap) = now.checked_add(Duration::from_secs(secs)) {
                                        entry.expires_at =
                                            Some(entry.expires_at.map_or(cap, |cur| cur.min(cap)));
                                    }
                                }
                            }
                        }
                        if secs == 0 {
                            self.push_entry(
                                EntryKind::Security,
                                "TTL",
                                "Self-destructing message TTL disabled.",
                            );
                        } else {
                            self.push_entry(
                                EntryKind::Security,
                                "TTL",
                                format!("Self-destructing message TTL set to {secs}s."),
                            );
                        }
                    }
                    Err(_) => {
                        self.push_entry(EntryKind::Error, "ERR", "Usage: /ttl <seconds|off>");
                    }
                }
            }
            "/export" => {
                if arg.is_empty() {
                    self.push_entry(EntryKind::Error, "ERR", "Usage: /export <path/to/room.key>");
                    return;
                }
                let Some(token) = &self.active_token else {
                    self.push_entry(EntryKind::Error, "ERR", "No active Room Key to export.");
                    return;
                };
                match token.export_to_file(Path::new(arg)) {
                    Ok(()) => {
                        self.push_entry(
                            EntryKind::Security,
                            "USB",
                            if cfg!(windows) {
                                format!("Exported Room Key to '{arg}'. Windows: the file inherits the folder's permissions; keep it on removable media you control.")
                            } else {
                                format!("Exported Room Key to new file '{arg}' (mode 0600).")
                            },
                        );
                    }
                    Err(e) => {
                        self.push_entry(
                            EntryKind::Error,
                            "ERR",
                            format!("Export failed for '{arg}': {e}"),
                        );
                    }
                }
            }
            "/join" => {
                if arg.is_empty() {
                    self.push_entry(
                        EntryKind::Error,
                        "ERR",
                        "Usage: /join <BASE58_TOKEN> [optional_passphrase]",
                    );
                    return;
                }
                let mut sub = arg.splitn(2, char::is_whitespace);
                let token_str = sub.next().unwrap_or("");
                if let Some(psk) = sub.next().map(str::trim).filter(|s| !s.is_empty()) {
                    self.set_passphrase(Some(psk));
                }
                match RoomToken::decode_base58(token_str) {
                    Ok(token) => self.start_join(token).await,
                    Err(e) => {
                        self.push_entry(EntryKind::Error, "ERR", format!("Invalid token: {e}"));
                    }
                }
            }
            "/join-file" => {
                if arg.is_empty() {
                    self.push_entry(
                        EntryKind::Error,
                        "ERR",
                        "Usage: /join-file <path/to/room.key> [optional_passphrase]",
                    );
                    return;
                }
                let mut sub = arg.splitn(2, char::is_whitespace);
                let path_str = sub.next().unwrap_or("");
                if let Some(psk) = sub.next().map(str::trim).filter(|s| !s.is_empty()) {
                    self.set_passphrase(Some(psk));
                }
                self.start_join_file(Path::new(path_str)).await;
            }
            "/host" => {
                self.start_host().await;
            }
            "/passphrase" => {
                if arg.is_empty() {
                    self.set_passphrase(None);
                    self.push_entry(
                        EntryKind::Security,
                        "PSK",
                        "Cleared verbal passphrase in RAM (applies to next /host or /join).",
                    );
                } else {
                    self.set_passphrase(Some(arg));
                    self.push_entry(
                        EntryKind::Security,
                        "PSK",
                        "Updated verbal HKDF-SHA256 passphrase in RAM (applies to next /host or /join).",
                    );
                }
            }
            "/lock" => {
                if self.mode != AppMode::Hosting {
                    self.push_entry(
                        EntryKind::Error,
                        "ERR",
                        "Only the room host can /lock the room.",
                    );
                    return;
                }
                if let Some(tx) = self.room_cmd_tx.clone() {
                    let _ = tx.send(RoomCommand::SetLocked(true));
                }
            }
            "/unlock" => {
                if self.mode != AppMode::Hosting {
                    self.push_entry(
                        EntryKind::Error,
                        "ERR",
                        "Only the room host can /unlock the room.",
                    );
                    return;
                }
                if let Some(tx) = self.room_cmd_tx.clone() {
                    let _ = tx.send(RoomCommand::SetLocked(false));
                }
            }
            "/clear" => {
                self.clear_chat();
                self.push_entry(
                    EntryKind::System,
                    "SYS",
                    "RAM chat buffer zeroized & cleared.",
                );
            }
            "/quit" => {
                self.teardown_active_room(false).await;
                self.zeroize_sensitive_state();
                self.should_quit = true;
            }
            _ => {
                self.push_entry(
                    EntryKind::Error,
                    "ERR",
                    format!("Unknown command '{cmd}'. Type /help for commands."),
                );
            }
        }
    }

    async fn copy_token_to_clipboard(&mut self) {
        let Some(token) = &self.active_token else {
            self.push_entry(
                EntryKind::Error,
                "ERR",
                "No active Room Key to copy. Wait for Tor room startup or /host.",
            );
            return;
        };

        let b58 = match token.encode_base58() {
            Ok(s) => s,
            Err(e) => {
                self.push_entry(
                    EntryKind::Error,
                    "ERR",
                    format!("Failed encoding Room Key: {e}"),
                );
                return;
            }
        };

        if let Some(old_task) = self.clipboard_wipe_task.take() {
            old_task.abort();
        }

        let copy_res = tokio::task::spawn_blocking(move || set_system_clipboard(&b58)).await;
        match copy_res {
            Ok(Ok(backend)) => {
                self.clipboard_dirty = true;
                self.push_entry(
                    EntryKind::Security,
                    "CLIP",
                    format!(
                        "Copied Room Key via {backend} — auto-wiping clipboard in {CLIPBOARD_WIPE_SECS}s."
                    ),
                );
                let evt_tx = self.room_evt_tx.clone();
                self.clipboard_wipe_task = Some(tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(CLIPBOARD_WIPE_SECS)).await;
                    let _ = tokio::task::spawn_blocking(wipe_system_clipboard).await;
                    let _ = evt_tx.send((
                        ANY_ROOM_GENERATION,
                        RoomEvent::Notice {
                            is_error: false,
                            text: format!(
                                "[CLIP] Clipboard auto-wiped ({CLIPBOARD_WIPE_SECS}s elapsed)."
                            ),
                        },
                    ));
                }));
            }
            Ok(Err(e)) => {
                self.push_entry(EntryKind::Error, "ERR", e.to_string());
            }
            Err(e) => {
                self.push_entry(
                    EntryKind::Error,
                    "ERR",
                    format!("Clipboard task failed: {e}"),
                );
            }
        }
    }

    fn set_passphrase(&mut self, psk: Option<&str>) {
        if let Some(mut old) = self.passphrase.take() {
            old.zeroize();
        }
        if let Some(p) = psk.filter(|s| !s.is_empty()) {
            self.passphrase = Some(Zeroizing::new(p.to_string()));
            self.has_passphrase = true;
        } else {
            self.has_passphrase = false;
        }
    }

    fn clear_peer_sas(&mut self) {
        for (alias, sas) in &mut self.peer_sas {
            alias.zeroize();
            sas.zeroize();
        }
        self.peer_sas.clear();
    }

    pub fn clear_chat(&mut self) {
        for entry in &mut self.chat_entries {
            entry.zeroize();
        }
        self.chat_entries.clear();
        self.scroll_from_bottom = 0;
    }

    fn zeroize_sensitive_state(&mut self) {
        self.input.zeroize();
        self.cursor_char_idx = 0;
        self.alias.zeroize();
        self.tor_status.zeroize();
        self.clear_peer_sas();
        if let Some(task) = self.clipboard_wipe_task.take() {
            task.abort();
        }
        if self.clipboard_dirty {
            self.clipboard_dirty = false;
            wipe_system_clipboard();
        }
        if let Some(mut onion) = self.masked_onion.take() {
            onion.zeroize();
        }
        if let Some(mut tok) = self.active_token.take() {
            tok.zeroize();
        }
        if let Some(mut psk) = self.passphrase.take() {
            psk.zeroize();
        }
        if let Some(mut tor_pw) = self.tor_password.take() {
            tor_pw.zeroize();
        }
        self.clear_chat();
    }

    async fn teardown_active_room(&mut self, panic_wipe: bool) {
        // Anything the old room still sends (e.g. its `Closed`) is now stale.
        self.room_generation = self.room_generation.wrapping_add(1) % ANY_ROOM_GENERATION;
        if let Some(tx) = self.room_cmd_tx.take() {
            let _ = tx.send(RoomCommand::Shutdown { panic_wipe });
        }
        if let Some(handle) = self.room_task.take() {
            let wait_ms = if panic_wipe { 300 } else { 500 };
            let mut handle = handle;
            if timeout(Duration::from_millis(wait_ms), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
            }
        }
        if let Some(mut tok) = self.active_token.take() {
            tok.zeroize();
        }
        self.clear_peer_sas();
        replace_zeroizing_opt(&mut self.masked_onion, None);
        self.locked = false;
        self.peer_count = 0;
        self.mode = AppMode::Standby;
    }

    /// `Ctrl+Q` Panic Wipe: zeroes all RAM buffers, room keys & chat history,
    /// tears down the ephemeral Tor onion service, and signals immediate exit.
    pub async fn panic_wipe(&mut self) {
        self.zeroize_sensitive_state();
        self.teardown_active_room(true).await;
        self.panic_wiped = true;
        self.should_quit = true;
    }

    /// `Ctrl+B` Decoy Mode: executes the full RAM wipe & Tor onion teardown,
    /// then switches the TUI to a realistic fake `htop` screen without exiting.
    pub async fn activate_decoy_mode(&mut self) {
        self.zeroize_sensitive_state();
        self.teardown_active_room(true).await;
        self.mode = AppMode::Decoy;
        self.decoy_tick = 0;
        self.decoy_seed = rand::random();
        self.decoy_selected = 0;
        self.panic_wiped = false;
        self.should_quit = false;
    }

    // --- Input editing & scrolling helpers ---

    pub fn insert_char(&mut self, ch: char) {
        if self.input.len() + ch.len_utf8() > MAX_INPUT_BYTES {
            return;
        }
        let byte_idx = char_to_byte_idx(&self.input, self.cursor_char_idx);
        self.input.insert(byte_idx, ch);
        self.cursor_char_idx += 1;
    }

    pub fn backspace(&mut self) {
        if self.cursor_char_idx == 0 {
            return;
        }
        let end = char_to_byte_idx(&self.input, self.cursor_char_idx);
        let start = char_to_byte_idx(&self.input, self.cursor_char_idx - 1);
        self.input.replace_range(start..end, "");
        self.cursor_char_idx -= 1;
    }

    pub fn delete_char(&mut self) {
        let char_len = self.input.chars().count();
        if self.cursor_char_idx >= char_len {
            return;
        }
        let start = char_to_byte_idx(&self.input, self.cursor_char_idx);
        let end = char_to_byte_idx(&self.input, self.cursor_char_idx + 1);
        self.input.replace_range(start..end, "");
    }

    pub fn move_left(&mut self) {
        self.cursor_char_idx = self.cursor_char_idx.saturating_sub(1);
    }

    pub fn move_right(&mut self) {
        let char_len = self.input.chars().count();
        if self.cursor_char_idx < char_len {
            self.cursor_char_idx += 1;
        }
    }

    pub fn move_home(&mut self) {
        self.cursor_char_idx = 0;
    }

    pub fn move_end(&mut self) {
        self.cursor_char_idx = self.input.chars().count();
    }

    pub fn clear_input(&mut self) {
        self.input.zeroize();
        self.cursor_char_idx = 0;
    }

    pub fn scroll_up(&mut self, lines: usize) {
        self.scroll_from_bottom = self.scroll_from_bottom.saturating_add(lines);
    }

    pub fn scroll_down(&mut self, lines: usize) {
        self.scroll_from_bottom = self.scroll_from_bottom.saturating_sub(lines);
    }

    pub fn scroll_to_bottom(&mut self) {
        self.scroll_from_bottom = 0;
    }
}

impl Drop for AppState {
    fn drop(&mut self) {
        self.zeroize_sensitive_state();
    }
}

fn split_utf8_chunks(text: &str, max_bytes: usize) -> Vec<String> {
    if text.len() <= max_bytes {
        return vec![text.to_string()];
    }
    let mut chunks = Vec::new();
    let mut start = 0usize;
    while start < text.len() {
        let mut end = (start + max_bytes).min(text.len());
        while end > start && !text.is_char_boundary(end) {
            end -= 1;
        }
        if end == start {
            // Single scalar larger than max_bytes (unreachable for 960), advance safely.
            end = text[start..]
                .char_indices()
                .nth(1)
                .map_or(text.len(), |(off, _)| start + off);
        }
        chunks.push(text[start..end].to_string());
        start = end;
    }
    chunks
}

fn char_to_byte_idx(s: &str, char_idx: usize) -> usize {
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(idx, _)| idx)
}

fn utc_hms_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        % 86_400;
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::RoomSecret;

    fn test_app() -> AppState {
        let (evt_tx, _evt_rx) = mpsc::unbounded_channel();
        AppState::new(
            AppConfig {
                control_addr: "127.0.0.1:9051".parse().unwrap(),
                socks_addr: "127.0.0.1:9050".parse().unwrap(),
                tor_password: None,
                passphrase: Some(Zeroizing::new("velvet-key".into())),
                max_peers: Some(2),
                chaff_interval_ms: 3000,
                ttl_secs: 30,
                idle_timeout_secs: 600,
            },
            evt_tx,
        )
    }

    /// Time spent suspended (wall clock jumps, monotonic clock does not) counts towards
    /// message TTLs and the idle timer.
    #[tokio::test]
    async fn suspend_counts_towards_ttl_and_idle_timeout() {
        let mut app = test_app(); // ttl 30 s, idle 600 s
        let t0 = Instant::now();
        let w0 = SystemTime::now();
        app.note_local_activity();
        assert!(!app.check_timers_at(t0, w0).await);
        app.push_entry_at(EntryKind::ChatPeer, "anon-2", "before lid closed", t0);

        // 1 s of monotonic time but 5 minutes of wall-clock time: the TTL is long gone.
        let t1 = t0 + Duration::from_secs(1);
        let w1 = w0 + Duration::from_secs(300);
        assert!(!app.check_timers_at(t1, w1).await);
        assert!(!app
            .chat_entries
            .iter()
            .any(|e| e.body == "before lid closed"));

        // Another 6 minutes asleep pushes the idle time past 600 s: panic wipe.
        let t2 = t1 + Duration::from_secs(1);
        let w2 = w1 + Duration::from_secs(360);
        assert!(app.check_timers_at(t2, w2).await);
        assert!(app.panic_wiped);
    }

    /// Events from a room that has since been replaced must not touch the current room.
    #[tokio::test]
    async fn stale_room_events_are_ignored() {
        let mut app = test_app();
        app.room_generation = 5;
        app.mode = AppMode::Joined;
        app.handle_tagged_room_event((
            4,
            RoomEvent::Closed {
                reason: "old room".into(),
            },
        ));
        assert_eq!(app.mode, AppMode::Joined);
        app.handle_tagged_room_event((
            5,
            RoomEvent::Closed {
                reason: "current room".into(),
            },
        ));
        assert_eq!(app.mode, AppMode::Standby);
    }

    #[tokio::test]
    async fn input_buffer_never_grows_past_its_capacity() {
        let mut app = test_app();
        let cap = app.input.capacity();
        for _ in 0..(MAX_INPUT_BYTES + 100) {
            app.insert_char('x');
        }
        assert_eq!(app.input.len(), MAX_INPUT_BYTES);
        assert_eq!(app.input.capacity(), cap);
    }

    #[tokio::test]
    async fn huge_ttl_does_not_panic() {
        let mut app = test_app();
        app.input = format!("/ttl {}", u64::MAX);
        app.cursor_char_idx = app.input.chars().count();
        app.submit_input().await;
        assert_eq!(app.ttl_secs, u64::MAX);
        // Previously `Instant + Duration` overflowed and panicked here.
        app.push_entry(EntryKind::ChatPeer, "anon-2", "still alive");
        assert!(app
            .chat_entries
            .iter()
            .any(|e| e.kind == EntryKind::ChatPeer && e.body == "still alive"));
    }

    #[tokio::test]
    async fn incoming_chat_is_sanitized_before_display() {
        let mut app = test_app();
        app.handle_room_event(RoomEvent::Chat {
            sender: "anon-\x1b[31m2".into(),
            text: Zeroizing::new("ok\x1b]0;x\x07\rfake".into()),
        });
        let entry = app.chat_entries.back().unwrap();
        assert_eq!(entry.author, "anon-[31m2");
        assert_eq!(entry.body, "ok]0;xfake");
    }

    #[tokio::test]
    async fn clear_and_panic_wipe_zeroize_buffers_and_secrets() {
        let mut app = test_app();
        let tok = RoomToken::new(
            "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd",
            9735,
            RoomSecret::generate(),
        )
        .unwrap();
        app.active_token = Some(tok);
        app.peer_sas
            .push(("anon-2".into(), "EAGLE-COFFEE-ANCHOR".into()));
        app.push_entry(EntryKind::ChatPeer, "anon-2", "sensitive message");
        app.insert_char('h');
        app.insert_char('i');
        assert_eq!(app.input, "hi");

        app.clear_chat();
        assert!(app.chat_entries.is_empty());

        app.panic_wipe().await;
        assert!(app.panic_wiped);
        assert!(app.should_quit);
        assert!(app.input.is_empty());
        assert!(app.active_token.is_none());
        assert!(app.passphrase.is_none());
        assert!(app.peer_sas.is_empty());
        assert!(app.chat_entries.is_empty());
    }

    #[tokio::test]
    async fn lock_rejected_when_not_host() {
        let mut app = test_app();
        app.mode = AppMode::Joined;
        app.input = "/lock".to_string();
        app.submit_input().await;
        let last = app.chat_entries.back().unwrap();
        assert_eq!(last.kind, EntryKind::Error);
        assert!(last.body.contains("host"));
    }

    #[tokio::test]
    async fn ttl_expiration_and_idle_dead_mans_switch_and_decoy_wipe() {
        let (evt_tx, _evt_rx) = mpsc::unbounded_channel();
        let mut app = AppState::new(
            AppConfig {
                control_addr: "127.0.0.1:9051".parse().unwrap(),
                socks_addr: "127.0.0.1:9050".parse().unwrap(),
                tor_password: None,
                passphrase: None,
                max_peers: None,
                chaff_interval_ms: 0,
                ttl_secs: 5,
                idle_timeout_secs: 20,
            },
            evt_tx,
        );

        let base = app.last_real_activity;
        app.push_entry_at(EntryKind::ChatPeer, "anon-2", "burn after 5s", base);
        assert_eq!(
            app.chat_entries
                .iter()
                .filter(|e| e.kind == EntryKind::ChatPeer)
                .count(),
            1
        );

        // Before TTL (4s): message stays, idle not tripped
        assert!(!app.check_timers(base + Duration::from_secs(4)).await);
        assert_eq!(
            app.chat_entries
                .iter()
                .filter(|e| e.kind == EntryKind::ChatPeer)
                .count(),
            1
        );

        // At TTL (5s): message expires and is zeroized/removed, idle still under 20s
        assert!(!app.check_timers(base + Duration::from_secs(5)).await);
        assert_eq!(
            app.chat_entries
                .iter()
                .filter(|e| e.kind == EntryKind::ChatPeer)
                .count(),
            0
        );

        // Incoming chat does NOT reset the Dead Man's Switch; local input does.
        app.handle_room_event(RoomEvent::Chat {
            sender: "anon-2".into(),
            text: Zeroizing::new("ping".into()),
        });
        assert_eq!(app.last_real_activity, base);
        app.note_local_activity();
        let refreshed = app.last_real_activity;
        assert!(!app.check_timers(refreshed + Duration::from_secs(10)).await);
        assert!(!app.should_quit);

        // After idle_timeout_secs (20s) with no real messages: Dead Man's Switch triggers panic_wipe
        assert!(app.check_timers(refreshed + Duration::from_secs(20)).await);
        assert!(app.panic_wiped);
        assert!(app.should_quit);
        assert!(app.chat_entries.is_empty());

        // Decoy Mode wipes secrets and switches to AppMode::Decoy without setting should_quit
        let (evt_tx2, _evt_rx2) = mpsc::unbounded_channel();
        let mut decoy_app = AppState::new(
            AppConfig {
                control_addr: "127.0.0.1:9051".parse().unwrap(),
                socks_addr: "127.0.0.1:9050".parse().unwrap(),
                tor_password: None,
                passphrase: Some(Zeroizing::new("secret-psk".into())),
                max_peers: None,
                chaff_interval_ms: 0,
                ttl_secs: 30,
                idle_timeout_secs: 600,
            },
            evt_tx2,
        );
        decoy_app
            .peer_sas
            .push(("anon-2".into(), "ACORN-ATLAS-ANVIL".into()));
        decoy_app.push_entry(EntryKind::ChatOwn, "anon-1", "covert msg");
        decoy_app.activate_decoy_mode().await;

        assert_eq!(decoy_app.mode, AppMode::Decoy);
        assert!(!decoy_app.should_quit);
        assert!(!decoy_app.panic_wiped);
        assert!(decoy_app.passphrase.is_none());
        assert!(decoy_app.peer_sas.is_empty());
        assert!(decoy_app.chat_entries.is_empty());
    }
}

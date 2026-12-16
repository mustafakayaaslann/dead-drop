//! Encrypted ephemeral room protocol, Host/Client async tasks, `anon-N` aliases,
//! ephemeral X25519 PFS + 3-word SAS handshake, symmetric ratcheted fixed-size framing,
//! constant-rate dummy traffic, and configurable `--max-peers` / `/lock` / `/unlock`.

use crate::crypto::{
    compute_handshake_auth_tag, pad_chat_frame, pad_dummy_frame, unpad_frame, EphemeralKeyPair,
    PfsSession, RoomCipher, RoomSecret, SymmetricRatchet, UnpaddedFrame, KEY_LEN, NONCE_LEN,
    PADDED_WIRE_BODY_LEN, TAG_LEN,
};
use crate::token::{RoomToken, DEFAULT_ONION_PORT};
use crate::tor::{connect_via_socks5, ensure_loopback, TorHiddenService};
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use zeroize::{Zeroize, Zeroizing};

const MAX_BOOTSTRAP_FRAME_LEN: usize = 4096;
pub const MAX_CHAT_BYTES: usize = 960;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

const TAG_SERVER_CHALLENGE: u8 = 0x01;
const TAG_CLIENT_AUTH: u8 = 0x02;
const TAG_WELCOME: u8 = 0x03;
const TAG_CHAT_MSG: u8 = 0x04;
const TAG_ROOM_STATE: u8 = 0x05;
const TAG_ROOM_CLOSING: u8 = 0x06;

/// Events emitted by the active room task to the TUI application state.
#[derive(Debug)]
pub enum RoomEvent {
    HostingStarted {
        token: RoomToken,
        alias: String,
        locked: bool,
        peer_count: usize,
        has_passphrase: bool,
    },
    Joined {
        alias: String,
        masked_onion: String,
        locked: bool,
        peer_count: usize,
        has_passphrase: bool,
        sas: String,
    },
    PeerSasList {
        peers: Vec<(String, String)>,
    },
    Chat {
        sender: String,
        text: Zeroizing<String>,
    },
    RoomState {
        locked: bool,
        peer_count: usize,
        notice: Option<String>,
    },
    Notice {
        is_error: bool,
        text: String,
    },
    Closed {
        reason: String,
    },
}

/// Commands sent from the TUI to the active room task.
#[derive(Debug)]
pub enum RoomCommand {
    SendChat(Zeroizing<String>),
    SetLocked(bool),
    Shutdown { panic_wipe: bool },
}

enum Packet {
    ServerChallenge {
        challenge: [u8; 32],
        host_eph_pub: [u8; KEY_LEN],
    },
    ClientAuth {
        tag: [u8; 32],
        client_eph_pub: [u8; KEY_LEN],
    },
    Welcome {
        alias: String,
        peer_count: usize,
        locked: bool,
    },
    ChatMessage {
        sender: String,
        text: Zeroizing<String>,
    },
    RoomStateUpdate {
        peer_count: usize,
        locked: bool,
        notice: Option<String>,
    },
    RoomClosing,
}

impl Packet {
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let mut buf = Zeroizing::new(Vec::new());
        match self {
            Self::ServerChallenge {
                challenge,
                host_eph_pub,
            } => {
                buf.push(TAG_SERVER_CHALLENGE);
                buf.extend_from_slice(challenge);
                buf.extend_from_slice(host_eph_pub);
            }
            Self::ClientAuth {
                tag,
                client_eph_pub,
            } => {
                buf.push(TAG_CLIENT_AUTH);
                buf.extend_from_slice(tag);
                buf.extend_from_slice(client_eph_pub);
            }
            Self::Welcome {
                alias,
                peer_count,
                locked,
            } => {
                let alias_bytes = alias.as_bytes();
                if alias_bytes.len() > u8::MAX as usize {
                    return Err("alias too long".into());
                }
                buf.push(TAG_WELCOME);
                buf.push(alias_bytes.len() as u8);
                buf.extend_from_slice(alias_bytes);
                buf.extend_from_slice(&(*peer_count as u16).to_be_bytes());
                buf.push(u8::from(*locked));
            }
            Self::ChatMessage { sender, text } => {
                let sender_bytes = sender.as_bytes();
                if sender_bytes.len() > u8::MAX as usize {
                    return Err("sender alias too long".into());
                }
                let text_bytes = text.as_bytes();
                if text_bytes.len() > MAX_CHAT_BYTES {
                    return Err(format!("message exceeds {MAX_CHAT_BYTES} byte limit"));
                }
                buf.push(TAG_CHAT_MSG);
                buf.push(sender_bytes.len() as u8);
                buf.extend_from_slice(sender_bytes);
                buf.extend_from_slice(text_bytes);
            }
            Self::RoomStateUpdate {
                peer_count,
                locked,
                notice,
            } => {
                buf.push(TAG_ROOM_STATE);
                buf.extend_from_slice(&(*peer_count as u16).to_be_bytes());
                buf.push(u8::from(*locked));
                if let Some(n) = notice {
                    buf.extend_from_slice(n.as_bytes());
                }
            }
            Self::RoomClosing => {
                buf.push(TAG_ROOM_CLOSING);
            }
        }
        Ok(buf)
    }

    fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.is_empty() {
            return Err("empty packet".into());
        }
        match raw[0] {
            TAG_SERVER_CHALLENGE => {
                if raw.len() != 1 + 32 + KEY_LEN {
                    return Err("malformed challenge packet".into());
                }
                let mut challenge = [0u8; 32];
                let mut host_eph_pub = [0u8; KEY_LEN];
                challenge.copy_from_slice(&raw[1..33]);
                host_eph_pub.copy_from_slice(&raw[33..65]);
                Ok(Self::ServerChallenge {
                    challenge,
                    host_eph_pub,
                })
            }
            TAG_CLIENT_AUTH => {
                if raw.len() != 1 + 32 + KEY_LEN {
                    return Err("malformed auth packet".into());
                }
                let mut tag = [0u8; 32];
                let mut client_eph_pub = [0u8; KEY_LEN];
                tag.copy_from_slice(&raw[1..33]);
                client_eph_pub.copy_from_slice(&raw[33..65]);
                Ok(Self::ClientAuth {
                    tag,
                    client_eph_pub,
                })
            }
            TAG_WELCOME => {
                if raw.len() < 5 {
                    return Err("malformed welcome packet".into());
                }
                let alias_len = raw[1] as usize;
                if raw.len() != 2 + alias_len + 3 {
                    return Err("welcome length mismatch".into());
                }
                let alias = String::from_utf8(raw[2..2 + alias_len].to_vec())
                    .map_err(|_| "invalid UTF-8 alias")?;
                let peer_count =
                    u16::from_be_bytes([raw[2 + alias_len], raw[3 + alias_len]]) as usize;
                let locked = raw[4 + alias_len] != 0;
                Ok(Self::Welcome {
                    alias,
                    peer_count,
                    locked,
                })
            }
            TAG_CHAT_MSG => {
                if raw.len() < 2 {
                    return Err("malformed chat packet".into());
                }
                let sender_len = raw[1] as usize;
                if raw.len() < 2 + sender_len {
                    return Err("chat sender length mismatch".into());
                }
                let sender = String::from_utf8(raw[2..2 + sender_len].to_vec())
                    .map_err(|_| "invalid UTF-8 sender")?;
                let text_raw = String::from_utf8(raw[2 + sender_len..].to_vec())
                    .map_err(|_| "invalid UTF-8 chat body")?;
                Ok(Self::ChatMessage {
                    sender,
                    text: Zeroizing::new(text_raw),
                })
            }
            TAG_ROOM_STATE => {
                if raw.len() < 4 {
                    return Err("malformed room state packet".into());
                }
                let peer_count = u16::from_be_bytes([raw[1], raw[2]]) as usize;
                let locked = raw[3] != 0;
                let notice = if raw.len() > 4 {
                    Some(String::from_utf8(raw[4..].to_vec()).map_err(|_| "invalid UTF-8 notice")?)
                } else {
                    None
                };
                Ok(Self::RoomStateUpdate {
                    peer_count,
                    locked,
                    notice,
                })
            }
            TAG_ROOM_CLOSING => Ok(Self::RoomClosing),
            other => Err(format!("unknown packet tag 0x{other:02x}")),
        }
    }
}

async fn write_bootstrap_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    cipher: &RoomCipher,
    packet: &Packet,
) -> Result<(), String> {
    let payload = packet.encode()?;
    let wire_len = NONCE_LEN + payload.len() + TAG_LEN;
    if wire_len > MAX_BOOTSTRAP_FRAME_LEN {
        return Err("bootstrap frame exceeds MAX_BOOTSTRAP_FRAME_LEN".into());
    }
    let len_bytes = (wire_len as u32).to_be_bytes();
    let mut encrypted = cipher
        .encrypt(&len_bytes, &payload)
        .map_err(|e| e.to_string())?;

    let mut frame = Zeroizing::new(Vec::with_capacity(4 + encrypted.len()));
    frame.extend_from_slice(&len_bytes);
    frame.extend_from_slice(&encrypted);
    encrypted.zeroize();

    writer
        .write_all(&frame)
        .await
        .map_err(|e| format!("socket write error: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("socket flush error: {e}"))?;
    Ok(())
}

async fn read_bootstrap_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    cipher: &RoomCipher,
) -> Result<Packet, String> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("connection closed: {e}"))?;
    let wire_len = u32::from_be_bytes(len_buf) as usize;
    if !(NONCE_LEN + TAG_LEN..=MAX_BOOTSTRAP_FRAME_LEN).contains(&wire_len) {
        return Err(format!("invalid bootstrap frame length {wire_len}"));
    }

    let mut buf = Zeroizing::new(vec![0u8; wire_len]);
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("truncated frame: {e}"))?;

    let plaintext = cipher.decrypt(&len_buf, &buf).map_err(|e| e.to_string())?;
    Packet::decode(&plaintext)
}

async fn write_ratcheted_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    send_ratchet: &mut SymmetricRatchet,
    packet: &Packet,
) -> Result<(), String> {
    let payload = packet.encode()?;
    let padded = pad_chat_frame(&payload).map_err(|e| e.to_string())?;
    write_ratcheted_raw(writer, send_ratchet, &*padded).await
}

async fn write_ratcheted_dummy<W: AsyncWrite + Unpin>(
    writer: &mut W,
    send_ratchet: &mut SymmetricRatchet,
) -> Result<(), String> {
    let padded = pad_dummy_frame();
    write_ratcheted_raw(writer, send_ratchet, &*padded).await
}

async fn write_ratcheted_raw<W: AsyncWrite + Unpin>(
    writer: &mut W,
    send_ratchet: &mut SymmetricRatchet,
    padded: &[u8],
) -> Result<(), String> {
    let len_bytes = (PADDED_WIRE_BODY_LEN as u32).to_be_bytes();
    let mut encrypted = send_ratchet
        .seal(&len_bytes, padded)
        .map_err(|e| e.to_string())?;
    debug_assert_eq!(encrypted.len(), PADDED_WIRE_BODY_LEN);

    let mut frame = Zeroizing::new(Vec::with_capacity(4 + PADDED_WIRE_BODY_LEN));
    frame.extend_from_slice(&len_bytes);
    frame.extend_from_slice(&encrypted);
    encrypted.zeroize();

    writer
        .write_all(&frame)
        .await
        .map_err(|e| format!("socket write error: {e}"))?;
    writer
        .flush()
        .await
        .map_err(|e| format!("socket flush error: {e}"))?;
    Ok(())
}

async fn read_ratcheted_step<R: AsyncRead + Unpin>(
    reader: &mut R,
    recv_ratchet: &mut SymmetricRatchet,
) -> Result<Option<Packet>, String> {
    let mut len_buf = [0u8; 4];
    reader
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("connection closed: {e}"))?;
    let wire_len = u32::from_be_bytes(len_buf) as usize;
    if wire_len != PADDED_WIRE_BODY_LEN {
        return Err(format!(
            "invalid padded frame length {wire_len} (expected {PADDED_WIRE_BODY_LEN})"
        ));
    }

    let mut buf = Zeroizing::new(vec![0u8; PADDED_WIRE_BODY_LEN]);
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("truncated frame: {e}"))?;

    let plaintext = recv_ratchet
        .open(&len_buf, &buf)
        .map_err(|e| e.to_string())?;

    match unpad_frame(&plaintext).map_err(|e| e.to_string())? {
        UnpaddedFrame::Dummy => Ok(None),
        UnpaddedFrame::Chat(inner) => Packet::decode(&inner).map(Some),
    }
}

async fn read_ratcheted_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    recv_ratchet: &mut SymmetricRatchet,
) -> Result<Packet, String> {
    loop {
        if let Some(pkt) = read_ratcheted_step(reader, recv_ratchet).await? {
            return Ok(pkt);
        }
    }
}

struct PeerHandle {
    alias: String,
    sas: String,
    tx: mpsc::UnboundedSender<Arc<Packet>>,
}

impl Drop for PeerHandle {
    fn drop(&mut self) {
        self.alias.zeroize();
        self.sas.zeroize();
    }
}

struct HostRoomState {
    locked: bool,
    max_peers: Option<usize>,
    next_alias_num: usize,
    next_peer_id: u64,
    peers: HashMap<u64, PeerHandle>,
}

impl HostRoomState {
    fn new(max_peers: Option<usize>) -> Self {
        let initial_locked = max_peers == Some(1);
        Self {
            locked: initial_locked,
            max_peers,
            next_alias_num: 2, // Host is always anon-1
            next_peer_id: 1,
            peers: HashMap::new(),
        }
    }

    fn total_participants(&self) -> usize {
        1 + self.peers.len()
    }

    fn is_at_capacity(&self) -> bool {
        self.max_peers
            .is_some_and(|max| self.total_participants() >= max)
    }

    fn should_reject_new_connection(&self) -> bool {
        self.locked || self.is_at_capacity()
    }

    fn sas_snapshot(&self) -> Vec<(String, String)> {
        let mut entries: Vec<(String, String)> = self
            .peers
            .values()
            .map(|p| (p.alias.clone(), p.sas.clone()))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries
    }

    fn broadcast(&self, packet: Arc<Packet>, exclude_peer_id: Option<u64>) {
        for (&id, peer) in &self.peers {
            if exclude_peer_id == Some(id) {
                continue;
            }
            let _ = peer.tx.send(Arc::clone(&packet));
        }
    }
}

/// Spins up a local loopback listener + Tor v3 ephemeral onion service and runs the host room.
pub async fn start_host_room(
    control_addr: SocketAddr,
    tor_password: Option<Zeroizing<String>>,
    passphrase: Option<Zeroizing<String>>,
    max_peers: Option<usize>,
    chaff_interval_ms: u64,
    cmd_rx: mpsc::UnboundedReceiver<RoomCommand>,
    event_tx: mpsc::UnboundedSender<RoomEvent>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let local_bind: SocketAddr = "127.0.0.1:0".parse().expect("valid loopback addr");
        if let Err(e) = ensure_loopback(local_bind, "Host TCP listener") {
            let _ = event_tx.send(RoomEvent::Closed {
                reason: e.to_string(),
            });
            return;
        }

        let listener = match TcpListener::bind(local_bind).await {
            Ok(l) => l,
            Err(e) => {
                let _ = event_tx.send(RoomEvent::Closed {
                    reason: format!("failed to bind local room listener: {e}"),
                });
                return;
            }
        };

        let local_port = match listener.local_addr() {
            Ok(addr) => addr.port(),
            Err(e) => {
                let _ = event_tx.send(RoomEvent::Closed {
                    reason: format!("failed reading listener port: {e}"),
                });
                return;
            }
        };

        let tor_pw = tor_password.as_ref().map(|p| p.as_str());
        let tor_service =
            match TorHiddenService::create(control_addr, local_port, DEFAULT_ONION_PORT, tor_pw)
                .await
            {
                Ok(svc) => svc,
                Err(e) => {
                    let _ = event_tx.send(RoomEvent::Closed {
                        reason: e.to_string(),
                    });
                    return;
                }
            };

        let onion_host = tor_service.onion_host();
        let secret = RoomSecret::generate();
        let token = match RoomToken::new(&onion_host, DEFAULT_ONION_PORT, secret.clone()) {
            Ok(t) => t,
            Err(e) => {
                let mut svc = tor_service;
                svc.teardown().await;
                let _ = event_tx.send(RoomEvent::Closed {
                    reason: e.to_string(),
                });
                return;
            }
        };

        let pass_ref = passphrase.as_ref().map(|p| p.as_str());
        let cipher = match RoomCipher::derive(&secret, &onion_host, pass_ref) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                let mut svc = tor_service;
                svc.teardown().await;
                let _ = event_tx.send(RoomEvent::Closed {
                    reason: e.to_string(),
                });
                return;
            }
        };

        run_host_loop(
            listener,
            Some(tor_service),
            token,
            cipher,
            max_peers,
            chaff_interval_ms,
            cmd_rx,
            event_tx,
        )
        .await;
    })
}

/// Runs the host accept/command loop over an existing `TcpListener`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_host_loop(
    listener: TcpListener,
    mut tor_service: Option<TorHiddenService>,
    token: RoomToken,
    cipher: Arc<RoomCipher>,
    max_peers: Option<usize>,
    chaff_interval_ms: u64,
    mut cmd_rx: mpsc::UnboundedReceiver<RoomCommand>,
    event_tx: mpsc::UnboundedSender<RoomEvent>,
) {
    let state = Arc::new(Mutex::new(HostRoomState::new(max_peers)));
    let initial_locked = { state.lock().await.locked };

    let _ = event_tx.send(RoomEvent::HostingStarted {
        token,
        alias: "anon-1".to_string(),
        locked: initial_locked,
        peer_count: 1,
        has_passphrase: cipher.has_passphrase(),
    });

    if initial_locked {
        let _ = event_tx.send(RoomEvent::Notice {
            is_error: false,
            text: "Room auto-locked at startup (--max-peers 1).".into(),
        });
    }

    let mut peer_tasks: Vec<JoinHandle<()>> = Vec::new();
    let mut panic_wipe = false;

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _addr)) => {
                        let reject_now = {
                            let guard = state.lock().await;
                            guard.should_reject_new_connection()
                        };
                        if reject_now {
                            drop(stream);
                            let _ = event_tx.send(RoomEvent::Notice {
                                is_error: false,
                                text: "[SECURITY] Dropped incoming connection while room is LOCKED.".into(),
                            });
                            continue;
                        }

                        let state_c = Arc::clone(&state);
                        let cipher_c = Arc::clone(&cipher);
                        let event_tx_c = event_tx.clone();
                        let handle = tokio::spawn(async move {
                            handle_incoming_peer(
                                stream,
                                state_c,
                                cipher_c,
                                chaff_interval_ms,
                                event_tx_c,
                            )
                            .await;
                        });
                        peer_tasks.retain(|h| !h.is_finished());
                        peer_tasks.push(handle);
                    }
                    Err(e) => {
                        let _ = event_tx.send(RoomEvent::Notice {
                            is_error: true,
                            text: format!("Host listener error: {e}"),
                        });
                    }
                }
            }
            cmd_opt = cmd_rx.recv() => {
                match cmd_opt {
                    Some(RoomCommand::SendChat(text)) => {
                        let pkt = Arc::new(Packet::ChatMessage {
                            sender: "anon-1".to_string(),
                            text,
                        });
                        let guard = state.lock().await;
                        guard.broadcast(pkt, None);
                    }
                    Some(RoomCommand::SetLocked(target_lock)) => {
                        let mut guard = state.lock().await;
                        if !target_lock && guard.is_at_capacity() {
                            let cur = guard.total_participants();
                            let max = guard.max_peers.unwrap_or(cur);
                            let _ = event_tx.send(RoomEvent::Notice {
                                is_error: true,
                                text: format!("Cannot unlock while room is at --max-peers capacity ({cur}/{max})."),
                            });
                            continue;
                        }
                        if guard.locked != target_lock {
                            guard.locked = target_lock;
                            let count = guard.total_participants();
                            let notice = if target_lock {
                                "Host locked the room. New connections will be dropped.".to_string()
                            } else {
                                "Host unlocked the room. Room is OPEN.".to_string()
                            };
                            guard.broadcast(
                                Arc::new(Packet::RoomStateUpdate {
                                    peer_count: count,
                                    locked: target_lock,
                                    notice: Some(notice.clone()),
                                }),
                                None,
                            );
                            let _ = event_tx.send(RoomEvent::RoomState {
                                locked: target_lock,
                                peer_count: count,
                                notice: Some(notice),
                            });
                        } else {
                            let state_label = if target_lock { "LOCKED" } else { "OPEN" };
                            let _ = event_tx.send(RoomEvent::Notice {
                                is_error: false,
                                text: format!("Room is already {state_label}."),
                            });
                        }
                    }
                    Some(RoomCommand::Shutdown { panic_wipe: wipe }) => {
                        panic_wipe = wipe;
                        break;
                    }
                    None => {
                        break;
                    }
                }
            }
        }
    }

    if !panic_wipe {
        let guard = state.lock().await;
        guard.broadcast(Arc::new(Packet::RoomClosing), None);
    }

    if !panic_wipe {
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    for task in peer_tasks {
        task.abort();
    }
    {
        let mut guard = state.lock().await;
        guard.peers.clear();
    }

    if let Some(mut svc) = tor_service.take() {
        svc.teardown().await;
    }

    let _ = event_tx.send(RoomEvent::Closed {
        reason: if panic_wipe {
            "Panic wipe executed.".into()
        } else {
            "Host room destroyed.".into()
        },
    });
}

async fn handle_incoming_peer(
    mut stream: TcpStream,
    state: Arc<Mutex<HostRoomState>>,
    cipher: Arc<RoomCipher>,
    chaff_interval_ms: u64,
    event_tx: mpsc::UnboundedSender<RoomEvent>,
) {
    // 1. Bootstrap challenge-response + ephemeral X25519 key exchange.
    let mut challenge = [0u8; 32];
    OsRng.fill_bytes(&mut challenge);
    let host_eph = EphemeralKeyPair::generate();
    let host_eph_pub = host_eph.public_bytes();

    let handshake_res = timeout(HANDSHAKE_TIMEOUT, async {
        write_bootstrap_frame(
            &mut stream,
            &cipher,
            &Packet::ServerChallenge {
                challenge,
                host_eph_pub,
            },
        )
        .await?;

        let reply = read_bootstrap_frame(&mut stream, &cipher).await?;
        match reply {
            Packet::ClientAuth {
                tag,
                client_eph_pub,
            } => {
                let expected =
                    compute_handshake_auth_tag(&challenge, &host_eph_pub, &client_eph_pub);
                if tag != expected {
                    return Err("challenge tag mismatch".to_string());
                }
                Ok(client_eph_pub)
            }
            _ => Err("unexpected handshake packet".to_string()),
        }
    })
    .await;

    challenge.zeroize();

    let client_eph_pub = match handshake_res {
        Ok(Ok(pub_key)) => pub_key,
        Ok(Err(e)) => {
            drop(host_eph);
            drop(stream);
            let _ = event_tx.send(RoomEvent::Notice {
                is_error: true,
                text: format!("[SECURITY] Rejected unauthenticated peer: {e}"),
            });
            return;
        }
        Err(_) => {
            drop(host_eph);
            drop(stream);
            let _ = event_tx.send(RoomEvent::Notice {
                is_error: true,
                text: "[SECURITY] Dropped peer due to handshake timeout.".into(),
            });
            return;
        }
    };

    let PfsSession {
        mut send,
        mut recv,
        sas,
    } = match host_eph.complete_pfs(&cipher, &client_eph_pub, true) {
        Ok(sess) => sess,
        Err(e) => {
            drop(stream);
            let _ = event_tx.send(RoomEvent::Notice {
                is_error: true,
                text: format!("[SECURITY] Rejected X25519 PFS handshake: {e}"),
            });
            return;
        }
    };

    // 2. Atomically re-check lock / --max-peers capacity and register the new peer.
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Arc<Packet>>();
    let (peer_id, alias, peer_count, locked, auto_locked_now, sas_list) = {
        let mut guard = state.lock().await;
        if guard.should_reject_new_connection() {
            drop(stream);
            let _ = event_tx.send(RoomEvent::Notice {
                is_error: false,
                text: "[SECURITY] Dropped peer at admission gate (room is LOCKED/full).".into(),
            });
            return;
        }

        let peer_id = guard.next_peer_id;
        guard.next_peer_id += 1;

        let alias = format!("anon-{}", guard.next_alias_num);
        guard.next_alias_num += 1;

        guard.peers.insert(
            peer_id,
            PeerHandle {
                alias: alias.clone(),
                sas: sas.clone(),
                tx: out_tx,
            },
        );

        let peer_count = guard.total_participants();
        let mut auto_locked_now = false;
        if guard.is_at_capacity() && !guard.locked {
            guard.locked = true;
            auto_locked_now = true;
        }

        (
            peer_id,
            alias,
            peer_count,
            guard.locked,
            auto_locked_now,
            guard.sas_snapshot(),
        )
    };

    // 3. Send ratcheted fixed-size Welcome to the joining peer.
    if write_ratcheted_packet(
        &mut stream,
        &mut send,
        &Packet::Welcome {
            alias: alias.clone(),
            peer_count,
            locked,
        },
    )
    .await
    .is_err()
    {
        remove_peer(&state, peer_id, &alias, &event_tx).await;
        return;
    }

    // 4. Notify host UI & existing peers about the join and SAS state.
    let join_notice = if auto_locked_now {
        format!(
            "{alias} joined ({peer_count} in room, SAS: {sas}) -> AUTO-LOCKED (--max-peers reached)."
        )
    } else {
        format!("{alias} joined ({peer_count} in room, SAS: {sas}).")
    };

    {
        let guard = state.lock().await;
        guard.broadcast(
            Arc::new(Packet::RoomStateUpdate {
                peer_count,
                locked,
                notice: Some(format!("{alias} joined ({peer_count} in room).")),
            }),
            Some(peer_id),
        );
    }

    let _ = event_tx.send(RoomEvent::PeerSasList { peers: sas_list });
    let _ = event_tx.send(RoomEvent::RoomState {
        locked,
        peer_count,
        notice: Some(join_notice),
    });

    // 5. Split socket into concurrent ratcheted read & chaff-enabled write loops.
    let (mut reader, mut writer) = stream.into_split();
    let write_task = tokio::spawn(async move {
        let mut chaff_timer = new_chaff_timer(chaff_interval_ms).await;
        let mut outbox = Outbox::default();

        loop {
            tokio::select! {
                maybe_pkt = out_rx.recv() => {
                    let Some(pkt) = maybe_pkt else { break };
                    if chaff_timer.is_none() {
                        if write_ratcheted_packet(&mut writer, &mut send, &pkt).await.is_err() {
                            break;
                        }
                    } else if matches!(*pkt, Packet::RoomClosing) {
                        // Room teardown can't wait for ticks: drain queued messages, then close.
                        let _ = outbox.flush(&mut writer, &mut send).await;
                        let _ = write_ratcheted_packet(&mut writer, &mut send, &pkt).await;
                        break;
                    } else {
                        outbox.push(pkt);
                    }
                }
                _ = wait_chaff_tick(chaff_timer.as_mut()) => {
                    if outbox.send_tick_frame(&mut writer, &mut send).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    loop {
        match read_ratcheted_packet(&mut reader, &mut recv).await {
            Ok(Packet::ChatMessage { text, .. }) => {
                // Overwrite sender with the socket's authenticated alias to prevent spoofing.
                let sanitized =
                    Zeroizing::new(text.trim_end_matches(&['\r', '\n'][..]).to_string());
                if sanitized.is_empty() {
                    continue;
                }
                let _ = event_tx.send(RoomEvent::Chat {
                    sender: alias.clone(),
                    text: sanitized.clone(),
                });
                let pkt = Arc::new(Packet::ChatMessage {
                    sender: alias.clone(),
                    text: sanitized,
                });
                let guard = state.lock().await;
                guard.broadcast(pkt, Some(peer_id));
            }
            Ok(Packet::RoomClosing) | Err(_) => break,
            Ok(_) => {}
        }
    }

    write_task.abort();
    remove_peer(&state, peer_id, &alias, &event_tx).await;
}

async fn remove_peer(
    state: &Arc<Mutex<HostRoomState>>,
    peer_id: u64,
    alias: &str,
    event_tx: &mpsc::UnboundedSender<RoomEvent>,
) {
    let (removed, peer_count, locked, sas_list) = {
        let mut guard = state.lock().await;
        let removed = guard.peers.remove(&peer_id).is_some();
        (
            removed,
            guard.total_participants(),
            guard.locked,
            guard.sas_snapshot(),
        )
    };

    if removed {
        let notice = format!("{alias} disconnected ({peer_count} in room).");
        {
            let guard = state.lock().await;
            guard.broadcast(
                Arc::new(Packet::RoomStateUpdate {
                    peer_count,
                    locked,
                    notice: Some(notice.clone()),
                }),
                None,
            );
        }
        let _ = event_tx.send(RoomEvent::PeerSasList { peers: sas_list });
        let _ = event_tx.send(RoomEvent::RoomState {
            locked,
            peer_count,
            notice: Some(notice),
        });
    }
}

/// Connects to an ephemeral `.onion` room strictly via Tor SOCKS5 and runs the client loop.
pub async fn start_client_room(
    socks_addr: SocketAddr,
    token: RoomToken,
    passphrase: Option<Zeroizing<String>>,
    chaff_interval_ms: u64,
    cmd_rx: mpsc::UnboundedReceiver<RoomCommand>,
    event_tx: mpsc::UnboundedSender<RoomEvent>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let pass_ref = passphrase.as_ref().map(|p| p.as_str());
        let cipher = match RoomCipher::derive(&token.room_secret, &token.onion_host, pass_ref) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                let _ = event_tx.send(RoomEvent::Closed {
                    reason: e.to_string(),
                });
                return;
            }
        };

        let _ = event_tx.send(RoomEvent::Notice {
            is_error: false,
            text: format!(
                "Routing through Tor SOCKS5 ({socks_addr}) to {}...",
                token.masked_onion()
            ),
        });

        let stream =
            match connect_via_socks5(socks_addr, &token.onion_host, token.virtual_port).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = event_tx.send(RoomEvent::Closed {
                        reason: e.to_string(),
                    });
                    return;
                }
            };

        run_client_stream(stream, token, cipher, chaff_interval_ms, cmd_rx, event_tx).await;
    })
}

/// Runs the client PFS handshake, constant-rate chaff sender, and ratcheted message loop.
pub(crate) async fn run_client_stream(
    mut stream: TcpStream,
    token: RoomToken,
    cipher: Arc<RoomCipher>,
    chaff_interval_ms: u64,
    mut cmd_rx: mpsc::UnboundedReceiver<RoomCommand>,
    event_tx: mpsc::UnboundedSender<RoomEvent>,
) {
    let masked = token.masked_onion();
    let client_eph = EphemeralKeyPair::generate();
    let client_eph_pub = client_eph.public_bytes();

    let handshake_out = timeout(HANDSHAKE_TIMEOUT, async {
        let (challenge, host_eph_pub) = match read_bootstrap_frame(&mut stream, &cipher).await? {
            Packet::ServerChallenge {
                challenge,
                host_eph_pub,
            } => (challenge, host_eph_pub),
            _ => return Err("expected ServerChallenge".to_string()),
        };

        let tag = compute_handshake_auth_tag(&challenge, &host_eph_pub, &client_eph_pub);
        write_bootstrap_frame(
            &mut stream,
            &cipher,
            &Packet::ClientAuth {
                tag,
                client_eph_pub,
            },
        )
        .await?;

        Ok(host_eph_pub)
    })
    .await;

    let host_eph_pub = match handshake_out {
        Ok(Ok(pub_key)) => pub_key,
        Ok(Err(e)) => {
            drop(client_eph);
            let _ = event_tx.send(RoomEvent::Closed {
                reason: format!("room handshake failed: {e}"),
            });
            return;
        }
        Err(_) => {
            drop(client_eph);
            let _ = event_tx.send(RoomEvent::Closed {
                reason: "room handshake timed out (room may be locked or offline)".into(),
            });
            return;
        }
    };

    let PfsSession {
        mut send,
        mut recv,
        sas,
    } = match client_eph.complete_pfs(&cipher, &host_eph_pub, false) {
        Ok(sess) => sess,
        Err(e) => {
            let _ = event_tx.send(RoomEvent::Closed {
                reason: format!("X25519 PFS derivation failed: {e}"),
            });
            return;
        }
    };

    let welcome = timeout(HANDSHAKE_TIMEOUT, async {
        match read_ratcheted_packet(&mut stream, &mut recv).await? {
            Packet::Welcome {
                alias,
                peer_count,
                locked,
            } => Ok((alias, peer_count, locked)),
            _ => Err("expected Welcome".to_string()),
        }
    })
    .await;

    let (alias, peer_count, locked) = match welcome {
        Ok(Ok(info)) => info,
        Ok(Err(e)) => {
            let _ = event_tx.send(RoomEvent::Closed {
                reason: format!("room welcome failed: {e}"),
            });
            return;
        }
        Err(_) => {
            let _ = event_tx.send(RoomEvent::Closed {
                reason: "room welcome timed out (room may be locked or offline)".into(),
            });
            return;
        }
    };

    let _ = event_tx.send(RoomEvent::Joined {
        alias: alias.clone(),
        masked_onion: masked,
        locked,
        peer_count,
        has_passphrase: cipher.has_passphrase(),
        sas,
    });

    let (mut reader, mut writer) = stream.into_split();
    let mut close_reason = "Disconnected from room.".to_string();

    // `read_exact` is not cancel-safe: if a partially read frame were dropped by `select!`
    // (chaff tick or user command firing first), the stream would desync. Reads therefore
    // run in a dedicated task and hand complete packets over a channel.
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Result<Packet, String>>();
    let reader_task = tokio::spawn(async move {
        loop {
            let res = read_ratcheted_packet(&mut reader, &mut recv).await;
            let failed = res.is_err();
            if in_tx.send(res).is_err() || failed {
                break;
            }
        }
    });

    let mut chaff_timer = new_chaff_timer(chaff_interval_ms).await;
    let mut outbox = Outbox::default();

    loop {
        tokio::select! {
            pkt_res = in_rx.recv() => {
                let Some(pkt_res) = pkt_res else { break };
                match pkt_res {
                    Ok(Packet::ChatMessage { sender, text }) => {
                        let _ = event_tx.send(RoomEvent::Chat { sender, text });
                    }
                    Ok(Packet::RoomStateUpdate { peer_count, locked, notice }) => {
                        let _ = event_tx.send(RoomEvent::RoomState {
                            locked,
                            peer_count,
                            notice,
                        });
                    }
                    Ok(Packet::RoomClosing) => {
                        close_reason = "Host destroyed the dead-drop room.".into();
                        break;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        close_reason = format!("Room connection dropped ({e}).");
                        break;
                    }
                }
            }
            cmd_opt = cmd_rx.recv() => {
                match cmd_opt {
                    Some(RoomCommand::SendChat(text)) => {
                        let pkt = Arc::new(Packet::ChatMessage {
                            sender: alias.clone(),
                            text,
                        });
                        if chaff_timer.is_some() {
                            // Constant-rate: wait for the next tick instead of adding a frame.
                            outbox.push(pkt);
                        } else if let Err(e) = write_ratcheted_packet(&mut writer, &mut send, &pkt).await {
                            close_reason = format!("Send error: {e}");
                            break;
                        }
                    }
                    Some(RoomCommand::SetLocked(_)) => {
                        let _ = event_tx.send(RoomEvent::Notice {
                            is_error: true,
                            text: "Only the room host can /lock or /unlock the room.".into(),
                        });
                    }
                    Some(RoomCommand::Shutdown { panic_wipe }) => {
                        if panic_wipe {
                            outbox.clear();
                        } else {
                            // Deliver messages still waiting for a tick before leaving.
                            let _ = outbox.flush(&mut writer, &mut send).await;
                            let _ = write_ratcheted_packet(&mut writer, &mut send, &Packet::RoomClosing).await;
                        }
                        close_reason = if panic_wipe {
                            "Panic wipe executed.".into()
                        } else {
                            "Left room.".into()
                        };
                        break;
                    }
                    None => break,
                }
            }
            _ = wait_chaff_tick(chaff_timer.as_mut()) => {
                if let Err(e) = outbox.send_tick_frame(&mut writer, &mut send).await {
                    close_reason = format!("Chaff write error: {e}");
                    break;
                }
            }
        }
    }

    reader_task.abort();
    let _ = event_tx.send(RoomEvent::Closed {
        reason: close_reason,
    });
}

/// Upper bound on packets waiting for a chaff tick; the oldest are dropped beyond this so a
/// busy room cannot grow a peer's queue without limit.
const MAX_OUTBOX_LEN: usize = 256;

/// Real packets waiting for the next chaff tick. With chaff enabled, every tick emits exactly
/// one fixed-size frame (the oldest queued packet, or a dummy), so the frame rate on the wire
/// does not reveal when anyone is typing.
#[derive(Default)]
struct Outbox {
    queue: VecDeque<Arc<Packet>>,
}

impl Outbox {
    fn push(&mut self, pkt: Arc<Packet>) {
        if self.queue.len() >= MAX_OUTBOX_LEN {
            self.queue.pop_front();
        }
        self.queue.push_back(pkt);
    }

    fn clear(&mut self) {
        self.queue.clear();
    }

    async fn send_tick_frame<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        send: &mut SymmetricRatchet,
    ) -> Result<(), String> {
        match self.queue.pop_front() {
            Some(pkt) => write_ratcheted_packet(writer, send, &pkt).await,
            None => write_ratcheted_dummy(writer, send).await,
        }
    }

    async fn flush<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
        send: &mut SymmetricRatchet,
    ) -> Result<(), String> {
        while let Some(pkt) = self.queue.pop_front() {
            write_ratcheted_packet(writer, send, &pkt).await?;
        }
        Ok(())
    }
}

async fn new_chaff_timer(chaff_interval_ms: u64) -> Option<tokio::time::Interval> {
    if chaff_interval_ms == 0 {
        return None;
    }
    let mut iv = tokio::time::interval(Duration::from_millis(chaff_interval_ms));
    // Keep a steady cadence after stalls instead of bursting missed ticks.
    iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    iv.tick().await;
    Some(iv)
}

async fn wait_chaff_tick(timer: Option<&mut tokio::time::Interval>) {
    match timer {
        Some(iv) => {
            iv.tick().await;
        }
        None => std::future::pending::<()>().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    const TEST_ONION: &str = "vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd.onion";

    async fn spawn_test_host(
        max_peers: Option<usize>,
        passphrase: Option<&str>,
        chaff_interval_ms: u64,
    ) -> (
        SocketAddr,
        RoomToken,
        Arc<RoomCipher>,
        mpsc::UnboundedSender<RoomCommand>,
        mpsc::UnboundedReceiver<RoomEvent>,
        JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let secret = RoomSecret::generate();
        let token = RoomToken::new(TEST_ONION, DEFAULT_ONION_PORT, secret.clone()).unwrap();
        let cipher = Arc::new(RoomCipher::derive(&secret, TEST_ONION, passphrase).unwrap());
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (evt_tx, evt_rx) = mpsc::unbounded_channel();

        let tok_c = token.clone();
        let cipher_c = Arc::clone(&cipher);
        let handle = tokio::spawn(async move {
            run_host_loop(
                listener,
                None,
                tok_c,
                cipher_c,
                max_peers,
                chaff_interval_ms,
                cmd_rx,
                evt_tx,
            )
            .await;
        });

        (addr, token, cipher, cmd_tx, evt_rx, handle)
    }

    #[tokio::test]
    async fn host_and_client_chat_and_max_peers_autolock() {
        let (addr, token, cipher, host_cmd_tx, mut host_evt_rx, host_handle) =
            spawn_test_host(Some(2), Some("obsidian-owl"), 0).await;

        match host_evt_rx.recv().await.unwrap() {
            RoomEvent::HostingStarted {
                alias,
                locked,
                peer_count,
                has_passphrase,
                ..
            } => {
                assert_eq!(alias, "anon-1");
                assert!(!locked);
                assert_eq!(peer_count, 1);
                assert!(has_passphrase);
            }
            other => panic!("unexpected event: {other:?}"),
        }

        let s2 = TcpStream::connect(addr).await.unwrap();
        let (c2_cmd_tx, c2_cmd_rx) = mpsc::unbounded_channel();
        let (c2_evt_tx, mut c2_evt_rx) = mpsc::unbounded_channel();
        let tok2 = token.clone();
        let cipher2 = Arc::clone(&cipher);
        let c2_handle = tokio::spawn(async move {
            run_client_stream(s2, tok2, cipher2, 0, c2_cmd_rx, c2_evt_tx).await;
        });

        let client_sas = match c2_evt_rx.recv().await.unwrap() {
            RoomEvent::Joined {
                alias,
                locked,
                peer_count,
                sas,
                ..
            } => {
                assert_eq!(alias, "anon-2");
                assert_eq!(peer_count, 2);
                assert!(locked);
                assert_eq!(sas.split('-').count(), 3);
                sas
            }
            other => panic!("unexpected client event: {other:?}"),
        };

        let host_sas = match host_evt_rx.recv().await.unwrap() {
            RoomEvent::PeerSasList { peers } => {
                assert_eq!(peers.len(), 1);
                assert_eq!(peers[0].0, "anon-2");
                peers[0].1.clone()
            }
            other => panic!("unexpected host event: {other:?}"),
        };
        assert_eq!(host_sas, client_sas);

        match host_evt_rx.recv().await.unwrap() {
            RoomEvent::RoomState {
                locked, peer_count, ..
            } => {
                assert!(locked);
                assert_eq!(peer_count, 2);
            }
            other => panic!("unexpected host event: {other:?}"),
        }

        let s3 = TcpStream::connect(addr).await.unwrap();
        let (c3_cmd_tx, c3_cmd_rx) = mpsc::unbounded_channel();
        let (c3_evt_tx, mut c3_evt_rx) = mpsc::unbounded_channel();
        let tok3 = token.clone();
        let cipher3 = Arc::clone(&cipher);
        let c3_handle = tokio::spawn(async move {
            run_client_stream(s3, tok3, cipher3, 0, c3_cmd_rx, c3_evt_tx).await;
        });

        match c3_evt_rx.recv().await.unwrap() {
            RoomEvent::Closed { .. } => {}
            other => panic!("expected peer 3 to be rejected, got {other:?}"),
        }
        drop(c3_cmd_tx);
        c3_handle.await.unwrap();

        c2_cmd_tx
            .send(RoomCommand::SendChat(Zeroizing::new(
                "package dropped".into(),
            )))
            .unwrap();
        loop {
            match host_evt_rx.recv().await.unwrap() {
                RoomEvent::Chat { sender, text } => {
                    assert_eq!(sender, "anon-2");
                    assert_eq!(text.as_str(), "package dropped");
                    break;
                }
                RoomEvent::Notice { .. } => continue,
                other => panic!("unexpected host event: {other:?}"),
            }
        }

        let _ = c2_cmd_tx.send(RoomCommand::Shutdown { panic_wipe: false });
        let _ = host_cmd_tx.send(RoomCommand::Shutdown { panic_wipe: false });
        c2_handle.await.unwrap();
        host_handle.await.unwrap();
    }

    #[tokio::test]
    async fn manual_lock_unlock_and_wrong_passphrase_rejected() {
        let (addr, token, _cipher, host_cmd_tx, mut host_evt_rx, host_handle) =
            spawn_test_host(None, Some("correct-horse"), 0).await;

        let _ = host_evt_rx.recv().await.unwrap(); // HostingStarted

        let bad_cipher =
            Arc::new(RoomCipher::derive(&token.room_secret, TEST_ONION, Some("wrong")).unwrap());
        let s_bad = TcpStream::connect(addr).await.unwrap();
        let (_bad_cmd_tx, bad_cmd_rx) = mpsc::unbounded_channel();
        let (bad_evt_tx, mut bad_evt_rx) = mpsc::unbounded_channel();
        let tok_b = token.clone();
        let bad_handle = tokio::spawn(async move {
            run_client_stream(s_bad, tok_b, bad_cipher, 0, bad_cmd_rx, bad_evt_tx).await;
        });
        assert!(matches!(
            bad_evt_rx.recv().await.unwrap(),
            RoomEvent::Closed { .. }
        ));
        bad_handle.await.unwrap();

        host_cmd_tx.send(RoomCommand::SetLocked(true)).unwrap();
        loop {
            if let RoomEvent::RoomState { locked: true, .. } = host_evt_rx.recv().await.unwrap() {
                break;
            }
        }

        host_cmd_tx.send(RoomCommand::SetLocked(false)).unwrap();
        loop {
            if let RoomEvent::RoomState { locked: false, .. } = host_evt_rx.recv().await.unwrap() {
                break;
            }
        }

        host_cmd_tx
            .send(RoomCommand::Shutdown { panic_wipe: true })
            .unwrap();
        host_handle.await.unwrap();
    }

    #[tokio::test]
    async fn chaff_dummy_frames_silently_dropped_and_sas_synced() {
        let (addr, token, cipher, host_cmd_tx, mut host_evt_rx, host_handle) =
            spawn_test_host(None, None, 35).await;

        let _ = host_evt_rx.recv().await.unwrap(); // HostingStarted

        let s2 = TcpStream::connect(addr).await.unwrap();
        let (c2_cmd_tx, c2_cmd_rx) = mpsc::unbounded_channel();
        let (c2_evt_tx, mut c2_evt_rx) = mpsc::unbounded_channel();
        let tok2 = token.clone();
        let cipher2 = Arc::clone(&cipher);
        let c2_handle = tokio::spawn(async move {
            run_client_stream(s2, tok2, cipher2, 35, c2_cmd_rx, c2_evt_tx).await;
        });

        let client_sas = match c2_evt_rx.recv().await.unwrap() {
            RoomEvent::Joined { sas, .. } => sas,
            other => panic!("unexpected client event: {other:?}"),
        };

        let host_sas = match host_evt_rx.recv().await.unwrap() {
            RoomEvent::PeerSasList { peers } => peers[0].1.clone(),
            other => panic!("unexpected host event: {other:?}"),
        };
        assert_eq!(host_sas, client_sas);
        let _ = host_evt_rx.recv().await.unwrap(); // RoomState

        // Let multiple dummy/chaff frames traverse both directions and advance ratchets
        tokio::time::sleep(Duration::from_millis(140)).await;
        while let Ok(ev) = host_evt_rx.try_recv() {
            assert!(
                !matches!(ev, RoomEvent::Chat { .. }),
                "dummy chaff leaked as Chat event: {ev:?}"
            );
        }
        while let Ok(ev) = c2_evt_rx.try_recv() {
            assert!(
                !matches!(ev, RoomEvent::Chat { .. }),
                "dummy chaff leaked to client as Chat event: {ev:?}"
            );
        }

        // Real encrypted messages after chaff must still decrypt cleanly with synchronized ratchets
        host_cmd_tx
            .send(RoomCommand::SendChat(Zeroizing::new(
                "after chaff h2c".into(),
            )))
            .unwrap();
        c2_cmd_tx
            .send(RoomCommand::SendChat(Zeroizing::new(
                "after chaff c2h".into(),
            )))
            .unwrap();

        match c2_evt_rx.recv().await.unwrap() {
            RoomEvent::Chat { sender, text } => {
                assert_eq!(sender, "anon-1");
                assert_eq!(text.as_str(), "after chaff h2c");
            }
            other => panic!("expected client chat after chaff, got {other:?}"),
        }

        match host_evt_rx.recv().await.unwrap() {
            RoomEvent::Chat { sender, text } => {
                assert_eq!(sender, "anon-2");
                assert_eq!(text.as_str(), "after chaff c2h");
            }
            other => panic!("expected host chat after chaff, got {other:?}"),
        }

        let _ = c2_cmd_tx.send(RoomCommand::Shutdown { panic_wipe: false });
        let _ = host_cmd_tx.send(RoomCommand::Shutdown { panic_wipe: false });
        c2_handle.await.unwrap();
        host_handle.await.unwrap();
    }

    /// Relays one TCP connection to `upstream`, forwarding at most `chunk` bytes per write with
    /// `delay` between writes (mimics Tor cell-sized fragmentation). Counts client->host bytes.
    async fn spawn_chunking_proxy(
        upstream: SocketAddr,
        chunk: usize,
        delay: Duration,
        c2h_bytes: Arc<AtomicUsize>,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (inbound, _) = listener.accept().await.unwrap();
            let outbound = TcpStream::connect(upstream).await.unwrap();
            let (mut in_r, mut in_w) = inbound.into_split();
            let (mut out_r, mut out_w) = outbound.into_split();

            async fn pump(
                r: &mut (impl AsyncRead + Unpin),
                w: &mut (impl AsyncWrite + Unpin),
                chunk: usize,
                delay: Duration,
                counter: Option<Arc<AtomicUsize>>,
            ) {
                let mut buf = vec![0u8; chunk];
                loop {
                    let n = match r.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    if let Some(c) = &counter {
                        c.fetch_add(n, AtomicOrdering::SeqCst);
                    }
                    if w.write_all(&buf[..n]).await.is_err() || w.flush().await.is_err() {
                        break;
                    }
                    tokio::time::sleep(delay).await;
                }
                let _ = w.shutdown().await;
            }

            let c2h = tokio::spawn(async move {
                pump(&mut in_r, &mut out_w, chunk, delay, Some(c2h_bytes)).await;
            });
            let h2c = tokio::spawn(async move {
                pump(&mut out_r, &mut in_w, chunk, delay, None).await;
            });
            let _ = tokio::join!(c2h, h2c);
        });
        addr
    }

    async fn spawn_client_via(
        addr: SocketAddr,
        token: &RoomToken,
        cipher: &Arc<RoomCipher>,
        chaff_ms: u64,
    ) -> (
        mpsc::UnboundedSender<RoomCommand>,
        mpsc::UnboundedReceiver<RoomEvent>,
        JoinHandle<()>,
    ) {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (evt_tx, evt_rx) = mpsc::unbounded_channel();
        let tok = token.clone();
        let cip = Arc::clone(cipher);
        let handle = tokio::spawn(async move {
            run_client_stream(stream, tok, cip, chaff_ms, cmd_rx, evt_tx).await;
        });
        (cmd_tx, evt_rx, handle)
    }

    /// Regression: frames arriving in small fragments while chaff ticks and user commands fire
    /// must not desynchronize the stream (reads must be cancel-safe).
    #[tokio::test]
    async fn fragmented_frames_survive_chaff_ticks_and_commands() {
        let (addr, token, cipher, host_cmd_tx, mut host_evt_rx, host_handle) =
            spawn_test_host(None, None, 20).await;
        let _ = host_evt_rx.recv().await.unwrap(); // HostingStarted

        // A 1044-byte frame needs ~11 chunks * 8ms ≈ 90ms, spanning several 20ms chaff ticks.
        let proxy = spawn_chunking_proxy(
            addr,
            100,
            Duration::from_millis(8),
            Arc::new(AtomicUsize::new(0)),
        )
        .await;
        let (c_cmd_tx, mut c_evt_rx, c_handle) = spawn_client_via(proxy, &token, &cipher, 20).await;

        let deadline = Duration::from_secs(10);
        match timeout(deadline, c_evt_rx.recv()).await.unwrap().unwrap() {
            RoomEvent::Joined { .. } => {}
            other => panic!("expected Joined, got {other:?}"),
        }

        // Fire client commands while host->client frames are mid-flight.
        for i in 0..3 {
            c_cmd_tx
                .send(RoomCommand::SendChat(Zeroizing::new(format!("c2h-{i}"))))
                .unwrap();
            tokio::time::sleep(Duration::from_millis(37)).await;
        }
        host_cmd_tx
            .send(RoomCommand::SendChat(Zeroizing::new("h2c-final".into())))
            .unwrap();

        let mut got_client = false;
        while !got_client {
            match timeout(deadline, c_evt_rx.recv()).await.unwrap().unwrap() {
                RoomEvent::Chat { text, .. } => {
                    assert_eq!(text.as_str(), "h2c-final");
                    got_client = true;
                }
                RoomEvent::Closed { reason } => panic!("client stream desynced: {reason}"),
                _ => {}
            }
        }

        let mut host_msgs = Vec::new();
        while host_msgs.len() < 3 {
            if let RoomEvent::Chat { text, .. } = timeout(deadline, host_evt_rx.recv())
                .await
                .unwrap()
                .unwrap()
            {
                host_msgs.push(text.to_string());
            }
        }
        assert_eq!(host_msgs, vec!["c2h-0", "c2h-1", "c2h-2"]);

        let _ = c_cmd_tx.send(RoomCommand::Shutdown { panic_wipe: false });
        let _ = host_cmd_tx.send(RoomCommand::Shutdown { panic_wipe: false });
        c_handle.await.unwrap();
        host_handle.await.unwrap();
    }

    /// With chaff enabled, real messages must ride on chaff ticks instead of adding extra frames,
    /// so the client->host frame rate is independent of user activity.
    #[tokio::test]
    async fn real_messages_do_not_add_frames_beyond_chaff_rate() {
        const CHAFF_MS: u64 = 100;
        let (addr, token, cipher, host_cmd_tx, mut host_evt_rx, host_handle) =
            spawn_test_host(None, None, CHAFF_MS).await;
        let _ = host_evt_rx.recv().await.unwrap(); // HostingStarted

        let c2h_bytes = Arc::new(AtomicUsize::new(0));
        let proxy = spawn_chunking_proxy(addr, 4096, Duration::ZERO, Arc::clone(&c2h_bytes)).await;
        let (c_cmd_tx, mut c_evt_rx, c_handle) =
            spawn_client_via(proxy, &token, &cipher, CHAFF_MS).await;
        match c_evt_rx.recv().await.unwrap() {
            RoomEvent::Joined { .. } => {}
            other => panic!("expected Joined, got {other:?}"),
        }

        c2h_bytes.store(0, AtomicOrdering::SeqCst);
        for i in 0..5 {
            c_cmd_tx
                .send(RoomCommand::SendChat(Zeroizing::new(format!("burst-{i}"))))
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(CHAFF_MS * 10)).await;
        let frames = c2h_bytes.load(AtomicOrdering::SeqCst) / (4 + PADDED_WIRE_BODY_LEN);
        assert!(
            frames <= 11,
            "{frames} client frames in 10 chaff intervals: real messages bypass the chaff schedule"
        );

        let mut host_msgs = Vec::new();
        while host_msgs.len() < 5 {
            if let RoomEvent::Chat { text, .. } = host_evt_rx.recv().await.unwrap() {
                host_msgs.push(text.to_string());
            }
        }
        assert_eq!(
            host_msgs,
            vec!["burst-0", "burst-1", "burst-2", "burst-3", "burst-4"]
        );

        let _ = c_cmd_tx.send(RoomCommand::Shutdown { panic_wipe: false });
        let _ = host_cmd_tx.send(RoomCommand::Shutdown { panic_wipe: false });
        c_handle.await.unwrap();
        host_handle.await.unwrap();
    }
}

//! Entry point, CLI flags (`clap`), strict loopback validation, terminal lifecycle,
//! OpSec timers, Decoy Mode (`Ctrl+B`), and `Ctrl+Q` Panic Wipe handling.

mod app;
mod crypto;
mod room;
mod token;
mod tor;
mod ui;

use crate::app::{AppConfig, AppMode, AppState, TaggedRoomEvent};
use crate::token::RoomToken;
use crate::tor::ensure_loopback;
use clap::Parser;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, Clear, ClearType, EnterAlternateScreen,
    LeaveAlternateScreen, SetTitle,
};
use ratatui::backend::CrosstermBackend;
use ratatui::Terminal;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(
    name = "dead-drop",
    version,
    about = "Identity-less, RAM-only E2EE dead-drop TUI chat routed strictly over Tor"
)]
struct Cli {
    /// Immediately join an ephemeral room from a `.key` file (e.g. USB stick).
    #[arg(long, value_name = "PATH", conflicts_with_all = ["join", "ask_join"])]
    join_file: Option<PathBuf>,

    /// Prompt for a Base58 Room Key (not echoed, not in shell history) and join that room.
    #[arg(long, conflicts_with = "join")]
    ask_join: bool,

    /// Immediately join an ephemeral room from a Base58 Room Key bundle.
    /// WARNING: command-line arguments are visible to other local users (ps, /proc) and land in
    /// shell history. Prefer --ask-join or --join-file.
    #[arg(long, value_name = "BASE58_TOKEN")]
    join: Option<String>,

    /// Auto-lock hosted room once N total participants (including host) are inside.
    #[arg(long, value_name = "N")]
    max_peers: Option<usize>,

    /// Prompt interactively for an optional verbal passphrase without shell history.
    #[arg(long, conflicts_with = "passphrase")]
    ask_passphrase: bool,

    /// Optional verbal passphrase, checked with the CPace PAKE (prefer --ask-passphrase: this
    /// is visible in ps and shell history).
    #[arg(long, value_name = "PASSPHRASE")]
    passphrase: Option<String>,

    /// Constant-rate dummy/chaff traffic interval in milliseconds (0 to disable).
    #[arg(long, default_value_t = 3000, value_name = "MS")]
    chaff_interval: u64,

    /// Self-destructing message TTL in seconds (0 to disable).
    #[arg(long, default_value_t = 30, value_name = "SECONDS")]
    ttl: u64,

    /// Dead Man's Switch idle timeout in seconds before automatic panic wipe (0 to disable).
    #[arg(long, default_value_t = 600, value_name = "SECONDS")]
    idle_timeout: u64,

    /// Local Tor ControlPort address (must be loopback).
    #[arg(long, default_value = "127.0.0.1:9051", value_name = "ADDR")]
    control_addr: SocketAddr,

    /// Local Tor SOCKS5 proxy address (must be loopback).
    #[arg(long, default_value = "127.0.0.1:9050", value_name = "ADDR")]
    socks_addr: SocketAddr,

    /// Prompt for the Tor ControlPort password (not echoed, not in shell history).
    #[arg(long, conflicts_with = "tor_password")]
    ask_tor_password: bool,

    /// Optional Tor ControlPort password (if cookie authentication is not available).
    /// WARNING: visible to other local users via ps and /proc; prefer cookie authentication
    /// or --ask-tor-password.
    #[arg(long, value_name = "PASSWORD")]
    tor_password: Option<String>,

    /// Launch in STANDBY mode without automatically creating a hosted room.
    #[arg(long)]
    standby: bool,
}

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("dead-drop error: {err}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut cli = Cli::parse();

    // Enforce zero-IP-leakage invariants before touching any terminal or network state.
    ensure_loopback(cli.control_addr, "Tor ControlPort")?;
    ensure_loopback(cli.socks_addr, "Tor SOCKS5 proxy")?;

    if let Some(max) = cli.max_peers {
        if max == 0 {
            return Err("--max-peers must be at least 1 (includes the host)".into());
        }
    }

    let passphrase = if cli.ask_passphrase {
        prompt_secret("Enter optional verbal passphrase (blank for none): ")?
    } else {
        cli.passphrase
            .take()
            .filter(|p| !p.is_empty())
            .map(Zeroizing::new)
    };

    let tor_password = if cli.ask_tor_password {
        prompt_secret("Tor ControlPort password: ")?
    } else {
        cli.tor_password.take().map(Zeroizing::new)
    };

    // Pre-decode CLI join targets before entering raw terminal mode so errors print cleanly.
    let initial_join_token = if let Some(path) = &cli.join_file {
        Some(RoomToken::load_from_file(path)?)
    } else if cli.ask_join {
        let tok_str = prompt_secret("Room Key (Base58): ")?.ok_or("no Room Key entered")?;
        Some(RoomToken::decode_base58(tok_str.trim())?)
    } else if let Some(tok_str) = cli.join.take() {
        // Move the Room Key out of the parsed arguments and wipe our copy once decoded, so it
        // does not survive in RAM for the whole session (e.g. through Decoy Mode).
        let tok_str = Zeroizing::new(tok_str);
        Some(RoomToken::decode_base58(&tok_str)?)
    } else {
        None
    };

    install_panic_hook();
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let (evt_tx, mut evt_rx) = mpsc::unbounded_channel::<TaggedRoomEvent>();
    let mut app = AppState::new(
        AppConfig {
            control_addr: cli.control_addr,
            socks_addr: cli.socks_addr,
            tor_password,
            passphrase,
            max_peers: cli.max_peers,
            chaff_interval_ms: cli.chaff_interval,
            ttl_secs: cli.ttl,
            idle_timeout_secs: cli.idle_timeout,
        },
        evt_tx,
    );

    if let Some(token) = initial_join_token {
        app.start_join(token).await;
    } else if !cli.standby {
        app.start_host().await;
    }

    // Spawn dedicated OS thread for crossterm key polling so terminal teardown never races stdin.
    let stop_input = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop_input);
    let (key_tx, mut key_rx) = mpsc::unbounded_channel::<Event>();
    let input_thread = std::thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            if let Ok(true) = event::poll(Duration::from_millis(30)) {
                if let Ok(ev) = event::read() {
                    if key_tx.send(ev).is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut ui_tick = tokio::time::interval(Duration::from_millis(120));
    let mut sec_tick = tokio::time::interval(Duration::from_secs(1));

    let mut background_panic = false;
    loop {
        // A panic on another thread (e.g. a room task) must not leave the session running
        // half-alive: wipe everything in an orderly way and exit.
        if BACKGROUND_PANIC.load(Ordering::SeqCst) {
            background_panic = true;
            app.panic_wipe().await;
            break;
        }
        terminal.draw(|f| ui::render(f, &app))?;
        if app.should_quit {
            break;
        }

        tokio::select! {
            maybe_ev = key_rx.recv() => {
                match maybe_ev {
                    Some(Event::Key(key)) if key.kind == KeyEventKind::Press => {
                        if app.mode == AppMode::Decoy {
                            let is_decoy_exit = matches!(key.code, KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::F(10))
                                || (key.modifiers.contains(KeyModifiers::CONTROL)
                                    && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C') | KeyCode::Char('q') | KeyCode::Char('Q')));
                            if is_decoy_exit {
                                app.should_quit = true;
                                break;
                            }
                            // Behave a little like htop: arrows move the selection.
                            match key.code {
                                KeyCode::Up | KeyCode::Char('k') => {
                                    app.decoy_selected = app.decoy_selected.saturating_sub(1);
                                }
                                KeyCode::Down | KeyCode::Char('j') => {
                                    app.decoy_selected = (app.decoy_selected + 1).min(6);
                                }
                                KeyCode::Home => app.decoy_selected = 0,
                                KeyCode::End => app.decoy_selected = 6,
                                _ => {}
                            }
                            continue;
                        }

                        if key.modifiers.contains(KeyModifiers::CONTROL)
                            && matches!(key.code, KeyCode::Char('q') | KeyCode::Char('Q'))
                        {
                            app.panic_wipe().await;
                            break;
                        }

                        if key.modifiers.contains(KeyModifiers::CONTROL)
                            && matches!(key.code, KeyCode::Char('b') | KeyCode::Char('B'))
                        {
                            app.activate_decoy_mode().await;
                            let _ = execute!(
                                terminal.backend_mut(),
                                Clear(ClearType::All),
                                Clear(ClearType::Purge),
                                SetTitle("htop")
                            );
                            terminal.clear()?;
                            continue;
                        }

                        handle_key_press(&mut app, key.code, key.modifiers).await;
                    }
                    Some(Event::Resize(_, _)) => {}
                    Some(_) => {}
                    None => break,
                }
            }
            maybe_room = evt_rx.recv() => {
                if let Some(ev) = maybe_room {
                    app.handle_tagged_room_event(ev);
                }
            }
            _ = sec_tick.tick() => {
                if app.check_timers(Instant::now()).await {
                    break;
                }
            }
            _ = ui_tick.tick() => {}
        }

        if app.should_quit {
            break;
        }
    }

    // Stop input thread BEFORE restoring terminal raw mode.
    stop_input.store(true, Ordering::SeqCst);
    let _ = input_thread.join();

    let panic_wiped = app.panic_wiped;
    let decoy_exit = app.mode == AppMode::Decoy;
    drop(app);

    restore_terminal(&mut terminal, panic_wiped || decoy_exit)?;
    if background_panic {
        eprintln!("[dead-drop] internal error in a background task: session wiped for safety.");
    }
    if panic_wiped {
        println!("[dead-drop] PANIC WIPE COMPLETE: RAM zeroized, onion service destroyed.");
    }
    Ok(())
}

async fn handle_key_press(app: &mut AppState, code: KeyCode, modifiers: KeyModifiers) {
    // Any key press shows the user is at the keyboard: this, and only this, resets the
    // Dead Man's Switch.
    app.note_local_activity();
    match code {
        KeyCode::Enter => app.submit_input().await,
        KeyCode::Backspace => app.backspace(),
        KeyCode::Delete => app.delete_char(),
        KeyCode::Left => app.move_left(),
        KeyCode::Right => app.move_right(),
        KeyCode::Home => app.move_home(),
        KeyCode::End => app.move_end(),
        KeyCode::Up => app.scroll_up(1),
        KeyCode::Down => app.scroll_down(1),
        KeyCode::PageUp => app.scroll_up(10),
        KeyCode::PageDown => app.scroll_down(10),
        KeyCode::Char('u') if modifiers.contains(KeyModifiers::CONTROL) => app.clear_input(),
        KeyCode::Char('l') if modifiers.contains(KeyModifiers::CONTROL) => app.scroll_to_bottom(),
        KeyCode::Char(c) if !modifiers.contains(KeyModifiers::CONTROL) => app.insert_char(c),
        _ => {}
    }
}

/// Longest secret a prompt accepts. The buffer is allocated once at this size, so typing
/// never reallocates it and leaves stray copies of the secret in freed memory.
const MAX_PROMPT_LEN: usize = 512;

/// Reads a secret from the terminal without echoing it.
fn prompt_secret(label: &str) -> Result<Option<Zeroizing<String>>, Box<dyn std::error::Error>> {
    print!("{label}");
    io::stdout().flush()?;

    enable_raw_mode()?;
    let mut buf = Zeroizing::new(String::with_capacity(MAX_PROMPT_LEN));
    let res = loop {
        match event::read() {
            Ok(Event::Key(k)) if k.kind == KeyEventKind::Press => match k.code {
                KeyCode::Enter => break Ok(()),
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    break Err("cancelled prompt".into());
                }
                KeyCode::Char(ch)
                    if !k.modifiers.contains(KeyModifiers::CONTROL)
                        && buf.len() + ch.len_utf8() <= MAX_PROMPT_LEN =>
                {
                    buf.push(ch);
                }
                _ => {}
            },
            Ok(_) => {}
            Err(e) => break Err(Box::new(e) as Box<dyn std::error::Error>),
        }
    };
    let _ = disable_raw_mode();
    println!();
    res?;
    if buf.is_empty() {
        Ok(None)
    } else {
        Ok(Some(buf))
    }
}

fn restore_terminal(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    purge_screen: bool,
) -> io::Result<()> {
    if purge_screen {
        let _ = execute!(
            terminal.backend_mut(),
            Clear(ClearType::All),
            Clear(ClearType::Purge)
        );
    }
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    if purge_screen {
        let _ = execute!(
            terminal.backend_mut(),
            Clear(ClearType::All),
            Clear(ClearType::Purge)
        );
    }
    terminal.show_cursor()?;
    Ok(())
}

/// Set when a thread other than the UI thread panics; the UI loop then wipes and exits.
static BACKGROUND_PANIC: AtomicBool = AtomicBool::new(false);

fn install_panic_hook() {
    let ui_thread = std::thread::current().id();
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if std::thread::current().id() != ui_thread {
            // Leave the terminal alone (the UI is still drawing) and let the UI loop do an
            // orderly wipe. Printing the panic now would scribble over the chat screen.
            BACKGROUND_PANIC.store(true, Ordering::SeqCst);
            return;
        }
        // The UI thread is unwinding: `AppState` is zeroized by its destructor. Purge the
        // screen and scrollback so no chat text is left behind in the terminal.
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(
            stdout,
            Clear(ClearType::All),
            Clear(ClearType::Purge),
            LeaveAlternateScreen,
            Clear(ClearType::All),
            Clear(ClearType::Purge)
        );
        default_hook(info);
    }));
}

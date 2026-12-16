//! Entry point, CLI flags (`clap`), strict loopback validation, terminal lifecycle,
//! OpSec timers, Decoy Mode (`Ctrl+B`), and `Ctrl+Q` Panic Wipe handling.

mod app;
mod crypto;
mod room;
mod token;
mod tor;
mod ui;

use crate::app::{AppConfig, AppMode, AppState};
use crate::room::RoomEvent;
use crate::token::RoomToken;
use crate::tor::ensure_loopback;
use clap::Parser;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen,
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
    #[arg(long, value_name = "PATH", conflicts_with = "join")]
    join_file: Option<PathBuf>,

    /// Immediately join an ephemeral room from a Base58 Room Key bundle.
    /// WARNING: command-line arguments are visible to other local users (ps, /proc) and land in
    /// shell history. Prefer --join-file, or /join inside the app.
    #[arg(long, value_name = "BASE58_TOKEN", conflicts_with = "join_file")]
    join: Option<String>,

    /// Auto-lock hosted room once N total participants (including host) are inside.
    #[arg(long, value_name = "N")]
    max_peers: Option<usize>,

    /// Prompt interactively for an optional verbal passphrase (HKDF-SHA256) without shell history.
    #[arg(long, conflicts_with = "passphrase")]
    ask_passphrase: bool,

    /// Optional verbal passphrase mixed into HKDF-SHA256 (prefer --ask-passphrase to avoid shell history).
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

    /// Optional Tor ControlPort password (if CookieAuthentication is not used).
    /// WARNING: visible to other local users via ps and /proc; prefer cookie authentication.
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
        prompt_passphrase()?
    } else {
        cli.passphrase.filter(|p| !p.is_empty()).map(Zeroizing::new)
    };

    let tor_password = cli.tor_password.take().map(Zeroizing::new);

    // Pre-decode CLI join targets before entering raw terminal mode so errors print cleanly.
    let initial_join_token = if let Some(path) = &cli.join_file {
        Some(RoomToken::load_from_file(path)?)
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

    let (evt_tx, mut evt_rx) = mpsc::unbounded_channel::<RoomEvent>();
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

    loop {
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
                                Clear(ClearType::Purge)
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
                    app.handle_room_event(ev);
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

fn prompt_passphrase() -> Result<Option<Zeroizing<String>>, Box<dyn std::error::Error>> {
    print!("Enter optional verbal passphrase (HKDF-SHA256, blank for none): ");
    io::stdout().flush()?;

    enable_raw_mode()?;
    let mut buf = Zeroizing::new(String::new());
    let res = loop {
        match event::read() {
            Ok(Event::Key(k)) if k.kind == KeyEventKind::Press => match k.code {
                KeyCode::Enter => break Ok(()),
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    break Err("cancelled passphrase prompt".into());
                }
                KeyCode::Char(ch) if !k.modifiers.contains(KeyModifiers::CONTROL) => {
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

fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
        default_hook(info);
    }));
}

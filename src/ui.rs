//! Retro minimalist dark/phosphor-green CRT hacker TUI layout (`ratatui`)
//! plus realistic Kali Linux `htop` Decoy Mode (`Ctrl+B`).

use crate::app::{AppMode, AppState, EntryKind};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;
use std::time::Instant;

const BG_BLACK: Color = Color::Black;
const PHOSPHOR_GREEN: Color = Color::Rgb(0, 255, 65);
const DIM_GREEN: Color = Color::Rgb(0, 145, 30);
const BRIGHT_MINT: Color = Color::Rgb(155, 255, 180);
const CYBER_CYAN: Color = Color::Rgb(0, 235, 195);
const AMBER_LOCK: Color = Color::Rgb(255, 176, 0);
const CRIMSON_ERR: Color = Color::Rgb(255, 70, 70);

pub fn render(frame: &mut Frame<'_>, app: &AppState) {
    if app.mode == AppMode::Decoy {
        render_decoy_htop(frame, app);
        return;
    }

    let area = frame.area();

    // Ensure a crisp pitch-black canvas across the whole terminal.
    let bg_block = Block::default().style(Style::default().bg(BG_BLACK).fg(PHOSPHOR_GREEN));
    frame.render_widget(bg_block, area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(6),
            Constraint::Length(3),
        ])
        .split(area);

    render_status_bar(frame, app, chunks[0]);
    render_chat_area(frame, app, chunks[1]);
    render_input_box(frame, app, chunks[2]);
}

fn render_status_bar(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let lock_span = if app.mode == AppMode::Standby || app.mode == AppMode::Connecting {
        Span::styled(
            "[----]",
            Style::default().fg(DIM_GREEN).add_modifier(Modifier::BOLD),
        )
    } else if app.locked {
        Span::styled(
            "[LOCKED]",
            Style::default().fg(AMBER_LOCK).add_modifier(Modifier::BOLD),
        )
    } else {
        Span::styled(
            "[OPEN]",
            Style::default()
                .fg(PHOSPHOR_GREEN)
                .add_modifier(Modifier::BOLD),
        )
    };

    let peers_text = match (app.mode, app.max_peers) {
        (AppMode::Hosting, Some(max)) => format!("{}/{max}", app.peer_count),
        (AppMode::Hosting | AppMode::Joined, _) => format!("{}", app.peer_count),
        _ => "-".to_string(),
    };

    let sas_text = app.status_bar_sas();
    let sas_color = if app.peer_sas.is_empty() {
        DIM_GREEN
    } else {
        AMBER_LOCK
    };

    let enc_badge = if app.has_passphrase {
        "[X25519+Ratchet+ChaCha20+Tor+PSK]"
    } else {
        "[X25519+Ratchet+ChaCha20+Tor]"
    };

    let tor_color = match app.mode {
        AppMode::Hosting | AppMode::Joined => PHOSPHOR_GREEN,
        AppMode::Connecting => AMBER_LOCK,
        AppMode::Standby | AppMode::Decoy => DIM_GREEN,
    };

    let status_line = Line::from(vec![
        Span::styled(" TOR: ", Style::default().fg(DIM_GREEN)),
        Span::styled(
            &app.tor_status,
            Style::default().fg(tor_color).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" | ROOM: ", Style::default().fg(DIM_GREEN)),
        lock_span,
        Span::styled(" | PEERS: ", Style::default().fg(DIM_GREEN)),
        Span::styled(
            peers_text,
            Style::default()
                .fg(BRIGHT_MINT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" | SAS: ", Style::default().fg(DIM_GREEN)),
        Span::styled(
            sas_text,
            Style::default().fg(sas_color).add_modifier(Modifier::BOLD),
        ),
        Span::styled(" | ENC: ", Style::default().fg(DIM_GREEN)),
        Span::styled(
            enc_badge,
            Style::default().fg(CYBER_CYAN).add_modifier(Modifier::BOLD),
        ),
    ]);

    let bar = Paragraph::new(status_line).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(DIM_GREEN))
            .style(Style::default().bg(BG_BLACK))
            .title(Span::styled(
                " DEAD-DROP // RAM-ONLY EPHEMERAL ROOM ",
                Style::default()
                    .fg(PHOSPHOR_GREEN)
                    .add_modifier(Modifier::BOLD),
            )),
    );
    frame.render_widget(bar, area);
}

/// Most display lines one message may take; a message made of hundreds of newlines would
/// otherwise flood the screen and slow every redraw.
const MAX_LINES_PER_ENTRY: usize = 40;

/// Builds chat lines that borrow message bodies, Room Keys and QR rows straight from `app`
/// instead of copying them: copies made here on every frame would sit in freed heap memory
/// without ever being zeroized.
fn render_chat_area(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let inner_width = area.width.saturating_sub(2) as usize;
    let inner_height = area.height.saturating_sub(2) as usize;
    let now = Instant::now();

    let mut lines: Vec<Line<'_>> = Vec::with_capacity(app.chat_entries.len());

    for entry in &app.chat_entries {
        if entry.kind == EntryKind::QrLine {
            let qr_style = Style::default().fg(PHOSPHOR_GREEN).bg(BG_BLACK);
            lines.push(Line::from(vec![
                Span::styled("  ", qr_style),
                Span::styled(entry.body.as_str(), qr_style),
            ]));
            continue;
        }

        if entry.kind == EntryKind::TokenLine {
            lines.push(Line::from(vec![
                Span::styled(
                    "  [KEY] ",
                    Style::default().fg(AMBER_LOCK).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    entry.body.as_str(),
                    Style::default()
                        .fg(BRIGHT_MINT)
                        .add_modifier(Modifier::BOLD),
                ),
            ]));
            continue;
        }

        let (prefix_style, body_style) = match entry.kind {
            EntryKind::ChatOwn => (
                Style::default()
                    .fg(BRIGHT_MINT)
                    .add_modifier(Modifier::BOLD),
                Style::default().fg(BRIGHT_MINT),
            ),
            EntryKind::ChatPeer => (
                Style::default()
                    .fg(PHOSPHOR_GREEN)
                    .add_modifier(Modifier::BOLD),
                Style::default().fg(PHOSPHOR_GREEN),
            ),
            EntryKind::System => (
                Style::default().fg(DIM_GREEN).add_modifier(Modifier::BOLD),
                Style::default().fg(DIM_GREEN),
            ),
            EntryKind::Security => (
                Style::default().fg(CYBER_CYAN).add_modifier(Modifier::BOLD),
                Style::default().fg(CYBER_CYAN),
            ),
            EntryKind::Error => (
                Style::default()
                    .fg(CRIMSON_ERR)
                    .add_modifier(Modifier::BOLD),
                Style::default().fg(CRIMSON_ERR),
            ),
            EntryKind::QrLine | EntryKind::TokenLine => unreachable!(),
        };

        let ttl_badge = match entry.expires_at {
            Some(exp) => {
                let rem = exp.saturating_duration_since(now).as_secs();
                format!("[{rem:02}s]")
            }
            None => String::new(),
        };

        let prefix = if ttl_badge.is_empty() {
            format!("[{}] {}: ", entry.time, entry.author)
        } else {
            format!("{ttl_badge}[{}] {}: ", entry.time, entry.author)
        };
        let prefix_chars = prefix.chars().count();
        let avail_first = inner_width.saturating_sub(prefix_chars).max(16);
        let wrapped = wrap_text(&entry.body, avail_first, inner_width.max(16));
        let hidden = wrapped.len().saturating_sub(MAX_LINES_PER_ENTRY);

        for (idx, chunk) in wrapped.into_iter().take(MAX_LINES_PER_ENTRY).enumerate() {
            if idx == 0 {
                lines.push(Line::from(vec![
                    Span::styled(prefix.clone(), prefix_style),
                    Span::styled(chunk, body_style),
                ]));
            } else {
                lines.push(Line::from(vec![
                    Span::styled("  ", Style::default().fg(DIM_GREEN)),
                    Span::styled(chunk, body_style),
                ]));
            }
        }
        if hidden > 0 {
            lines.push(Line::from(Span::styled(
                format!("  [... {hidden} more lines not shown]"),
                Style::default().fg(DIM_GREEN),
            )));
        }
    }

    // Hand ratatui only the visible window: no u16 scroll offset to overflow, and no work
    // for lines that are off screen.
    let total_lines = lines.len();
    let max_scroll = total_lines.saturating_sub(inner_height);
    let clamped_from_bottom = app.scroll_from_bottom.min(max_scroll);
    let scroll_top = max_scroll.saturating_sub(clamped_from_bottom);
    let visible: Vec<Line<'_>> = lines
        .into_iter()
        .skip(scroll_top)
        .take(inner_height.max(1))
        .collect();

    let chaff_label = if app.chaff_interval_ms == 0 {
        "OFF".to_string()
    } else {
        format!("{}ms", app.chaff_interval_ms)
    };
    let ttl_label = if app.ttl_secs == 0 {
        "OFF".to_string()
    } else {
        format!("{}s", app.ttl_secs)
    };
    let idle_label = if app.idle_timeout_secs == 0 {
        "OFF".to_string()
    } else {
        format!("{}s", app.idle_timeout_secs)
    };

    let title = if clamped_from_bottom > 0 {
        format!(" BUFFER [SCROLLED +{clamped_from_bottom} LINES | End: Bottom] ")
    } else {
        format!(
            " ENCRYPTED STREAM [RAM-ONLY | CHAFF: {chaff_label} | TTL: {ttl_label} | IDLE: {idle_label}] "
        )
    };

    let chat = Paragraph::new(visible).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(DIM_GREEN))
            .style(Style::default().bg(BG_BLACK))
            .title(Span::styled(title, Style::default().fg(DIM_GREEN))),
    );
    frame.render_widget(chat, area);
}

fn render_input_box(frame: &mut Frame<'_>, app: &AppState, area: Rect) {
    let inner_width = area.width.saturating_sub(2) as usize;
    let prompt_prefix = "> ";
    let prompt_len = 2usize;
    let usable_width = inner_width.saturating_sub(prompt_len).max(1);

    // Slice the visible window out of the input buffer instead of copying it: the input can
    // hold a passphrase (`/passphrase ...`) or a Room Key (`/join ...`).
    let input: &str = &app.input;
    let char_count = input.chars().count();
    let cursor = app.cursor_char_idx.min(char_count);
    let h_scroll = cursor.saturating_sub(usable_width.saturating_sub(1));
    let byte_at = |n: usize| input.char_indices().nth(n).map_or(input.len(), |(b, _)| b);
    let visible: &str = &input[byte_at(h_scroll)..byte_at(h_scroll + usable_width)];

    let line = Line::from(vec![
        Span::styled(
            prompt_prefix,
            Style::default()
                .fg(PHOSPHOR_GREEN)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(visible, Style::default().fg(BRIGHT_MINT)),
    ]);

    let title_left = format!(" [ {} ] ", app.alias);
    let title_right =
        " [Enter: Send | /token | /copy | /sas | /ttl | Ctrl+B: DECOY | Ctrl+Q: WIPE] ";

    let input_widget = Paragraph::new(line).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(PHOSPHOR_GREEN))
            .style(Style::default().bg(BG_BLACK))
            .title(Span::styled(
                title_left,
                Style::default()
                    .fg(PHOSPHOR_GREEN)
                    .add_modifier(Modifier::BOLD),
            ))
            .title_bottom(Span::styled(title_right, Style::default().fg(DIM_GREEN))),
    );
    frame.render_widget(input_widget, area);

    let cursor_x = area.x + 1 + (prompt_len + cursor.saturating_sub(h_scroll)) as u16;
    let cursor_y = area.y + 1;
    if cursor_x < area.x + area.width.saturating_sub(1) {
        frame.set_cursor_position((cursor_x, cursor_y));
    }
}

/// Realistic fake Kali Linux `htop` view displayed after `Ctrl+B` wipes all chat RAM & Tor state.
fn render_decoy_htop(frame: &mut Frame<'_>, app: &AppState) {
    let area = frame.area();
    frame.render_widget(
        Block::default().style(Style::default().bg(Color::Black).fg(Color::White)),
        area,
    );

    let tick = app.decoy_tick;
    let seed = app.decoy_seed;
    let jitter =
        |salt: u64, modulo: u64| (seed.rotate_left(salt as u32) ^ tick.wrapping_mul(salt)) % modulo;
    let c0 = 2.0 + jitter(7, 40) as f32 * 0.3;
    let c1 = 1.5 + jitter(13, 30) as f32 * 0.3;
    let c2 = 3.0 + jitter(29, 50) as f32 * 0.3;
    let c3 = 1.0 + jitter(41, 25) as f32 * 0.3;
    let top_cpu = 0.3 + jitter(53, 30) as f32 * 0.1;

    // Uptime ticks like the real thing: a random start between 1 hour and 3 days.
    let uptime = 3_600 + seed % (3 * 86_400) + tick;
    let (days, hms) = (uptime / 86_400, uptime % 86_400);
    let uptime_text = if days > 0 {
        format!(
            "Uptime: {days} day{}, {:02}:{:02}:{:02}",
            if days == 1 { "" } else { "s" },
            hms / 3600,
            (hms / 60) % 60,
            hms % 60
        )
    } else {
        format!(
            "Uptime: {:02}:{:02}:{:02}",
            hms / 3600,
            (hms / 60) % 60,
            hms % 60
        )
    };
    let tasks = 90 + seed % 120;
    let load = |salt: u64| (jitter(salt, 90) as f32) / 100.0;

    let user = decoy_user();
    let shell = std::env::var("SHELL")
        .ok()
        .and_then(|s| s.rsplit('/').next().map(str::to_string))
        .filter(|s| !s.is_empty() && s.len() < 16 && s.chars().all(|c| c.is_ascii_alphanumeric()))
        .unwrap_or_else(|| "bash".to_string());
    let base_pid = 900 + (seed % 4000);

    let mut lines: Vec<Line<'static>> = vec![
        meter_line(
            "  1",
            c0,
            &format!("Tasks: {tasks}, {} thr; 1 running", tasks * 2 + seed % 50),
        ),
        meter_line(
            "  2",
            c1,
            &format!(
                "Load average: {:.2} {:.2} {:.2}",
                load(3),
                load(5),
                load(11)
            ),
        ),
        meter_line("  3", c2, &uptime_text),
        meter_line("  4", c3, ""),
        Line::from(vec![
            Span::styled(
                "  Mem",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("[", Style::default().fg(Color::White)),
            Span::styled("||||||||||||", Style::default().fg(Color::Green)),
            Span::styled("||||", Style::default().fg(Color::Yellow)),
            Span::styled(
                "                     ",
                Style::default().fg(Color::DarkGray),
            ),
            Span::styled(
                format!("{:.2}G/15.6G]", 2.0 + (seed % 300) as f32 / 100.0),
                Style::default().fg(Color::Gray),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                "  Swp",
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("[", Style::default().fg(Color::White)),
            Span::styled(
                "                                     ",
                Style::default().fg(Color::DarkGray),
            ),
            Span::styled("0K/2.00G]", Style::default().fg(Color::Gray)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "{:<width$}",
                "    PID USER       PRI  NI  VIRT   RES   SHR S  CPU% MEM%   TIME+  Command",
                width = area.width as usize
            ),
            Style::default()
                .bg(Color::Green)
                .fg(Color::Black)
                .add_modifier(Modifier::BOLD),
        )),
    ];

    let secs = |base: u64| {
        let t = base + tick / 7;
        format!(
            "{}:{:02}.{:02}",
            t / 60,
            t % 60,
            (seed.wrapping_add(base)) % 100
        )
    };
    let procs = [
        format!("{:>7} {user:<9}  20   0 19.2M  6.4M  4.3M R {top_cpu:>5.1}  0.0  {} htop", base_pid + 211, secs(0)),
        format!("{:>7} {user:<9}  20   0 24.8M  8.2M  5.4M S   0.0  0.1  {} -{shell}", base_pid, secs(2)),
        format!("    612 root       20   0  264M 14.1M 10.2M S   0.1  0.1  {} NetworkManager --no-daemon", secs(31)),
        format!("    421 messagebu  20   0 12.4M  5.8M  4.1M S   0.0  0.0  {} /usr/bin/dbus-daemon --system", secs(11)),
        format!("    308 root       20   0  168M 14.9M 11.7M S   0.0  0.1  {} /lib/systemd/systemd-journald", secs(24)),
        format!("    530 root       20   0 17.9M  7.6M  6.6M S   0.0  0.0  {} /lib/systemd/systemd-logind", secs(3)),
        format!("      1 root       20   0  171M 13.0M  8.9M S   0.0  0.1  {} /sbin/init splash", secs(9)),
    ];
    let selected = app.decoy_selected.min(procs.len() - 1);

    for (idx, row) in procs.iter().enumerate() {
        let style = if idx == selected {
            Style::default().bg(Color::Cyan).fg(Color::Black)
        } else {
            Style::default().fg(Color::White)
        };
        lines.push(Line::from(Span::styled(row.clone(), style)));
    }

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(10), Constraint::Length(1)])
        .split(area);

    frame.render_widget(Paragraph::new(lines), chunks[0]);

    let footer = Line::from(vec![
        Span::styled("F1", Style::default().fg(Color::White)),
        Span::styled("Help  ", Style::default().bg(Color::Cyan).fg(Color::Black)),
        Span::styled("F2", Style::default().fg(Color::White)),
        Span::styled("Setup ", Style::default().bg(Color::Cyan).fg(Color::Black)),
        Span::styled("F3", Style::default().fg(Color::White)),
        Span::styled("Search", Style::default().bg(Color::Cyan).fg(Color::Black)),
        Span::styled("F5", Style::default().fg(Color::White)),
        Span::styled("Tree  ", Style::default().bg(Color::Cyan).fg(Color::Black)),
        Span::styled("F9", Style::default().fg(Color::White)),
        Span::styled("Kill  ", Style::default().bg(Color::Cyan).fg(Color::Black)),
        Span::styled("F10", Style::default().fg(Color::White)),
        Span::styled(
            "Quit [q / Ctrl+C]",
            Style::default().bg(Color::Cyan).fg(Color::Black),
        ),
    ]);
    frame.render_widget(Paragraph::new(footer), chunks[1]);
}

/// The local user name as htop would show it (at most 9 characters, `+` if truncated).
fn decoy_user() -> String {
    let name = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .or_else(|_| std::env::var("USERNAME"))
        .ok()
        .or_else(linux_uid_name)
        .unwrap_or_else(|| "user".to_string());
    let name: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        .collect();
    match name.chars().count() {
        0 => "user".to_string(),
        n if n > 9 => format!("{}+", name.chars().take(8).collect::<String>()),
        _ => name,
    }
}

/// On Linux, falls back to the real UID when no user variable is set (`root` for UID 0).
fn linux_uid_name() -> Option<String> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let uid = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .to_string();
    Some(if uid == "0" { "root".to_string() } else { uid })
}

fn meter_line(core_label: &str, pct: f32, right_note: &str) -> Line<'static> {
    let total_bars = 26usize;
    let filled = ((pct / 100.0) * total_bars as f32).round() as usize;
    let filled = filled.clamp(1, total_bars);
    let bars = "|".repeat(filled);
    let pad = " ".repeat(total_bars - filled);
    Line::from(vec![
        Span::styled(
            core_label.to_string(),
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("[", Style::default().fg(Color::White)),
        Span::styled(bars, Style::default().fg(Color::Green)),
        Span::styled(pad, Style::default().fg(Color::DarkGray)),
        Span::styled(format!("{pct:>4.1}%]   "), Style::default().fg(Color::Gray)),
        Span::styled(right_note.to_string(), Style::default().fg(Color::Gray)),
    ])
}

/// Splits `text` into display lines (on `\n` and every `width` chars) as slices of `text`,
/// so no copy of the message body is made.
fn wrap_text(text: &str, first_width: usize, next_width: usize) -> Vec<&str> {
    if text.is_empty() {
        return vec![""];
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut cur_chars = 0usize;
    let mut limit = first_width.max(1);

    for (idx, ch) in text.char_indices() {
        if ch == '\n' {
            out.push(&text[start..idx]);
            start = idx + ch.len_utf8();
            cur_chars = 0;
            limit = next_width.max(1);
            continue;
        }
        if cur_chars >= limit {
            out.push(&text[start..idx]);
            start = idx;
            cur_chars = 0;
            limit = next_width.max(1);
        }
        cur_chars += 1;
    }
    if start < text.len() || out.is_empty() {
        out.push(&text[start..]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::wrap_text;

    #[test]
    fn wrap_text_slices_on_newlines_and_width() {
        assert_eq!(wrap_text("", 5, 5), vec![""]);
        assert_eq!(wrap_text("abcdefgh", 3, 4), vec!["abc", "defg", "h"]);
        assert_eq!(wrap_text("ab\ncd\n", 10, 10), vec!["ab", "cd"]);
        assert_eq!(wrap_text("çğüş\nö", 2, 2), vec!["çğ", "üş", "ö"]);
    }
}

use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Gauge, List, ListItem, ListState, Paragraph, Wrap};

use super::app::{App, CLIPBOARD_TTL, Screen};

pub fn render(frame: &mut Frame, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(1),
        ])
        .split(frame.area());

    render_header(frame, app, chunks[0]);
    render_sites(frame, app, chunks[1]);
    render_clipboard_bar(frame, app, chunks[2]);
    render_status(frame, app, chunks[3]);
    render_controls_bar(frame, app, chunks[4]);

    let t = &app.theme;
    match app.screen {
        Screen::Sites => {}
        Screen::PinPrompt => {
            let m1 = "•".repeat(app.pin_input.chars().count());
            let m2 = "•".repeat(app.pin_confirm.chars().count());
            let a1 = if app.pin_field == 0 { "▶" } else { " " };
            let a2 = if app.pin_field == 1 { "▶" } else { " " };
            render_modal(frame, 58, 9, " Unlock ", t.accent(), vec![
                Line::from(" Enter Master PIN / Password twice to prevent typos:"),
                Line::from(""),
                Line::from(Span::styled(format!(" {a1} PIN:     {m1}_"), Style::default().fg(t.accent()).add_modifier(Modifier::BOLD))),
                Line::from(Span::styled(format!(" {a2} Confirm: {m2}_"), Style::default().fg(t.accent()).add_modifier(Modifier::BOLD))),
                Line::from(""),
                Line::from(Span::styled(" [Tab/Enter] Next / Unlock   [Esc] Cancel", Style::default().fg(t.muted()))),
            ]);
        }
        Screen::NewSite => {
            let mut lines = recipe_form_lines(&app.form, true);
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(" [Tab/↑↓] Move  [Space] Toggle  [Enter] Save & Derive  [Esc] Cancel", Style::default().fg(t.muted()))));
            render_modal(frame, 64, 12, " New Site Recipe ", t.accent(), lines);
        }
        Screen::RotateConfig => {
            let title = app
                .store
                .sites
                .get(app.selected)
                .map(|s| format!(" Rotate {} (v{} -> v{}) ", s.domain, s.current_version, s.current_version + 1))
                .unwrap_or_else(|| " Rotate Site ".into());
            let mut lines = recipe_form_lines(&app.form, false);
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(" [Tab/↑↓] Move  [Space] Toggle  [Enter] Tap YubiKey for OLD  [Esc] Cancel", Style::default().fg(t.muted()))));
            render_modal(frame, 68, 10, &title, t.waiting(), lines);
        }
        Screen::RotateConfirmNew => {
            let old_v = app.rotate_old_ver.unwrap_or(1);
            render_modal(frame, 64, 8, " Rotate Step 2 ", t.waiting(), vec![
                Line::from(format!(" OLD v{old_v} password is in your clipboard.")),
                Line::from(" Paste it into the site's 'Current password' field first."),
                Line::from(""),
                Line::from(Span::styled(format!(" [Enter] Tap YubiKey for NEW v{} & Save   [Esc] Cancel", old_v + 1), Style::default().fg(t.success()))),
            ]);
        }
        Screen::InitMenu => {
            render_modal(frame, 55, 7, " YubiKey Init & Verify ", t.primary(), vec![
                Line::from(" [1] Initialize / Flash YubiKey Slot 2"),
                Line::from(" [2] Verify Paper Backup against YubiKey"),
                Line::from(""),
                Line::from(Span::styled(" [Esc] Back", Style::default().fg(t.muted()))),
            ]);
        }
        Screen::InitOverwrite => {
            render_modal(frame, 62, 8, " Confirm Overwrite ", t.danger(), vec![
                Line::from(Span::styled(" WARNING: Slot 2 is already configured!", Style::default().fg(t.danger()).add_modifier(Modifier::BOLD))),
                Line::from(format!(" Type {} to overwrite:", app.overwrite_token)),
                Line::from(Span::styled(format!(" > {}_", app.overwrite_input), Style::default().fg(t.waiting()))),
                Line::from(Span::styled(" [Enter] Confirm   [Esc] Abort", Style::default().fg(t.muted()))),
            ]);
        }
        Screen::InitBackup => {
            let backup = app.paper_backup.as_deref().map(String::as_str).unwrap_or("");
            render_modal(frame, 72, 9, " Paper Backup ", t.success(), vec![
                Line::from(" Write down your 160-bit paper backup (shown once):"),
                Line::from(""),
                Line::from(Span::styled(format!(" {backup}"), Style::default().fg(t.success()).add_modifier(Modifier::BOLD))),
                Line::from(""),
                Line::from(Span::styled(" [Enter / Esc] Wipe from screen", Style::default().fg(t.muted()))),
            ]);
        }
        Screen::VerifyPrompt => {
            let masked = "•".repeat(app.verify_input.chars().count());
            render_modal(frame, 68, 8, " Verify Paper Backup ", t.accent(), vec![
                Line::from(" Type your 40-hex-char paper backup (spaces ok):"),
                Line::from(""),
                Line::from(Span::styled(format!(" > {masked}_"), Style::default().fg(t.accent()))),
                Line::from(Span::styled(" [Enter] Tap YubiKey to verify   [Esc] Cancel", Style::default().fg(t.muted()))),
            ]);
        }
        Screen::ConfirmDelete => {
            let target = app
                .store
                .sites
                .get(app.selected)
                .map(|s| format!("{} ({})", s.domain, s.username))
                .unwrap_or_default();
            render_modal(frame, 60, 7, " Delete Site ", t.danger(), vec![
                Line::from(format!(" Remove {target} from sites.json?")),
                Line::from(Span::styled(" (Note: passwords are deterministic and can be re-added anytime.)", Style::default().fg(t.muted()))),
                Line::from(""),
                Line::from(Span::styled(" [y / Enter] Delete   [n / Esc] Cancel", Style::default().fg(t.danger()))),
            ]);
        }
        Screen::Help => {
            render_modal(frame, 68, 17, " Controls & Help ", t.accent(), vec![
                Line::from(Span::styled(
                    format!(" shonkpass v{} (https://github.com/Treszyk/shonkpass)", env!("CARGO_PKG_VERSION")),
                    Style::default().fg(t.accent()).add_modifier(Modifier::BOLD),
                )),
                Line::from(""),
                Line::from(" Navigation & Actions:"),
                Line::from("   Up / Down (or j / k) : Move selection"),
                Line::from("   Enter                : Derive & copy password"),
                Line::from("   n                    : Add new site recipe"),
                Line::from("   r                    : Rotate selected site (v -> v+1)"),
                Line::from("   d / Del              : Delete selected site from sites.json"),
                Line::from("   i                    : Init YubiKey Slot 2 / Verify backup"),
                Line::from("   L                    : Lock Master PIN in RAM now"),
                Line::from("   C                    : Clear clipboard now"),
                Line::from("   ? / h                : Toggle this help"),
                Line::from("   q / Ctrl+C           : Quit & wipe RAM + clipboard"),
                Line::from(""),
                Line::from(Span::styled(" [Esc / Enter] Close", Style::default().fg(t.muted()))),
            ]);
        }
    }
}

fn recipe_form_lines(f: &super::app::NewSiteForm, include_identity: bool) -> Vec<Line<'static>> {
    let mark = |idx: usize| if f.field == idx { "▶" } else { " " };
    let chk = |b: bool| if b { "[x]" } else { "[ ]" };
    let mut lines = Vec::new();
    if include_identity {
        lines.push(Line::from(format!(" {} Domain:   {}", mark(0), f.domain)));
        lines.push(Line::from(format!(" {} Username: {}", mark(1), f.username)));
    }
    lines.push(Line::from(format!(" {} Length:   {}", mark(2), f.length)));
    lines.push(Line::from(format!(" {} {} Uppercase (A-Z)  {} {} Lowercase (a-z)", mark(3), chk(f.flags.upper), mark(4), chk(f.flags.lower))));
    lines.push(Line::from(format!(" {} {} Digits    (0-9)  {} {} Symbols   (!@#)", mark(5), chk(f.flags.digits), mark(6), chk(f.flags.symbols))));
    lines
}

fn format_flags(upper: bool, lower: bool, digits: bool, symbols: bool) -> String {
    [
        (upper, "A-Z"),
        (lower, "a-z"),
        (digits, "0-9"),
        (symbols, "!@#"),
    ]
    .into_iter()
    .filter_map(|(on, label)| on.then_some(label))
    .collect::<Vec<_>>()
    .join(" ")
}

fn render_header(frame: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let pin_badge = match app.pin_remaining_secs() {
        Some(secs) => Span::styled(
            format!(" PIN: Unlocked ({secs}s) "),
            Style::default().fg(Color::Black).bg(t.success()).add_modifier(Modifier::BOLD),
        ),
        None => Span::styled(" PIN: Locked ", Style::default().fg(Color::White).bg(Color::DarkGray)),
    };

    let title = Line::from(vec![
        Span::styled(" shonkpass ", Style::default().fg(t.accent()).add_modifier(Modifier::BOLD)),
        Span::styled(format!("v{}  ", env!("CARGO_PKG_VERSION")), Style::default().fg(t.muted())),
        pin_badge,
    ]);
    let p = Paragraph::new(title).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(t.primary())),
    );
    frame.render_widget(p, area);
}

fn render_controls_bar(frame: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let key = Style::default().fg(t.accent()).add_modifier(Modifier::BOLD);
    let lbl = Style::default().fg(t.muted());
    let items = [
        (" [↑/↓]", " Move  "),
        ("[Enter]", " Derive  "),
        ("[n]", " New  "),
        ("[r]", " Rotate  "),
        ("[d]", " Del  "),
        ("[i]", " Init  "),
        ("[L]", " Lock  "),
        ("[C]", " Clear  "),
        ("[?]", " Help  "),
        ("[q]", " Quit"),
    ];
    let spans: Vec<Span> = items
        .into_iter()
        .flat_map(|(k, l)| [Span::styled(k, key), Span::styled(l, lbl)])
        .collect();
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn render_sites(frame: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let items: Vec<ListItem> = if app.store.sites.is_empty() {
        vec![ListItem::new(Line::from(Span::styled(
            "  No saved sites yet. Press 'n' to add your first site!",
            Style::default().fg(t.muted()),
        )))]
    } else {
        app.store
            .sites
            .iter()
            .map(|s| {
                let (len, flags_str) = s
                    .current_recipe()
                    .map(|r| (r.length, format_flags(r.flags.upper, r.flags.lower, r.flags.digits, r.flags.symbols)))
                    .unwrap_or((20, "?".into()));
                ListItem::new(Line::from(vec![
                    Span::styled(format!(" {:<24}", s.domain), Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
                    Span::styled(format!(" {:<24}", s.username), Style::default().fg(t.accent())),
                    Span::styled(format!(" v{:<3} len:{:<3} [{}]", s.current_version, len, flags_str), Style::default().fg(t.muted())),
                ]))
            })
            .collect()
    };

    let list = List::new(items)
        .block(Block::default().title(" Saved Sites (sites.json) ").borders(Borders::ALL).border_style(Style::default().fg(t.border_sites())))
        .highlight_style(Style::default().bg(t.highlight_bg()).add_modifier(Modifier::BOLD))
        .highlight_symbol("▶ ");

    let mut state = ListState::default();
    if !app.store.sites.is_empty() {
        state.select(Some(app.selected.min(app.store.sites.len() - 1)));
    }
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_clipboard_bar(frame: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    if let Some(secs) = app.clip_remaining_secs() {
        let ratio = (secs as f64 / CLIPBOARD_TTL.as_secs() as f64).clamp(0.0, 1.0);
        let tag = app.last_tag.as_deref().unwrap_or("----");
        let gauge = Gauge::default()
            .block(Block::default().title(format!(" Clipboard [{tag}] ")).borders(Borders::ALL).border_style(Style::default().fg(t.success())))
            .gauge_style(Style::default().fg(t.success()).bg(Color::Black))
            .ratio(ratio)
            .label(format!("Auto-clear in {secs}s (press C to clear now)"));
        frame.render_widget(gauge, area);
    } else {
        let p = Paragraph::new(" Clipboard empty")
            .style(Style::default().fg(t.muted()))
            .block(Block::default().title(" Clipboard ").borders(Borders::ALL).border_style(Style::default().fg(t.border_clipboard())));
        frame.render_widget(p, area);
    }
}

fn render_status(frame: &mut Frame, app: &App, area: Rect) {
    let t = &app.theme;
    let (border_color, text_style) = if app.waiting_for_tap {
        (
            if app.tick % 2 == 0 { t.waiting() } else { t.accent() },
            Style::default().fg(t.waiting()).add_modifier(Modifier::BOLD),
        )
    } else if app.status_is_err {
        (t.danger(), Style::default().fg(t.danger()))
    } else {
        (t.primary(), Style::default().fg(Color::White))
    };

    let p = Paragraph::new(format!(" {}", app.status))
        .style(text_style)
        .block(Block::default().borders(Borders::ALL).border_style(Style::default().fg(border_color)));
    frame.render_widget(p, area);
}

fn render_modal(frame: &mut Frame, percent_x: u16, height: u16, title: &str, border: Color, lines: Vec<Line<'_>>) {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Fill(1), Constraint::Length(height), Constraint::Fill(1)])
        .split(frame.area());
    let area = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1];

    frame.render_widget(Clear, area);
    let p = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(Block::default().title(title).borders(Borders::ALL).border_style(Style::default().fg(border)));
    frame.render_widget(p, area);
}

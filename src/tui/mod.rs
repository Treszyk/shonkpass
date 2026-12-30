pub mod app;
pub mod theme;
pub mod ui;

use std::io;
use std::time::Duration;

use anyhow::Result;
use crossterm::cursor::{Hide, Show};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;

use app::{App, PendingAction, Screen};

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), Show, LeaveAlternateScreen);
    }
}

pub fn run() -> Result<()> {
    let mut app = App::new()?;
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, Hide)?;
    let _guard = TerminalGuard;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    while !app.should_quit {
        terminal.draw(|f| ui::render(f, &app))?;

        if event::poll(Duration::from_millis(200))?
            && let Event::Key(key) = event::read()?
        {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
                app.should_quit = true;
                continue;
            }

            let mut draw_now = |a: &mut App| {
                let _ = terminal.draw(|f| ui::render(f, a));
            };
            handle_key(&mut app, key.code, &mut draw_now);
        } else {
            app.on_tick();
        }
    }

    app.clear_clipboard_now();
    app.lock_pin();
    Ok(())
}

fn handle_key(app: &mut App, code: KeyCode, draw_now: &mut dyn FnMut(&mut App)) {
    match app.screen {
        Screen::Sites => match code {
            KeyCode::Char('q') => app.should_quit = true,
            KeyCode::Up | KeyCode::Char('k') => {
                app.selected = app.selected.saturating_sub(1);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if !app.store.sites.is_empty() {
                    app.selected = (app.selected + 1).min(app.store.sites.len() - 1);
                }
            }
            KeyCode::Enter => {
                if app.ensure_pin_or_prompt(PendingAction::DeriveSelected) {
                    app.derive_selected(draw_now);
                }
            }
            KeyCode::Char('n') => {
                app.form = Default::default();
                app.screen = Screen::NewSite;
            }
            KeyCode::Char('r') => {
                if let Some(entry) = app.store.sites.get(app.selected)
                    && let Some(recipe) = entry.current_recipe()
                {
                    app.form.length = recipe.length.to_string();
                    app.form.flags = recipe.flags;
                    app.form.field = 2;
                    app.screen = Screen::RotateConfig;
                } else {
                    app.set_error("Select a site to rotate first.");
                }
            }
            KeyCode::Char('i') => app.screen = Screen::InitMenu,
            KeyCode::Char('d') | KeyCode::Delete => {
                if app.store.sites.get(app.selected).is_some() {
                    app.screen = Screen::ConfirmDelete;
                } else {
                    app.set_error("No site selected.");
                }
            }
            KeyCode::Char('L') | KeyCode::Char('l') => {
                app.lock_pin();
                app.set_status("Master PIN locked.");
            }
            KeyCode::Char('C') | KeyCode::Char('c') => app.clear_clipboard_now(),
            KeyCode::Char('?') | KeyCode::Char('h') => app.screen = Screen::Help,
            _ => {}
        },
        Screen::ConfirmDelete => match code {
            KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
                app.screen = Screen::Sites;
                app.set_status("Delete cancelled.");
            }
            KeyCode::Enter | KeyCode::Char('y') | KeyCode::Char('Y') => app.delete_selected(),
            _ => {}
        },
        Screen::Help => match code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('?') | KeyCode::Char('q') => {
                app.screen = Screen::Sites;
            }
            _ => {}
        },
        Screen::PinPrompt => match code {
            KeyCode::Esc => {
                app.pin_input.clear();
                app.pin_confirm.clear();
                app.pin_field = 0;
                app.pending_action = None;
                app.screen = Screen::Sites;
            }
            KeyCode::Tab | KeyCode::Down | KeyCode::Up => {
                app.pin_field = 1 - app.pin_field;
            }
            KeyCode::Backspace => {
                if app.pin_field == 0 {
                    app.pin_input.pop();
                } else {
                    app.pin_confirm.pop();
                }
            }
            KeyCode::Char(c) => {
                if app.pin_field == 0 {
                    app.pin_input.push(c);
                } else {
                    app.pin_confirm.push(c);
                }
            }
            KeyCode::Enter => {
                if app.pin_field == 0 {
                    app.pin_field = 1;
                } else if app.submit_pin() {
                    match app.pending_action.take() {
                        Some(PendingAction::DeriveSelected) => app.derive_selected(draw_now),
                        Some(PendingAction::CreateSite) => app.create_and_derive(draw_now),
                        Some(PendingAction::StartRotate) => app.start_rotate_old(draw_now),
                        None => {}
                    }
                }
            }
            _ => {}
        },
        Screen::NewSite => {
            if handle_recipe_form(app, code, 0) {
                if app.ensure_pin_or_prompt(PendingAction::CreateSite) {
                    app.create_and_derive(draw_now);
                }
            }
        }
        Screen::RotateConfig => {
            if handle_recipe_form(app, code, 2) {
                let Ok(len) = app.form.length.trim().parse::<u16>() else {
                    return app.set_error("Length must be a valid number.");
                };
                if let Err(e) = crate::crypto::validate_recipe(len, app.form.flags) {
                    return app.set_error(format!("{e}"));
                }
                if app.ensure_pin_or_prompt(PendingAction::StartRotate) {
                    app.start_rotate_old(draw_now);
                }
            }
        }
        Screen::RotateConfirmNew => match code {
            KeyCode::Esc => {
                app.rotate_old_ver = None;
                app.screen = Screen::Sites;
                app.set_status("Rotation cancelled; sites.json unchanged.");
            }
            KeyCode::Enter => app.finish_rotate_new(draw_now),
            _ => {}
        },
        Screen::InitMenu => match code {
            KeyCode::Esc => app.screen = Screen::Sites,
            KeyCode::Char('1') => app.try_init_slot2(None),
            KeyCode::Char('2') => {
                app.verify_input.clear();
                app.screen = Screen::VerifyPrompt;
            }
            _ => {}
        },
        Screen::InitOverwrite => match code {
            KeyCode::Esc => {
                app.overwrite_input.clear();
                app.screen = Screen::Sites;
                app.set_status("Init aborted.");
            }
            KeyCode::Backspace => {
                app.overwrite_input.pop();
            }
            KeyCode::Char(c) => app.overwrite_input.push(c),
            KeyCode::Enter => {
                let typed = app.overwrite_input.clone();
                app.try_init_slot2(Some(&typed));
            }
            _ => {}
        },
        Screen::InitBackup => match code {
            KeyCode::Enter | KeyCode::Esc => {
                app.paper_backup = None;
                app.screen = Screen::Sites;
            }
            _ => {}
        },
        Screen::VerifyPrompt => match code {
            KeyCode::Esc => {
                app.verify_input.clear();
                app.screen = Screen::Sites;
            }
            KeyCode::Backspace => {
                app.verify_input.pop();
            }
            KeyCode::Char(c) => app.verify_input.push(c),
            KeyCode::Enter => app.run_verify(draw_now),
            _ => {}
        },
    }
}

fn handle_recipe_form(app: &mut App, code: KeyCode, min_field: usize) -> bool {
    let count = 7 - min_field;
    let rel = app.form.field.saturating_sub(min_field);
    match code {
        KeyCode::Esc => app.screen = Screen::Sites,
        KeyCode::Tab | KeyCode::Down => app.form.field = min_field + (rel + 1) % count,
        KeyCode::BackTab | KeyCode::Up => app.form.field = min_field + (rel + count - 1) % count,
        KeyCode::Backspace => match app.form.field {
            0 => { app.form.domain.pop(); }
            1 => { app.form.username.pop(); }
            2 => { app.form.length.pop(); }
            _ => {}
        },
        KeyCode::Char(' ') => match app.form.field {
            3 => app.form.flags.upper = !app.form.flags.upper,
            4 => app.form.flags.lower = !app.form.flags.lower,
            5 => app.form.flags.digits = !app.form.flags.digits,
            6 => app.form.flags.symbols = !app.form.flags.symbols,
            _ => {}
        },
        KeyCode::Char(c) => match app.form.field {
            0 => app.form.domain.push(c),
            1 => app.form.username.push(c),
            2 if c.is_ascii_digit() => app.form.length.push(c),
            _ => {}
        },
        KeyCode::Enter => return true,
        _ => {}
    }
    false
}

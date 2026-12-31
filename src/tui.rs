//! Read-only terminal interface for periodic SSH log scans.

use crate::model::Finding;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

const BACKGROUND: Color = Color::Rgb(5, 15, 24);
const CYAN: Color = Color::Rgb(58, 220, 220);
const ACCENT: Color = Color::Rgb(255, 180, 75);
const WHITE: Color = Color::Rgb(235, 245, 250);

/// Holds the findings and selection state shown by the terminal interface.
pub struct TuiState {
    path: PathBuf,
    findings: Vec<Finding>,
    selected: usize,
    last_update: Option<String>,
    error: Option<String>,
    detail_only: bool,
}

impl TuiState {
    /// Creates an empty interface state for the observed log path.
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            findings: Vec::new(),
            selected: 0,
            last_update: None,
            error: None,
            detail_only: false,
        }
    }

    /// Replaces displayed findings and keeps the selected index in range.
    pub fn update_findings(&mut self, findings: Vec<Finding>) {
        self.findings = findings;
        if self.findings.is_empty() {
            self.selected = 0;
        } else {
            self.selected = self.selected.min(self.findings.len() - 1);
        }
        self.error = None;
    }

    /// Moves the selection by one finding and clamps it to the list bounds.
    pub fn move_selection(&mut self, offset: isize) {
        if self.findings.is_empty() {
            self.selected = 0;
            return;
        }
        let last = self.findings.len() - 1;
        self.selected = self.selected.saturating_add_signed(offset).min(last);
    }

    /// Returns the currently selected finding, if the list is nonempty.
    pub fn selected_finding(&self) -> Option<&Finding> {
        self.findings.get(self.selected)
    }

    /// Scans the configured path and stores either findings or a visible error.
    ///
    /// The scan is synchronous and bounded by `max_bytes`, so each refresh has
    /// predictable input size and does not require a worker thread.
    pub fn refresh(&mut self, threshold: usize, window_sec: u64, max_bytes: u64) {
        match crate::scan_log(&self.path, threshold, window_sec, max_bytes) {
            Ok(findings) => {
                self.update_findings(findings);
                self.last_update =
                    Some(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
            }
            Err(error) => self.error = Some(error.to_string()),
        }
    }
}

/// Opens the terminal interface and refreshes findings at the configured interval.
///
/// The current terminal settings are restored on ordinary returns and panics.
pub fn run(
    path: PathBuf,
    threshold: usize,
    window_sec: u64,
    max_bytes: u64,
    interval_sec: u64,
) -> io::Result<()> {
    install_panic_hook();
    let _guard = TerminalGuard::enter()?;
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    let mut state = TuiState::new(path);
    state.refresh(threshold, window_sec, max_bytes);
    let interval = Duration::from_secs(interval_sec);
    let mut last_refresh = Instant::now();

    loop {
        terminal.draw(|frame| draw(frame, &state))?;
        if event::poll(Duration::from_millis(50))? {
            if let Event::Key(key) = event::read()? {
                if key.kind == KeyEventKind::Press {
                    match key.code {
                        KeyCode::Esc | KeyCode::Char('q') => return Ok(()),
                        KeyCode::Up | KeyCode::Char('k') => state.move_selection(-1),
                        KeyCode::Down | KeyCode::Char('j') => state.move_selection(1),
                        KeyCode::Char('r') => {
                            state.refresh(threshold, window_sec, max_bytes);
                            last_refresh = Instant::now();
                        }
                        KeyCode::Tab => state.detail_only = !state.detail_only,
                        _ => {}
                    }
                }
            }
        }
        if last_refresh.elapsed() >= interval {
            state.refresh(threshold, window_sec, max_bytes);
            last_refresh = Instant::now();
        }
    }
}

fn draw(frame: &mut Frame<'_>, state: &TuiState) {
    let area = frame.area();
    frame.render_widget(
        Block::default().style(Style::default().bg(BACKGROUND)),
        area,
    );
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(5),
            Constraint::Length(3),
        ])
        .split(area);
    let title = Paragraph::new("NET-ANOMALY-SENTINEL")
        .style(Style::default().fg(CYAN).add_modifier(Modifier::BOLD))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(CYAN)),
        );
    frame.render_widget(title, sections[0]);

    let body = if area.width >= 100 && !state.detail_only {
        Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(sections[1])
            .to_vec()
    } else if state.detail_only {
        vec![sections[1]]
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(sections[1])
            .to_vec()
    };

    if state.detail_only {
        render_detail(frame, body[0], state.selected_finding());
    } else {
        render_list(frame, body[0], state);
        if body.len() > 1 {
            render_detail(frame, body[1], state.selected_finding());
        }
    }

    let error_status = state
        .error
        .as_ref()
        .map(|error| format!(" | Error: {error}"))
        .unwrap_or_default();
    let status = format!(
        "Ruta: {} | Actualizado: {} | Findings: {}{} | ↑/↓ j/k mover · Tab detalle · r refrescar · q/Esc salir",
        state.path.display(),
        state.last_update.as_deref().unwrap_or("pendiente"),
        state.findings.len(),
        error_status
    );
    let footer = Paragraph::new(status)
        .style(Style::default().fg(if state.error.is_some() { ACCENT } else { WHITE }))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(CYAN)),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(footer, sections[2]);
}

fn render_list(frame: &mut Frame<'_>, area: ratatui::layout::Rect, state: &TuiState) {
    let rows = state
        .findings
        .iter()
        .map(|finding| {
            ListItem::new(Line::from(vec![
                Span::styled(&finding.kind, Style::default().fg(ACCENT)),
                Span::raw(format!(
                    "  {}  {} intentos / {}s",
                    finding.source_ip, finding.attempts, finding.window_sec
                )),
            ]))
        })
        .collect::<Vec<_>>();
    let list = List::new(rows)
        .block(
            Block::default()
                .title("Hallazgos")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(CYAN)),
        )
        .highlight_style(
            Style::default()
                .fg(BACKGROUND)
                .bg(CYAN)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("› ");
    let mut selection = ListState::default();
    if !state.findings.is_empty() {
        selection.select(Some(state.selected));
    }
    frame.render_stateful_widget(list, area, &mut selection);
}

fn render_detail(frame: &mut Frame<'_>, area: ratatui::layout::Rect, finding: Option<&Finding>) {
    let content = finding.map_or_else(
        || "Sin hallazgos seleccionados".to_owned(),
        |finding| {
            format!(
                "Tipo: {}\nIP de origen: {}\nIntentos: {}\nVentana: {} s\nPrimera vez: {}\nÚltima vez: {}\nUsuarios: {}",
                finding.kind,
                finding.source_ip,
                finding.attempts,
                finding.window_sec,
                finding.first_seen,
                finding.last_seen,
                finding.users.join(", ")
            )
        },
    );
    let detail = Paragraph::new(content)
        .style(Style::default().fg(WHITE))
        .block(
            Block::default()
                .title("Detalle")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(CYAN)),
        )
        .wrap(Wrap { trim: true });
    frame.render_widget(detail, area);
}

fn install_panic_hook() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic| {
        restore_terminal();
        previous(panic);
    }));
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let _ = execute!(io::stdout(), LeaveAlternateScreen);
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        if let Err(error) = execute!(io::stdout(), EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(error);
        }
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        restore_terminal();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::Path;

    fn finding(last_seen: &str) -> Finding {
        Finding {
            kind: "ssh_bruteforce".to_owned(),
            source_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            attempts: 5,
            window_sec: 60,
            first_seen: "2025-01-01T00:00:00".to_owned(),
            last_seen: last_seen.to_owned(),
            users: vec!["root".to_owned()],
        }
    }

    #[test]
    fn updates_findings_and_clamps_selection() {
        let mut state = TuiState::new(PathBuf::from("fixture"));
        state.update_findings(vec![finding("first"), finding("second")]);
        state.move_selection(1);
        assert_eq!(
            state.selected_finding().map(|item| item.last_seen.as_str()),
            Some("second")
        );
        state.update_findings(vec![finding("replacement")]);
        assert_eq!(
            state.selected_finding().map(|item| item.last_seen.as_str()),
            Some("replacement")
        );
    }

    #[test]
    fn selection_stays_in_bounds_for_empty_and_nonempty_lists() {
        let mut state = TuiState::new(PathBuf::from("fixture"));
        state.move_selection(1);
        assert!(state.selected_finding().is_none());
        state.update_findings(vec![finding("only")]);
        state.move_selection(1);
        assert_eq!(
            state.selected_finding().map(|item| item.last_seen.as_str()),
            Some("only")
        );
    }

    #[test]
    fn refresh_stores_missing_file_error_without_panicking() {
        let mut state =
            TuiState::new(Path::new("/definitely/missing/net-anomaly-sentinel.log").to_path_buf());
        state.refresh(5, 60, 1024);
        assert!(state.error.is_some());
        assert!(state.findings.is_empty());
    }
}

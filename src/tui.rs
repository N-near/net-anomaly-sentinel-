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
const SMALL_FIGLET: &str = "N-ANOMALY-S";
const SIMPLE_BANNER: &str = "NET-ANOMALY-SENTINEL";

/// Selects the compact one-line header for the available width.
///
/// The compact figlet label is used only when it fits; narrow or zero-width areas
/// receive the plain application title.
pub fn header_line(width: u16) -> String {
    if width >= SMALL_FIGLET.chars().count() as u16 {
        SMALL_FIGLET.to_owned()
    } else {
        SIMPLE_BANNER.to_owned()
    }
}

/// Commands accepted by the TUI command bar.
#[derive(Debug, PartialEq, Eq)]
enum TuiCommand {
    Scan {
        path: Option<PathBuf>,
        threshold: Option<usize>,
        window_sec: Option<u64>,
    },
    Clear,
    Help,
    Quit,
}

fn parse_command(input: &str) -> Result<TuiCommand, String> {
    let mut words = input.split_whitespace();
    let command = words.next().ok_or_else(|| "Comando vacío".to_owned())?;
    match command {
        "clear" if words.next().is_none() => Ok(TuiCommand::Clear),
        "help" if words.next().is_none() => Ok(TuiCommand::Help),
        "quit" if words.next().is_none() => Ok(TuiCommand::Quit),
        "scan" => {
            let mut path = None;
            let mut threshold = None;
            let mut window_sec = None;
            while let Some(word) = words.next() {
                match word {
                    "--threshold" => {
                        let value = words
                            .next()
                            .ok_or_else(|| "Falta N en --threshold".to_owned())?;
                        threshold =
                            Some(value.parse().map_err(|_| "Threshold inválido".to_owned())?);
                    }
                    "--window-sec" => {
                        let value = words
                            .next()
                            .ok_or_else(|| "Falta S en --window-sec".to_owned())?;
                        window_sec = Some(value.parse().map_err(|_| "Window inválido".to_owned())?);
                    }
                    value if value.starts_with('-') => {
                        return Err(format!("Opción desconocida: {value}"));
                    }
                    value if path.is_none() => path = Some(PathBuf::from(value)),
                    _ => return Err("scan acepta una sola ruta".to_owned()),
                }
            }
            Ok(TuiCommand::Scan {
                path,
                threshold,
                window_sec,
            })
        }
        "clear" | "help" | "quit" => Err("El comando no acepta argumentos".to_owned()),
        _ => Err(format!("Comando desconocido: {command}")),
    }
}

/// Holds the findings and selection state shown by the terminal interface.
pub struct TuiState {
    path: PathBuf,
    findings: Vec<Finding>,
    selected: usize,
    last_update: Option<String>,
    error: Option<String>,
    message: Option<String>,
    detail_only: bool,
    command_mode: bool,
    command_input: String,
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
            message: None,
            detail_only: false,
            command_mode: false,
            command_input: String::new(),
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
        self.scan("Refresco completado", threshold, window_sec, max_bytes);
    }

    fn scan(&mut self, success_message: &str, threshold: usize, window_sec: u64, max_bytes: u64) {
        match crate::scan_log(&self.path, threshold, window_sec, max_bytes) {
            Ok(findings) => {
                self.update_findings(findings);
                self.last_update =
                    Some(chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string());
                self.message = Some(success_message.to_owned());
            }
            Err(error) => {
                self.error = Some(error.to_string());
                self.message = Some("Error de escaneo".to_owned());
            }
        }
    }

    fn enter_command_mode(&mut self) {
        self.command_mode = true;
        self.command_input.clear();
    }

    fn cancel_command_mode(&mut self) {
        self.command_mode = false;
        self.command_input.clear();
    }

    fn execute_input(&mut self, threshold: usize, window_sec: u64, max_bytes: u64) -> bool {
        let parsed = parse_command(&self.command_input);
        self.cancel_command_mode();
        match parsed {
            Ok(TuiCommand::Scan {
                path,
                threshold: command_threshold,
                window_sec: command_window,
            }) => {
                if let Some(path) = path {
                    self.path = path;
                }
                self.scan(
                    "Escaneo completado",
                    command_threshold.unwrap_or(threshold),
                    command_window.unwrap_or(window_sec),
                    max_bytes,
                );
                false
            }
            Ok(TuiCommand::Clear) => {
                self.update_findings(Vec::new());
                self.message = Some("Lista limpiada".to_owned());
                false
            }
            Ok(TuiCommand::Help) => {
                self.message = Some(
                    "Comandos: scan [path] [--threshold N] [--window-sec S] · clear · help · quit"
                        .to_owned(),
                );
                false
            }
            Ok(TuiCommand::Quit) => true,
            Err(error) => {
                self.error = None;
                self.message = Some(error);
                false
            }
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
                    if state.command_mode {
                        match key.code {
                            KeyCode::Esc => state.cancel_command_mode(),
                            KeyCode::Enter => {
                                if state.execute_input(threshold, window_sec, max_bytes) {
                                    return Ok(());
                                }
                                last_refresh = Instant::now();
                            }
                            KeyCode::Backspace => {
                                state.command_input.pop();
                            }
                            KeyCode::Char(character) => state.command_input.push(character),
                            _ => {}
                        }
                        continue;
                    }
                    match key.code {
                        KeyCode::Esc | KeyCode::Char('q') => return Ok(()),
                        KeyCode::Char(':') | KeyCode::Char('/') => state.enter_command_mode(),
                        KeyCode::Up | KeyCode::Char('k') => state.move_selection(-1),
                        KeyCode::Down | KeyCode::Char('j') => state.move_selection(1),
                        KeyCode::Char('r') => {
                            state.refresh(threshold, window_sec, max_bytes);
                            last_refresh = Instant::now();
                        }
                        KeyCode::Char('e') => {
                            state.scan("Escaneo completado", threshold, window_sec, max_bytes);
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
            Constraint::Min(3),
            Constraint::Length(1),
            Constraint::Length(3),
        ])
        .split(area);
    let title = Paragraph::new(truncate_text(
        &header_line(sections[0].width.saturating_sub(2)),
        sections[0].width.saturating_sub(2),
    ))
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
        "{} | {} | {} findings | {}{}",
        state.path.display(),
        state.last_update.as_deref().unwrap_or("pendiente"),
        state.findings.len(),
        state.message.as_deref().unwrap_or("En espera"),
        error_status
    );
    let footer = Paragraph::new(truncate_text(&status, sections[2].width))
        .style(Style::default().fg(if state.error.is_some() { ACCENT } else { WHITE }));
    frame.render_widget(footer, sections[2]);

    let command_line = if state.command_mode {
        format!("sentinel> {}", state.command_input)
    } else {
        "sentinel> : comando · e escanea · r refresca · ↑/↓ mueve · q sale".to_owned()
    };
    let command_bar = Paragraph::new(truncate_text(
        &command_line,
        sections[3].width.saturating_sub(2),
    ))
    .style(Style::default().fg(CYAN).bg(BACKGROUND))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::default().fg(CYAN)),
    );
    frame.render_widget(command_bar, sections[3]);
}

fn truncate_text(text: &str, width: u16) -> String {
    let width = usize::from(width);
    let characters = text.chars().collect::<Vec<_>>();
    if characters.len() <= width {
        return text.to_owned();
    }
    if width == 0 {
        return String::new();
    }
    if width == 1 {
        return "…".to_owned();
    }
    characters
        .into_iter()
        .take(width - 1)
        .chain(std::iter::once('…'))
        .collect()
}

fn render_list(frame: &mut Frame<'_>, area: ratatui::layout::Rect, state: &TuiState) {
    let rows = state
        .findings
        .iter()
        .map(|finding| {
            ListItem::new(Line::from(vec![Span::raw(format!(
                "{}  {}  {} intentos / {}s",
                finding.kind, finding.source_ip, finding.attempts, finding.window_sec
            ))]))
        })
        .collect::<Vec<_>>();
    let list = List::new(rows)
        .style(Style::default().fg(WHITE).bg(BACKGROUND))
        .block(
            Block::default()
                .title("Hallazgos")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(CYAN)),
        )
        .highlight_style(
            Style::default()
                .fg(WHITE)
                .bg(Color::Rgb(0, 70, 78))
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
        .style(Style::default().fg(WHITE).bg(BACKGROUND))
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
        assert_eq!(state.message.as_deref(), Some("Error de escaneo"));
        assert!(state.findings.is_empty());
    }

    #[test]
    fn explicit_scan_updates_findings_and_completion_status() {
        let mut state = TuiState::new(PathBuf::from("tests/fixtures/messages_sample.log"));
        state.scan("Escaneo completado", 5, 60, 1_048_576);
        assert_eq!(state.findings.len(), 1);
        assert_eq!(state.message.as_deref(), Some("Escaneo completado"));
        assert!(state.error.is_none());
    }

    #[test]
    fn banner_uses_stylized_line_when_it_fits() {
        assert_eq!(header_line(80), SMALL_FIGLET);
    }

    #[test]
    fn banner_falls_back_for_narrow_and_zero_width_areas() {
        assert_eq!(header_line(10), SIMPLE_BANNER);
        assert_eq!(header_line(0), SIMPLE_BANNER);
    }

    #[test]
    fn command_mode_can_be_entered_and_cancelled() {
        let mut state = TuiState::new(PathBuf::from("fixture"));
        state.enter_command_mode();
        state.command_input.push_str("help");
        state.cancel_command_mode();
        assert!(!state.command_mode);
        assert!(state.command_input.is_empty());
    }

    #[test]
    fn parses_all_supported_commands() {
        assert_eq!(parse_command("clear"), Ok(TuiCommand::Clear));
        assert_eq!(parse_command("help"), Ok(TuiCommand::Help));
        assert_eq!(parse_command("quit"), Ok(TuiCommand::Quit));
        assert_eq!(
            parse_command("scan tests/fixtures/messages_sample.log --threshold 7 --window-sec 30"),
            Ok(TuiCommand::Scan {
                path: Some(PathBuf::from("tests/fixtures/messages_sample.log")),
                threshold: Some(7),
                window_sec: Some(30),
            })
        );
    }

    #[test]
    fn command_execution_scans_clears_shows_help_and_quits() {
        let mut state = TuiState::new(PathBuf::from("unused"));
        state.enter_command_mode();
        state.command_input = "scan tests/fixtures/messages_sample.log".to_owned();
        assert!(!state.execute_input(5, 60, 1_048_576));
        assert_eq!(state.findings.len(), 1);
        assert_eq!(state.message.as_deref(), Some("Escaneo completado"));

        state.enter_command_mode();
        state.command_input = "help".to_owned();
        assert!(!state.execute_input(5, 60, 1_048_576));
        assert!(state
            .message
            .as_deref()
            .is_some_and(|message| message.contains("scan")));

        state.enter_command_mode();
        state.command_input = "clear".to_owned();
        assert!(!state.execute_input(5, 60, 1_048_576));
        assert!(state.findings.is_empty());

        state.enter_command_mode();
        state.command_input = "quit".to_owned();
        assert!(state.execute_input(5, 60, 1_048_576));
    }

    #[test]
    fn scan_command_reports_missing_file_error_without_panicking() {
        let mut state = TuiState::new(PathBuf::from("unused"));
        state.enter_command_mode();
        state.command_input = "scan /definitely/missing/net-anomaly-sentinel.log".to_owned();
        assert!(!state.execute_input(5, 60, 1024));
        assert!(state.error.is_some());
        assert_eq!(state.message.as_deref(), Some("Error de escaneo"));
    }
}

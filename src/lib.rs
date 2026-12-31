pub mod collectors;
pub mod model;
pub mod notifier;
pub mod rules;
pub mod tui;
pub mod watch;

use collectors::log_file::{parse_ssh_failed_line, read_tail, LogFileError};
use model::Finding;
use rules::ssh_bruteforce::detect_ssh_bruteforce;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error(transparent)]
    Log(#[from] LogFileError),
}

pub fn scan_log(
    path: &Path,
    threshold: usize,
    window_sec: u64,
    max_bytes: u64,
) -> Result<Vec<Finding>, ScanError> {
    let content = read_tail(path, max_bytes)?;
    let events = content
        .lines()
        .filter_map(parse_ssh_failed_line)
        .collect::<Vec<_>>();
    Ok(detect_ssh_bruteforce(&events, threshold, window_sec))
}

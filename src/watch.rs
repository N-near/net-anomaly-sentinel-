//! Pure helpers and the read-only polling loop for watching a log file.

use crate::model::Finding;
use crate::ScanError;
use std::collections::HashSet;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::thread;
use std::time::Duration;
use thiserror::Error;

/// Returns a stable process-local key for a finding.
///
/// The finding kind and source IP identify an alert regardless of its attempt count.
pub fn dedup_key(finding: &Finding) -> String {
    format!("{}|{}", finding.kind, finding.source_ip)
}

/// Keeps findings whose kind and source IP have not previously been emitted.
///
/// The `seen` set is updated for each returned finding, preserving input order.
pub fn filter_new(seen: &mut HashSet<String>, findings: &[Finding]) -> Vec<Finding> {
    findings
        .iter()
        .filter(|finding| seen.insert(dedup_key(finding)))
        .cloned()
        .collect()
}

/// Reports whether file length or inode metadata requires another scan.
pub fn should_rescan(last_len: u64, last_ino: u64, current_len: u64, current_ino: u64) -> bool {
    last_len != current_len || last_ino != current_ino
}

/// Returns whether another polling iteration is allowed.
///
/// A zero iteration limit means the watcher runs indefinitely.
pub fn has_iterations_left(iterations: u64, completed: u64) -> bool {
    iterations == 0 || completed < iterations
}

/// Errors returned by the log watcher.
#[derive(Debug, Error)]
pub enum WatchError {
    /// The watched path could not be inspected.
    #[error("could not inspect log file: {0}")]
    Metadata(#[from] io::Error),
    /// The bounded log scan failed.
    #[error(transparent)]
    Scan(#[from] ScanError),
    /// A finding could not be encoded as JSON.
    #[error("could not encode finding as JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// Polls a log and writes each newly observed finding as one NDJSON line.
///
/// The loop reads metadata every iteration and rescans only after a length or inode
/// change. The operating system handles Ctrl+C; no custom signal handler is installed.
pub fn watch_log(
    path: &Path,
    interval_sec: u64,
    threshold: usize,
    window_sec: u64,
    max_bytes: u64,
    iterations: u64,
) -> Result<(), WatchError> {
    let mut seen = HashSet::new();
    let mut last_metadata = None;
    let mut completed = 0;

    while has_iterations_left(iterations, completed) {
        let metadata = std::fs::metadata(path)?;
        let current_len = metadata.len();
        let current_ino = metadata.ino();
        let should_scan = last_metadata
            .map(|(last_len, last_ino)| should_rescan(last_len, last_ino, current_len, current_ino))
            .unwrap_or(true);

        if should_scan {
            let findings = crate::scan_log(path, threshold, window_sec, max_bytes)?;
            for finding in filter_new(&mut seen, &findings) {
                println!("{}", serde_json::to_string(&finding)?);
            }
            last_metadata = Some((current_len, current_ino));
        }

        completed += 1;
        if has_iterations_left(iterations, completed) {
            thread::sleep(Duration::from_secs(interval_sec));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn finding(source_ip: &str, attempts: usize) -> Finding {
        Finding {
            kind: "ssh_bruteforce".to_owned(),
            source_ip: IpAddr::V4(parse_test_ip(source_ip)),
            attempts,
            window_sec: 60,
            first_seen: "2025-01-01T00:00:00".to_owned(),
            last_seen: "2025-01-01T00:00:10".to_owned(),
            users: vec!["root".to_owned()],
        }
    }

    fn parse_test_ip(value: &str) -> Ipv4Addr {
        match value {
            "192.0.2.1" => Ipv4Addr::new(192, 0, 2, 1),
            _ => Ipv4Addr::new(192, 0, 2, 2),
        }
    }

    #[test]
    fn dedup_key_uses_kind_and_source_ip() {
        assert_eq!(
            dedup_key(&finding("192.0.2.1", 5)),
            "ssh_bruteforce|192.0.2.1"
        );
    }

    #[test]
    fn filter_new_skips_seen_ip_and_keeps_distinct_ips() {
        let mut seen = HashSet::new();
        let first = finding("192.0.2.1", 5);
        assert_eq!(
            filter_new(&mut seen, &[first]),
            vec![finding("192.0.2.1", 5)]
        );
        let next = filter_new(
            &mut seen,
            &[finding("192.0.2.1", 8), finding("192.0.2.2", 5)],
        );
        assert_eq!(next, vec![finding("192.0.2.2", 5)]);
    }

    #[test]
    fn should_rescan_on_length_or_inode_change() {
        assert!(!should_rescan(10, 1, 10, 1));
        assert!(should_rescan(10, 1, 11, 1));
        assert!(should_rescan(10, 1, 10, 2));
    }

    #[test]
    fn iteration_limit_zero_is_infinite_and_positive_limit_stops() {
        assert!(has_iterations_left(0, 100));
        assert!(has_iterations_left(2, 1));
        assert!(!has_iterations_left(2, 2));
    }
}

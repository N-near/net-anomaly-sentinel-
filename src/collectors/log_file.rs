use crate::model::SshFailedEvent;
use chrono::{Datelike, NaiveDateTime, Utc};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LogFileError {
    #[error("max_bytes must be greater than zero")]
    ZeroMaxBytes,
    #[error("could not read log file: {0}")]
    Io(#[from] std::io::Error),
}

/// Reads at most `max_bytes` from the end of a log file.
pub fn read_tail(path: &Path, max_bytes: u64) -> Result<String, LogFileError> {
    if max_bytes == 0 {
        return Err(LogFileError::ZeroMaxBytes);
    }
    let mut file = File::open(path)?;
    let length = file.metadata()?.len();
    let start = length.saturating_sub(max_bytes);

    let mut buf = Vec::new();

    if start > 0 {
        // Comprobar si el corte cae justo después de un '\n'
        file.seek(SeekFrom::Start(start - 1))?;
        let mut prev = [0u8; 1];
        file.read_exact(&mut prev)?;

        file.seek(SeekFrom::Start(start))?;
        file.by_ref().take(max_bytes).read_to_end(&mut buf)?;
        let text = String::from_utf8_lossy(&buf);

        if prev[0] == b'\n' {
            Ok(text.into_owned())
        } else {
            match text.find('\n') {
                Some(pos) => Ok(text[pos + 1..].to_owned()),
                None => Ok(String::new()),
            }
        }
    } else {
        file.by_ref().take(max_bytes).read_to_end(&mut buf)?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }
}

pub fn parse_ssh_failed_line(line: &str) -> Option<SshFailedEvent> {
    parse_ssh_failed_line_for_year(line, Utc::now().year())
}

fn parse_ssh_failed_line_for_year(line: &str, year: i32) -> Option<SshFailedEvent> {
    let mut parts = line.splitn(5, ' ');
    let month = parts.next()?;
    let day = parts.next()?;
    let time = parts.next()?;
    let _host = parts.next()?;
    let message = parts.next()?;
    let timestamp_text = format!("{month} {day:>2} {time}");
    let timestamp =
        NaiveDateTime::parse_from_str(&format!("{year} {timestamp_text}"), "%Y %b %e %H:%M:%S")
            .ok()?;
    let message = message.split_once("sshd[")?.1.split_once("]: ")?.1;
    let rest = message.strip_prefix("Failed password for ")?;
    let rest = rest.strip_prefix("invalid user ").unwrap_or(rest);
    let mut fields = rest.split_whitespace();
    let user = fields.next()?;
    if fields.next()? != "from" {
        return None;
    }
    let source_ip: IpAddr = fields.next()?.parse().ok()?;
    if fields.next()? != "port" {
        return None;
    }
    let port = fields.next()?.parse().ok()?;
    Some(SshFailedEvent {
        timestamp,
        user: user.to_owned(),
        source_ip,
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_root_and_invalid_user() {
        let root = parse_ssh_failed_line_for_year("Dec 18 19:40:22 host sshd[123]: Failed password for root from 192.0.2.50 port 51234 ssh2", 2026);
        assert_eq!(root.map(|event| event.user), Some("root".to_owned()));
        let invalid = parse_ssh_failed_line_for_year("Dec 18 19:40:22 host sshd[123]: Failed password for invalid user admin from 192.0.2.50 port 51235 ssh2", 2026);
        assert_eq!(invalid.map(|event| event.user), Some("admin".to_owned()));
    }

    #[test]
    fn parses_ipv6_and_ignores_bad_lines() {
        let event = parse_ssh_failed_line_for_year(
            "Dec 18 19:40:22 host sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2",
            2026,
        );
        let expected_ip = "2001:db8::1".parse::<IpAddr>().ok();
        assert_eq!(
            event.and_then(|event| event.source_ip.to_string().parse::<IpAddr>().ok()),
            expected_ip
        );
        assert!(parse_ssh_failed_line("Dec 18 19:40:22 host kernel: hello").is_none());
        assert!(parse_ssh_failed_line("not a valid log entry").is_none());
    }

    #[test]
    fn parses_timestamp_with_supplied_year() {
        let event = parse_ssh_failed_line_for_year(
            "Dec 18 19:40:22 host sshd[1]: Failed password for root from 127.0.0.1 port 22 ssh2",
            2026,
        );
        assert_eq!(
            event.map(|event| event.timestamp.to_string()),
            Some("2026-12-18 19:40:22".to_owned())
        );
    }

    #[test]
    fn bounded_read_and_zero_limit() -> Result<(), Box<dyn std::error::Error>> {
        let path = std::env::temp_dir().join(format!("nas-log-{}", std::process::id()));
        std::fs::write(&path, "line one\nline two\nline three\n")?;
        assert_eq!(read_tail(&path, 11)?, "line three\n");
        assert!(matches!(
            read_tail(&path, 0),
            Err(LogFileError::ZeroMaxBytes)
        ));
        std::fs::remove_file(path)?;
        Ok(())
    }
}

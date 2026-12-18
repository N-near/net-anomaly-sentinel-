use crate::model::{Finding, SshFailedEvent};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

pub fn detect_ssh_bruteforce(
    events: &[SshFailedEvent],
    threshold: usize,
    window_sec: u64,
) -> Vec<Finding> {
    if threshold == 0 {
        return Vec::new();
    }
    let mut by_ip: HashMap<IpAddr, Vec<&SshFailedEvent>> = HashMap::new();
    for event in events {
        by_ip.entry(event.source_ip).or_default().push(event);
    }
    let mut findings = Vec::new();
    for (source_ip, mut attempts) in by_ip {
        attempts.sort_by_key(|event| event.timestamp);
        let mut best: Option<(usize, usize, usize)> = None;
        let mut start = 0;
        for end in 0..attempts.len() {
            while attempts[end]
                .timestamp
                .signed_duration_since(attempts[start].timestamp)
                .num_seconds()
                > window_sec as i64
            {
                start += 1;
            }
            if best.is_none_or(|(count, _, _)| end + 1 - start > count) {
                best = Some((end + 1 - start, start, end));
            }
        }
        if let Some((count, start, end)) = best.filter(|(count, _, _)| *count >= threshold) {
            let window = &attempts[start..=end];
            let users = window
                .iter()
                .map(|event| event.user.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            findings.push(Finding {
                kind: "ssh_bruteforce".to_owned(),
                source_ip,
                attempts: count,
                window_sec,
                first_seen: window
                    .first()
                    .map(|e| e.timestamp.format("%Y-%m-%d %H:%M:%S").to_string())
                    .unwrap_or_default(),
                last_seen: window
                    .last()
                    .map(|e| e.timestamp.format("%Y-%m-%d %H:%M:%S").to_string())
                    .unwrap_or_default(),
                users,
            });
        }
    }
    findings.sort_by_key(|finding| finding.source_ip);
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDateTime;

    fn event(seconds: u32, ip: &str, user: &str) -> SshFailedEvent {
        SshFailedEvent {
            timestamp: NaiveDateTime::parse_from_str(
                &format!("2026-12-18 19:40:{seconds:02}"),
                "%Y-%m-%d %H:%M:%S",
            )
            .unwrap(),
            user: user.to_owned(),
            source_ip: ip.parse().unwrap(),
            port: 22,
        }
    }

    #[test]
    fn applies_threshold_window_and_groups_by_ip() {
        let five = vec![
            event(0, "192.0.2.1", "a"),
            event(10, "192.0.2.1", "b"),
            event(20, "192.0.2.1", "a"),
            event(30, "192.0.2.1", "c"),
            event(40, "192.0.2.1", "a"),
        ];
        assert_eq!(
            detect_ssh_bruteforce(&five, 5, 60)
                .first()
                .map(|f| f.attempts),
            Some(5)
        );
        assert!(detect_ssh_bruteforce(&five[..4], 5, 60).is_empty());
        let separated = vec![
            event(0, "192.0.2.1", "a"),
            event(10, "192.0.2.1", "a"),
            event(20, "192.0.2.1", "a"),
            event(30, "192.0.2.1", "a"),
            event(59, "192.0.2.1", "a"),
            event(0, "192.0.2.2", "x"),
        ];
        let found = detect_ssh_bruteforce(&separated, 5, 30);
        assert!(found.is_empty());
        assert!(detect_ssh_bruteforce(&separated, 1, 60)
            .iter()
            .any(|f| f.source_ip == "192.0.2.2".parse::<IpAddr>().unwrap()));
    }
}

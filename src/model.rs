use chrono::NaiveDateTime;
use serde::Serialize;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct SshFailedEvent {
    pub timestamp: NaiveDateTime,
    pub user: String,
    pub source_ip: IpAddr,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Finding {
    pub kind: String,
    pub source_ip: IpAddr,
    pub attempts: usize,
    pub window_sec: u64,
    pub first_seen: String,
    pub last_seen: String,
    pub users: Vec<String>,
}

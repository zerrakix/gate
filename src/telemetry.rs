use serde::Serialize;
use std::collections::VecDeque;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

pub static PACKETS_INSPECTED: AtomicU64 = AtomicU64::new(0);
pub static PACKETS_DROPPED: AtomicU64 = AtomicU64::new(0);

#[derive(Serialize, Clone)]
pub struct SecurityEvent {
    pub timestamp: String,
    pub product: String,
    pub action: String,
    pub reason: String,
    pub app: String,
    pub direction: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub protocol: u8,
    pub src_port: u16,
    pub dst_port: u16,
}

fn recent_events_store() -> &'static Mutex<VecDeque<SecurityEvent>> {
    static STORE: OnceLock<Mutex<VecDeque<SecurityEvent>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(VecDeque::with_capacity(100)))
}

pub fn record_event(event: SecurityEvent) {
    if event.action == "DROPPED" {
        PACKETS_DROPPED.fetch_add(1, Ordering::Relaxed);
    }

    if let Ok(json) = serde_json::to_string(&event) {
        println!("{}", json);
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open("zerrakix_gate_audit.jsonl")
        {
            let _ = writeln!(file, "{}", json);
        }
    }

    if let Ok(mut store) = recent_events_store().lock() {
        if store.len() >= 100 {
            store.pop_back();
        }
        store.push_front(event);
    }
}

pub fn get_recent_events() -> Vec<SecurityEvent> {
    recent_events_store()
        .lock()
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default()
}

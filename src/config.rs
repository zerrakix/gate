use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, SystemTime};

#[derive(Deserialize, Serialize, Debug, Clone)]
pub struct GateConfig {
    pub language: String, // "de" oder "en"
    pub mode: String,     // "ENFORCE" oder "AUDIT"
    pub auto_update: bool,
    pub open_dashboard_on_start: bool,
    pub dashboard_port: u16,
    pub max_pps_per_ip: u32,
    pub auto_ban_seconds: u64,
    pub block_unsolicited_inbound: bool,
    pub allowed_inbound_ports: HashSet<u16>,
    pub blocked_ips: HashSet<String>,
    pub blocked_outbound_ports: HashSet<u16>,
    pub blocked_apps: HashSet<String>,
}

impl Default for GateConfig {
    fn default() -> Self {
        let mut allowed_in = HashSet::new();
        allowed_in.insert(22);
        allowed_in.insert(80);
        allowed_in.insert(443);

        Self {
            language: "de".to_string(),
            mode: "ENFORCE".to_string(),
            auto_update: true,
            open_dashboard_on_start: true,
            dashboard_port: 9090,
            max_pps_per_ip: 150,
            auto_ban_seconds: 300,
            block_unsolicited_inbound: true,
            allowed_inbound_ports: allowed_in,
            blocked_ips: HashSet::new(),
            blocked_outbound_ports: HashSet::new(),
            blocked_apps: HashSet::new(),
        }
    }
}

pub type SharedConfig = Arc<RwLock<GateConfig>>;

pub fn load_or_create_config(path: &str) -> SharedConfig {
    let cfg = match fs::read_to_string(path) {
        Ok(content) => serde_json::from_str(&content).unwrap_or_default(),
        Err(_) => {
            let def = GateConfig::default();
            let _ = fs::write(path, serde_json::to_string_pretty(&def).unwrap());
            def
        }
    };
    Arc::new(RwLock::new(cfg))
}

pub fn save_config(path: &str, cfg: &GateConfig) {
    if let Ok(json) = serde_json::to_string_pretty(cfg) {
        let _ = fs::write(path, json);
    }
}

pub fn spawn_config_watcher(path: String, shared: SharedConfig) {
    thread::spawn(move || {
        let mut last_mod: Option<SystemTime> = fs::metadata(&path).and_then(|m| m.modified()).ok();
        loop {
            thread::sleep(Duration::from_secs(2));
            if let Ok(meta) = fs::metadata(&path) {
                if let Ok(modified) = meta.modified() {
                    if last_mod != Some(modified) {
                        if let Ok(content) = fs::read_to_string(&path) {
                            if let Ok(new_cfg) = serde_json::from_str::<GateConfig>(&content) {
                                let is_en = new_cfg.language == "en";
                                *shared.write().unwrap() = new_cfg;
                                last_mod = Some(modified);
                                println!(
                                    "{}",
                                    if is_en {
                                        "[POLICY] config.json reloaded live."
                                    } else {
                                        "[POLICY] config.json live neu geladen."
                                    }
                                );
                            }
                        }
                    }
                }
            }
        }
    });
}

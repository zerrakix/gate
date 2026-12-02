use crate::config::SharedConfig;
use crate::telemetry::{record_event, SecurityEvent, PACKETS_INSPECTED};
use chrono::Utc;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

#[derive(Hash, Eq, PartialEq, Clone)]
struct FlowKey {
    local_ip: Ipv4Addr,
    remote_ip: Ipv4Addr,
    proto: u8,
    local_port: u16,
    remote_port: u16,
}

struct RateTracker {
    count: u32,
    window_start: Instant,
}

pub struct GateEngine {
    config: SharedConfig,
    active_flows: HashMap<FlowKey, Instant>,
    rate_limits: HashMap<Ipv4Addr, RateTracker>,
    dynamic_bans: HashMap<Ipv4Addr, Instant>,
    last_cleanup: Instant,
}

impl GateEngine {
    pub fn new(config: SharedConfig) -> Self {
        Self {
            config,
            active_flows: HashMap::with_capacity(10_000),
            rate_limits: HashMap::new(),
            dynamic_bans: HashMap::new(),
            last_cleanup: Instant::now(),
        }
    }

    pub fn inspect_ipv4(&mut self, raw: &[u8], outbound: bool, app_name: &str) -> bool {
        PACKETS_INSPECTED.fetch_add(1, Ordering::Relaxed);

        if self.last_cleanup.elapsed() > Duration::from_secs(30) {
            self.active_flows.retain(|_, t| t.elapsed() < Duration::from_secs(120));
            self.dynamic_bans.retain(|_, until| Instant::now() < *until);
            self.last_cleanup = Instant::now();
        }

        if raw.len() < 20 || (raw[0] >> 4) != 4 {
            return true;
        }

        let src = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
        let dst = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);
        if src.is_loopback() || dst.is_loopback() || dst.is_multicast() || dst.is_broadcast() {
            return true;
        }

        let (proto, sport, dport, is_tcp_syn_only) = Self::extract_details(raw);
        let cfg = self.config.read().unwrap().clone();
        let mut drop_reason: Option<String> = None;

        if outbound {
            if cfg.blocked_apps.contains(app_name) {
                drop_reason = Some(format!("BLOCKED_APP_{}", app_name));
            } else if cfg.blocked_ips.contains(&dst.to_string()) {
                drop_reason = Some("BLACKLIST_OUTBOUND_IP".into());
            } else if cfg.blocked_outbound_ports.contains(&dport) {
                drop_reason = Some(format!("BLOCKED_OUTBOUND_PORT_{}", dport));
            } else {
                self.active_flows.insert(
                    FlowKey { local_ip: src, remote_ip: dst, proto, local_port: sport, remote_port: dport },
                    Instant::now(),
                );
            }
        } else {
            if let Some(&ban_until) = self.dynamic_bans.get(&src) {
                if Instant::now() < ban_until {
                    drop_reason = Some("AUTO_BAN_ACTIVE".into());
                } else {
                    self.dynamic_bans.remove(&src);
                }
            }

            if drop_reason.is_none() {
                let tracker = self.rate_limits.entry(src).or_insert(RateTracker { count: 0, window_start: Instant::now() });
                if tracker.window_start.elapsed() >= Duration::from_secs(1) {
                    tracker.count = 1;
                    tracker.window_start = Instant::now();
                } else {
                    tracker.count += 1;
                    if tracker.count > cfg.max_pps_per_ip {
                        self.dynamic_bans.insert(src, Instant::now() + Duration::from_secs(cfg.auto_ban_seconds));
                        drop_reason = Some("RATE_LIMIT_EXCEEDED".into());
                    }
                }
            }

            if drop_reason.is_none() {
                if cfg.blocked_ips.contains(&src.to_string()) {
                    drop_reason = Some("BLACKLIST_INBOUND_IP".into());
                } else {
                    let expected = FlowKey { local_ip: dst, remote_ip: src, proto, local_port: dport, remote_port: sport };
                    if let Some(last) = self.active_flows.get_mut(&expected) {
                        *last = Instant::now();
                    } else if proto == 6 && !is_tcp_syn_only {
                        self.active_flows.insert(expected, Instant::now());
                    } else if !cfg.allowed_inbound_ports.contains(&dport) && cfg.block_unsolicited_inbound {
                        drop_reason = Some("UNSOLICITED_INBOUND".into());
                    }
                }
            }
        }

        if let Some(reason) = drop_reason {
            let enforce = cfg.mode == "ENFORCE";
            record_event(SecurityEvent {
                timestamp: Utc::now().to_rfc3339(),
                product: "ZERRAKIX-GATE".into(),
                action: if enforce { "DROPPED".into() } else { "AUDIT_ALLOW".into() },
                reason,
                app: app_name.into(),
                direction: if outbound { "OUTBOUND".into() } else { "INBOUND".into() },
                src_ip: src.to_string(),
                dst_ip: dst.to_string(),
                protocol: proto,
                src_port: sport,
                dst_port: dport,
            });
            return !enforce;
        }
        true
    }

    pub fn extract_ports(raw: &[u8]) -> (u8, u16, u16) {
        let (p, s, d, _) = Self::extract_details(raw);
        (p, s, d)
    }

    fn extract_details(raw: &[u8]) -> (u8, u16, u16, bool) {
        if raw.len() < 20 {
            return (0, 0, 0, false);
        }
        let ihl = ((raw[0] & 0x0f) as usize) * 4;
        let proto = raw[9];
        if ihl < 20 || raw.len() < ihl {
            return (proto, 0, 0, false);
        }
        let payload = &raw[ihl..];
        match proto {
            6 if payload.len() >= 14 => {
                let sport = u16::from_be_bytes([payload[0], payload[1]]);
                let dport = u16::from_be_bytes([payload[2], payload[3]]);
                let flags = payload[13];
                let syn_only = (flags & 0x02) != 0 && (flags & 0x10) == 0;
                (6, sport, dport, syn_only)
            }
            17 if payload.len() >= 4 => {
                let sport = u16::from_be_bytes([payload[0], payload[1]]);
                let dport = u16::from_be_bytes([payload[2], payload[3]]);
                (17, sport, dport, false)
            }
            _ => (proto, 0, 0, false),
        }
    }
}

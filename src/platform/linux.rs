use crate::engine::GateEngine;
use nfq::{Queue, Verdict};
use pnet::packet::ipv4::Ipv4Packet;
use std::fs;
use std::net::Ipv4Addr;
use std::process::Command;

/// Findet heraus, welches Linux-Programm zu einer IP & einem Port gehört
fn detect_linux_app(local_ip: Ipv4Addr, local_port: u16, proto: u8) -> String {
    let path = match proto {
        6 => "/proc/net/tcp",
        17 => "/proc/net/udp",
        _ => return "system".into(),
    };

    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return "unknown".into(),
    };

    let o = local_ip.octets();
    let local_hex = format!("{:02X}{:02X}{:02X}{:02X}:{:04X}", o[0], o[1], o[2], o[3], local_port);
    let any_hex = format!("00000000:{:04X}", local_port);

    let mut inode = None;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() > 9 && (cols[1] == local_hex || cols[1] == any_hex) {
            inode = Some(cols[9].to_string());
            break;
        }
    }

    let target = match inode {
        Some(i) if i != "0" => format!("socket:[{}]", i),
        _ => return "system".into(),
    };

    if let Ok(procs) = fs::read_dir("/proc") {
        for p in procs.flatten() {
            if !p.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            if let Ok(fds) = fs::read_dir(p.path().join("fd")) {
                for fd in fds.flatten() {
                    if let Ok(link) = fs::read_link(fd.path()) {
                        if link.to_string_lossy() == target {
                            if let Ok(name) = fs::read_to_string(p.path().join("comm")) {
                                return name.trim().to_string();
                            }
                        }
                    }
                }
            }
        }
    }
    "unknown".into()
}

/// Entfernt die Firewall-Umleitung beim Beenden sauber
pub fn cleanup() {
    let _ = Command::new("iptables")
        .args(["-D", "INPUT", "-j", "NFQUEUE", "--queue-num", "0", "--queue-bypass"])
        .status();
    let _ = Command::new("iptables")
        .args(["-D", "OUTPUT", "-j", "NFQUEUE", "--queue-num", "0", "--queue-bypass"])
        .status();
    println!("\n[CLEANUP] Linux Kernel-Hooks sauber entfernt.");
}

/// Startet die Linux-Firewall-Schleife
pub fn start_firewall(mut engine: GateEngine) {
    let _ = Command::new("iptables")
        .args(["-I", "INPUT", "-j", "NFQUEUE", "--queue-num", "0", "--queue-bypass"])
        .status();
    let _ = Command::new("iptables")
        .args(["-I", "OUTPUT", "-j", "NFQUEUE", "--queue-num", "0", "--queue-bypass"])
        .status();

    let mut queue = Queue::open().expect("Bitte mit sudo/root starten!");
    queue.bind(0).expect("NFQUEUE 0 Bind fehlgeschlagen!");
    println!("[LINUX] ZERRAKIX Gate Enterprise aktiv.");

    loop {
        if let Ok(mut msg) = queue.recv() {
            let outbound = msg.get_hook() == 3; // 3 = ausgehend, 1 = eingehend

            let app = if let Some(ip) = Ipv4Packet::new(msg.get_payload()) {
                let (proto, sport, dport) = GateEngine::extract_ports(&ip);
                if outbound {
                    detect_linux_app(ip.get_source(), sport, proto)
                } else {
                    detect_linux_app(ip.get_destination(), dport, proto)
                }
            } else {
                "-".into()
            };

            let allow = engine.inspect_ipv4(msg.get_payload(), outbound, &app);
            msg.set_verdict(if allow { Verdict::Accept } else { Verdict::Drop });
            let _ = queue.verdict(msg);
        }
    }
}

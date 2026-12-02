use crate::engine::GateEngine;
use std::{env, fs};
use windivert::prelude::*;

// Beide Treiberdateien werden beim Kompilieren fest in die .exe eingebaut
const WINDIVERT_DLL: &[u8] = include_bytes!("../../drivers/WinDivert.dll");
const WINDIVERT_SYS: &[u8] = include_bytes!("../../drivers/WinDivert64.sys");

pub fn cleanup() {}

pub fn start_firewall(mut engine: GateEngine) {
    let mut temp = env::temp_dir();
    temp.push("zerrakix_gate_runtime");
    let _ = fs::create_dir_all(&temp);

    let _ = fs::write(temp.join("WinDivert.dll"), WINDIVERT_DLL);
    let _ = fs::write(temp.join("WinDivert64.sys"), WINDIVERT_SYS);
    let _ = env::set_current_dir(&temp);

    let wd = WinDivert::network("ipv4", 0, WinDivertFlags::new())
        .expect("Bitte ZERRAKIX Gate mit Rechtsklick -> 'Als Administrator ausführen' starten!");

    println!("[WINDOWS] ZERRAKIX Gate Enterprise aktiv.");
    let mut buffer = vec![0u8; 65535];

    loop {
        if let Ok(pkt) = wd.recv(Some(&mut buffer)) {
            let outbound = pkt.address.outbound();
            if engine.inspect_ipv4(&pkt.data, outbound, "windows-app") {
                let _ = wd.send(&pkt);
            }
        }
    }
}

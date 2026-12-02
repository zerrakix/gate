use crate::config::{save_config, GateConfig, SharedConfig};
use crate::telemetry::{get_recent_events, PACKETS_DROPPED, PACKETS_INSPECTED};
use serde::Serialize;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Method, Response, Server};

const DASHBOARD_HTML: &str = include_str!("dashboard.html");

#[derive(Serialize)]
struct StatusPayload {
    inspected: u64,
    dropped: u64,
    config: GateConfig,
    events: Vec<crate::telemetry::SecurityEvent>,
}

pub fn start_dashboard(shared_cfg: SharedConfig, cfg_path: String) {
    let port = shared_cfg.read().unwrap().dashboard_port;
    let auto_open = shared_cfg.read().unwrap().open_dashboard_on_start;

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let token = format!("zrx-{:x}", nanos);
    let url = format!("http://127.0.0.1:{}/?token={}", port, token);

    let server = match Server::http(format!("127.0.0.1:{}", port)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[DASHBOARD] Port {} busy ({})", port, e);
            return;
        }
    };

    println!("[DASHBOARD] Control Center: {}", url);

    if auto_open {
        let open_url = url.clone();
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(600));
            let _ = webbrowser::open(&open_url);
        });
    }

    thread::spawn(move || {
        for mut request in server.incoming_requests() {
            let req_url = request.url().to_string();

            // 1. HTML-Oberfläche ausliefern
            if request.method() == &Method::Get && (req_url == "/" || req_url.starts_with("/?")) {
                let header = Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap();
                let _ = request.respond(Response::from_string(DASHBOARD_HTML).with_header(header));
                continue;
            }

            // 2. API-Zugriff mit Sitzungs-Token prüfen
            let valid = request
                .headers()
                .iter()
                .any(|h| h.field.equiv("X-Zerrakix-Token") && h.value.as_str() == token);

            if !valid {
                let _ = request.respond(Response::from_string("Unauthorized").with_status_code(401));
                continue;
            }

            // 3. Status & Live-Events abrufen
            if request.method() == &Method::Get && req_url == "/api/status" {
                let payload = StatusPayload {
                    inspected: PACKETS_INSPECTED.load(Ordering::Relaxed),
                    dropped: PACKETS_DROPPED.load(Ordering::Relaxed),
                    config: shared_cfg.read().unwrap().clone(),
                    events: get_recent_events(),
                };
                let json = serde_json::to_string(&payload).unwrap();
                let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                let _ = request.respond(Response::from_string(json).with_header(header));
            }
            // 4. Regeln & Sprache live speichern
            else if request.method() == &Method::Post && req_url == "/api/config" {
                let mut body = String::new();
                if request.as_reader().read_to_string(&mut body).is_ok() {
                    if let Ok(new_cfg) = serde_json::from_str::<GateConfig>(&body) {
                        save_config(&cfg_path, &new_cfg);
                        *shared_cfg.write().unwrap() = new_cfg;
                    }
                }
                let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                let _ = request.respond(Response::from_string("{\"ok\":true}").with_header(header));
            }
            // 5. Firewall sauber über den Beenden-Knopf herunterfahren
            else if request.method() == &Method::Post && req_url == "/api/shutdown" {
                let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                let _ = request.respond(Response::from_string("{\"ok\":true}").with_header(header));
                println!("[DASHBOARD] Shutdown über Control Center ausgelöst.");
                crate::platform::cleanup();
                thread::sleep(Duration::from_millis(250));
                std::process::exit(0);
            }
        }
    });
}

mod config;
mod dashboard;
mod engine;
mod platform;
mod telemetry;
mod updater;

use config::{load_or_create_config, spawn_config_watcher};
use engine::GateEngine;

fn main() {
    println!("======================================================");
    println!("   ZERRAKIX GATE // ENTERPRISE FIREWALL ENGINE");
    println!("======================================================");

    let cfg_path = "config.json";
    let shared_cfg = load_or_create_config(cfg_path);

    let (auto_up, lang) = {
        let cfg = shared_cfg.read().unwrap();
        (cfg.auto_update, cfg.language.clone())
    };

    if auto_up {
        if updater::check_and_apply_update(&lang) {
            platform::cleanup();
            std::process::exit(0);
        }
    }

    let _ = ctrlc::set_handler(move || {
        platform::cleanup();
        std::process::exit(0);
    });

    dashboard::start_dashboard(shared_cfg.clone(), cfg_path.to_string());
    spawn_config_watcher(cfg_path.to_string(), shared_cfg.clone());

    let engine = GateEngine::new(shared_cfg);
    platform::start_firewall(engine);
}

use self_update::cargo_crate_version;

pub fn check_and_apply_update(lang: &str) -> bool {
    let current = cargo_crate_version!();
    let is_en = lang == "en";

    println!(
        "{}",
        if is_en {
            format!("[UPDATER] Checking for updates (Installed: v{})...", current)
        } else {
            format!("[UPDATER] Prüfe auf Updates (Installiert: v{})...", current)
        }
    );

    let target_name = if cfg!(windows) {
        "zerrakix-gate-windows-x64.exe"
    } else if cfg!(target_arch = "aarch64") {
        "zerrakix-gate-linux-arm64"
    } else {
        "zerrakix-gate-linux-x64"
    };

    if let Ok(up) = self_update::backends::github::Update::configure()
        .repo_owner("zerrakix")
        .repo_name("gate")
        .bin_name(target_name)
        .show_download_progress(true)
        .current_version(current)
        .build()
    {
        match up.update() {
            Ok(self_update::Status::Updated(v)) => {
                println!(
                    "{}",
                    if is_en {
                        format!("[UPDATER] Updated to v{}! Please restart.", v)
                    } else {
                        format!("[UPDATER] Auf v{} aktualisiert! Bitte neu starten.", v)
                    }
                );
                return true;
            }
            Ok(self_update::Status::UpToDate(_)) => {
                println!(
                    "{}",
                    if is_en {
                        "[UPDATER] Latest version is active."
                    } else {
                        "[UPDATER] Aktuellste Version aktiv."
                    }
                );
            }
            Err(_) => {
                println!(
                    "{}",
                    if is_en {
                        "[UPDATER] No updates reachable (Offline mode)."
                    } else {
                        "[UPDATER] Keine Updates erreichbar (Offline-Modus)."
                    }
                );
            }
        }
    }
    false
}

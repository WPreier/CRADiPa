// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! Kompilierter Build-, Lizenz- & Prüf-Task-Runner für CRADiPa (ersetzt Shell-/Python-Skripte).

use std::env;
use std::fs;
use std::path::Path;
use std::process::{Command, ExitCode};

const REQUIRED_SPDX: &str = "SPDX-License-Identifier: Apache-2.0";
const REQUIRED_COAUTHOR: &str = "Wolfgang Preier & Antigravity";

fn run_cargo(args: &[&str]) -> Result<(), String> {
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let status = Command::new(cargo)
        .args(args)
        .status()
        .map_err(|err| format!("Fehler beim Starten von cargo {args:?}: {err}"))?;

    if status.success() {
        Ok(())
    } else {
        Err(format!("Befehl fehlgeschlagen: cargo {}", args.join(" ")))
    }
}

fn check_headers_in_dir(dir: &Path, failures: &mut Vec<String>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("Verzeichnis '{}' nicht lesbar: {err}", dir.display()))?;

    for entry in entries {
        let entry = entry.map_err(|err| format!("Verzeichniseintrag-Fehler: {err}"))?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        if path.is_dir() {
            if matches!(name_str.as_ref(), ".git" | "target" | "node_modules") {
                continue;
            }
            check_headers_in_dir(&path, failures)?;
            continue;
        }

        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if matches!(ext, "rs" | "md" | "rego" | "js" | "html") {
            let content = fs::read_to_string(&path)
                .map_err(|err| format!("Datei '{}' nicht lesbar: {err}", path.display()))?;
            let header_window: String = content.lines().take(12).collect::<Vec<_>>().join("\n");
            if !header_window.contains(REQUIRED_SPDX) {
                failures.push(format!(
                    "{}: fehlender '{REQUIRED_SPDX}' Header",
                    path.display()
                ));
            }
            if !header_window.contains(REQUIRED_COAUTHOR) {
                failures.push(format!(
                    "{}: fehlender Co-Autoren-Hinweis '{REQUIRED_COAUTHOR}'",
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

fn run_license_check() -> Result<(), String> {
    let mut failures = Vec::new();
    check_headers_in_dir(Path::new("."), &mut failures)?;
    if failures.is_empty() {
        println!(
            "Lizenz- & Co-Autoren-Prüfung bestanden (Apache-2.0 in allen .rs/.md/.rego Dateien)."
        );
        Ok(())
    } else {
        Err(format!(
            "Lizenz-/Co-Autoren-Prüfung fehlgeschlagen:\n  - {}",
            failures.join("\n  - ")
        ))
    }
}

fn main() -> ExitCode {
    let task = env::args().nth(1).unwrap_or_else(|| "check".to_string());

    let result = match task.as_str() {
        "check" => run_license_check()
            .and_then(|()| run_cargo(&["fmt", "--all", "--", "--check"]))
            .and_then(|()| {
                run_cargo(&[
                    "clippy",
                    "--workspace",
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ])
            })
            .and_then(|()| run_cargo(&["test", "--workspace"])),
        "license-check" => run_license_check(),
        "fmt" => run_cargo(&["fmt", "--all"]),
        "test" => run_cargo(&["test", "--workspace"]),
        other => Err(format!(
            "Unbekannter Task '{other}'. Verfügbar: check, license-check, fmt, test"
        )),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("xtask Fehler: {msg}");
            ExitCode::FAILURE
        }
    }
}

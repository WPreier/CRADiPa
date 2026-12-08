//! Kompilierter Build- & Prüf-Task-Runner für CRADiPa (ersetzt Shell-/Python-Skripte).

use std::env;
use std::process::{Command, ExitCode};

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

fn main() -> ExitCode {
    let task = env::args().nth(1).unwrap_or_else(|| "check".to_string());

    let result = match task.as_str() {
        "check" => run_cargo(&["fmt", "--all", "--", "--check"])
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
        "fmt" => run_cargo(&["fmt", "--all"]),
        "test" => run_cargo(&["test", "--workspace"]),
        other => Err(format!(
            "Unbekannter Task '{other}'. Verfügbar: check, fmt, test"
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

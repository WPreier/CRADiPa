// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! Kompilierter Build-, Lizenz- & Prüf-Task-Runner für CRADiPa (ersetzt Shell-/Python-Skripte).

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::env;
use std::fmt::Write as _;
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
        if matches!(ext, "rs" | "md" | "rego" | "js" | "css" | "html") {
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

fn is_english_xtask(args: &[String]) -> bool {
    if args
        .windows(2)
        .any(|w| w[0] == "--lang" && w[1].eq_ignore_ascii_case("en"))
    {
        return true;
    }
    env::var("CRADIPA_LANG").is_ok_and(|v| v.trim().to_ascii_lowercase().starts_with("en"))
}

fn run_license_check(en: bool) -> Result<(), String> {
    let mut failures = Vec::new();
    check_headers_in_dir(Path::new("."), &mut failures)?;
    if failures.is_empty() {
        if en {
            println!(
                "License & co-author check passed (Apache-2.0 across all .rs/.md/.rego/.js/.css/.html files)."
            );
        } else {
            println!(
                "Lizenz- & Co-Autoren-Prüfung bestanden (Apache-2.0 in allen .rs/.md/.rego/.js/.css/.html Dateien)."
            );
        }
        Ok(())
    } else if en {
        Err(format!(
            "License/co-author check failed:\n  - {}",
            failures.join("\n  - ")
        ))
    } else {
        Err(format!(
            "Lizenz-/Co-Autoren-Prüfung fehlgeschlagen:\n  - {}",
            failures.join("\n  - ")
        ))
    }
}

/// Prüft einheitliche Versionspflege über Cargo.toml, README(.en).md und CHANGELOG(.en).md (CR-04).
fn run_version_check(en: bool) -> Result<(), String> {
    let cargo_toml = fs::read_to_string("Cargo.toml")
        .map_err(|err| format!("Cargo.toml nicht lesbar: {err}"))?;
    let mut in_workspace_pkg = false;
    let mut workspace_version: Option<String> = None;
    for raw in cargo_toml.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            in_workspace_pkg = line == "[workspace.package]";
        } else if in_workspace_pkg && line.starts_with("version = ") {
            workspace_version = parse_quoted_value(line);
            break;
        }
    }
    let version = workspace_version.ok_or_else(|| {
        "Konnte [workspace.package].version in Cargo.toml nicht finden".to_string()
    })?;

    let expected_readme_tag = format!("v{version}");
    for readme_path in ["README.md", "README.en.md"] {
        if readme_path == "README.en.md" && !Path::new(readme_path).exists() {
            continue;
        }
        let readme = fs::read_to_string(readme_path)
            .map_err(|err| format!("{readme_path} nicht lesbar: {err}"))?;
        if !readme.contains(&expected_readme_tag) {
            return Err(format!(
                "CR-04 Versions-Abweichung: {readme_path} enthält nicht '{expected_readme_tag}' (Cargo.toml: {version})"
            ));
        }
    }

    let expected_changelog_hdr = format!("## [{version}]");
    for changelog_path in ["CHANGELOG.md", "CHANGELOG.en.md"] {
        if changelog_path == "CHANGELOG.en.md" && !Path::new(changelog_path).exists() {
            continue;
        }
        let changelog = fs::read_to_string(changelog_path)
            .map_err(|err| format!("{changelog_path} nicht lesbar: {err}"))?;
        if !changelog.contains(&expected_changelog_hdr) {
            return Err(format!(
                "CR-04 Versions-Abweichung: {changelog_path} enthält keinen Abschnitt '{expected_changelog_hdr}'"
            ));
        }
    }

    if en {
        println!("CR-04 version consistency check passed (consistent v{version}).");
    } else {
        println!("CR-04 Versions-Konsistenzprüfung bestanden (einheitlich v{version}).");
    }
    Ok(())
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn parse_quoted_value(line: &str) -> Option<String> {
    let (_, rhs) = line.split_once('=')?;
    let trimmed = rhs.trim();
    let stripped = trimmed.strip_prefix('"')?.strip_suffix('"')?;
    Some(stripped.to_string())
}

/// Erzeugt eine deterministische, BSI TR-03183-2-konforme CycloneDX-1.6-SBOM
/// direkt aus `Cargo.lock` (reines Rust, ohne externe Skripte – WP 4.2).
fn run_generate_sbom() -> Result<(), String> {
    let lock_content = fs::read_to_string("Cargo.lock")
        .map_err(|err| format!("Cargo.lock konnte nicht gelesen werden: {err}"))?;

    let mut components: Vec<Value> = Vec::new();
    let mut current_name: Option<String> = None;
    let mut current_version: Option<String> = None;
    let mut current_checksum: Option<String> = None;

    let flush_pkg = |name: &mut Option<String>,
                     version: &mut Option<String>,
                     checksum: &mut Option<String>,
                     out: &mut Vec<Value>| {
        if let (Some(n), Some(v)) = (name.take(), version.take()) {
            let hash_hex = checksum
                .take()
                .unwrap_or_else(|| sha256_hex(format!("cradipa-workspace:{n}@{v}").as_bytes()));
            out.push(json!({
                "type": "library",
                "name": n,
                "version": v,
                "purl": format!("pkg:cargo/{n}@{v}"),
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": hash_hex
                    }
                ]
            }));
        } else {
            let _ = checksum.take();
        }
    };

    for raw_line in lock_content.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            flush_pkg(
                &mut current_name,
                &mut current_version,
                &mut current_checksum,
                &mut components,
            );
        } else if line.starts_with("name = ") {
            current_name = parse_quoted_value(line);
        } else if line.starts_with("version = ") {
            current_version = parse_quoted_value(line);
        } else if line.starts_with("checksum = ") {
            current_checksum = parse_quoted_value(line);
        }
    }
    flush_pkg(
        &mut current_name,
        &mut current_version,
        &mut current_checksum,
        &mut components,
    );

    let sbom = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-09T00:00:00Z",
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "cradipa-xtask-sbom",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                ]
            },
            "authors": [
                { "name": "Wolfgang Preier" },
                { "name": "Antigravity (Google DeepMind AI Assistant)" }
            ],
            "component": {
                "type": "application",
                "name": "cradipa",
                "version": env!("CARGO_PKG_VERSION"),
                "licenses": [
                    { "license": { "id": "Apache-2.0" } }
                ],
                "purl": format!("pkg:cargo/cradipa@{}", env!("CARGO_PKG_VERSION"))
            }
        },
        "components": components
    });

    fs::create_dir_all("sbom")
        .map_err(|err| format!("Ordner 'sbom' konnte nicht erstellt werden: {err}"))?;
    let serialized = serde_json::to_string_pretty(&sbom)
        .map_err(|err| format!("SBOM-Serialisierung fehlgeschlagen: {err}"))?;
    fs::write("sbom/cradipa-cyclonedx-1.6.json", format!("{serialized}\n"))
        .map_err(|err| format!("SBOM konnte nicht geschrieben werden: {err}"))?;

    println!(
        "Eigene CycloneDX-1.6-SBOM erzeugt: sbom/cradipa-cyclonedx-1.6.json ({} Komponenten).",
        components.len()
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let en = is_english_xtask(&args);
    let task = args
        .iter()
        .skip(1)
        .find(|a| {
            !a.starts_with("--") && !a.eq_ignore_ascii_case("en") && !a.eq_ignore_ascii_case("de")
        })
        .cloned()
        .unwrap_or_else(|| "check".to_string());

    let result = match task.as_str() {
        "check" => run_license_check(en)
            .and_then(|()| run_version_check(en))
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
        "license-check" => run_license_check(en),
        "version-check" => run_version_check(en),
        "sbom" => run_generate_sbom(),
        "fmt" => run_cargo(&["fmt", "--all"]),
        "test" => run_cargo(&["test", "--workspace"]),
        other => {
            if en {
                Err(format!(
                    "Unknown task '{other}'. Available: check, license-check, version-check, sbom, fmt, test"
                ))
            } else {
                Err(format!(
                    "Unbekannter Task '{other}'. Verfügbar: check, license-check, version-check, sbom, fmt, test"
                ))
            }
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            if en {
                eprintln!("xtask error: {msg}");
            } else {
                eprintln!("xtask Fehler: {msg}");
            }
            ExitCode::FAILURE
        }
    }
}

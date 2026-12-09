// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! Eigenständiger CLI-Verifier (`cradipa-verify`) für SD-JWT-Attestate und ZK-Beweis-Umschläge (WP 3.2).
//!
//! Aufrufbeispiele:
//! - `cradipa-verify zk <proof.json> <public_key_hex>`
//! - `cradipa-verify sd-jwt <token_or_file> <public_key_hex>`

use cradipa_zk::{verify_sd_jwt_json, verify_zk_envelope_json};
use std::env;
use std::fs;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 4 {
        eprintln!(
            "Verwendung:\n  cradipa-verify zk <proof.json> <public_key_hex>\n  cradipa-verify sd-jwt <token_oder_datei> <public_key_hex>"
        );
        return ExitCode::from(2);
    }

    let mode = args[1].as_str();
    let input_arg = args[2].as_str();
    let public_key_hex = args[3].as_str();

    match mode {
        "zk" => {
            let content = match fs::read_to_string(input_arg) {
                Ok(c) => c,
                Err(err) => {
                    eprintln!("Fehler beim Lesen von '{input_arg}': {err}");
                    return ExitCode::FAILURE;
                }
            };
            match verify_zk_envelope_json(&content, public_key_hex) {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                    if report.valid {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(err) => {
                    eprintln!("ZK-Verifikation fehlgeschlagen: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        "sd-jwt" => {
            let token = fs::read_to_string(input_arg).unwrap_or_else(|_| input_arg.to_string());
            match verify_sd_jwt_json(token.trim(), public_key_hex) {
                Ok(verified) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&verified).unwrap_or_default()
                    );
                    if verified.valid {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(err) => {
                    eprintln!("SD-JWT-Verifikation fehlgeschlagen: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("Unbekannter Modus '{other}'. Erlaubt: 'zk' oder 'sd-jwt'.");
            ExitCode::from(2)
        }
    }
}

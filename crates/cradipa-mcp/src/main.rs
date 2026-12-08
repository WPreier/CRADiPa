// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! Stdio-Entrypoint für den `cradipa-mcp` Server (JSON-RPC 2.0 zeilenweise über stdin/stdout).

use cradipa_dpp::QrDataCarrierAdapter;
use cradipa_mcp::{JsonRpcRequest, McpRouter};
use cradipa_policy::RegorusPolicyEngine;
use cradipa_ppwr::LocalPpwrAdapter;
use std::io::{self, BufRead, Write};
use std::sync::Arc;

fn main() -> io::Result<()> {
    let router = McpRouter::new(
        Arc::new(RegorusPolicyEngine::with_default_eu_pack()),
        Arc::new(LocalPpwrAdapter),
        Arc::new(QrDataCarrierAdapter),
    );

    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<JsonRpcRequest>(&line) {
            Ok(req) => {
                if let Some(resp) = router.handle_request(&req) {
                    serde_json::to_writer(&mut stdout, &resp)?;
                    stdout.write_all(b"\n")?;
                    stdout.flush()?;
                }
            }
            Err(err) => {
                let err_json = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": serde_json::Value::Null,
                    "error": { "code": -32700, "message": format!("JSON-Parse-Fehler: {err}") }
                });
                serde_json::to_writer(&mut stdout, &err_json)?;
                stdout.write_all(b"\n")?;
                stdout.flush()?;
            }
        }
    }
    Ok(())
}

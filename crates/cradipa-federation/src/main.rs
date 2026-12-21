// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! Eigenständiger HTTP-Server für eine föderierte CRADiPa GTIN Compliance Commons Node.
//!
//! Konfiguration ausschließlich über Umgebungsvariablen (ohne Skripte):
//! - `CRADIPA_FEDERATION_BIND`: Bind-Adresse (Standard: `127.0.0.1:8788`)
//! - `CRADIPA_FEDERATION_NODE_ID`: Kennung dieser Node (Standard: `node-local.cradipa.eu`)
//! - `CRADIPA_FEDERATION_BACKEND`: `memory` | `json` | `sqlite` (bei Feature `sqlite`)
//! - `CRADIPA_FEDERATION_PATH`: Dateipfad für `json` bzw. `sqlite`

use cradipa_federation::{InMemoryCommonsNode, JsonFileCommonsNode, build_federation_router};
use cradipa_ports::FederationSyncPort;
use std::env;
use std::sync::Arc;

fn build_node_from_env() -> Arc<dyn FederationSyncPort> {
    let node_id = env::var("CRADIPA_FEDERATION_NODE_ID")
        .unwrap_or_else(|_| "node-local.cradipa.eu".to_string());
    let backend = env::var("CRADIPA_FEDERATION_BACKEND").unwrap_or_else(|_| "memory".to_string());
    let path =
        env::var("CRADIPA_FEDERATION_PATH").unwrap_or_else(|_| "cradipa-federation.db".to_string());

    match backend.as_str() {
        "json" => Arc::new(
            JsonFileCommonsNode::open(&node_id, &path, None)
                .unwrap_or_else(|err| panic!("JsonFileCommonsNode '{path}' fehlgeschlagen: {err}")),
        ),
        #[cfg(feature = "sqlite")]
        "sqlite" => Arc::new(
            cradipa_federation::SqliteCommonsNode::open(&node_id, &path, None)
                .unwrap_or_else(|err| panic!("SqliteCommonsNode '{path}' fehlgeschlagen: {err}")),
        ),
        _ => Arc::new(InMemoryCommonsNode::new(&node_id, None)),
    }
}

#[tokio::main]
async fn main() {
    let bind = env::var("CRADIPA_FEDERATION_BIND").unwrap_or_else(|_| "127.0.0.1:8788".to_string());
    let node = build_node_from_env();
    let node_id = node.node_id().to_string();
    let app = build_federation_router(node);

    let en =
        env::var("CRADIPA_LANG").is_ok_and(|v| v.trim().to_ascii_lowercase().starts_with("en"));
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .unwrap_or_else(|err| panic!("Bind auf {bind} fehlgeschlagen: {err}"));
    if en {
        println!("CRADiPa Federation Node '{node_id}' listening on http://{bind}");
    } else {
        println!("CRADiPa Federation-Node '{node_id}' läuft auf http://{bind}");
    }
    axum::serve(listener, app)
        .await
        .expect("Federation HTTP-Server-Fehler");
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! Einstiegspunkt für den lokalen `cradipa-edge` HTTP/API/Proxy-Daemon.
//!
//! Konfiguration ausschließlich über Umgebungsvariablen (kein Skript nötig):
//! - `CRADIPA_BIND`: Bind-Adresse (Standard: `127.0.0.1:8787`)
//! - `CRADIPA_VAULT_BACKEND`: `memory` | `json` | `sqlite` (bei Feature `sqlite`)
//! - `CRADIPA_VAULT_PATH`: Dateipfad für `json` bzw. `sqlite`
//! - `CRADIPA_SEED_JSON`: Optionaler Pfad zu einem CCE-JSON-Array zum Vorbefüllen
//! - `CRADIPA_RESOLVER_BASE_URL`: Basis-URL für GS1 Digital Links

use cradipa_connectors::JsonCatalogAdapter;
use cradipa_crypto::{Ed25519IssuerKey, SdJwtAttestationEngine, StaticTrustAnchorRegistry};
use cradipa_dpp::{QrDataCarrierAdapter, StaticDppRegistryProxy};
use cradipa_edge::{EdgeServices, build_router};
use cradipa_mcp::McpRouter;
use cradipa_monitor::EnisaSrpExporter;
use cradipa_policy::RegorusPolicyEngine;
use cradipa_ports::{
    AdvisoryFeedSource, AttestationPort, AttestationVerifier, CatalogSource, ComplianceVault,
    DataCarrierEncoder, DppRegistryPort, EidasAssuranceLevel, IncidentReportExporter,
    PackagingCompliancePort, PolicyEvaluator, TrustAnchorRecord, TrustAnchorResolverPort,
    ZkProverPort, ZkVerifierPort,
};
use cradipa_ppwr::LocalPpwrAdapter;
use cradipa_vault::{InMemoryVault, JsonFileVault};
use cradipa_zk::CommitAndAttestZkBackend;
use std::env;
use std::fs;
use std::sync::Arc;

fn build_vault_from_env() -> Arc<dyn ComplianceVault> {
    let backend = env::var("CRADIPA_VAULT_BACKEND").unwrap_or_else(|_| "memory".to_string());
    let path = env::var("CRADIPA_VAULT_PATH").unwrap_or_else(|_| "cradipa-vault.db".to_string());

    match backend.as_str() {
        "json" => Arc::new(
            JsonFileVault::open(&path)
                .unwrap_or_else(|err| panic!("JsonFileVault '{path}' fehlgeschlagen: {err}")),
        ),
        #[cfg(feature = "sqlite")]
        "sqlite" => Arc::new(
            cradipa_vault::SqliteVault::open_file(&path)
                .unwrap_or_else(|err| panic!("SqliteVault '{path}' fehlgeschlagen: {err}")),
        ),
        _ => Arc::new(InMemoryVault::new()),
    }
}

#[tokio::main]
async fn main() {
    let bind = env::var("CRADIPA_BIND").unwrap_or_else(|_| "127.0.0.1:8787".to_string());
    let resolver_base_url =
        env::var("CRADIPA_RESOLVER_BASE_URL").unwrap_or_else(|_| format!("http://{bind}"));

    let vault = build_vault_from_env();

    if let Ok(seed_path) = env::var("CRADIPA_SEED_JSON") {
        let raw = fs::read_to_string(&seed_path)
            .unwrap_or_else(|err| panic!("Seed-Datei '{seed_path}' nicht lesbar: {err}"));
        let envelopes = JsonCatalogAdapter::from_json(raw)
            .fetch_envelopes()
            .unwrap_or_else(|err| panic!("Seed-JSON ungültig: {err}"));
        for env in envelopes {
            vault
                .upsert_envelope(env)
                .unwrap_or_else(|err| panic!("Seed-Upsert fehlgeschlagen: {err}"));
        }
    }

    let policy: Arc<dyn PolicyEvaluator> = Arc::new(RegorusPolicyEngine::with_default_eu_pack());
    let packaging: Arc<dyn PackagingCompliancePort> = Arc::new(LocalPpwrAdapter);
    let carrier: Arc<dyn DataCarrierEncoder> = Arc::new(QrDataCarrierAdapter);
    let registry: Arc<dyn DppRegistryPort> = Arc::new(StaticDppRegistryProxy::default());
    let issuer_did = env::var("CRADIPA_ISSUER_DID").ok();
    let issuer_key = Ed25519IssuerKey::from_seed(load_issuer_seed_from_env(), issuer_did);
    let mut trust_registry = StaticTrustAnchorRegistry::default();
    trust_registry.register(TrustAnchorRecord {
        did: issuer_key.issuer_did().to_string(),
        legal_name: "Local CRADiPa Edge Issuer".to_string(),
        country_iso2: "EU".to_string(),
        assurance_level: if issuer_key.issuer_did().starts_with("did:web:") {
            EidasAssuranceLevel::DidWebVerified
        } else {
            EidasAssuranceLevel::SelfAssertedDidKey
        },
        public_key_ed25519_hex: issuer_key.public_key_hex(),
        trusted_list_uri: None,
        revoked: false,
    });
    let trust_anchor_resolver: Arc<dyn TrustAnchorResolverPort> = Arc::new(trust_registry);
    let zk_backend = CommitAndAttestZkBackend::new(issuer_key.clone());
    let zk_verifier: Arc<dyn ZkVerifierPort> = Arc::new(zk_backend.verifier());
    let zk_prover: Arc<dyn ZkProverPort> = Arc::new(zk_backend);
    let crypto_engine = SdJwtAttestationEngine::new(issuer_key);
    let attestation_verifier: Arc<dyn AttestationVerifier> = Arc::new(crypto_engine.verifier());
    let attestation_issuer: Arc<dyn AttestationPort> = Arc::new(crypto_engine);
    let advisory_feeds: Vec<Arc<dyn AdvisoryFeedSource>> = Vec::new();
    let incident_exporter: Arc<dyn IncidentReportExporter> = Arc::new(EnisaSrpExporter);
    let mcp = Arc::new(McpRouter::new(
        Arc::clone(&policy),
        Arc::clone(&packaging),
        Arc::clone(&carrier),
    ));

    let app = build_router(EdgeServices {
        vault,
        policy,
        packaging,
        carrier,
        registry,
        attestation_issuer,
        attestation_verifier,
        trust_anchor_resolver,
        zk_prover,
        zk_verifier,
        advisory_feeds,
        incident_exporter,
        mcp,
        resolver_base_url,
    });

    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .unwrap_or_else(|err| panic!("Bind auf {bind} fehlgeschlagen: {err}"));
    println!("CRADiPa Edge-Agent läuft auf http://{bind}");
    axum::serve(listener, app)
        .await
        .expect("HTTP-Server-Fehler");
}

fn load_issuer_seed_from_env() -> [u8; 32] {
    if let Ok(hex) = env::var("CRADIPA_ISSUER_SEED_HEX")
        && hex.len() == 64
    {
        let mut out = [0u8; 32];
        let mut ok = true;
        for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            if let Ok(s) = std::str::from_utf8(chunk)
                && let Ok(b) = u8::from_str_radix(s, 16)
            {
                out[i] = b;
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            return out;
        }
    }
    // Deterministischer Entwicklungs-Fallback (für Produktion zwingend CRADIPA_ISSUER_SEED_HEX / KMS setzen!)
    [0x43; 32]
}

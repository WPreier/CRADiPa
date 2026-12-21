// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! Einstiegspunkt für den lokalen `cradipa-edge` HTTP/API/Proxy-Daemon.
//!
//! Konfiguration ausschließlich über Umgebungsvariablen (kein Skript nötig):
//! - `CRADIPA_BIND`: Bind-Adresse (Standard: `127.0.0.1:8787`)
//! - `CRADIPA_ENV`: Laufzeitumgebung (`development` | `production`; Standard: `development`)
//! - `CRADIPA_HMAC_CLIENTS`: SD-01 HMAC-Clients (`client_id=<64+hex>,...`; Pflicht bei Produktion oder Nicht-Loopback)
//! - `CRADIPA_ISSUER_SEED_HEX`: 32-Byte-Ed25519-Seed als 64 Hex-Zeichen (Pflicht bei `CRADIPA_ENV=production`)
//! - `CRADIPA_ISSUER_PREVIOUS_PUBLIC_KEYS_HEX`: Optionale kommagetrennte 64-Hex-Public-Keys (Grace-Period für Key-Rotation)
//! - `CRADIPA_EXTRA_POLICY_DIR`: Optionales Verzeichnis für zusätzliche `.rego`-Regelpakete (z. B. `ppc.rego`)
//! - `CRADIPA_SEAL_SERVICE_URL`: Optionale Basis-URL für `ppc-sealservice` (`http://...`, aktiviert `PpcSealServiceProxy`)
//! - `CRADIPA_SEAL_CLIENT_ID` / `CRADIPA_SEAL_SECRET_HEX`: Optionale SD-01-Zugangsdaten für `ppc-sealservice`
//! - `CRADIPA_PPCSHOP_URL`: Optionale Basis-URL für PPCShop-Katalog-Pull (`http://...`, aktiviert `POST /api/v1/sync/ppcshop`)
//! - `CRADIPA_PPCSHOP_CLIENT_ID` / `CRADIPA_PPCSHOP_SECRET_HEX`: Optionale `PPC-CRADIPA-v1`-Zugangsdaten (Standard-Client: `cradipa`)
//! - `CRADIPA_VAULT_BACKEND`: `memory` | `json` | `sqlite` (bei Feature `sqlite`)
//! - `CRADIPA_VAULT_PATH`: Dateipfad für `json` bzw. `sqlite`
//! - `CRADIPA_SEED_JSON`: Optionaler Pfad zu einem CCE-JSON-Array zum Vorbefüllen
//! - `CRADIPA_RESOLVER_BASE_URL`: Basis-URL für GS1 Digital Links

use cradipa_connectors::{JsonCatalogAdapter, PpcShopCatalogSource};
use cradipa_crypto::{
    Ed25519IssuerKey, Ed25519KeyRingVerifier, NoOpSealAnchor, PpcSealServiceProxy,
    RevocationStatusList, Sd01ClientCredentials, Sd01HmacVerifier, SdJwtAttestationEngine,
    StaticTrustAnchorRegistry, parse_clients_env,
};
use cradipa_dpp::{QrDataCarrierAdapter, StaticDppRegistryProxy};
use cradipa_edge::{
    EdgeMetrics, EdgeSecurityConfig, EdgeServices, HttpExternalProxy, build_router,
    export_vault_backup, restore_vault_backup, validate_startup_security,
};
use cradipa_mcp::McpRouter;
use cradipa_monitor::EnisaSrpExporter;
use cradipa_policy::RegorusPolicyEngine;
use cradipa_ports::{
    AdvisoryFeedSource, AttestationPort, AttestationVerifier, CatalogSource, ComplianceVault,
    DataCarrierEncoder, DppRegistryPort, EidasAssuranceLevel, IncidentReportExporter,
    PackagingCompliancePort, PolicyEvaluator, TransparencySealPort, TrustAnchorRecord,
    TrustAnchorResolverPort, ZkProverPort, ZkVerifierPort,
};
use cradipa_ppwr::LocalPpwrAdapter;
use cradipa_vault::{InMemoryVault, JsonFileVault};
use cradipa_zk::CommitAndAttestZkBackend;
use std::env;
use std::fs;
use std::path::Path;
use std::process;
use std::sync::Arc;

fn warn_if_vault_permissions_open(backend: &str, path: &str) {
    if backend == "memory" || !Path::new(path).exists() {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                eprintln!(
                    "SICHERHEITSHINWEIS: Vault-Datei '{path}' hat zu offene Dateirechte ({mode:03o}). Empfohlen: chmod 600 '{path}' + Vollverschlüsselung (LUKS/FileVault)."
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        println!(
            "Sicherheitshinweis ({backend}): Für Vault-Datei '{path}' restriktive NTFS-Zugriffsrechte und Laufwerksverschlüsselung (BitLocker) sicherstellen."
        );
    }
}

fn build_vault_from_env() -> Arc<dyn ComplianceVault> {
    let backend = env::var("CRADIPA_VAULT_BACKEND").unwrap_or_else(|_| "memory".to_string());
    let path = env::var("CRADIPA_VAULT_PATH").unwrap_or_else(|_| "cradipa-vault.db".to_string());
    warn_if_vault_permissions_open(&backend, &path);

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

fn build_sd01_auth_from_env() -> Result<Option<Arc<Sd01HmacVerifier>>, String> {
    let Ok(raw) = env::var("CRADIPA_HMAC_CLIENTS") else {
        return Ok(None);
    };
    if raw.trim().is_empty() {
        return Ok(None);
    }
    let clients = parse_clients_env(&raw).map_err(|err| err.to_string())?;
    if clients.is_empty() {
        return Ok(None);
    }
    let verifier = Sd01HmacVerifier::new(clients).map_err(|err| err.to_string())?;
    Ok(Some(Arc::new(verifier)))
}

fn seed_vault_if_configured(vault: &Arc<dyn ComplianceVault>) {
    let Ok(seed_path) = env::var("CRADIPA_SEED_JSON") else {
        return;
    };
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

fn build_policy_engine_from_env() -> Result<Arc<dyn PolicyEvaluator>, String> {
    let mut policy_engine = RegorusPolicyEngine::with_default_eu_pack();
    if let Ok(extra_dir) = env::var("CRADIPA_EXTRA_POLICY_DIR")
        && !extra_dir.trim().is_empty()
    {
        let count = policy_engine
            .load_extra_policy_dir(&extra_dir)
            .map_err(|err| format!("CRADIPA_EXTRA_POLICY_DIR '{extra_dir}': {err}"))?;
        println!("Zusätzliche Rego-Policies aus '{extra_dir}' geladen: {count}");
    }
    Ok(Arc::new(policy_engine))
}

fn build_seal_anchor_from_env() -> Result<Arc<dyn TransparencySealPort>, String> {
    let Ok(url) = env::var("CRADIPA_SEAL_SERVICE_URL") else {
        return Ok(Arc::new(NoOpSealAnchor::new()));
    };
    if url.trim().is_empty() {
        return Ok(Arc::new(NoOpSealAnchor::new()));
    }
    let proxy = Arc::new(
        HttpExternalProxy::with_allowlist("ppc-sealservice-http", &url, &proxy_allowlist()?)
            .map_err(|err| err.to_string())?,
    );
    let creds = match env::var("CRADIPA_SEAL_SECRET_HEX") {
        Ok(hex) if !hex.trim().is_empty() => {
            let client_id =
                env::var("CRADIPA_SEAL_CLIENT_ID").unwrap_or_else(|_| "cradipa".to_string());
            Some(Sd01ClientCredentials::from_hex(client_id, &hex).map_err(|e| e.to_string())?)
        }
        _ => None,
    };
    println!("Live TransparencySealPort (PpcSealServiceProxy) aktiv für '{url}'");
    Ok(Arc::new(PpcSealServiceProxy::new(proxy, creds)))
}

fn build_ppcshop_catalog_from_env() -> Result<Option<Arc<PpcShopCatalogSource>>, String> {
    let Ok(url) = env::var("CRADIPA_PPCSHOP_URL") else {
        return Ok(None);
    };
    if url.trim().is_empty() {
        return Ok(None);
    }
    let proxy = Arc::new(
        HttpExternalProxy::with_allowlist("ppcshop-katalog-http", &url, &proxy_allowlist()?)
            .map_err(|err| err.to_string())?,
    );
    let creds = match env::var("CRADIPA_PPCSHOP_SECRET_HEX") {
        Ok(hex) if !hex.trim().is_empty() => {
            let client_id =
                env::var("CRADIPA_PPCSHOP_CLIENT_ID").unwrap_or_else(|_| "cradipa".to_string());
            Some(Sd01ClientCredentials::from_hex(client_id, &hex).map_err(|e| e.to_string())?)
        }
        _ => None,
    };
    println!("Live PPCShop-Katalog-Adapter aktiv für '{url}' (POST /api/v1/sync/ppcshop)");
    Ok(Some(Arc::new(PpcShopCatalogSource::new(proxy, creds))))
}

fn proxy_allowlist() -> Result<String, String> {
    match std::env::var("CRADIPA_PROXY_ALLOWLIST") {
        Ok(value) => Ok(value),
        Err(std::env::VarError::NotPresent) => Ok("127.0.0.1,::1".into()),
        Err(err) => Err(err.to_string()),
    }
}

fn is_english_cli(args: &[String]) -> bool {
    if args
        .windows(2)
        .any(|w| w[0] == "--lang" && w[1].eq_ignore_ascii_case("en"))
    {
        return true;
    }
    env::var("CRADIPA_LANG").is_ok_and(|v| v.trim().to_ascii_lowercase().starts_with("en"))
}

fn strip_lang_flag(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--lang" && i + 1 < args.len() {
            i += 2;
        } else {
            out.push(args[i].clone());
            i += 1;
        }
    }
    out
}

fn print_cli_help(en: bool) {
    if en {
        println!(
            "CRADiPa Edge Agent v{}\n\
             Usage:\n\
               cradipa-edge [--lang en|de]                   Start the local HTTP/API/MCP daemon\n\
               cradipa-edge [--lang en|de] backup <dir>      Create 10-year backup incl. SHA256SUMS.txt\n\
               cradipa-edge [--lang en|de] restore <dir>     Verify SHA256SUMS.txt and restore vault\n\
             Environment: CRADIPA_LANG=de|en (default: de)",
            env!("CARGO_PKG_VERSION")
        );
    } else {
        println!(
            "CRADiPa Edge-Agent v{}\n\
             Verwendung:\n\
               cradipa-edge [--lang de|en]                   Startet den HTTP/API/MCP-Daemon\n\
               cradipa-edge [--lang de|en] backup <ordner>   Erstellt 10-Jahres-Backup inkl. SHA256SUMS.txt\n\
               cradipa-edge [--lang de|en] restore <ordner>  Prüft SHA256SUMS.txt und stellt Vault wieder her\n\
             Umgebung: CRADIPA_LANG=de|en (Standard: de)",
            env!("CARGO_PKG_VERSION")
        );
    }
}

#[allow(clippy::too_many_lines)]
fn handle_cli_subcommand(raw_args: &[String]) -> bool {
    let en = is_english_cli(raw_args);
    let args = strip_lang_flag(raw_args);
    let Some(cmd) = args.get(1).map(String::as_str) else {
        return false;
    };
    match cmd {
        "backup" => {
            let Some(dir) = args.get(2) else {
                if en {
                    eprintln!("Usage: cradipa-edge [--lang en|de] backup <target-directory>");
                } else {
                    eprintln!("Verwendung: cradipa-edge [--lang de|en] backup <ziel-verzeichnis>");
                }
                process::exit(2);
            };
            let vault = build_vault_from_env();
            match export_vault_backup(vault.as_ref(), Path::new(dir)) {
                Ok(summary) => {
                    if en {
                        println!(
                            "CRADiPa 10-year backup created successfully: {} ({} products, {} EPR entries, {} audit entries, manifest SHA-256={})",
                            summary.directory,
                            summary.envelopes_count,
                            summary.epr_entries_count,
                            summary.audit_entries_count,
                            summary.manifest_sha256
                        );
                    } else {
                        println!(
                            "CRADiPa 10-Jahres-Backup erfolgreich erstellt: {} ({} Produkte, {} EPR-Buchungen, {} Audit-Einträge, Manifest-SHA256={})",
                            summary.directory,
                            summary.envelopes_count,
                            summary.epr_entries_count,
                            summary.audit_entries_count,
                            summary.manifest_sha256
                        );
                    }
                }
                Err(err) => {
                    if en {
                        eprintln!("Backup failed: {err}");
                    } else {
                        eprintln!("Backup fehlgeschlagen: {err}");
                    }
                    process::exit(1);
                }
            }
        }
        "restore" => {
            let Some(dir) = args.get(2) else {
                if en {
                    eprintln!("Usage: cradipa-edge [--lang en|de] restore <backup-directory>");
                } else {
                    eprintln!(
                        "Verwendung: cradipa-edge [--lang de|en] restore <backup-verzeichnis>"
                    );
                }
                process::exit(2);
            };
            let vault = build_vault_from_env();
            match restore_vault_backup(vault.as_ref(), Path::new(dir)) {
                Ok(summary) => {
                    if en {
                        println!(
                            "CRADiPa backup verified & restored successfully: {} ({} products, {} EPR entries, {} audit entries)",
                            summary.directory,
                            summary.envelopes_count,
                            summary.epr_entries_count,
                            summary.audit_entries_count
                        );
                    } else {
                        println!(
                            "CRADiPa Backup erfolgreich geprüft & wiederhergestellt: {} ({} Produkte, {} EPR-Buchungen, {} Audit-Einträge)",
                            summary.directory,
                            summary.envelopes_count,
                            summary.epr_entries_count,
                            summary.audit_entries_count
                        );
                    }
                }
                Err(err) => {
                    if en {
                        eprintln!("Restore aborted (integrity/error): {err}");
                    } else {
                        eprintln!("Restore abgebrochen (Integrität/Fehler): {err}");
                    }
                    process::exit(1);
                }
            }
        }
        "--help" | "-h" | "help" => print_cli_help(en),
        other => {
            if en {
                eprintln!("Unknown subcommand '{other}'. Use --help for usage.");
            } else {
                eprintln!("Unbekannter Unterbefehl '{other}'. Nutze --help für Hilfe.");
            }
            process::exit(2);
        }
    }
    true
}

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() {
    let args: Vec<String> = env::args().collect();
    if handle_cli_subcommand(&args) {
        return;
    }

    let bind = env::var("CRADIPA_BIND").unwrap_or_else(|_| "127.0.0.1:8787".to_string());
    let environment = env::var("CRADIPA_ENV").unwrap_or_else(|_| "development".to_string());
    let resolver_base_url =
        env::var("CRADIPA_RESOLVER_BASE_URL").unwrap_or_else(|_| format!("http://{bind}"));

    let configured_seed = parse_issuer_seed_from_env().unwrap_or_else(|msg| {
        eprintln!("Konfigurationsfehler (CRADIPA_ISSUER_SEED_HEX): {msg}");
        process::exit(1);
    });
    let sd01_auth = build_sd01_auth_from_env().unwrap_or_else(|err| {
        eprintln!("Konfigurationsfehler (CRADIPA_HMAC_CLIENTS): {err}");
        process::exit(1);
    });

    let sec_cfg = EdgeSecurityConfig {
        bind_addr: bind.clone(),
        environment: environment.clone(),
        has_issuer_seed: configured_seed.is_some(),
        hmac_client_count: sd01_auth.as_ref().map_or(0, |v| v.client_count()),
    };
    if let Err(err) = validate_startup_security(&sec_cfg) {
        eprintln!("{err}");
        process::exit(1);
    }

    let vault = build_vault_from_env();
    seed_vault_if_configured(&vault);
    let policy = build_policy_engine_from_env().unwrap_or_else(|err| {
        eprintln!("Fehler beim Laden der Rego-Policies: {err}");
        process::exit(1);
    });
    let packaging: Arc<dyn PackagingCompliancePort> = Arc::new(LocalPpwrAdapter);
    let carrier: Arc<dyn DataCarrierEncoder> = Arc::new(QrDataCarrierAdapter);
    let registry: Arc<dyn DppRegistryPort> = Arc::new(StaticDppRegistryProxy::default());
    let issuer_did = env::var("CRADIPA_ISSUER_DID").ok();
    // CR-02 garantiert oben, dass [0x43; 32] ausschließlich außerhalb von production erreicht wird.
    let issuer_key = Ed25519IssuerKey::from_seed(configured_seed.unwrap_or([0x43; 32]), issuer_did);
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
    let revocations = Arc::new(RevocationStatusList::new());
    let mut keyring = Ed25519KeyRingVerifier::new(issuer_key.verifying_key())
        .with_revocations(Arc::clone(&revocations));
    if let Ok(prev_keys_raw) = env::var("CRADIPA_ISSUER_PREVIOUS_PUBLIC_KEYS_HEX") {
        for hex in prev_keys_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            keyring = keyring.with_additional_key_hex(hex).unwrap_or_else(|err| {
                eprintln!("Konfigurationsfehler (CRADIPA_ISSUER_PREVIOUS_PUBLIC_KEYS_HEX): {err}");
                process::exit(1);
            });
        }
    }
    let attestation_verifier: Arc<dyn AttestationVerifier> = Arc::new(keyring);
    let crypto_engine = SdJwtAttestationEngine::new(issuer_key);
    let attestation_issuer: Arc<dyn AttestationPort> = Arc::new(crypto_engine);
    let advisory_feeds: Vec<Arc<dyn AdvisoryFeedSource>> = Vec::new();
    let incident_exporter: Arc<dyn IncidentReportExporter> = Arc::new(EnisaSrpExporter);
    let seal_anchor = build_seal_anchor_from_env().unwrap_or_else(|err| {
        eprintln!("Konfigurationsfehler (CRADIPA_SEAL_SERVICE_URL): {err}");
        process::exit(1);
    });
    let ppcshop_catalog = build_ppcshop_catalog_from_env().unwrap_or_else(|err| {
        eprintln!("Konfigurationsfehler (CRADIPA_PPCSHOP_URL): {err}");
        process::exit(1);
    });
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
        revocations,
        trust_anchor_resolver,
        zk_prover,
        zk_verifier,
        advisory_feeds,
        incident_exporter,
        seal_anchor,
        ppcshop_catalog,
        sd01_auth,
        metrics: Arc::new(EdgeMetrics::default()),
        mcp,
        resolver_base_url,
    });

    let en = is_english_cli(&args);
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .unwrap_or_else(|err| panic!("Bind auf {bind} fehlgeschlagen: {err}"));
    if en {
        println!(
            "CRADiPa Edge Agent v{} ({environment}) listening on http://{bind}",
            env!("CARGO_PKG_VERSION")
        );
    } else {
        println!(
            "CRADiPa Edge-Agent v{} ({environment}) läuft auf http://{bind}",
            env!("CARGO_PKG_VERSION")
        );
    }
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal(en))
        .await
        .expect("HTTP-Server-Fehler");
}

async fn shutdown_signal(en: bool) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
    if en {
        println!("CRADiPa Edge Agent shutting down cleanly (Graceful Shutdown)...");
    } else {
        println!("CRADiPa Edge-Agent beendet sich geordnet (Graceful Shutdown)...");
    }
}

fn parse_issuer_seed_from_env() -> Result<Option<[u8; 32]>, String> {
    let Ok(hex) = env::var("CRADIPA_ISSUER_SEED_HEX") else {
        return Ok(None);
    };
    let trimmed = hex.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() != 64 {
        return Err(
            "CRADIPA_ISSUER_SEED_HEX muss exakt 64 Hex-Zeichen (32 Bytes) lang sein".into(),
        );
    }
    let mut out = [0u8; 32];
    for (i, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).map_err(|_| "Ungültiges UTF-8 im Hex-Seed")?;
        out[i] = u8::from_str_radix(s, 16)
            .map_err(|_| "Ungültige Hex-Zeichen in CRADIPA_ISSUER_SEED_HEX")?;
    }
    Ok(Some(out))
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # `cradipa-edge` – Lokaler Edge-Agent, HTTP/JSON-API & interner Proxy-Router
//!
//! Verdrahtet alle fachlichen Bausteine ausschließlich über die austauschbaren Ports aus
//! `cradipa-ports` (ADR-0008):
//! - `GET  /health` – Status und aktive austauschbare Adapter-IDs
//! - `GET  /api/v1/products` – Liste lokal gespeicherter GTINs
//! - `POST /api/v1/products` – Validierung & Upsert eines `ComplianceEnvelope`
//! - `POST /api/v1/import/csv` – Universeller CSV-Import (Excel / JTL-Ameise / ERP)
//! - `GET  /api/v1/products/{gtin}` – Lokale interne Compliance-Ansicht
//! - `GET  /api/v1/public/passport/{gtin}` – **Zero-Plaintext-Leakage** Projektion (`PublicPassportDto`)
//!   für das Storefront-Widget `<cradipa-passport>`
//! - `POST /api/v1/ppwr/assess` – PPWR Art. 24 Leervolumen-Bewertung
//! - `POST /api/v1/epr/record` & `GET /api/v1/epr/summary` – Lokale EPR-Mengenbuchung & Aggregation
//! - `GET  /01/{gtin14}` – GS1 Digital Link Resolver mit Content-Negotiation (JSON vs. HTML)
//! - `POST /mcp` – Interner HTTP JSON-RPC 2.0 Proxy zum `cradipa-mcp` Router

pub mod http_proxy;

pub use http_proxy::HttpExternalProxy;

use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use cradipa_connectors::{
    CsvCatalogAdapter, PpcShopCatalogSource, parse_shopify_product_webhook,
    verify_shopify_hmac_sha256,
};
use cradipa_crypto::{
    HEADER_CLIENT, HEADER_IDEMPOTENCY_KEY, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIME,
    RevocationStatusList, Sd01HmacVerifier, current_unix_secs, verify_sd_jwt_with_trust_anchor,
};
use cradipa_mcp::{JsonRpcRequest, McpRouter};
use cradipa_monitor::scan_vault_against_feeds;
use cradipa_policy::localize_policy_decision;
use cradipa_ports::{
    AdvisoryFeedSource, AlertKind, AttestationPort, AttestationVerifier, AuditLogEntry,
    CarrierFormat, CatalogSource, ComplianceVault, DataCarrierEncoder, DppRegistryPort,
    EnisaReportStage, EprShipmentRecord, EvaluationContext, IncidentReportExporter,
    PackagingCompliancePort, PolicyEvaluator, PpwrBatchProofWitness, PublicCraSummary,
    PublicDppSummary, PublicGpsrSummary, PublicPassportDto, PublicPpwrSummary, SbomVexProofWitness,
    SealSubmitRequest, SecurityOrSafetyAlert, TrafficLight, TransparencySealPort,
    TrustAnchorResolverPort, ZkProofEnvelope, ZkProverPort, ZkVerifierPort,
};
use cradipa_ppwr::{LucidDeExporter, exporter_for_country, ppwr_art45_ar_warning_localized};
use cradipa_schema::{CCE_VERSION, ComplianceEnvelope, DimensionsMm, HumanApprovalRecord, gtin};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs;
use std::path::Path as FsPath;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tower_http::cors::CorsLayer;

/// Maximale Anfragegröße für SD-01 HMAC-signierte private Endpunkte (2 MiB).
const MAX_SIGNED_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Laufzeit-Sicherheitskonfiguration für `cradipa-edge` (CR-01 & CR-02).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeSecurityConfig {
    /// Konfigurierte Bind-Adresse (`CRADIPA_BIND`, z. B. `127.0.0.1:8787`).
    pub bind_addr: String,
    /// Laufzeitumgebung (`CRADIPA_ENV`: `development` | `production`).
    pub environment: String,
    /// Wurde ein gültiger 32-Byte-Seed über `CRADIPA_ISSUER_SEED_HEX` gesetzt?
    pub has_issuer_seed: bool,
    /// Anzahl konfigurierter SD-01 HMAC-Clients (`CRADIPA_HMAC_CLIENTS`).
    pub hmac_client_count: usize,
}

/// Prüft, ob eine Bind-Adresse ausschließlich auf Loopback (`127.x.x.x`, `localhost`, `[::1]`) zeigt.
#[must_use]
pub fn is_loopback_bind(bind_addr: &str) -> bool {
    let trimmed = bind_addr.trim();
    if trimmed.starts_with("[::1]") {
        return true;
    }
    let host = trimmed
        .rsplit_once(':')
        .map_or(trimmed, |(h, _)| h)
        .trim_matches(['[', ']']);
    host.eq_ignore_ascii_case("localhost") || host == "::1" || host.starts_with("127.")
}

/// Fail-Closed-Startprüfung für `cradipa-edge` (CR-01 & CR-02).
///
/// - **CR-01:** Wenn `CRADIPA_BIND` nicht lokal (Loopback) ist **oder** `CRADIPA_ENV=production`
///   aktiv ist, wird der Start ohne mindestens einen SD-01 HMAC-Client verweigert.
/// - **CR-02:** In `CRADIPA_ENV=production` wird der Start ohne expliziten `CRADIPA_ISSUER_SEED_HEX`
///   (kein Entwicklungs-Fallback!) verweigert.
pub fn validate_startup_security(cfg: &EdgeSecurityConfig) -> Result<(), String> {
    let is_prod = cfg.environment.eq_ignore_ascii_case("production")
        || cfg.environment.eq_ignore_ascii_case("prod");

    if is_prod && !cfg.has_issuer_seed {
        return Err(
            "CR-02 Sicherheitsstopp: CRADIPA_ENV=production erfordert einen expliziten \
             CRADIPA_ISSUER_SEED_HEX (64 Hex-Zeichen) – der Entwicklungs-Schlüssel ist in Produktion gesperrt."
                .to_string(),
        );
    }

    if (is_prod || !is_loopback_bind(&cfg.bind_addr)) && cfg.hmac_client_count == 0 {
        return Err(format!(
            "CR-01 Sicherheitsstopp: Für CRADIPA_BIND='{}' (Umgebung '{}') müssen SD-01 HMAC-Clients \
             über CRADIPA_HMAC_CLIENTS konfiguriert sein (Format: client_id=<64+hex>).",
            cfg.bind_addr, cfg.environment
        ));
    }

    Ok(())
}

/// Laufzeit-Metriken für den OpenMetrics-/Prometheus-Endpunkt `GET /metrics` (ADR-0018 P2).
#[derive(Debug, Default)]
pub struct EdgeMetrics {
    /// Gesamtzahl bearbeiteter HTTP-Anfragen.
    pub requests_total: AtomicU64,
    /// Anzahl abgewiesener Authentifizierungsversuche (SD-01 HMAC / Shopify).
    pub auth_failures_total: AtomicU64,
    /// Anzahl dokumentierter Human-Approval-Freigaben.
    pub approvals_total: AtomicU64,
    /// Anzahl widerrufener Attestate.
    pub revocations_total: AtomicU64,
    /// Anzahl erzeugter nationaler EPR-Exporte.
    pub epr_exports_total: AtomicU64,
}

/// Abhängigkeits-Container für alle strikt austauschbaren Port-Adapter (ADR-0008).
#[derive(Clone)]
pub struct EdgeServices {
    /// Austauschbares Speicher-Backend (SQLite, JSON-Datei, In-Memory, künftig Postgres/Proxy).
    pub vault: Arc<dyn ComplianceVault>,
    /// Austauschbare Policy-Engine (`regorus` lokal oder externer Policy-Proxy).
    pub policy: Arc<dyn PolicyEvaluator>,
    /// Austauschbarer PPWR-Rechner.
    pub packaging: Arc<dyn PackagingCompliancePort>,
    /// Austauschbarer EN-18220-Datenträger-Encoder (QR SVG/UTF-8).
    pub carrier: Arc<dyn DataCarrierEncoder>,
    /// Austauschbarer EU-DPP-Registry-Proxy.
    pub registry: Arc<dyn DppRegistryPort>,
    /// Austauschbarer Attestierungs-Aussteller (Stufe 1 SD-JWT/Ed25519, künftig BBS+/zkVM/EUBW).
    pub attestation_issuer: Arc<dyn AttestationPort>,
    /// Austauschbarer Attestierungs-Verifier (unterstützt Key-Rotation & Widerrufsprüfung).
    pub attestation_verifier: Arc<dyn AttestationVerifier>,
    /// Lokale Widerrufs-Statusliste für SD-JWT-Attestate (ADR-0018 P2).
    pub revocations: Arc<RevocationStatusList>,
    /// Austauschbarer EUBW-/eIDAS-2.0-/DID-Trust-Anchor-Resolver.
    pub trust_anchor_resolver: Arc<dyn TrustAnchorResolverPort>,
    /// Austauschbarer ZK-/Privacy-Prover (Stufe 2a Commit-and-Attest <-> Stufe 2b SP1 / Noir).
    pub zk_prover: Arc<dyn ZkProverPort>,
    /// Austauschbarer ZK-/Privacy-Verifier.
    pub zk_verifier: Arc<dyn ZkVerifierPort>,
    /// Austauschbare Schwachstellen- & Rückruf-Feeds (CSAF, OpenVEX, KEV, EU Safety Gate).
    pub advisory_feeds: Vec<Arc<dyn AdvisoryFeedSource>>,
    /// Austauschbarer Behörden-Melde-Exporter (ENISA SRP 24h/72h/14d).
    pub incident_exporter: Arc<dyn IncidentReportExporter>,
    /// Austauschbarer Transparenz-Log- & Siegel-Anker (SD-08: `PpcSealServiceProxy` oder `NoOpSealAnchor`).
    pub seal_anchor: Arc<dyn TransparencySealPort>,
    /// Optionaler Pull-Konnektor für `GET /api/v1/compliance/katalog` (SD-04, `POST /api/v1/sync/ppcshop`).
    pub ppcshop_catalog: Option<Arc<PpcShopCatalogSource>>,
    /// Optionale SD-01 HMAC-v1-Authentisierung für alle nicht öffentlichen Pfade (CR-01).
    pub sd01_auth: Option<Arc<Sd01HmacVerifier>>,
    /// Laufzeit-Metriken für `GET /metrics`.
    pub metrics: Arc<EdgeMetrics>,
    /// Interner MCP-Router über dieselben Ports.
    pub mcp: Arc<McpRouter>,
    /// Basis-URL für GS1 Digital Links (z. B. `https://id.cradipa.eu` oder `http://localhost:8787`).
    pub resolver_base_url: String,
}

/// Erstellt den vollständig entkoppelten Axum-HTTP-Router für `cradipa-edge`.
///
/// Wenn `services.sd01_auth` gesetzt ist (Vertrag `PPCShop ↔ CRADiPa` §2), bleibt nur
/// `GET /health` (sowie der eigenständig per Shopify-HMAC geschützte Webhook) ohne
/// `PPC-CRADIPA-v1`-Anmeldung offen; alle übrigen Pfade erfordern gültige `PPC-*`-Köpfe.
pub fn build_router(services: EdgeServices) -> Router {
    let open_routes = Router::new()
        .route("/health", get(handle_health))
        .route("/api/v1/webhooks/shopify", post(handle_shopify_webhook));

    let protected_routes = Router::new()
        .route(
            "/api/v1/public/passport/{gtin}",
            get(handle_get_public_passport),
        )
        .route(
            "/api/v1/public/attestation/{gtin}",
            get(handle_issue_attestation),
        )
        .route(
            "/api/v1/verify/attestation",
            post(handle_verify_attestation),
        )
        .route(
            "/api/v1/verify/attestation/trusted",
            post(handle_verify_attestation_trusted),
        )
        .route(
            "/api/v1/trust/resolve/{did}",
            get(handle_resolve_trust_anchor),
        )
        .route("/api/v1/zk/verify", post(handle_zk_verify))
        .route("/01/{gtin14}", get(handle_gs1_digital_link))
        .route(
            "/api/v1/products",
            get(handle_list_products).post(handle_upsert_product),
        )
        .route("/api/v1/import/csv", post(handle_import_csv))
        .route("/api/v1/products/{gtin}", get(handle_get_private_product))
        .route(
            "/api/v1/products/{gtin}/approve",
            post(handle_approve_product),
        )
        .route(
            "/api/v1/products/{gtin}/supplier-request",
            post(handle_supplier_request),
        )
        .route("/api/v1/audit-log", get(handle_list_audit_log))
        .route("/api/v1/zk/prove/sbom-vex", post(handle_zk_prove_sbom_vex))
        .route(
            "/api/v1/zk/prove/ppwr-batch",
            post(handle_zk_prove_ppwr_batch),
        )
        .route("/api/v1/monitoring/scan", get(handle_monitoring_scan))
        .route(
            "/api/v1/monitoring/enisa-draft",
            post(handle_build_enisa_draft),
        )
        .route("/api/v1/ppwr/assess", post(handle_assess_ppwr))
        .route("/api/v1/epr/record", post(handle_record_epr))
        .route("/api/v1/epr/summary", get(handle_epr_summary))
        .route("/api/v1/epr/export/{country}", get(handle_epr_export))
        .route("/api/v1/seals/anchor", post(handle_seal_anchor))
        .route("/api/v1/seals/proof/{hash}", get(handle_seal_proof))
        .route(
            "/api/v1/attestations/revoke",
            post(handle_revoke_attestation),
        )
        .route("/api/v1/status-list", get(handle_status_list))
        .route("/metrics", get(handle_metrics))
        .route("/api/v1/sync/ppcshop", post(handle_sync_ppcshop))
        .route("/mcp", post(handle_http_mcp_proxy))
        .route_layer(middleware::from_fn_with_state(
            services.clone(),
            sd01_auth_middleware,
        ));

    open_routes
        .merge(protected_routes)
        .layer(middleware::from_fn_with_state(
            services.clone(),
            metrics_middleware,
        ))
        .layer(CorsLayer::permissive())
        .with_state(services)
}

async fn metrics_middleware(State(svc): State<EdgeServices>, req: Request, next: Next) -> Response {
    svc.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    next.run(req).await
}

async fn sd01_auth_middleware(
    State(svc): State<EdgeServices>,
    req: Request,
    next: Next,
) -> Response {
    let Some(ref verifier) = svc.sd01_auth else {
        return next.run(req).await;
    };

    let (parts, body) = req.into_parts();
    let header_str = |name: &str| {
        parts
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };

    let (Some(client), Some(time_hdr), Some(nonce), Some(signature)) = (
        header_str(HEADER_CLIENT),
        header_str(HEADER_TIME),
        header_str(HEADER_NONCE),
        header_str(HEADER_SIGNATURE),
    ) else {
        svc.metrics
            .auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Anmeldung fehlt" })),
        )
            .into_response();
    };

    let Ok(bytes) = axum::body::to_bytes(body, MAX_SIGNED_BODY_BYTES).await else {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({ "error": "Anfragekörper überschreitet zulässige Maximalgröße" })),
        )
            .into_response();
    };

    let path = parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.path(), axum::http::uri::PathAndQuery::as_str);

    if let Err(err) = verifier.verify_request(
        parts.method.as_str(),
        path,
        &client,
        &time_hdr,
        &nonce,
        &signature,
        &bytes,
        current_unix_secs(),
    ) {
        svc.metrics
            .auth_failures_total
            .fetch_add(1, Ordering::Relaxed);
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    let rebuilt = Request::from_parts(parts, Body::from(bytes));
    next.run(rebuilt).await
}

async fn handle_health(State(svc): State<EdgeServices>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "cradipa-edge",
        "version": env!("CARGO_PKG_VERSION"),
        "envelope_version": CCE_VERSION,
        "auth_mode": if svc.sd01_auth.is_some() { "ppc-cradipa-hmac-v1" } else { "open-loopback-dev" },
        "hmac_domain": svc.sd01_auth.as_ref().map(|v| v.domain()),
        "adapters": {
            "vault": svc.vault.backend_id(),
            "policy": svc.policy.engine_id(),
            "attestation": svc.attestation_issuer.backend_id(),
            "trust_anchor_resolver": svc.trust_anchor_resolver.resolver_id(),
            "zk_prover": svc.zk_prover.backend_id(),
            "zk_verifier": svc.zk_verifier.backend_id(),
            "incident_exporter": svc.incident_exporter.exporter_id(),
            "seal_anchor": svc.seal_anchor.anchor_id(),
            "ppcshop_catalog_configured": svc.ppcshop_catalog.is_some(),
            "monitoring_feeds_count": svc.advisory_feeds.len()
        }
    }))
}

async fn handle_list_products(
    State(svc): State<EdgeServices>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let gtins = svc.vault.list_gtins().map_err(internal_err)?;
    Ok(Json(json!({ "count": gtins.len(), "gtins": gtins })))
}

async fn handle_upsert_product(
    State(svc): State<EdgeServices>,
    headers: HeaderMap,
    Query(query): Query<PassportQuery>,
    Json(envelope): Json<ComplianceEnvelope>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let gtin_val = envelope.product_identity.gtin.clone();
    let idempotency_key = headers
        .get(HEADER_IDEMPOTENCY_KEY)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let ctx = EvaluationContext {
        target_countries: vec![query.country.to_uppercase()],
        evaluation_date: query.date,
    };
    let decision = svc.policy.evaluate(&envelope, &ctx).map_err(internal_err)?;
    svc.vault
        .upsert_envelope(envelope)
        .map_err(bad_request_err)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "status": "stored",
            "gtin": gtin_val,
            "idempotency_key": idempotency_key,
            "policy_decision": decision
        })),
    ))
}

async fn handle_import_csv(
    State(svc): State<EdgeServices>,
    raw_csv: String,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let adapter = CsvCatalogAdapter::from_csv(raw_csv, &svc.resolver_base_url);
    let envelopes = adapter.fetch_envelopes().map_err(bad_request_err)?;
    let mut imported = Vec::with_capacity(envelopes.len());
    for env in envelopes {
        let g = env.product_identity.gtin.clone();
        svc.vault.upsert_envelope(env).map_err(bad_request_err)?;
        imported.push(g);
    }
    Ok(Json(json!({
        "source": adapter.source_id(),
        "imported_count": imported.len(),
        "gtins": imported
    })))
}

async fn handle_shopify_webhook(
    State(svc): State<EdgeServices>,
    headers: HeaderMap,
    raw_body: String,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if let Ok(secret) = std::env::var("CRADIPA_SHOPIFY_WEBHOOK_SECRET")
        && !secret.is_empty()
    {
        let provided = headers
            .get("X-Shopify-Hmac-Sha256")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !verify_shopify_hmac_sha256(secret.as_bytes(), raw_body.as_bytes(), provided) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Ungültige Shopify HMAC-SHA256 Webhook-Signatur" })),
            ));
        }
    }

    let envelopes = parse_shopify_product_webhook(&raw_body, &svc.resolver_base_url, "EU")
        .map_err(bad_request_err)?;
    let mut imported = Vec::with_capacity(envelopes.len());
    for env in envelopes {
        let g = env.product_identity.gtin.clone();
        svc.vault.upsert_envelope(env).map_err(bad_request_err)?;
        imported.push(g);
    }
    Ok(Json(json!({
        "source": "shopify-webhook",
        "imported_count": imported.len(),
        "gtins": imported
    })))
}

#[derive(Debug, Deserialize)]
struct PassportQuery {
    #[serde(default = "default_country")]
    country: String,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default = "default_eval_date")]
    date: String,
}

fn default_country() -> String {
    "DE".to_string()
}
fn default_eval_date() -> String {
    cradipa_policy::today_utc()
}

fn resolve_lang(query_lang: Option<&str>, headers: &HeaderMap) -> String {
    if let Some(raw) = query_lang.map(str::trim).filter(|s| !s.is_empty()) {
        return if raw.to_ascii_lowercase().starts_with("en") {
            "en".to_string()
        } else {
            "de".to_string()
        };
    }
    if headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|al| al.trim().to_ascii_lowercase().starts_with("en"))
    {
        return "en".to_string();
    }
    "de".to_string()
}

async fn handle_get_private_product(
    State(svc): State<EdgeServices>,
    Path(gtin_param): Path<String>,
    Query(query): Query<PassportQuery>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let env = svc
        .vault
        .get_by_gtin(&gtin_param)
        .map_err(internal_err)?
        .ok_or_else(|| not_found_err(&gtin_param))?;

    let lang = resolve_lang(query.lang.as_deref(), &headers);
    let ctx = EvaluationContext {
        target_countries: vec![query.country.to_uppercase()],
        evaluation_date: query.date,
    };
    let mut decision = svc.policy.evaluate(&env, &ctx).map_err(internal_err)?;
    localize_policy_decision(&mut decision, &lang);
    let registry = svc
        .registry
        .lookup_by_gtin(&gtin_param)
        .map_err(internal_err)?;

    Ok(Json(json!({
        "lang": lang,
        "envelope": env,
        "policy_decision": decision,
        "registry_status": registry
    })))
}

async fn handle_get_public_passport(
    State(svc): State<EdgeServices>,
    Path(gtin_param): Path<String>,
    Query(query): Query<PassportQuery>,
    headers: HeaderMap,
) -> Result<Json<PublicPassportDto>, (StatusCode, Json<Value>)> {
    let lang = resolve_lang(query.lang.as_deref(), &headers);
    let dto = build_public_passport(&svc, &gtin_param, &query, &lang)?;
    Ok(Json(dto))
}

fn project_public_sections(
    env: ComplianceEnvelope,
    country_upper: &str,
    lang_lower: &str,
) -> (
    PublicCraSummary,
    PublicDppSummary,
    PublicPpwrSummary,
    PublicGpsrSummary,
) {
    let warnings: Vec<String> = {
        let localized: Vec<String> = env
            .gpsr_safety
            .warnings
            .iter()
            .filter(|w| w.lang.eq_ignore_ascii_case(lang_lower))
            .map(|w| w.text.clone())
            .collect();
        if localized.is_empty() {
            env.gpsr_safety
                .warnings
                .iter()
                .map(|w| w.text.clone())
                .collect()
        } else {
            localized
        }
    };

    let cra_category_str = serde_json::to_value(env.cra_digital_security.category)
        .ok()
        .and_then(|v| v.as_str().map(ToString::to_string))
        .unwrap_or_else(|| "unknown".to_string());
    let espr_scope_str = serde_json::to_value(env.dpp_physical_circularity.espr_scope)
        .ok()
        .and_then(|v| v.as_str().map(ToString::to_string))
        .unwrap_or_else(|| "unknown".to_string());

    let cra = PublicCraSummary {
        applicable: env.cra_digital_security.applicable,
        category: cra_category_str,
        ce_marked: env.cra_digital_security.ce_marked,
        support_period_end: env.cra_digital_security.support_period_end,
        active_exploited_cves: env.cra_digital_security.vex_status.active_exploited_cves,
        sbom_commitment_sha256: env
            .cra_digital_security
            .sbom_commitment
            .map(|s| s.merkle_root_sha256),
    };
    let dpp = PublicDppSummary {
        espr_scope: espr_scope_str,
        eu_dpp_registry_uid: env.product_identity.eu_dpp_registry_uid,
        contains_battery: env
            .dpp_physical_circularity
            .battery_regulation
            .contains_battery,
        battery_type: env.dpp_physical_circularity.battery_regulation.battery_type,
        user_replaceable_art11: env
            .dpp_physical_circularity
            .battery_regulation
            .user_replaceable_art11,
        eprel_id: env.dpp_physical_circularity.eprel_id,
        repairability_score_fr: env.dpp_physical_circularity.repairability_score_fr,
        spare_parts_years: env.dpp_physical_circularity.spare_parts_years,
    };
    let ppwr = PublicPpwrSummary {
        material_codes: env
            .ppwr_packaging
            .sales_packaging_components
            .iter()
            .map(|c| c.material_code.clone())
            .collect(),
        country_sorting_label: env
            .ppwr_packaging
            .sorting_labels
            .get(country_upper)
            .cloned(),
        all_sorting_labels: env.ppwr_packaging.sorting_labels,
    };
    let gpsr = PublicGpsrSummary {
        manufacturer_name: env.economic_operators.manufacturer.name,
        manufacturer_country: env.economic_operators.manufacturer.country_iso2,
        manufacturer_address: env.economic_operators.manufacturer.postal_address,
        manufacturer_contact: env.economic_operators.manufacturer.electronic_address,
        eu_responsible_name: env
            .economic_operators
            .eu_responsible_person
            .as_ref()
            .map(|o| o.name.clone()),
        eu_responsible_address: env
            .economic_operators
            .eu_responsible_person
            .as_ref()
            .and_then(|o| o.postal_address.clone()),
        eu_responsible_contact: env
            .economic_operators
            .eu_responsible_person
            .as_ref()
            .and_then(|o| o.electronic_address.clone()),
        warnings,
    };
    (cra, dpp, ppwr, gpsr)
}

fn build_public_passport(
    svc: &EdgeServices,
    gtin_param: &str,
    query: &PassportQuery,
    lang_lower: &str,
) -> Result<PublicPassportDto, (StatusCode, Json<Value>)> {
    let normalized = gtin_param.trim();
    let env = svc
        .vault
        .get_by_gtin(normalized)
        .map_err(internal_err)?
        .or_else(|| {
            let stripped = normalized.strip_prefix('0').unwrap_or(normalized);
            svc.vault.get_by_gtin(stripped).ok().flatten()
        })
        .ok_or_else(|| not_found_err(normalized))?;

    let country_upper = query.country.to_uppercase();
    let ctx = EvaluationContext {
        target_countries: vec![country_upper.clone()],
        evaluation_date: query.date.clone(),
    };
    let mut decision = svc.policy.evaluate(&env, &ctx).map_err(internal_err)?;
    localize_policy_decision(&mut decision, lang_lower);

    let dl_uri = env
        .product_identity
        .gs1_digital_link
        .clone()
        .unwrap_or_else(|| {
            gtin::build_gs1_digital_link(&svc.resolver_base_url, &env.product_identity.gtin)
                .unwrap_or_else(|_| {
                    format!("{}/01/{}", svc.resolver_base_url, env.product_identity.gtin)
                })
        });
    let qr_svg = svc
        .carrier
        .encode_uri(&dl_uri, CarrierFormat::QrSvg)
        .map_err(internal_err)?;

    let gtin_out = env.product_identity.gtin.clone();
    let name_out = env.product_identity.name.clone();
    let mpn_out = env.product_identity.mpn.clone();
    let empco_out = env.empco_consumer_info.clone();
    let data_act_out = env.data_act_iot.clone();
    let machinery_out = env.machinery_reg_2023_1230.clone();
    let ai_act_out = env.ai_act_scope;
    let (cra, dpp, ppwr, gpsr) = project_public_sections(env, &country_upper, lang_lower);

    Ok(PublicPassportDto {
        gtin: gtin_out,
        product_name: name_out,
        mpn: mpn_out,
        gs1_digital_link: dl_uri,
        qr_svg,
        country_iso2: country_upper,
        lang: lang_lower.to_string(),
        policy_decision: decision,
        cra,
        dpp,
        ppwr,
        gpsr,
        empco: empco_out,
        data_act: data_act_out,
        machinery: machinery_out,
        ai_act_scope: ai_act_out,
    })
}

#[derive(Debug, Deserialize)]
struct AttestationQuery {
    #[serde(default = "default_country")]
    country: String,
    #[serde(default = "default_eval_date")]
    date: String,
    /// Kommagetrennte Liste selektiv offenzulegender Claim-Namen (leer = alle Standard-Disclosures).
    #[serde(default)]
    disclose: Option<String>,
}

async fn handle_issue_attestation(
    State(svc): State<EdgeServices>,
    Path(gtin_param): Path<String>,
    Query(query): Query<AttestationQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let env = svc
        .vault
        .get_by_gtin(&gtin_param)
        .map_err(internal_err)?
        .ok_or_else(|| not_found_err(&gtin_param))?;

    let ctx = EvaluationContext {
        target_countries: vec![query.country.to_uppercase()],
        evaluation_date: query.date,
    };
    let decision = svc.policy.evaluate(&env, &ctx).map_err(internal_err)?;
    let disclose_list: Option<Vec<String>> = query.disclose.map(|raw| {
        raw.split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    });
    let token = svc
        .attestation_issuer
        .issue_public_attestation(&env, &decision, disclose_list.as_deref())
        .map_err(internal_err)?;

    Ok(Json(json!({
        "backend": svc.attestation_issuer.backend_id(),
        "issuer_did": svc.attestation_issuer.issuer_did(),
        "gtin": gtin_param,
        "overall": decision.overall,
        "sd_jwt": token
    })))
}

#[derive(Debug, Deserialize)]
struct VerifyAttestationRequest {
    token: String,
}

async fn handle_verify_attestation(
    State(svc): State<EdgeServices>,
    Json(req): Json<VerifyAttestationRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let verified = svc
        .attestation_verifier
        .verify_attestation(&req.token)
        .map_err(bad_request_err)?;
    Ok(Json(serde_json::to_value(verified).map_err(internal_err)?))
}

async fn handle_verify_attestation_trusted(
    State(svc): State<EdgeServices>,
    Json(req): Json<VerifyAttestationRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let (verified, trust_anchor) =
        verify_sd_jwt_with_trust_anchor(&req.token, svc.trust_anchor_resolver.as_ref())
            .map_err(bad_request_err)?;
    Ok(Json(json!({
        "verified": verified,
        "trust_anchor": trust_anchor
    })))
}

async fn handle_resolve_trust_anchor(
    State(svc): State<EdgeServices>,
    Path(did): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let anchor = svc
        .trust_anchor_resolver
        .resolve_anchor(&did)
        .map_err(bad_request_err)?;
    match anchor {
        Some(record) => Ok(Json(serde_json::to_value(record).map_err(internal_err)?)),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Trust-Anchor '{did}' nicht bekannt") })),
        )),
    }
}

async fn handle_monitoring_scan(
    State(svc): State<EdgeServices>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let matches =
        scan_vault_against_feeds(svc.vault.as_ref(), &svc.advisory_feeds).map_err(internal_err)?;
    Ok(Json(json!({
        "feeds_scanned": svc.advisory_feeds.len(),
        "match_count": matches.len(),
        "matches": matches
    })))
}

#[derive(Debug, Deserialize)]
struct EnisaDraftRequest {
    gtin: String,
    vulnerability_id: String,
    detected_at_utc: String,
    #[serde(default = "default_enisa_stage")]
    stage: EnisaReportStage,
    #[serde(default)]
    actively_exploited: bool,
    #[serde(default)]
    affected_member_states: Vec<String>,
    summary: String,
}

fn default_enisa_stage() -> EnisaReportStage {
    EnisaReportStage::EarlyWarning24h
}

async fn handle_build_enisa_draft(
    State(svc): State<EdgeServices>,
    Json(req): Json<EnisaDraftRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let env = svc
        .vault
        .get_by_gtin(&req.gtin)
        .map_err(internal_err)?
        .ok_or_else(|| not_found_err(&req.gtin))?;

    let alert = SecurityOrSafetyAlert {
        alert_id: req.vulnerability_id,
        source: "manual-or-kev".to_string(),
        kind: if req.actively_exploited {
            AlertKind::ActivelyExploitedVulnerability
        } else {
            AlertKind::KnownVulnerability
        },
        affected_gtins: vec![req.gtin],
        affected_mpns: Vec::new(),
        vex_status: "affected".to_string(),
        published_at_utc: req.detected_at_utc.clone(),
        summary: req.summary,
        advisory_uri: None,
    };

    let draft = svc
        .incident_exporter
        .build_enisa_draft(
            &env,
            &alert,
            &req.detected_at_utc,
            req.stage,
            req.affected_member_states,
        )
        .map_err(bad_request_err)?;

    Ok(Json(serde_json::to_value(draft).map_err(internal_err)?))
}

#[derive(Debug, Deserialize)]
struct ZkProveSbomVexRequest {
    witness: SbomVexProofWitness,
    #[serde(default = "default_zk_timestamp")]
    created_at_utc: String,
}

#[derive(Debug, Deserialize)]
struct ZkProvePpwrBatchRequest {
    witness: PpwrBatchProofWitness,
    #[serde(default = "default_zk_timestamp")]
    created_at_utc: String,
}

fn default_zk_timestamp() -> String {
    "2026-12-09T00:00:00Z".to_string()
}

static PROOFS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
static SYNC: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

fn reserve(
    slots: &'static tokio::sync::Semaphore,
) -> Result<tokio::sync::SemaphorePermit<'static>, (StatusCode, Json<Value>)> {
    slots.try_acquire().map_err(|_| {
        (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"error":"Kapazität ausgelastet"})),
        )
    })
}

async fn handle_zk_prove_sbom_vex(
    State(svc): State<EdgeServices>,
    Json(req): Json<ZkProveSbomVexRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let permit = reserve(&PROOFS)?;
    let proof = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        svc.zk_prover
            .prove_sbom_vex(&req.witness, &req.created_at_utc)
    })
    .await
    .map_err(internal_err)?
    .map_err(bad_request_err)?;
    Ok(Json(serde_json::to_value(proof).map_err(internal_err)?))
}

async fn handle_zk_prove_ppwr_batch(
    State(svc): State<EdgeServices>,
    Json(req): Json<ZkProvePpwrBatchRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let permit = reserve(&PROOFS)?;
    let proof = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        svc.zk_prover
            .prove_ppwr_batch(&req.witness, &req.created_at_utc)
    })
    .await
    .map_err(internal_err)?
    .map_err(bad_request_err)?;
    Ok(Json(serde_json::to_value(proof).map_err(internal_err)?))
}

async fn handle_zk_verify(
    State(svc): State<EdgeServices>,
    Json(proof): Json<ZkProofEnvelope>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let report = svc
        .zk_verifier
        .verify_proof(&proof)
        .map_err(bad_request_err)?;
    Ok(Json(serde_json::to_value(report).map_err(internal_err)?))
}

#[derive(Debug, Deserialize)]
struct PpwrAssessRequest {
    carton_id: String,
    carton_inner_mm: Option<DimensionsMm>,
    sales_boxes: Vec<DimensionsMm>,
}

async fn handle_assess_ppwr(
    State(svc): State<EdgeServices>,
    Json(req): Json<PpwrAssessRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let eval = svc
        .packaging
        .evaluate_empty_space(&req.carton_id, req.carton_inner_mm, &req.sales_boxes)
        .map_err(bad_request_err)?;
    Ok(Json(serde_json::to_value(eval).map_err(internal_err)?))
}

async fn handle_record_epr(
    State(svc): State<EdgeServices>,
    headers: HeaderMap,
    Json(mut entry): Json<EprShipmentRecord>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    if entry.shipment_id.is_none() {
        entry.shipment_id = headers
            .get(HEADER_IDEMPOTENCY_KEY)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
    }
    let shipment_id = entry.shipment_id.clone();
    svc.vault.record_epr_entry(entry).map_err(bad_request_err)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "status": "recorded", "shipment_id": shipment_id })),
    ))
}

#[derive(Debug, Deserialize)]
struct EprSummaryQuery {
    period: Option<String>,
}

async fn handle_epr_summary(
    State(svc): State<EdgeServices>,
    Query(query): Query<EprSummaryQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let totals = svc
        .vault
        .aggregate_epr_grams(query.period.as_deref())
        .map_err(internal_err)?;
    let breakdown = svc
        .vault
        .aggregate_epr_detailed(query.period.as_deref())
        .map_err(internal_err)?;
    Ok(Json(json!({
        "period_filter": query.period,
        "totals_grams": totals,
        "breakdown": breakdown
    })))
}

/// Liefert den aktuellen UTC-Zeitstempel im RFC-3339-Format (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn now_utc_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z.rem_euclid(146_097)).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[derive(Debug, Deserialize)]
struct ApproveProductRequest {
    approved_by: String,
    #[serde(default)]
    approved_at_utc: Option<String>,
    #[serde(default)]
    evidence_sha256: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default = "default_country")]
    country: String,
    #[serde(default)]
    lang: Option<String>,
    #[serde(default = "default_eval_date")]
    date: String,
}

async fn handle_approve_product(
    State(svc): State<EdgeServices>,
    Path(gtin_param): Path<String>,
    headers: HeaderMap,
    Json(req): Json<ApproveProductRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if req.approved_by.trim().is_empty() {
        return Err(bad_request_err(
            "approved_by darf für eine dokumentierte Freigabe nicht leer sein",
        ));
    }
    let mut env = svc
        .vault
        .get_by_gtin(&gtin_param)
        .map_err(internal_err)?
        .ok_or_else(|| not_found_err(&gtin_param))?;

    let timestamp = req
        .approved_at_utc
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(now_utc_rfc3339);

    let approval = HumanApprovalRecord {
        approved_by: req.approved_by.trim().to_string(),
        approved_at_utc: timestamp.clone(),
        evidence_sha256: req.evidence_sha256.clone(),
        notes: req.notes.clone(),
    };
    env.human_approval = Some(approval.clone());
    svc.vault
        .upsert_envelope(env.clone())
        .map_err(bad_request_err)?;

    let detail = req.notes.as_deref().map_or_else(
        || format!("Menschliche Compliance-Freigabe für GTIN {gtin_param}"),
        |note| format!("Menschliche Freigabe für GTIN {gtin_param}: {note}"),
    );
    svc.vault
        .append_audit_entry(AuditLogEntry {
            timestamp_utc: timestamp,
            actor: approval.approved_by.clone(),
            action: "human_approval".to_string(),
            gtin: Some(gtin_param.clone()),
            detail,
            evidence_sha256: req.evidence_sha256,
        })
        .map_err(internal_err)?;
    svc.metrics.approvals_total.fetch_add(1, Ordering::Relaxed);

    let lang = resolve_lang(req.lang.as_deref(), &headers);
    let ctx = EvaluationContext {
        target_countries: vec![req.country.to_uppercase()],
        evaluation_date: req.date,
    };
    let mut decision = svc.policy.evaluate(&env, &ctx).map_err(internal_err)?;
    localize_policy_decision(&mut decision, &lang);

    Ok(Json(json!({
        "status": "approved",
        "lang": lang,
        "gtin": gtin_param,
        "human_approval": approval,
        "policy_decision": decision
    })))
}

#[derive(Debug, Deserialize)]
struct AuditLogQuery {
    gtin: Option<String>,
    action: Option<String>,
}

async fn handle_list_audit_log(
    State(svc): State<EdgeServices>,
    Query(query): Query<AuditLogQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let entries: Vec<AuditLogEntry> = svc
        .vault
        .list_audit_entries()
        .map_err(internal_err)?
        .into_iter()
        .filter(|entry| {
            query
                .gtin
                .as_deref()
                .is_none_or(|g| entry.gtin.as_deref() == Some(g))
                && query
                    .action
                    .as_deref()
                    .is_none_or(|a| entry.action.eq_ignore_ascii_case(a))
        })
        .collect();
    Ok(Json(json!({
        "count": entries.len(),
        "entries": entries
    })))
}

async fn handle_supplier_request(
    State(svc): State<EdgeServices>,
    Path(gtin_param): Path<String>,
    Query(query): Query<PassportQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let env = svc
        .vault
        .get_by_gtin(&gtin_param)
        .map_err(internal_err)?
        .ok_or_else(|| not_found_err(&gtin_param))?;

    let ctx = EvaluationContext {
        target_countries: vec![query.country.to_uppercase()],
        evaluation_date: query.date,
    };
    let decision_de = svc.policy.evaluate(&env, &ctx).map_err(internal_err)?;
    let mut decision_en = decision_de.clone();
    localize_policy_decision(&mut decision_en, "en");
    let open_de: Vec<_> = decision_de
        .findings
        .iter()
        .filter(|f| f.severity != TrafficLight::Green)
        .collect();
    let open_en: Vec<_> = decision_en
        .findings
        .iter()
        .filter(|f| f.severity != TrafficLight::Green)
        .collect();
    let missing_rule_ids: Vec<String> = open_de.iter().map(|f| f.rule_id.clone()).collect();

    let bullets_de = if open_de.is_empty() {
        "- Keine offenen gesetzlichen Nachweislücken festgestellt.".to_string()
    } else {
        open_de
            .iter()
            .map(|f| format!("- [{} / {}] {}", f.rule_id, f.regulation, f.message))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let bullets_en = if open_en.is_empty() {
        "- No missing EU compliance evidence identified.".to_string()
    } else {
        open_en
            .iter()
            .map(|f| format!("- [{} / {}] {}", f.rule_id, f.regulation, f.message))
            .collect::<Vec<_>>()
            .join("\n")
    };

    let product_name = &env.product_identity.name;
    let mfr_name = &env.economic_operators.manufacturer.name;
    let subject_de =
        format!("EU-Compliance-Nachweisanforderung: {product_name} (GTIN {gtin_param})");
    let body_de = format!(
        "Sehr geehrte Damen und Herren ({mfr_name}),\n\n\
         für den rechtskonformen EU-Vertrieb des Produkts \"{product_name}\" (GTIN {gtin_param}) \
         benötigen wir folgende gesetzliche Compliance-Nachweise (CRA / GPSR / ESPR / BatterieVO / PPWR / EmpCo):\n\n\
         {bullets_de}\n\n\
         Bitte übermitteln Sie die zugehörigen EU-Konformitätserklärungen, technischen Angaben oder \
         einen signierten CRADiPa/CCE-Datensatz zeitnah an unser Compliance-Team.\n\n\
         Vielen Dank für Ihre Unterstützung."
    );
    let subject_en = format!("EU Compliance Evidence Request: {product_name} (GTIN {gtin_param})");
    let body_en = format!(
        "Dear {mfr_name} Compliance Team,\n\n\
         To ensure EU regulatory compliance for \"{product_name}\" (GTIN {gtin_param}), \
         please provide the missing documentation and structured attributes listed below:\n\n\
         {bullets_en}\n\n\
         Please reply with the relevant EU Declaration of Conformity (DoC), technical support period details, \
         or a signed CRADiPa/CCE compliance record.\n\n\
         Thank you for your prompt cooperation."
    );

    svc.vault
        .append_audit_entry(AuditLogEntry {
            timestamp_utc: now_utc_rfc3339(),
            actor: "cradipa-edge".to_string(),
            action: "supplier_request_generated".to_string(),
            gtin: Some(gtin_param.clone()),
            detail: format!(
                "Lieferantenanfrage an '{mfr_name}' erzeugt ({} offene Punkte)",
                missing_rule_ids.len()
            ),
            evidence_sha256: None,
        })
        .map_err(internal_err)?;

    Ok(Json(json!({
        "gtin": gtin_param,
        "product_name": product_name,
        "manufacturer": env.economic_operators.manufacturer,
        "overall": decision_de.overall,
        "missing_rule_ids": missing_rule_ids,
        "subject_de": subject_de,
        "body_de": body_de,
        "subject_en": subject_en,
        "body_en": body_en
    })))
}

#[derive(Debug, Deserialize)]
struct EprExportQuery {
    #[serde(default)]
    period: Option<String>,
    #[serde(default = "default_epr_format")]
    format: String,
    #[serde(default = "default_home_country")]
    home_country: String,
    #[serde(default)]
    lucid_reg_id: Option<String>,
    #[serde(default)]
    lang: Option<String>,
}

fn default_epr_format() -> String {
    "csv".to_string()
}

fn default_home_country() -> String {
    "AT".to_string()
}

async fn handle_epr_export(
    State(svc): State<EdgeServices>,
    Path(country): Path<String>,
    Query(query): Query<EprExportQuery>,
    headers: HeaderMap,
) -> Response {
    let lang = resolve_lang(query.lang.as_deref(), &headers);
    let country_upper = country.trim().to_uppercase();
    let period_label = query.period.as_deref().unwrap_or("all");
    let totals = match svc.vault.aggregate_epr_grams(query.period.as_deref()) {
        Ok(t) => t,
        Err(err) => return internal_err(err).into_response(),
    };
    let empty_map = std::collections::BTreeMap::new();
    let country_grams = totals.get(&country_upper).unwrap_or(&empty_map);

    let is_xml = query.format.eq_ignore_ascii_case("xml");
    let (body, content_type, ext) = if is_xml && country_upper == "DE" {
        let exporter = LucidDeExporter;
        match exporter.export_xml(period_label, country_grams, query.lucid_reg_id.as_deref()) {
            Ok(xml) => (xml, "application/xml; charset=utf-8", "xml"),
            Err(err) => return bad_request_err(err).into_response(),
        }
    } else if is_xml {
        return bad_request_err(format!(
            "XML-Export ist derzeit nur für DE (LUCID) verfügbar; für '{country_upper}' bitte format=csv nutzen"
        ))
        .into_response();
    } else {
        let Some(exporter) = exporter_for_country(&country_upper) else {
            return bad_request_err(format!(
                "Kein nationaler EPR-Exporter für Zielland '{country_upper}' verfügbar (unterstützt: DE, AT, FR, IT, PL)"
            ))
            .into_response();
        };
        match exporter.export_declaration(period_label, country_grams) {
            Ok(csv) => (csv, "text/csv; charset=utf-8", "csv"),
            Err(err) => return bad_request_err(err).into_response(),
        }
    };

    let _ = svc.vault.append_audit_entry(AuditLogEntry {
        timestamp_utc: now_utc_rfc3339(),
        actor: "cradipa-edge".to_string(),
        action: "epr_export".to_string(),
        gtin: None,
        detail: format!(
            "Nationaler EPR-Export für {country_upper} (Periode '{period_label}', Format '{ext}')"
        ),
        evidence_sha256: None,
    });
    svc.metrics
        .epr_exports_total
        .fetch_add(1, Ordering::Relaxed);

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"epr-{country_upper}-{period_label}.{ext}\""),
        );
    let total_net_kg = country_grams.values().sum::<f64>() / 1_000.0;
    if let Some(warning) =
        ppwr_art45_ar_warning_localized(&country_upper, &query.home_country, total_net_kg, &lang)
    {
        builder = builder.header("X-PPWR-Art45-Warning", to_ascii_header_value(&warning));
    }

    builder
        .body(Body::from(body))
        .unwrap_or_else(|err| internal_err(err).into_response())
}

fn to_ascii_header_value(input: &str) -> String {
    input
        .replace('ä', "ae")
        .replace('ö', "oe")
        .replace('ü', "ue")
        .replace('Ä', "Ae")
        .replace('Ö', "Oe")
        .replace('Ü', "Ue")
        .replace('ß', "ss")
        .chars()
        .filter(|c| c.is_ascii() && !c.is_ascii_control())
        .collect()
}

#[derive(Debug, Deserialize)]
struct RevokeAttestationRequest {
    token_or_id: String,
    reason: String,
    #[serde(default)]
    actor: Option<String>,
    #[serde(default)]
    revoked_at_utc: Option<String>,
}

async fn handle_revoke_attestation(
    State(svc): State<EdgeServices>,
    Json(req): Json<RevokeAttestationRequest>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let timestamp = req
        .revoked_at_utc
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(now_utc_rfc3339);
    let actor = req
        .actor
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "cradipa-edge".to_string());
    let id = svc
        .revocations
        .revoke(&req.token_or_id, &req.reason, &timestamp)
        .map_err(bad_request_err)?;
    svc.metrics
        .revocations_total
        .fetch_add(1, Ordering::Relaxed);
    svc.vault
        .append_audit_entry(AuditLogEntry {
            timestamp_utc: timestamp.clone(),
            actor,
            action: "attestation_revoked".to_string(),
            gtin: None,
            detail: format!("Attestat widerrufen: {}", req.reason),
            evidence_sha256: Some(id.clone()),
        })
        .map_err(internal_err)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "status": "revoked",
            "attestation_id_sha256": id,
            "revoked_at_utc": timestamp
        })),
    ))
}

async fn handle_status_list(State(svc): State<EdgeServices>) -> Json<Value> {
    Json(serde_json::to_value(svc.revocations.snapshot()).unwrap_or_default())
}

async fn handle_metrics(State(svc): State<EdgeServices>) -> Response {
    let products = svc.vault.list_gtins().map_or(0, |v| v.len());
    let epr_entries = svc.vault.list_epr_entries().map_or(0, |v| v.len());
    let audit_entries = svc.vault.list_audit_entries().map_or(0, |v| v.len());
    let revoked = svc.revocations.count();

    let mut out = String::new();
    let _ = writeln!(
        out,
        "# HELP cradipa_build_info Build- und Versionsinformation von cradipa-edge."
    );
    let _ = writeln!(out, "# TYPE cradipa_build_info gauge");
    let _ = writeln!(
        out,
        "cradipa_build_info{{version=\"{}\",vault=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION"),
        svc.vault.backend_id()
    );
    let _ = writeln!(out, "# TYPE cradipa_requests_total counter");
    let _ = writeln!(
        out,
        "cradipa_requests_total {}",
        svc.metrics.requests_total.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE cradipa_auth_failures_total counter");
    let _ = writeln!(
        out,
        "cradipa_auth_failures_total {}",
        svc.metrics.auth_failures_total.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE cradipa_approvals_total counter");
    let _ = writeln!(
        out,
        "cradipa_approvals_total {}",
        svc.metrics.approvals_total.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE cradipa_revocations_total counter");
    let _ = writeln!(
        out,
        "cradipa_revocations_total {}",
        svc.metrics.revocations_total.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE cradipa_epr_exports_total counter");
    let _ = writeln!(
        out,
        "cradipa_epr_exports_total {}",
        svc.metrics.epr_exports_total.load(Ordering::Relaxed)
    );
    let _ = writeln!(out, "# TYPE cradipa_vault_products_total gauge");
    let _ = writeln!(out, "cradipa_vault_products_total {products}");
    let _ = writeln!(out, "# TYPE cradipa_vault_epr_entries_total gauge");
    let _ = writeln!(out, "cradipa_vault_epr_entries_total {epr_entries}");
    let _ = writeln!(out, "# TYPE cradipa_vault_audit_entries_total gauge");
    let _ = writeln!(out, "cradipa_vault_audit_entries_total {audit_entries}");
    let _ = writeln!(out, "# TYPE cradipa_revoked_attestations_total gauge");
    let _ = writeln!(out, "cradipa_revoked_attestations_total {revoked}");

    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )
        .body(Body::from(out))
        .unwrap_or_else(|err| internal_err(err).into_response())
}

/// Zusammenfassung eines 10-Jahres-Compliance-Archiv-Backups bzw. einer Wiederherstellung.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupSummary {
    /// Ziel- oder Quellverzeichnis des Backups.
    pub directory: String,
    /// Anzahl gesicherter/wiederhergestellter Produkt-Envelopes.
    pub envelopes_count: usize,
    /// Anzahl gesicherter/wiederhergestellter EPR-Einzelbuchungen.
    pub epr_entries_count: usize,
    /// Anzahl gesicherter/wiederhergestellter Audit-Log-Einträge.
    pub audit_entries_count: usize,
    /// SHA-256-Prüfsumme des Backup-Manifests (`manifest.json`).
    pub manifest_sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct BackupManifest {
    format_version: String,
    service_version: String,
    vault_backend: String,
    created_at_utc: String,
    envelopes_count: usize,
    epr_entries_count: usize,
    audit_entries_count: usize,
}

/// Exportiert den gesamten lokalen Vault (`envelopes.json`, `epr_entries.json`, `audit_log.json`,
/// `manifest.json`) inklusive integritätsgeschützter `SHA256SUMS.txt` für die 10-Jahres-Archivierung
/// nach CRA Art. 13 Abs. 13 & EU-Produkthaftungsrichtlinie (PLD 2024/2853).
pub fn export_vault_backup(
    vault: &dyn ComplianceVault,
    output_dir: &FsPath,
) -> Result<BackupSummary, String> {
    fs::create_dir_all(output_dir)
        .map_err(|e| format!("Backup-Verzeichnis fehlgeschlagen: {e}"))?;

    let gtins = vault.list_gtins().map_err(|e| e.to_string())?;
    let mut envelopes = Vec::with_capacity(gtins.len());
    for g in &gtins {
        if let Some(env) = vault.get_by_gtin(g).map_err(|e| e.to_string())? {
            envelopes.push(env);
        }
    }
    let epr_entries = vault.list_epr_entries().map_err(|e| e.to_string())?;
    let audit_entries = vault.list_audit_entries().map_err(|e| e.to_string())?;

    let manifest = BackupManifest {
        format_version: "1.0".to_string(),
        service_version: env!("CARGO_PKG_VERSION").to_string(),
        vault_backend: vault.backend_id().to_string(),
        created_at_utc: now_utc_rfc3339(),
        envelopes_count: envelopes.len(),
        epr_entries_count: epr_entries.len(),
        audit_entries_count: audit_entries.len(),
    };

    let files = [
        (
            "envelopes.json",
            serde_json::to_string_pretty(&envelopes).map_err(|e| e.to_string())?,
        ),
        (
            "epr_entries.json",
            serde_json::to_string_pretty(&epr_entries).map_err(|e| e.to_string())?,
        ),
        (
            "audit_log.json",
            serde_json::to_string_pretty(&audit_entries).map_err(|e| e.to_string())?,
        ),
        (
            "manifest.json",
            serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?,
        ),
    ];

    let mut sums = String::new();
    let mut manifest_sha256 = String::new();
    for (name, content) in &files {
        fs::write(output_dir.join(name), content)
            .map_err(|e| format!("Schreiben von '{name}' fehlgeschlagen: {e}"))?;
        let digest = sha256_hex(content.as_bytes());
        if *name == "manifest.json" {
            manifest_sha256.clone_from(&digest);
        }
        let _ = writeln!(sums, "{digest}  {name}");
    }
    fs::write(output_dir.join("SHA256SUMS.txt"), sums)
        .map_err(|e| format!("Schreiben von 'SHA256SUMS.txt' fehlgeschlagen: {e}"))?;

    Ok(BackupSummary {
        directory: output_dir.display().to_string(),
        envelopes_count: envelopes.len(),
        epr_entries_count: epr_entries.len(),
        audit_entries_count: audit_entries.len(),
        manifest_sha256,
    })
}

/// Prüft `SHA256SUMS.txt` strikt (Fail-Closed bei Manipulation!) und stellt Produkt-Envelopes,
/// EPR-Buchungen und Audit-Log-Einträge aus einem Backup-Verzeichnis wieder her.
pub fn restore_vault_backup(
    vault: &dyn ComplianceVault,
    input_dir: &FsPath,
) -> Result<BackupSummary, String> {
    let sums_raw = fs::read_to_string(input_dir.join("SHA256SUMS.txt"))
        .map_err(|e| format!("SHA256SUMS.txt nicht lesbar: {e}"))?;

    let mut verified_hashes = std::collections::BTreeMap::new();
    for line in sums_raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((expected_hex, filename)) = trimmed.split_once("  ") else {
            return Err(format!("Ungültige Zeile in SHA256SUMS.txt: '{trimmed}'"));
        };
        let bytes = fs::read(input_dir.join(filename))
            .map_err(|e| format!("Backup-Datei '{filename}' fehlt oder nicht lesbar: {e}"))?;
        let actual_hex = sha256_hex(&bytes);
        if actual_hex != expected_hex.trim().to_ascii_lowercase() {
            return Err(format!(
                "Integritätsfehler in Backup-Datei '{filename}': erwartet {expected_hex}, berechnet {actual_hex}"
            ));
        }
        verified_hashes.insert(filename.to_string(), actual_hex);
    }

    for required in [
        "envelopes.json",
        "epr_entries.json",
        "audit_log.json",
        "manifest.json",
    ] {
        if !verified_hashes.contains_key(required) {
            return Err(format!("Pflichtdatei '{required}' fehlt in SHA256SUMS.txt"));
        }
    }

    let envelopes: Vec<ComplianceEnvelope> = serde_json::from_str(
        &fs::read_to_string(input_dir.join("envelopes.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("envelopes.json ungültig: {e}"))?;
    let epr_entries: Vec<EprShipmentRecord> = serde_json::from_str(
        &fs::read_to_string(input_dir.join("epr_entries.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("epr_entries.json ungültig: {e}"))?;
    let audit_entries: Vec<AuditLogEntry> = serde_json::from_str(
        &fs::read_to_string(input_dir.join("audit_log.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("audit_log.json ungültig: {e}"))?;

    for env in &envelopes {
        vault
            .upsert_envelope(env.clone())
            .map_err(|e| e.to_string())?;
    }
    for epr in &epr_entries {
        vault
            .record_epr_entry(epr.clone())
            .map_err(|e| e.to_string())?;
    }
    for audit in &audit_entries {
        vault
            .append_audit_entry(audit.clone())
            .map_err(|e| e.to_string())?;
    }

    Ok(BackupSummary {
        directory: input_dir.display().to_string(),
        envelopes_count: envelopes.len(),
        epr_entries_count: epr_entries.len(),
        audit_entries_count: audit_entries.len(),
        manifest_sha256: verified_hashes["manifest.json"].clone(),
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

async fn handle_seal_anchor(
    State(svc): State<EdgeServices>,
    Json(req): Json<SealSubmitRequest>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let anchor = Arc::clone(&svc.seal_anchor);
    let response = tokio::task::spawn_blocking(move || anchor.submit_hashes(&req))
        .await
        .map_err(internal_err)?
        .map_err(bad_request_err)?;
    Ok((
        StatusCode::CREATED,
        Json(serde_json::to_value(response).map_err(internal_err)?),
    ))
}

async fn handle_seal_proof(
    State(svc): State<EdgeServices>,
    Path(hash): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let anchor = Arc::clone(&svc.seal_anchor);
    let hash_for_err = hash.clone();
    let (proof, verification) = tokio::task::spawn_blocking(move || {
        let Some(proof) = anchor.fetch_proof(&hash)? else {
            return Ok(None);
        };
        let verification = anchor.verify_proof(&proof)?;
        Ok::<_, cradipa_ports::PortError>(Some((proof, verification)))
    })
    .await
    .map_err(internal_err)?
    .map_err(bad_request_err)?
    .ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Kein Siegel-Nachweis für Hash '{hash_for_err}' gefunden") })),
        )
    })?;
    Ok(Json(json!({
        "proof": proof,
        "verification": verification
    })))
}

async fn handle_sync_ppcshop(
    State(svc): State<EdgeServices>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(catalog) = svc.ppcshop_catalog.clone() else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "PPCShop-Katalog-Adapter nicht konfiguriert (CRADIPA_PPCSHOP_URL fehlt)"
            })),
        ));
    };
    let permit = reserve(&SYNC)?;
    let (envelopes, etag, _permit) = tokio::task::spawn_blocking(move || {
        let envs = catalog.fetch_envelopes()?;
        Ok::<_, cradipa_ports::PortError>((envs, catalog.last_etag(), permit))
    })
    .await
    .map_err(internal_err)?
    .map_err(internal_err)?;

    let mut synced_gtins = Vec::with_capacity(envelopes.len());
    for env in envelopes {
        let gtin = env.product_identity.gtin.clone();
        svc.vault.upsert_envelope(env).map_err(internal_err)?;
        synced_gtins.push(gtin);
    }

    Ok(Json(json!({
        "status": "synced",
        "synced_count": synced_gtins.len(),
        "not_modified": synced_gtins.is_empty() && etag.is_some(),
        "etag": etag,
        "gtins": synced_gtins
    })))
}

async fn handle_gs1_digital_link(
    State(svc): State<EdgeServices>,
    Path(gtin14): Path<String>,
    Query(query): Query<PassportQuery>,
    headers: HeaderMap,
) -> Response {
    let lang = resolve_lang(query.lang.as_deref(), &headers);
    let dto = match build_public_passport(&svc, &gtin14, &query, &lang) {
        Ok(dto) => dto,
        Err((status, body)) => return (status, body).into_response(),
    };

    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| s.contains("application/json") || s.contains("application/ld+json"));

    if wants_json {
        Json(dto).into_response()
    } else {
        let is_en = dto.lang == "en";
        let (heading, mfr_lbl, status_lbl, json_lbl) = if is_en {
            (
                "Digital Product Passport",
                "Manufacturer",
                "Compliance Status",
                "Open machine-readable JSON",
            )
        } else {
            (
                "Digitaler Produktpass",
                "Hersteller",
                "Compliance-Status",
                "Maschinenlesbares JSON öffnen",
            )
        };
        let html = format!(
            "<!DOCTYPE html><html lang=\"{lang}\"><head><meta charset=\"utf-8\">\
             <title>CRADiPa DPP – {name}</title>\
             <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"></head>\
             <body class=\"cradipa-dpp-page\">\
             <h1>{heading}: {name}</h1>\
             <p><strong>GTIN:</strong> {gtin} · <strong>{mfr_lbl}:</strong> {mfr} ({mfr_c})</p>\
             <p><strong>{status_lbl}:</strong> {overall:?}</p>\
             <div>{qr}</div>\
             <p><a href=\"/api/v1/public/passport/{gtin}?country={country}&amp;lang={lang}\">{json_lbl}</a></p>\
             </body></html>",
            lang = dto.lang,
            name = escape_html(&dto.product_name),
            gtin = escape_html(&dto.gtin),
            mfr = escape_html(&dto.gpsr.manufacturer_name),
            mfr_c = escape_html(&dto.gpsr.manufacturer_country),
            overall = dto.policy_decision.overall,
            qr = dto.qr_svg,
            country = dto.country_iso2,
        );
        Html(html).into_response()
    }
}

async fn handle_http_mcp_proxy(
    State(svc): State<EdgeServices>,
    Json(req): Json<JsonRpcRequest>,
) -> Json<Value> {
    match svc.mcp.handle_request(&req) {
        Some(resp) => Json(serde_json::to_value(resp).unwrap_or_else(|_| json!({}))),
        None => Json(json!({ "status": "accepted" })),
    }
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

#[allow(clippy::needless_pass_by_value)]
fn bad_request_err(err: impl ToString) -> (StatusCode, Json<Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(
            serde_json::to_value(ErrorBody {
                error: err.to_string(),
            })
            .unwrap_or_default(),
        ),
    )
}

#[allow(clippy::needless_pass_by_value)]
fn internal_err(err: impl ToString) -> (StatusCode, Json<Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(
            serde_json::to_value(ErrorBody {
                error: err.to_string(),
            })
            .unwrap_or_default(),
        ),
    )
}

fn not_found_err(gtin_val: &str) -> (StatusCode, Json<Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(
            json!({ "error": format!("Produkt mit GTIN '{gtin_val}' nicht im lokalen Vault gefunden") }),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use cradipa_crypto::{
        DOMAIN_PPC_CRADIPA_V1, Ed25519IssuerKey, Ed25519KeyRingVerifier, NoOpSealAnchor,
        Sd01ClientCredentials, SdJwtAttestationEngine, StaticTrustAnchorRegistry,
        sign_cradipa_request,
    };
    use cradipa_dpp::{QrDataCarrierAdapter, StaticDppRegistryProxy};
    use cradipa_monitor::{EnisaSrpExporter, StaticFeedAdapter};
    use cradipa_policy::RegorusPolicyEngine;
    use cradipa_ports::{EidasAssuranceLevel, TrustAnchorRecord};
    use cradipa_ppwr::LocalPpwrAdapter;
    use cradipa_vault::InMemoryVault;
    use cradipa_zk::CommitAndAttestZkBackend;
    use tower::ServiceExt;

    fn test_app_with_auth(sd01_auth: Option<Arc<Sd01HmacVerifier>>) -> Router {
        let vault: Arc<dyn ComplianceVault> = Arc::new(InMemoryVault::new());
        let policy: Arc<dyn PolicyEvaluator> =
            Arc::new(RegorusPolicyEngine::with_default_eu_pack());
        let packaging: Arc<dyn PackagingCompliancePort> = Arc::new(LocalPpwrAdapter);
        let carrier: Arc<dyn DataCarrierEncoder> = Arc::new(QrDataCarrierAdapter);
        let registry: Arc<dyn DppRegistryPort> = Arc::new(StaticDppRegistryProxy::default());
        let issuer_key =
            Ed25519IssuerKey::from_seed([42u8; 32], Some("did:web:test-shop.eu".to_string()));
        let mut trust_registry = StaticTrustAnchorRegistry::default();
        trust_registry.register(TrustAnchorRecord {
            did: issuer_key.issuer_did().to_string(),
            legal_name: "Test Shop EU GmbH".to_string(),
            country_iso2: "AT".to_string(),
            assurance_level: EidasAssuranceLevel::EubwQesealHigh,
            public_key_ed25519_hex: issuer_key.public_key_hex(),
            trusted_list_uri: Some("https://eidas.ec.europa.eu/efda/tl-browser/".to_string()),
            revoked: false,
        });
        let trust_anchor_resolver: Arc<dyn TrustAnchorResolverPort> = Arc::new(trust_registry);
        let zk_backend = CommitAndAttestZkBackend::new(issuer_key.clone());
        let zk_verifier: Arc<dyn ZkVerifierPort> = Arc::new(zk_backend.verifier());
        let zk_prover: Arc<dyn ZkProverPort> = Arc::new(zk_backend);
        let revocations = Arc::new(RevocationStatusList::new());
        let attestation_verifier: Arc<dyn AttestationVerifier> = Arc::new(
            Ed25519KeyRingVerifier::new(issuer_key.verifying_key())
                .with_revocations(Arc::clone(&revocations)),
        );
        let crypto_engine = SdJwtAttestationEngine::new(issuer_key);
        let attestation_issuer: Arc<dyn AttestationPort> = Arc::new(crypto_engine);
        let advisory_feeds: Vec<Arc<dyn AdvisoryFeedSource>> =
            vec![Arc::new(StaticFeedAdapter::new(
                "test-kev-feed",
                vec![SecurityOrSafetyAlert {
                    alert_id: "CVE-2026-76900".to_string(),
                    source: "enisa-kev".to_string(),
                    kind: AlertKind::ActivelyExploitedVulnerability,
                    affected_gtins: vec!["4023125030574".to_string()],
                    affected_mpns: Vec::new(),
                    vex_status: "affected".to_string(),
                    published_at_utc: "2026-12-08T22:00:00Z".to_string(),
                    summary: "Test-KEV für Router-Monitoring".to_string(),
                    advisory_uri: None,
                }],
            ))];
        let incident_exporter: Arc<dyn IncidentReportExporter> = Arc::new(EnisaSrpExporter);
        let seal_anchor: Arc<dyn TransparencySealPort> = Arc::new(NoOpSealAnchor::new());
        let mcp = Arc::new(McpRouter::new(
            Arc::clone(&policy),
            Arc::clone(&packaging),
            Arc::clone(&carrier),
        ));

        build_router(EdgeServices {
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
            ppcshop_catalog: None,
            sd01_auth,
            metrics: Arc::new(EdgeMetrics::default()),
            mcp,
            resolver_base_url: "https://id.cradipa.eu".to_string(),
        })
    }

    fn test_app() -> Router {
        test_app_with_auth(None)
    }

    #[tokio::test]
    async fn end_to_end_csv_import_public_passport_gs1_resolver_and_mcp_proxy() {
        let app = test_app();

        // 1. Health check reports interchangeable adapter IDs
        let health_resp = app
            .clone()
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);

        // 2. Import product via universal CSV endpoint (semicolon-delimited like JTL-Ameise)
        let csv_payload = "\
gtin;name;mpn;shop_role;manufacturer_name;manufacturer_country;eu_responsible_name;eu_responsible_country;cra_category;ce_marked;contains_battery;battery_type;user_replaceable_art11;packaging_material;packaging_mass_grams;dim_l_mm;dim_w_mm;dim_h_mm
4023125030574;AVM FRITZ!Box 7690;20003057;distributor;AVM GmbH;DE;;;important_class_1;true;false;;;PAP 20;210;295;240;85
";
        let import_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/import/csv")
                    .body(Body::from(csv_payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(import_resp.status(), StatusCode::OK);

        // 3. Query Zero-Plaintext-Leakage Public Passport for <cradipa-passport>
        let passport_resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/public/passport/4023125030574?country=DE&lang=de")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(passport_resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(passport_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let dto: PublicPassportDto = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(dto.gtin, "4023125030574");
        assert!(dto.qr_svg.contains("<svg"));
        assert!(
            dto.policy_decision
                .findings
                .iter()
                .any(|f| f.rule_id == "CRA-002")
        );

        // 4. GS1 Digital Link Resolver (/01/04023125030574) with JSON Content-Negotiation
        let dl_resp = app
            .clone()
            .oneshot(
                Request::get("/01/04023125030574")
                    .header(header::ACCEPT, "application/json")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dl_resp.status(), StatusCode::OK);

        // 5. Internal HTTP MCP Proxy (/mcp)
        let mcp_body = json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": "cradipa_validate_gtin",
                "arguments": { "gtin": "4023125030574" }
            }
        });
        let mcp_resp = app
            .oneshot(
                Request::post("/mcp")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(mcp_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(mcp_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn end_to_end_sd_jwt_selective_disclosure_issue_and_verify() {
        let app = test_app();
        let csv_payload = "\
gtin;name;mpn;shop_role;manufacturer_name;manufacturer_country;eu_responsible_name;eu_responsible_country;cra_category;ce_marked;contains_battery;battery_type;user_replaceable_art11;packaging_material;packaging_mass_grams;dim_l_mm;dim_w_mm;dim_h_mm
4023125030574;AVM FRITZ!Box 7690;20003057;distributor;AVM GmbH;DE;;;important_class_1;true;false;;;PAP 20;210;295;240;85
";
        let _ = app
            .clone()
            .oneshot(
                Request::post("/api/v1/import/csv")
                    .body(Body::from(csv_payload))
                    .unwrap(),
            )
            .await
            .unwrap();

        let att_resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/public/attestation/4023125030574?country=DE&disclose=ce_marked,manufacturer_name")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(att_resp.status(), StatusCode::OK);
        let att_bytes = axum::body::to_bytes(att_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let att_json: Value = serde_json::from_slice(&att_bytes).unwrap();
        let sd_jwt = att_json["sd_jwt"].as_str().unwrap().to_string();

        let verify_resp = app
            .oneshot(
                Request::post("/api/v1/verify/attestation")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "token": sd_jwt }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(verify_resp.status(), StatusCode::OK);
        let verify_bytes = axum::body::to_bytes(verify_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let verified: cradipa_ports::VerifiedAttestation =
            serde_json::from_slice(&verify_bytes).unwrap();
        assert!(verified.valid);
        assert_eq!(verified.disclosed_claims.len(), 2);
        assert!(verified.hidden_claim_count >= 10);
    }

    #[tokio::test]
    async fn end_to_end_monitoring_scan_and_enisa_srp_draft() {
        let app = test_app();
        let csv_payload = "\
gtin;name;mpn;shop_role;manufacturer_name;manufacturer_country;eu_responsible_name;eu_responsible_country;cra_category;ce_marked;contains_battery;battery_type;user_replaceable_art11;packaging_material;packaging_mass_grams;dim_l_mm;dim_w_mm;dim_h_mm
4023125030574;AVM FRITZ!Box 7690;20003057;manufacturer_own_brand;AVM GmbH;DE;;;important_class_1;true;false;;;PAP 20;210;295;240;85
";
        let _ = app
            .clone()
            .oneshot(
                Request::post("/api/v1/import/csv")
                    .body(Body::from(csv_payload))
                    .unwrap(),
            )
            .await
            .unwrap();

        let scan_resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/monitoring/scan")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(scan_resp.status(), StatusCode::OK);
        let scan_bytes = axum::body::to_bytes(scan_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let scan_json: Value = serde_json::from_slice(&scan_bytes).unwrap();
        assert_eq!(scan_json["match_count"], json!(1));
        assert_eq!(scan_json["matches"][0]["enisa_srp_required"], json!(true));

        let draft_req = json!({
            "gtin": "4023125030574",
            "vulnerability_id": "CVE-2026-76900",
            "detected_at_utc": "2026-12-08T23:00:00Z",
            "actively_exploited": true,
            "affected_member_states": ["AT", "DE"],
            "summary": "Aktiv ausgenutzte Schwachstelle im Router-Test"
        });
        let draft_resp = app
            .oneshot(
                Request::post("/api/v1/monitoring/enisa-draft")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(draft_req.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(draft_resp.status(), StatusCode::OK);
        let draft_bytes = axum::body::to_bytes(draft_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let draft_json: Value = serde_json::from_slice(&draft_bytes).unwrap();
        assert_eq!(
            draft_json["deadline_early_warning_24h_utc"],
            json!("2026-12-09T23:00:00Z")
        );
    }

    #[tokio::test]
    async fn rejects_overload_and_releases_capacity() {
        static LIMIT: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
        let permit = reserve(&LIMIT).unwrap();
        assert_eq!(
            reserve(&LIMIT).unwrap_err().0,
            StatusCode::TOO_MANY_REQUESTS
        );
        drop(permit);
        assert!(reserve(&LIMIT).is_ok());
    }

    #[tokio::test]
    async fn end_to_end_zk_sbom_vex_and_ppwr_batch_prove_and_verify() {
        let app = test_app();

        let prove_req = json!({
            "witness": {
                "period_id": "2027-Q1",
                "shipments": [
                    {
                        "carton_inner_mm": { "l": 250.0, "w": 200.0, "h": 100.0 },
                        "sales_boxes_mm": [{ "l": 230.0, "w": 180.0, "h": 75.0 }]
                    }
                ]
            },
            "created_at_utc": "2026-12-09T01:10:00Z"
        });

        let prove_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/zk/prove/ppwr-batch")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(prove_req.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(prove_resp.status(), StatusCode::OK);
        let proof_bytes = axum::body::to_bytes(prove_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let proof_json: Value = serde_json::from_slice(&proof_bytes).unwrap();
        assert_eq!(
            proof_json["public_outputs"]["all_compliant_art24"],
            json!(true)
        );

        let verify_resp = app
            .oneshot(
                Request::post("/api/v1/zk/verify")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(proof_bytes))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(verify_resp.status(), StatusCode::OK);
        let verify_bytes = axum::body::to_bytes(verify_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let verify_json: Value = serde_json::from_slice(&verify_bytes).unwrap();
        assert_eq!(verify_json["valid"], json!(true));
    }

    #[tokio::test]
    async fn resolves_eubw_trust_anchor_over_edge_http_api() {
        let app = test_app();
        let resp = app
            .oneshot(
                Request::get("/api/v1/trust/resolve/did:web:test-shop.eu")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["assurance_level"], json!("eubw_qeseal_high"));
        assert_eq!(body["legal_name"], json!("Test Shop EU GmbH"));
    }

    #[tokio::test]
    async fn ingests_shopify_product_webhook_into_local_vault() {
        let app = test_app();
        let payload = json!({
            "title": "AVM FRITZ!Box 7690",
            "vendor": "AVM GmbH",
            "variants": [
                { "barcode": "4023125030574", "sku": "20003057", "title": "Default Title" }
            ]
        });

        let resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/webhooks/shopify")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["imported_count"], json!(1));
        assert_eq!(body["gtins"][0], json!("4023125030574"));
    }

    #[test]
    fn enforces_cr01_and_cr02_fail_closed_startup_guards() {
        // Lokal in Entwicklung: erlaubt
        assert!(
            validate_startup_security(&EdgeSecurityConfig {
                bind_addr: "127.0.0.1:8787".to_string(),
                environment: "development".to_string(),
                has_issuer_seed: false,
                hmac_client_count: 0,
            })
            .is_ok()
        );

        // CR-01: Nicht-Loopback ohne HMAC-Clients -> abgelehnt
        assert!(
            validate_startup_security(&EdgeSecurityConfig {
                bind_addr: "0.0.0.0:8787".to_string(),
                environment: "development".to_string(),
                has_issuer_seed: true,
                hmac_client_count: 0,
            })
            .is_err()
        );

        // CR-02: Produktion ohne CRADIPA_ISSUER_SEED_HEX -> abgelehnt
        assert!(
            validate_startup_security(&EdgeSecurityConfig {
                bind_addr: "127.0.0.1:8787".to_string(),
                environment: "production".to_string(),
                has_issuer_seed: false,
                hmac_client_count: 1,
            })
            .is_err()
        );

        // CR-01: Produktion ohne HMAC-Clients -> abgelehnt
        assert!(
            validate_startup_security(&EdgeSecurityConfig {
                bind_addr: "127.0.0.1:8787".to_string(),
                environment: "production".to_string(),
                has_issuer_seed: true,
                hmac_client_count: 0,
            })
            .is_err()
        );

        // Produktion mit Seed + HMAC-Clients -> erlaubt
        assert!(
            validate_startup_security(&EdgeSecurityConfig {
                bind_addr: "10.0.5.20:8787".to_string(),
                environment: "production".to_string(),
                has_issuer_seed: true,
                hmac_client_count: 2,
            })
            .is_ok()
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn enforces_sd01_hmac_on_private_routes_and_supports_seals_and_epr_idempotency() {
        let creds = Sd01ClientCredentials::from_hex("ppcshop", &"ab".repeat(32)).unwrap();
        let verifier = Arc::new(Sd01HmacVerifier::new(vec![creds.clone()]).unwrap());
        let app = test_app_with_auth(Some(verifier));

        // 1. /health bleibt ohne Anmeldung erreichbar und meldet ppc-cradipa-hmac-v1
        let health = app
            .clone()
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let h_bytes = axum::body::to_bytes(health.into_body(), 1_000_000)
            .await
            .unwrap();
        let h_json: Value = serde_json::from_slice(&h_bytes).unwrap();
        assert_eq!(h_json["auth_mode"], json!("ppc-cradipa-hmac-v1"));
        assert_eq!(h_json["hmac_domain"], json!(DOMAIN_PPC_CRADIPA_V1));
        assert_eq!(h_json["envelope_version"], json!(CCE_VERSION));

        // 2. Alle übrigen Pfade (inkl. /api/v1/products & /api/v1/public/passport) verlangen Anmeldung (CR-01)
        let unauth = app
            .clone()
            .oneshot(
                Request::get("/api/v1/products")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
        let unauth_pass = app
            .clone()
            .oneshot(
                Request::get("/api/v1/public/passport/4023125020506")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth_pass.status(), StatusCode::UNAUTHORIZED);

        // 3. Signierte EPR-Buchung mit Idempotency-Key & P-04 Rücknahme-Abzug
        let epr_body = json!({
            "booked_date": "2027-02-20",
            "destination_country_iso2": "AT",
            "material_code": "PAP 20",
            "mass_grams": 120.0,
            "customer_type": "commercial",
            "takeback_deduction_grams": 20.0
        })
        .to_string();
        let now = current_unix_secs();
        let sig1 = sign_cradipa_request(
            &creds,
            "POST",
            "/api/v1/epr/record",
            now,
            "00000000000000000000000000000001",
            epr_body.as_bytes(),
        )
        .unwrap();
        let epr_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/epr/record")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(HEADER_CLIENT, &sig1.client)
                    .header(HEADER_TIME, &sig1.time)
                    .header(HEADER_NONCE, &sig1.nonce)
                    .header(HEADER_SIGNATURE, &sig1.signature)
                    .header(HEADER_IDEMPOTENCY_KEY, "SHP-AT-999")
                    .body(Body::from(epr_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(epr_resp.status(), StatusCode::CREATED);

        // Replay derselben Nonce muss 401 ergeben
        let replay_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/epr/record")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(HEADER_CLIENT, &sig1.client)
                    .header(HEADER_TIME, &sig1.time)
                    .header(HEADER_NONCE, &sig1.nonce)
                    .header(HEADER_SIGNATURE, &sig1.signature)
                    .header(HEADER_IDEMPOTENCY_KEY, "SHP-AT-999")
                    .body(Body::from(epr_body.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);

        // Neue Nonce + gleicher Idempotency-Key -> akzeptiert, aber idempotent nicht doppelt gezählt!
        let sig2 = sign_cradipa_request(
            &creds,
            "POST",
            "/api/v1/epr/record",
            now,
            "00000000000000000000000000000002",
            epr_body.as_bytes(),
        )
        .unwrap();
        let dup_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/epr/record")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(HEADER_CLIENT, &sig2.client)
                    .header(HEADER_TIME, &sig2.time)
                    .header(HEADER_NONCE, &sig2.nonce)
                    .header(HEADER_SIGNATURE, &sig2.signature)
                    .header(HEADER_IDEMPOTENCY_KEY, "SHP-AT-999")
                    .body(Body::from(epr_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dup_resp.status(), StatusCode::CREATED);

        // EPR-Summary abrufen (signiert) -> Netto 100.0 g (120 - 20), Gewerbe 120.0 g
        let sig3 = sign_cradipa_request(
            &creds,
            "GET",
            "/api/v1/epr/summary?period=2027-02",
            now,
            "00000000000000000000000000000003",
            b"",
        )
        .unwrap();
        let sum_resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/epr/summary?period=2027-02")
                    .header(HEADER_CLIENT, &sig3.client)
                    .header(HEADER_TIME, &sig3.time)
                    .header(HEADER_NONCE, &sig3.nonce)
                    .header(HEADER_SIGNATURE, &sig3.signature)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sum_resp.status(), StatusCode::OK);
        let sum_bytes = axum::body::to_bytes(sum_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let sum_json: Value = serde_json::from_slice(&sum_bytes).unwrap();
        assert_eq!(sum_json["totals_grams"]["AT"]["PAP 20"], json!(100.0));
        assert_eq!(
            sum_json["breakdown"]["AT"]["PAP 20"]["commercial_grams"],
            json!(120.0)
        );

        // 4. CR-09: PPWR-Assess liefert zusätzlich Karton- & Produktvolumina in cm³
        let ppwr_body = json!({
            "carton_id": "BOX-S",
            "carton_inner_mm": { "l": 200.0, "w": 100.0, "h": 100.0 },
            "sales_boxes": [{ "l": 100.0, "w": 100.0, "h": 100.0 }]
        })
        .to_string();
        let sig_ppwr = sign_cradipa_request(
            &creds,
            "POST",
            "/api/v1/ppwr/assess",
            now,
            "00000000000000000000000000000006",
            ppwr_body.as_bytes(),
        )
        .unwrap();
        let ppwr_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/ppwr/assess")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(HEADER_CLIENT, &sig_ppwr.client)
                    .header(HEADER_TIME, &sig_ppwr.time)
                    .header(HEADER_NONCE, &sig_ppwr.nonce)
                    .header(HEADER_SIGNATURE, &sig_ppwr.signature)
                    .body(Body::from(ppwr_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ppwr_resp.status(), StatusCode::OK);
        let ppwr_bytes = axum::body::to_bytes(ppwr_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let ppwr_json: Value = serde_json::from_slice(&ppwr_bytes).unwrap();
        assert_eq!(ppwr_json["carton_volume_cm3"], json!(2000.0));
        assert_eq!(ppwr_json["products_volume_cm3"], json!(1000.0));
        assert_eq!(ppwr_json["empty_space_pct"], json!(50.0));
        assert_eq!(ppwr_json["compliant_art24"], json!(true));

        // 5. SD-08 Siegel-Anchor + Proof-Abruf (signiert)
        let hash = "e".repeat(64);
        let seal_body = json!({
            "entries": [{
                "hash_sha256": hash,
                "artifact_kind": "epr_summary",
                "reference": "2027-02"
            }]
        })
        .to_string();
        let sig4 = sign_cradipa_request(
            &creds,
            "POST",
            "/api/v1/seals/anchor",
            now,
            "00000000000000000000000000000004",
            seal_body.as_bytes(),
        )
        .unwrap();
        let seal_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/seals/anchor")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(HEADER_CLIENT, &sig4.client)
                    .header(HEADER_TIME, &sig4.time)
                    .header(HEADER_NONCE, &sig4.nonce)
                    .header(HEADER_SIGNATURE, &sig4.signature)
                    .body(Body::from(seal_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(seal_resp.status(), StatusCode::CREATED);

        let proof_path = format!("/api/v1/seals/proof/{hash}");
        let sig5 = sign_cradipa_request(
            &creds,
            "GET",
            &proof_path,
            now,
            "00000000000000000000000000000005",
            b"",
        )
        .unwrap();
        let proof_resp = app
            .oneshot(
                Request::get(&proof_path)
                    .header(HEADER_CLIENT, &sig5.client)
                    .header(HEADER_TIME, &sig5.time)
                    .header(HEADER_NONCE, &sig5.nonce)
                    .header(HEADER_SIGNATURE, &sig5.signature)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(proof_resp.status(), StatusCode::OK);
        let p_bytes = axum::body::to_bytes(proof_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let p_json: Value = serde_json::from_slice(&p_bytes).unwrap();
        assert_eq!(p_json["verification"]["valid"], json!(true));
    }

    #[tokio::test]
    async fn human_approval_clears_trust_001_writes_audit_log_and_generates_supplier_request() {
        let app = test_app();
        let csv_payload = "\
gtin;name;mpn;shop_role;manufacturer_name;manufacturer_country;eu_responsible_name;eu_responsible_country;cra_category;ce_marked;contains_battery;battery_type;user_replaceable_art11;packaging_material;packaging_mass_grams;dim_l_mm;dim_w_mm;dim_h_mm
4023125030574;AVM FRITZ!Box 7690;20003057;distributor;AVM GmbH;DE;;;important_class_1;true;false;;;PAP 20;210;295;240;85
";
        let _ = app
            .clone()
            .oneshot(
                Request::post("/api/v1/import/csv")
                    .body(Body::from(csv_payload))
                    .unwrap(),
            )
            .await
            .unwrap();

        // 1. Lieferantenanfrage listet offene Befunde (u. a. TRUST-001 & CRA-002)
        let req_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/products/4023125030574/supplier-request?country=DE")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(req_resp.status(), StatusCode::OK);
        let req_bytes = axum::body::to_bytes(req_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let req_json: Value = serde_json::from_slice(&req_bytes).unwrap();
        let missing = req_json["missing_rule_ids"].as_array().unwrap();
        assert!(missing.iter().any(|r| r == "TRUST-001"));
        assert!(
            req_json["body_de"]
                .as_str()
                .unwrap()
                .contains("AVM FRITZ!Box 7690")
        );

        // 2. Menschliche Freigabe entfernt TRUST-001 und protokolliert im Audit-Log
        let approve_body = json!({
            "approved_by": "wolfgang.preier",
            "evidence_sha256": "a".repeat(64),
            "notes": "Hersteller-EU-DoC manuell verifiziert"
        });
        let approve_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/products/4023125030574/approve")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(approve_body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(approve_resp.status(), StatusCode::OK);
        let approve_bytes = axum::body::to_bytes(approve_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let approve_json: Value = serde_json::from_slice(&approve_bytes).unwrap();
        let findings = approve_json["policy_decision"]["findings"]
            .as_array()
            .unwrap();
        assert!(
            !findings.iter().any(|f| f["rule_id"] == "TRUST-001"),
            "TRUST-001 muss nach menschlicher Freigabe entfallen"
        );

        // 3. Audit-Log enthält beide Vorgänge
        let audit_resp = app
            .oneshot(
                Request::get("/api/v1/audit-log?gtin=4023125030574")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(audit_resp.status(), StatusCode::OK);
        let audit_bytes = axum::body::to_bytes(audit_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let audit_json: Value = serde_json::from_slice(&audit_bytes).unwrap();
        assert_eq!(audit_json["count"], json!(2));
        assert_eq!(audit_json["entries"][1]["action"], json!("human_approval"));
    }

    #[tokio::test]
    async fn exports_national_epr_xml_and_csv_with_ppwr_art45_cross_border_warning() {
        let app = test_app();
        let rec = json!({
            "shipment_id": "SHP-DE-101",
            "booked_date": "2027-03-10",
            "destination_country_iso2": "DE",
            "material_code": "PAP 20",
            "mass_grams": 2500.0
        });
        let rec_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/epr/record")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(rec.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rec_resp.status(), StatusCode::CREATED);

        let xml_resp = app
            .clone()
            .oneshot(
                Request::get(
                    "/api/v1/epr/export/DE?period=2027&format=xml&home_country=AT&lucid_reg_id=DE1234567890123",
                )
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(xml_resp.status(), StatusCode::OK);
        assert!(
            xml_resp
                .headers()
                .get("X-PPWR-Art45-Warning")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|w| w.contains("Art. 45"))
        );
        let xml_bytes = axum::body::to_bytes(xml_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let xml_text = String::from_utf8(xml_bytes.to_vec()).unwrap();
        assert!(xml_text.contains("<LucidMengenmeldung"));
        assert!(xml_text.contains("DE1234567890123"));
        assert!(xml_text.contains("2.500"));

        let csv_resp = app
            .oneshot(
                Request::get("/api/v1/epr/export/FR?period=2027&format=csv&home_country=AT")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(csv_resp.status(), StatusCode::OK);
        let csv_bytes = axum::body::to_bytes(csv_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let csv_text = String::from_utf8(csv_bytes.to_vec()).unwrap();
        assert!(
            csv_text.contains(
                "Periode;Pays;EcoOrganisme;Code_Materiau_UE;Categorie_CITEO;Masse_Nette_kg"
            )
        );
    }

    #[tokio::test]
    async fn revokes_attestation_blocks_reverification_and_exposes_openmetrics() {
        let app = test_app();
        let csv_payload = "\
gtin;name;mpn;shop_role;manufacturer_name;manufacturer_country;eu_responsible_name;eu_responsible_country;cra_category;ce_marked;contains_battery;battery_type;user_replaceable_art11;packaging_material;packaging_mass_grams;dim_l_mm;dim_w_mm;dim_h_mm
4023125030574;AVM FRITZ!Box 7690;20003057;distributor;AVM GmbH;DE;;;important_class_1;true;false;;;PAP 20;210;295;240;85
";
        let _ = app
            .clone()
            .oneshot(
                Request::post("/api/v1/import/csv")
                    .body(Body::from(csv_payload))
                    .unwrap(),
            )
            .await
            .unwrap();

        let att_resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/public/attestation/4023125030574?country=DE")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(att_resp.status(), StatusCode::OK);
        let att_bytes = axum::body::to_bytes(att_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let sd_jwt = serde_json::from_slice::<Value>(&att_bytes).unwrap()["sd_jwt"]
            .as_str()
            .unwrap()
            .to_string();

        // Widerrufen
        let rev_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/attestations/revoke")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "token_or_id": sd_jwt,
                            "reason": "Aktiv ausgenutzte Schwachstelle CVE-2026-99999",
                            "actor": "wolfgang.preier"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rev_resp.status(), StatusCode::CREATED);

        // Status-Liste meldet 1 Widerruf
        let sl_resp = app
            .clone()
            .oneshot(
                Request::get("/api/v1/status-list")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sl_resp.status(), StatusCode::OK);
        let sl_bytes = axum::body::to_bytes(sl_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let sl_json: Value = serde_json::from_slice(&sl_bytes).unwrap();
        assert_eq!(sl_json["revoked_count"], json!(1));

        // Erneute Verifikation (auch abgeleitete Präsentation) muss nun scheitern
        let minimized = cradipa_crypto::present_sd_jwt(&sd_jwt, &["ce_marked"]).unwrap();
        let verify_resp = app
            .clone()
            .oneshot(
                Request::post("/api/v1/verify/attestation")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(json!({ "token": minimized }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(verify_resp.status(), StatusCode::BAD_REQUEST);

        // OpenMetrics /metrics Endpunkt prüfen
        let metrics_resp = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let m_bytes = axum::body::to_bytes(metrics_resp.into_body(), 1_000_000)
            .await
            .unwrap();
        let m_text = String::from_utf8(m_bytes.to_vec()).unwrap();
        assert!(m_text.contains("cradipa_build_info"));
        assert!(m_text.contains("cradipa_vault_products_total 1"));
        assert!(m_text.contains("cradipa_revoked_attestations_total 1"));
    }

    #[test]
    fn backup_and_restore_roundtrip_verifies_sha256_and_detects_tampering() {
        let src_vault = InMemoryVault::new();
        let raw = include_str!("../../../fixtures/cce-v0.1-vectors.json");
        let vectors: Vec<ComplianceEnvelope> = serde_json::from_str(raw).unwrap();
        for env in &vectors {
            src_vault.upsert_envelope(env.clone()).unwrap();
        }
        src_vault
            .record_epr_entry(EprShipmentRecord {
                shipment_id: Some("SHP-BKP-1".to_string()),
                booked_date: "2027-04-01".to_string(),
                destination_country_iso2: "DE".to_string(),
                material_code: "PAP 20".to_string(),
                mass_grams: 500.0,
                customer_type: cradipa_ports::EprCustomerType::Household,
                takeback_deduction_grams: 0.0,
            })
            .unwrap();
        src_vault
            .append_audit_entry(AuditLogEntry {
                timestamp_utc: "2027-04-01T12:00:00Z".to_string(),
                actor: "admin".to_string(),
                action: "human_approval".to_string(),
                gtin: Some(vectors[0].product_identity.gtin.clone()),
                detail: "Archiv-Test".to_string(),
                evidence_sha256: None,
            })
            .unwrap();

        let dir = std::env::temp_dir().join(format!("cradipa-backup-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let exported = export_vault_backup(&src_vault, &dir).unwrap();
        assert_eq!(exported.envelopes_count, vectors.len());
        assert_eq!(exported.epr_entries_count, 1);
        assert_eq!(exported.audit_entries_count, 1);
        assert_eq!(exported.manifest_sha256.len(), 64);

        let dst_vault = InMemoryVault::new();
        let restored = restore_vault_backup(&dst_vault, &dir).unwrap();
        assert_eq!(restored.envelopes_count, vectors.len());
        assert_eq!(dst_vault.list_gtins().unwrap().len(), vectors.len());
        assert_eq!(dst_vault.list_epr_entries().unwrap().len(), 1);
        assert_eq!(dst_vault.list_audit_entries().unwrap().len(), 1);

        // Manipulation einer Datei muss Fail-Closed erkannt werden
        let mut tampered = fs::read_to_string(dir.join("envelopes.json")).unwrap();
        tampered.push(' ');
        fs::write(dir.join("envelopes.json"), tampered).unwrap();
        let tamper_vault = InMemoryVault::new();
        let err = restore_vault_backup(&tamper_vault, &dir).unwrap_err();
        assert!(err.contains("Integritätsfehler"));
        assert_eq!(tamper_vault.list_gtins().unwrap().len(), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn edge_supports_bilingual_de_and_en_responses() {
        let app = test_app();
        let raw = include_str!("../../../fixtures/cce-v0.1-vectors.json");
        let vectors: Vec<ComplianceEnvelope> = serde_json::from_str(raw).unwrap();
        let mouse = &vectors[1]; // Logitech MX Master 3S (BAT-2027-01 finding)
        let gtin = mouse.product_identity.gtin.as_str();

        let upsert = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/products")
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_string(mouse).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(upsert.status(), StatusCode::CREATED);

        // 1. Öffentlicher Produktpass auf Englisch (?lang=en) und Deutsch (?lang=de)
        let res_en = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/public/passport/{gtin}?country=DE&lang=en&date=2027-02-18"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res_en.status(), StatusCode::OK);
        let body_en: Value = serde_json::from_slice(
            &axum::body::to_bytes(res_en.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(body_en["lang"], "en");
        let en_findings = body_en["policy_decision"]["findings"].as_array().unwrap();
        assert!(
            en_findings.iter().any(|f| f["message"]
                .as_str()
                .unwrap()
                .contains("EU Battery Regulation")),
            "Englischer Befundtext erwartet: {en_findings:?}"
        );

        // 2. Supplier-Request liefert echte DE-Bullets in body_de und echte EN-Bullets in body_en
        let sup_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!(
                        "/api/v1/products/{gtin}/supplier-request?country=DE&date=2027-02-18"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sup_res.status(), StatusCode::OK);
        let sup_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(sup_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            sup_json["body_de"]
                .as_str()
                .unwrap()
                .contains("EU-BatterieVO")
        );
        assert!(
            sup_json["body_en"]
                .as_str()
                .unwrap()
                .contains("EU Battery Regulation")
        );

        // 3. GS1 Digital Link HTML-Antwort auf Englisch per Accept-Language Header
        let html_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/01/0{gtin}?country=DE"))
                    .header("Accept", "text/html")
                    .header("Accept-Language", "en-US,en;q=0.9")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(html_res.status(), StatusCode::OK);
        let html_str = String::from_utf8(
            axum::body::to_bytes(html_res.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html_str.contains("Digital Product Passport"));
        assert!(html_str.contains("Open machine-readable JSON"));
    }
}

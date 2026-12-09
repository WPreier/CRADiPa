// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # `cradipa-monitor` – Aktives CRA-, CSAF-/OpenVEX- & EU-Safety-Gate-Monitoring (WP 2.4)
//!
//! Implementiert das lokale, datensparsame Frühwarnsystem hinter den austauschbaren Ports
//! [`AdvisoryFeedSource`] und [`IncidentReportExporter`] (ADR-0008, ADR-0012):
//! - **Privacy-by-Design:** Feeds werden lokal gegen das [`ComplianceVault`] abgeglichen –
//!   das eigene Shop-Sortiment wird niemals an externe Scanner gesendet.
//! - **Falschalarm-Unterdrückung (VEX):** Meldungen mit Status `not_affected` oder `fixed`
//!   werden automatisch herausgefiltert.
//! - **Mehrere austauschbare Feed-Adapter:**
//!   - [`StaticFeedAdapter`] (normalisierte Feeds & Tests)
//!   - [`CsafFeedAdapter`] (OASIS **CSAF 2.0 / 2.1** JSON-Advisories)
//!   - [`SafetyGateFeedAdapter`] (**EU Safety Gate** Produktrückruf-Feeds)
//! - **ENISA-SRP-Assistent ([`EnisaSrpExporter`]):** Berechnet für Eigenmarken/Quasi-Hersteller
//!   (CRA Art. 14 & Art. 21) präzise die gesetzlichen UTC-Fristen (**+24h Frühwarnung**,
//!   **+72h Meldung**, **+14 Tage Abschlussbericht**) ohne externe Datums-Bibliotheken.

use cradipa_ports::{
    AdvisoryFeedSource, AlertKind, ComplianceVault, EnisaReportStage, EnisaSrpReportDraft,
    ExternalProxyPort, IncidentReportExporter, MonitoringMatch, PortError, SecurityOrSafetyAlert,
};
use cradipa_schema::{ComplianceEnvelope, ShopRole};
use serde::Deserialize;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

// ============================================================================
// 1. Austauschbare Feed-Adapter (Static, OASIS CSAF 2.0, EU Safety Gate)
// ============================================================================

/// Statischer In-Memory-Feed-Adapter (ideal für Tests, Offline-Spiegel & lokale KEV-Listen).
#[derive(Debug, Clone)]
pub struct StaticFeedAdapter {
    feed_id: String,
    alerts: Vec<SecurityOrSafetyAlert>,
}

impl StaticFeedAdapter {
    /// Erzeugt einen neuen Feed-Adapter mit vordefinierten Meldungen.
    #[must_use]
    pub fn new(feed_id: impl Into<String>, alerts: Vec<SecurityOrSafetyAlert>) -> Self {
        Self {
            feed_id: feed_id.into(),
            alerts,
        }
    }
}

impl AdvisoryFeedSource for StaticFeedAdapter {
    fn feed_id(&self) -> &str {
        &self.feed_id
    }

    fn fetch_alerts(&self) -> Result<Vec<SecurityOrSafetyAlert>, PortError> {
        Ok(self.alerts.clone())
    }
}

/// Minimales OASIS CSAF 2.0/2.1 JSON-Dokument für Hersteller-Sicherheitshinweise.
#[derive(Debug, Deserialize)]
struct CsafDocument {
    document: CsafDocumentMeta,
    #[serde(default)]
    vulnerabilities: Vec<CsafVulnerability>,
}

#[derive(Debug, Deserialize)]
struct CsafDocumentMeta {
    title: String,
    #[serde(default)]
    tracking: Option<CsafTracking>,
}

#[derive(Debug, Deserialize)]
struct CsafTracking {
    #[serde(default)]
    current_release_date: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CsafVulnerability {
    cve: String,
    #[serde(default)]
    actively_exploited: bool,
    #[serde(default)]
    affected_gtins: Vec<String>,
    #[serde(default)]
    affected_mpns: Vec<String>,
    #[serde(default)]
    vex_status: Option<String>,
    #[serde(default)]
    summary: Option<String>,
}

/// Austauschbarer Adapter zum Einlesen von **OASIS CSAF 2.0 / 2.1** JSON-Dokumenten.
#[derive(Debug, Clone)]
pub struct CsafFeedAdapter {
    feed_id: String,
    raw_csaf_json: String,
}

impl CsafFeedAdapter {
    /// Erzeugt einen CSAF-Feed-Adapter aus rohem CSAF-JSON.
    #[must_use]
    pub fn from_json(feed_id: impl Into<String>, raw_csaf_json: impl Into<String>) -> Self {
        Self {
            feed_id: feed_id.into(),
            raw_csaf_json: raw_csaf_json.into(),
        }
    }
}

impl AdvisoryFeedSource for CsafFeedAdapter {
    fn feed_id(&self) -> &str {
        &self.feed_id
    }

    fn fetch_alerts(&self) -> Result<Vec<SecurityOrSafetyAlert>, PortError> {
        let doc: CsafDocument =
            serde_json::from_str(&self.raw_csaf_json).map_err(|err| PortError::InvalidInput {
                port: "AdvisoryFeedSource",
                detail: format!("Ungültiges CSAF-JSON: {err}"),
            })?;

        let published = doc
            .document
            .tracking
            .and_then(|t| t.current_release_date)
            .unwrap_or_else(|| "2026-12-08T00:00:00Z".to_string());

        let alerts = doc
            .vulnerabilities
            .into_iter()
            .map(|v| SecurityOrSafetyAlert {
                alert_id: v.cve,
                source: "csaf-2.0".to_string(),
                kind: if v.actively_exploited {
                    AlertKind::ActivelyExploitedVulnerability
                } else {
                    AlertKind::KnownVulnerability
                },
                affected_gtins: v.affected_gtins,
                affected_mpns: v.affected_mpns,
                vex_status: v.vex_status.unwrap_or_else(|| "affected".to_string()),
                published_at_utc: published.clone(),
                summary: v.summary.unwrap_or_else(|| doc.document.title.clone()),
                advisory_uri: None,
            })
            .collect();

        Ok(alerts)
    }
}

/// Struktur eines EU Safety Gate Produktrückruf-Feeds (JSON).
#[derive(Debug, Deserialize)]
struct SafetyGateFeed {
    alerts: Vec<SafetyGateEntry>,
}

#[derive(Debug, Deserialize)]
struct SafetyGateEntry {
    reference_number: String,
    published_at_utc: String,
    #[serde(default)]
    gtins: Vec<String>,
    #[serde(default)]
    mpns: Vec<String>,
    risk_summary: String,
    #[serde(default)]
    url: Option<String>,
}

/// Austauschbarer Adapter für **EU Safety Gate** Produktrückrufe (GPSR / Marktüberwachung).
#[derive(Debug, Clone)]
pub struct SafetyGateFeedAdapter {
    feed_id: String,
    raw_json: String,
}

impl SafetyGateFeedAdapter {
    /// Erzeugt einen EU-Safety-Gate-Adapter aus einem JSON-Feed.
    #[must_use]
    pub fn from_json(feed_id: impl Into<String>, raw_json: impl Into<String>) -> Self {
        Self {
            feed_id: feed_id.into(),
            raw_json: raw_json.into(),
        }
    }
}

impl AdvisoryFeedSource for SafetyGateFeedAdapter {
    fn feed_id(&self) -> &str {
        &self.feed_id
    }

    fn fetch_alerts(&self) -> Result<Vec<SecurityOrSafetyAlert>, PortError> {
        let feed: SafetyGateFeed =
            serde_json::from_str(&self.raw_json).map_err(|err| PortError::InvalidInput {
                port: "AdvisoryFeedSource",
                detail: format!("Ungültiges EU-Safety-Gate-JSON: {err}"),
            })?;

        Ok(feed
            .alerts
            .into_iter()
            .map(|a| SecurityOrSafetyAlert {
                alert_id: a.reference_number,
                source: "eu-safety-gate".to_string(),
                kind: AlertKind::ProductSafetyRecall,
                affected_gtins: a.gtins,
                affected_mpns: a.mpns,
                vex_status: "affected".to_string(),
                published_at_utc: a.published_at_utc,
                summary: a.risk_summary,
                advisory_uri: a.url,
            })
            .collect())
    }
}

// ============================================================================
// 2. Lokale Monitoring- & Matching-Engine (Zero-Catalog-Leakage!)
// ============================================================================

/// Gleicht alle lokal im [`ComplianceVault`] gespeicherten Produkte datensparsam gegen
/// beliebige austauschbare [`AdvisoryFeedSource`]-Adapter ab.
pub fn scan_vault_against_feeds(
    vault: &dyn ComplianceVault,
    feeds: &[Arc<dyn AdvisoryFeedSource>],
) -> Result<Vec<MonitoringMatch>, PortError> {
    let mut all_alerts = Vec::new();
    for feed in feeds {
        all_alerts.extend(feed.fetch_alerts()?);
    }

    let gtins = vault.list_gtins()?;
    let mut matches = Vec::new();

    for gtin in gtins {
        let Some(env) = vault.get_by_gtin(&gtin)? else {
            continue;
        };

        for alert in &all_alerts {
            // VEX Falschalarm-Unterdrückung: `not_affected` & `fixed` ignorieren
            if matches!(alert.vex_status.as_str(), "not_affected" | "fixed") {
                continue;
            }
            if alert_matches_product(alert, &env) {
                let (enisa_srp_required, recommended_action) =
                    build_role_action(env.product_identity.shop_role, alert.kind);
                let shop_role_str = serde_json::to_value(env.product_identity.shop_role)
                    .ok()
                    .and_then(|v| v.as_str().map(ToString::to_string))
                    .unwrap_or_else(|| "distributor".to_string());

                matches.push(MonitoringMatch {
                    gtin: env.product_identity.gtin.clone(),
                    product_name: env.product_identity.name.clone(),
                    shop_role: shop_role_str,
                    alert: alert.clone(),
                    enisa_srp_required,
                    recommended_action,
                });
            }
        }
    }

    Ok(matches)
}

fn alert_matches_product(alert: &SecurityOrSafetyAlert, env: &ComplianceEnvelope) -> bool {
    if alert
        .affected_gtins
        .iter()
        .any(|g| g == &env.product_identity.gtin)
    {
        return true;
    }
    if let Some(mpn) = &env.product_identity.mpn
        && alert
            .affected_mpns
            .iter()
            .any(|m| m.eq_ignore_ascii_case(mpn))
    {
        return true;
    }
    false
}

fn build_role_action(role: ShopRole, kind: AlertKind) -> (bool, String) {
    match (role, kind) {
        (ShopRole::ManufacturerOwnBrand, AlertKind::ActivelyExploitedVulnerability) => (
            true,
            "SOFORTMASSNAHME (CRA Art. 14 / Art. 21 Eigenmarke): Binnen 24h Frühwarnung & binnen 72h Meldung über ENISA Single Reporting Platform absetzen, Sicherheitsupdate bereitstellen und Kunden warnen.".to_string(),
        ),
        (ShopRole::Importer, AlertKind::ActivelyExploitedVulnerability) => (
            false,
            "EINFÜHRER-PFLICHT (CRA Art. 19): Hersteller sofort kontaktieren, Verkauf ggf. pausieren und zuständige nationale Marktüberwachung informieren.".to_string(),
        ),
        (_, AlertKind::ProductSafetyRecall) => (
            false,
            "PRODUKTRÜCKRUF (EU Safety Gate / GPSR): Angebot im Webshop sofort deaktivieren, betroffene Käufer informieren und Rückruf-Hinweis im <cradipa-passport> aktivieren.".to_string(),
        ),
        (ShopRole::Distributor | ShopRole::Fulfillment, AlertKind::ActivelyExploitedVulnerability) => (
            false,
            "HÄNDLER-SORGFALT (CRA Art. 20): Hersteller/Einführer kontaktieren, Firmware-Fix-Status prüfen und bis zur Klärung Verkauf aussetzen.".to_string(),
        ),
        (_, AlertKind::KnownVulnerability) => (
            false,
            "BEOBACHTUNG (CRA/VEX): OpenVEX/CSAF-Status des Herstellers auf Patch-Verfügbarkeit überwachen.".to_string(),
        ),
    }
}

// ============================================================================
// 3. ENISA Single Reporting Platform (SRP) Export-Assistent (24h / 72h / 14d)
// ============================================================================

/// Standard-Adapter für [`IncidentReportExporter`] nach CRA Art. 14 (ENISA SRP).
#[derive(Debug, Default, Clone, Copy)]
pub struct EnisaSrpExporter;

impl IncidentReportExporter for EnisaSrpExporter {
    fn exporter_id(&self) -> &'static str {
        "enisa-srp-cra-art14"
    }

    fn build_enisa_draft(
        &self,
        envelope: &ComplianceEnvelope,
        alert: &SecurityOrSafetyAlert,
        detected_at_utc: &str,
        stage: EnisaReportStage,
        affected_member_states: Vec<String>,
    ) -> Result<EnisaSrpReportDraft, PortError> {
        let base = parse_rfc3339_utc(detected_at_utc).ok_or_else(|| PortError::InvalidInput {
            port: "IncidentReportExporter",
            detail: format!(
                "Ungültiger UTC-Zeitstempel '{detected_at_utc}' (erwartet YYYY-MM-DDTHH:MM:SSZ)"
            ),
        })?;

        let early_warning_deadline = format_rfc3339_utc(add_days(base, 1));
        let notification_deadline = format_rfc3339_utc(add_days(base, 3));
        let final_report_deadline = format_rfc3339_utc(add_days(base, 14));

        Ok(EnisaSrpReportDraft {
            stage,
            detected_at_utc: detected_at_utc.to_string(),
            deadline_early_warning_24h_utc: early_warning_deadline,
            deadline_notification_72h_utc: notification_deadline,
            deadline_final_14d_utc: final_report_deadline,
            product_gtin: envelope.product_identity.gtin.clone(),
            product_name: envelope.product_identity.name.clone(),
            mpn: envelope.product_identity.mpn.clone(),
            reporting_entity_name: envelope.economic_operators.manufacturer.name.clone(),
            reporting_entity_country: envelope
                .economic_operators
                .manufacturer
                .country_iso2
                .clone(),
            vulnerability_id: alert.alert_id.clone(),
            actively_exploited: alert.kind == AlertKind::ActivelyExploitedVulnerability,
            affected_member_states,
            summary: alert.summary.clone(),
        })
    }
}

#[derive(Clone, Copy)]
struct UtcDateTime {
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
}

fn parse_rfc3339_utc(s: &str) -> Option<UtcDateTime> {
    if s.len() != 20 || !s.ends_with('Z') || s.as_bytes()[10] != b'T' {
        return None;
    }
    let year: i32 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let minute: u32 = s[14..16].parse().ok()?;
    let second: u32 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=days_in_month(year, month)).contains(&day) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(UtcDateTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
    })
}

fn add_days(mut dt: UtcDateTime, extra_days: u32) -> UtcDateTime {
    for _ in 0..extra_days {
        dt.day += 1;
        if dt.day > days_in_month(dt.year, dt.month) {
            dt.day = 1;
            dt.month += 1;
            if dt.month > 12 {
                dt.month = 1;
                dt.year += 1;
            }
        }
    }
    dt
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

fn format_rfc3339_utc(dt: UtcDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    )
}

// ============================================================================
// 4. Austauschbare Proxy- & HTTP-Feed-Adapter (ADR-0008 / ADR-0012)
// ============================================================================

/// Erwartetes JSON-Format eines über [`ExternalProxyPort`] bezogenen Advisory-Feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeedFormat {
    /// OASIS CSAF 2.0 / 2.1 Dokument.
    Csaf20,
    /// EU Safety Gate Rückrufliste.
    SafetyGateJson,
}

/// Austauschbarer [`AdvisoryFeedSource`]-Adapter über jeden beliebigen [`ExternalProxyPort`].
///
/// Ermöglicht den nahtlosen Anschluss von internen Unternehmens-Proxies, Caching-Sidecars,
/// mTLS-Gateways oder Live-HTTP-Feeds ohne Kopplung an eine bestimmte HTTP-Bibliothek.
pub struct ProxyAdvisoryFeedAdapter {
    feed_id: String,
    operation: String,
    format: FeedFormat,
    proxy: Arc<dyn ExternalProxyPort>,
}

impl ProxyAdvisoryFeedAdapter {
    /// Erzeugt einen neuen Proxy-Feed-Adapter für das gewünschte Format.
    #[must_use]
    pub fn new(
        feed_id: impl Into<String>,
        operation: impl Into<String>,
        format: FeedFormat,
        proxy: Arc<dyn ExternalProxyPort>,
    ) -> Self {
        Self {
            feed_id: feed_id.into(),
            operation: operation.into(),
            format,
            proxy,
        }
    }
}

impl AdvisoryFeedSource for ProxyAdvisoryFeedAdapter {
    fn feed_id(&self) -> &str {
        &self.feed_id
    }

    fn fetch_alerts(&self) -> Result<Vec<SecurityOrSafetyAlert>, PortError> {
        let json_val = self.proxy.invoke(&self.operation, &serde_json::json!({}))?;
        let raw = serde_json::to_string(&json_val).map_err(|err| PortError::AdapterFailure {
            adapter: self.feed_id.clone(),
            detail: format!("Proxy-Antwort konnte nicht serialisiert werden: {err}"),
        })?;
        match self.format {
            FeedFormat::Csaf20 => {
                CsafFeedAdapter::from_json(self.feed_id.clone(), raw).fetch_alerts()
            }
            FeedFormat::SafetyGateJson => {
                SafetyGateFeedAdapter::from_json(self.feed_id.clone(), raw).fetch_alerts()
            }
        }
    }
}

/// Schlanker, reiner Rust HTTP/1.1 GET-Proxy-Client (`ExternalProxyPort`, ohne C-/TLS-Abhängigkeiten).
///
/// Gedacht für interne Sidecar-/Reverse-Proxies (z. B. Caddy/Nginx/Traefik mit TLS-Terminierung
/// & lokalem Caching für BSI-CSAF- oder EU-Safety-Gate-Feeds). Für direktes HTTPS kann jeder
/// andere Adapter denselben [`ExternalProxyPort`] implementieren.
#[derive(Debug, Clone)]
pub struct HttpJsonGetProxy {
    authority: String,
    timeout: Duration,
}

impl HttpJsonGetProxy {
    /// Erstellt einen HTTP-Proxy-Client für eine Ziel-Adresse (`"127.0.0.1:8080"`).
    #[must_use]
    pub fn new(authority: impl Into<String>, timeout: Duration) -> Self {
        Self {
            authority: authority.into(),
            timeout,
        }
    }
}

impl ExternalProxyPort for HttpJsonGetProxy {
    fn service_name(&self) -> &'static str {
        "http-json-get-proxy"
    }

    fn invoke(
        &self,
        operation: &str,
        _payload: &serde_json::Value,
    ) -> Result<serde_json::Value, PortError> {
        let path = if operation.starts_with('/') {
            operation.to_string()
        } else {
            format!("/{operation}")
        };

        let mut stream =
            TcpStream::connect(&self.authority).map_err(|err| PortError::UpstreamUnavailable {
                service: self.authority.clone(),
                detail: format!("TCP-Verbindung fehlgeschlagen: {err}"),
            })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
            self.authority
        );
        stream
            .write_all(req.as_bytes())
            .map_err(|err| PortError::UpstreamUnavailable {
                service: self.authority.clone(),
                detail: format!("HTTP-Anfrage konnte nicht gesendet werden: {err}"),
            })?;

        let mut raw_response = String::new();
        stream
            .read_to_string(&mut raw_response)
            .map_err(|err| PortError::UpstreamUnavailable {
                service: self.authority.clone(),
                detail: format!("HTTP-Antwort konnte nicht gelesen werden: {err}"),
            })?;

        let (header_part, body_part) =
            raw_response
                .split_once("\r\n\r\n")
                .ok_or_else(|| PortError::UpstreamUnavailable {
                    service: self.authority.clone(),
                    detail: "Ungültige HTTP-Antwort (Header-Trennzeichen fehlt)".to_string(),
                })?;

        let status_line = header_part.lines().next().unwrap_or_default();
        if !status_line.contains(" 200 ") {
            return Err(PortError::UpstreamUnavailable {
                service: self.authority.clone(),
                detail: format!("Unerwarteter HTTP-Status: {status_line}"),
            });
        }

        serde_json::from_str(body_part).map_err(|err| PortError::AdapterFailure {
            adapter: self.service_name().to_string(),
            detail: format!("Ungültiges JSON in Proxy-Antwort: {err}"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cradipa_vault::InMemoryVault;

    fn load_seeded_vault() -> InMemoryVault {
        let vault = InMemoryVault::new();
        let raw = include_str!("../../../fixtures/cce-v0.1-vectors.json");
        let vectors: Vec<ComplianceEnvelope> = serde_json::from_str(raw).unwrap();
        for env in vectors {
            vault.upsert_envelope(env).unwrap();
        }
        vault
    }

    #[test]
    fn scans_csaf_and_safety_gate_feeds_and_suppresses_not_affected_vex() {
        let vault = load_seeded_vault();

        let csaf_json = r#"{
            "document": {
                "title": "Test Security Advisory",
                "tracking": { "current_release_date": "2026-12-08T18:00:00Z" }
            },
            "vulnerabilities": [
                {
                    "cve": "CVE-2026-41001",
                    "actively_exploited": true,
                    "affected_gtins": ["3800235265628"],
                    "vex_status": "affected",
                    "summary": "Aktiv ausgenutzte WLAN-Stack-Schwachstelle in Smart-Plug-Firmware"
                },
                {
                    "cve": "CVE-2026-41002",
                    "actively_exploited": true,
                    "affected_gtins": ["4023125030574"],
                    "vex_status": "not_affected",
                    "summary": "Falschalarm – betroffene Bibliothek nicht aktiv"
                }
            ]
        }"#;

        let safety_gate_json = r#"{
            "alerts": [
                {
                    "reference_number": "A12/01999/26",
                    "published_at_utc": "2026-12-08T19:00:00Z",
                    "mpns": ["910-006559"],
                    "risk_summary": "Überhitzungsrisiko bei fehlerhafter Akku-Charge",
                    "url": "https://ec.europa.eu/safety-gate-alerts/"
                }
            ]
        }"#;

        let feeds: Vec<Arc<dyn AdvisoryFeedSource>> = vec![
            Arc::new(CsafFeedAdapter::from_json("csaf-test", csaf_json)),
            Arc::new(SafetyGateFeedAdapter::from_json(
                "safety-gate-test",
                safety_gate_json,
            )),
        ];

        let matches = scan_vault_against_feeds(&vault, &feeds).unwrap();
        // Nur 2 echte Treffer (CVE-2026-41002 wurde via VEX `not_affected` unterdrückt!)
        assert_eq!(matches.len(), 2);

        let own_brand_match = matches
            .iter()
            .find(|m| m.gtin == "3800235265628")
            .expect("Eigenmarken-Smart-Plug muss getroffen werden");
        assert!(own_brand_match.enisa_srp_required);

        let recall_match = matches
            .iter()
            .find(|m| m.gtin == "5099206103726")
            .expect("Logitech MX Master 3S muss über MPN 910-006559 getroffen werden");
        assert!(!recall_match.enisa_srp_required);
        assert_eq!(recall_match.alert.kind, AlertKind::ProductSafetyRecall);
    }

    #[test]
    fn builds_enisa_srp_draft_with_exact_24h_72h_14d_deadlines_across_year_boundary() {
        let vault = load_seeded_vault();
        let env = vault.get_by_gtin("3800235265628").unwrap().unwrap();
        let alert = SecurityOrSafetyAlert {
            alert_id: "CVE-2026-99999".to_string(),
            source: "enisa-kev".to_string(),
            kind: AlertKind::ActivelyExploitedVulnerability,
            affected_gtins: vec!["3800235265628".to_string()],
            affected_mpns: Vec::new(),
            vex_status: "affected".to_string(),
            published_at_utc: "2026-12-30T14:30:00Z".to_string(),
            summary: "Aktiv ausgenutzte Remote-Code-Execution-Lücke".to_string(),
            advisory_uri: None,
        };

        let draft = EnisaSrpExporter
            .build_enisa_draft(
                &env,
                &alert,
                "2026-12-30T14:30:00Z",
                EnisaReportStage::EarlyWarning24h,
                vec!["AT".to_string(), "DE".to_string()],
            )
            .unwrap();

        assert_eq!(draft.deadline_early_warning_24h_utc, "2026-12-31T14:30:00Z");
        assert_eq!(draft.deadline_notification_72h_utc, "2027-01-02T14:30:00Z");
        assert_eq!(draft.deadline_final_14d_utc, "2027-01-13T14:30:00Z");
        assert!(draft.actively_exploited);
    }

    #[test]
    fn fetches_csaf_feed_through_interchangeable_http_proxy_port() {
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("Lokaler Mock-Port muss binden");
        let addr = listener.local_addr().unwrap();

        let csaf_body = r#"{
            "document": {
                "title": "Live Proxy CSAF Advisory",
                "tracking": { "current_release_date": "2026-12-09T00:30:00Z" }
            },
            "vulnerabilities": [
                {
                    "cve": "CVE-2026-55555",
                    "actively_exploited": true,
                    "affected_gtins": ["4023125030574"],
                    "vex_status": "affected",
                    "summary": "Live-Proxy-Test-Schwachstelle für FRITZ!Box 7690"
                }
            ]
        }"#;

        let server_handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    csaf_body.len(),
                    csaf_body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let proxy: Arc<dyn ExternalProxyPort> = Arc::new(HttpJsonGetProxy::new(
            addr.to_string(),
            Duration::from_secs(2),
        ));
        let feed: Arc<dyn AdvisoryFeedSource> = Arc::new(ProxyAdvisoryFeedAdapter::new(
            "live-csaf-proxy",
            "/.well-known/csaf/advisory.json",
            FeedFormat::Csaf20,
            proxy,
        ));

        let vault = load_seeded_vault();
        let matches = scan_vault_against_feeds(&vault, &[feed]).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].gtin, "4023125030574");
        assert_eq!(matches[0].alert.alert_id, "CVE-2026-55555");

        server_handle.join().unwrap();
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # `cradipa-ports` – Hexagonale Systemgrenzen (Ports & Adapters)
//!
//! Dieses Crate definiert **ausschließlich austauschbare Schnittstellen (Traits)** und
//! neutrale Datentransferobjekte (DTOs) gemäß **ADR-0008**.
//!
//! **Architekturprinzip:** Keine Geschäftslogik darf direkt von einer konkreten
//! Datenbank, Policy-Engine (`regorus`), Shop-API, QR-Bibliothek, Kryptografie-Implementierung
//! oder einem externen Behörden-Endpunkt abhängen. Jedes Teilsystem ist über einen Port
//! austauschbar – sowohl durch alternative Rust-Adapter als auch durch interne Proxy-Services
//! (HTTP/JSON) oder MCP-Brücken.

use cradipa_schema::{
    AiActScope, ComplianceEnvelope, DataActIotInfo, DimensionsMm, EmpcoConsumerInfo,
    MachineryRegulationInfo,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Einheitlicher Fehlervertrag über alle Port-Grenzen hinweg.
#[derive(Debug, Error)]
pub enum PortError {
    /// Ungültige Eingabedaten für den jeweiligen Adapter.
    #[error("Ungültige Eingabe im Port '{port}': {detail}")]
    InvalidInput {
        /// Name des betroffenen Ports.
        port: &'static str,
        /// Fehlerbeschreibung.
        detail: String,
    },
    /// Fehler bei der Auswertung oder Verarbeitung im konkreten Adapter.
    #[error("Adapter-Fehler in '{adapter}': {detail}")]
    AdapterFailure {
        /// Kennung des konkreten Adapters (z. B. `regorus`, `sqlite`, `eu-dpp-proxy`).
        adapter: String,
        /// Fehlerbeschreibung.
        detail: String,
    },
    /// Angefragtes Objekt nicht gefunden.
    #[error("Objekt nicht gefunden: {0}")]
    NotFound(String),
    /// Externer Dienst oder interner Proxy nicht erreichbar.
    #[error("Externer Proxy/Dienst '{service}' nicht verfügbar: {detail}")]
    UpstreamUnavailable {
        /// Dienstname.
        service: String,
        /// Ursache.
        detail: String,
    },
}

// ============================================================================
// 1. Policy-Evaluation Port (austauschbar: regorus lokal <-> externer OPA-Proxy)
// ============================================================================

/// Ergebnisstatus einer Compliance-Prüfung (Compliance-Ampel).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficLight {
    /// Alle anwendbaren Pflichtregeln erfüllt (nur bei vertrauenswürdigen Daten).
    Green,
    /// Teilweise erfüllt / Nachweise oder manuelle Prüfung ausstehend.
    Yellow,
    /// Kritischer Verstoß oder Verkaufsrisiko (z. B. fehlender EU-Verantwortlicher, aktive KEV).
    Red,
}

/// Einzelbefund einer Policy-Regel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyFinding {
    /// Eindeutige Regel-ID (z. B. `CRA-001`, `BAT-2027-01`, `GPSR-001`, `PPWR-DE-01`).
    pub rule_id: String,
    /// Betroffener Rechtsrahmen (`CRA`, `DPP`, `BATTERY`, `PPWR`, `GPSR`, `EPR`).
    pub regulation: String,
    /// Schweregrad (`green`, `yellow`, `red`).
    pub severity: TrafficLight,
    /// Menschenlesbare Begründung & Handlungsempfehlung.
    pub message: String,
}

/// Kontext einer Compliance-Auswertung (Zielmärkte, Stichtag).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationContext {
    /// ISO-2 Zielländer des Webshops (z. B. `["DE", "AT", "FR", "IT"]`).
    pub target_countries: Vec<String>,
    /// Bewertungsdatum (`YYYY-MM-DD`), steuert zeitabhängige Stichtage (z. B. 2027-02-18).
    pub evaluation_date: String,
}

/// Gesamtergebnis einer Policy-Auswertung für ein Produkt-Envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDecision {
    /// Verwendete Policy-Engine (z. B. `regorus-0.15`).
    pub engine_id: String,
    /// Versioniertes Regelpaket (z. B. `eu-core-2026.12`).
    pub policy_pack_version: String,
    /// Aggregierte Compliance-Ampel.
    pub overall: TrafficLight,
    /// Liste aller Einzelbefunde.
    pub findings: Vec<PolicyFinding>,
}

/// Austauschbarer Port für Regel- und Gesetzesauswertungen.
pub trait PolicyEvaluator: Send + Sync {
    /// Gibt die Kennung des konkreten Adapters zurück.
    fn engine_id(&self) -> &'static str;

    /// Bewertet ein `ComplianceEnvelope` im gegebenen Kontext (`target_countries`, Datum).
    fn evaluate(
        &self,
        envelope: &ComplianceEnvelope,
        ctx: &EvaluationContext,
    ) -> Result<PolicyDecision, PortError>;
}

// ============================================================================
// 2. CRA / SBOM / VEX Ports (austauschbar: CycloneDX, SPDX, OpenVEX, CSAF)
// ============================================================================

/// Normalisierte Zusammenfassung einer geparsten SBOM (ohne Roh-SBOM nach außen zu leaken).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomSummary {
    /// Erkanntes Format (`CycloneDX-1.6`, `SPDX-3.0.1`, ...).
    pub format: String,
    /// Anzahl enthaltener Komponenten.
    pub component_count: usize,
    /// Deterministischer SHA-256-Hash über die kanonische Komponentenliste.
    pub commitment_sha256: String,
    /// Erfüllt Mindestanforderungen gemäß BSI TR-03183-2 v2.1.0?
    pub bsi_tr03183_2_compliant: bool,
    /// Fehlende Pflichtfelder bei Nichtkonformität.
    pub missing_requirements: Vec<String>,
}

/// Austauschbarer Port zum Parsen und Prüfen von SBOM-Dokumenten.
pub trait SbomParser: Send + Sync {
    /// Gibt das unterstützte Format zurück.
    fn format_name(&self) -> &'static str;

    /// Parst eine Roh-SBOM (JSON) und liefert eine datensparsame Zusammenfassung + Commitment.
    fn parse_and_validate(&self, raw_json: &str) -> Result<SbomSummary, PortError>;
}

/// Normalisierte Auswertung von VEX-/Advisory-Informationen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VexAssessment {
    /// Anzahl geprüfter Statements.
    pub total_statements: usize,
    /// Anzahl aktiv betroffener Schwachstellen (`affected`).
    pub affected_count: usize,
    /// Anzahl explizit als `not_affected` deklarierter Einträge.
    pub not_affected_count: usize,
    /// Anzahl behobener Einträge (`fixed`).
    pub fixed_count: usize,
    /// Liste offener betroffener CVE-IDs.
    pub open_cves: Vec<String>,
}

/// Austauschbarer Port zur Auswertung von OpenVEX / CSAF / CycloneDX-VEX.
pub trait VexEvaluator: Send + Sync {
    /// Bewertet ein VEX-Dokument (JSON) für ein Produkt.
    fn evaluate_vex(&self, raw_json: &str) -> Result<VexAssessment, PortError>;
}

// ============================================================================
// 3. DPP & Data-Carrier Ports (austauschbar: QR/SVG, ZPL, EU DPP Registry Proxy)
// ============================================================================

/// Ausgabemedium eines EN-18220-Datenträgers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarrierFormat {
    /// Vektorgrafik (SVG) für Web & Druck.
    QrSvg,
    /// ASCII-Darstellung für Terminal/Diagnose.
    QrUtf8,
}

/// Austauschbarer Port zur Erzeugung physischer/digitaler DPP-Datenträger (EN 18220).
pub trait DataCarrierEncoder: Send + Sync {
    /// Kodiert eine GS1-Digital-Link-URI in das gewünschte Zielformat.
    fn encode_uri(&self, uri: &str, format: CarrierFormat) -> Result<String, PortError>;
}

/// Antwort eines (austauschbaren) EU-DPP-Registry-Proxys (EN 18222).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryLookupResult {
    /// Gefundene EU-Registry-UID.
    pub eu_dpp_registry_uid: Option<String>,
    /// Status im Register (`active`, `not_registered`, `revoked`, `unknown`).
    pub status: String,
    /// Verwendeter Proxy/Endpunkt.
    pub source_endpoint: String,
}

/// Austauschbarer Port / Proxy-Vertrag für das EU DPP Registry (ESPR Art. 13).
pub trait DppRegistryPort: Send + Sync {
    /// Fragt den Registrierungsstatus für eine GTIN ab (über lokalen Cache oder EU-Proxy).
    fn lookup_by_gtin(&self, gtin: &str) -> Result<RegistryLookupResult, PortError>;
}

// ============================================================================
// 4. PPWR & EPR Ports (austauschbar: lokaler Rechner, Länder-Exporter)
// ============================================================================

/// Neutrales Ergebnis einer PPWR-Kartonprüfung über die Port-Grenze.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PackagingEvaluationDto {
    /// Gewählter Karton.
    pub carton_id: String,
    /// Karton-Innenvolumen in cm³ (CR-09: Nachweisgröße für Packplatz & Journal).
    #[serde(default)]
    pub carton_volume_cm3: f64,
    /// Summe der Verkaufsverpackungs-Volumina in cm³ (CR-09).
    #[serde(default)]
    pub products_volume_cm3: f64,
    /// Berechnetes Leervolumen in Prozent.
    pub empty_space_pct: f64,
    /// Erfüllt PPWR Art. 24 (≤ 50 %)?
    pub compliant_art24: bool,
}

/// Austauschbarer Port für Verpackungs- & Leervolumen-Prüfungen.
pub trait PackagingCompliancePort: Send + Sync {
    /// Bewertet das Leervolumen für eine oder mehrere Verkaufsverpackungen im angegebenen Karton.
    fn evaluate_empty_space(
        &self,
        carton_id: &str,
        carton_inner_mm: Option<DimensionsMm>,
        sales_boxes: &[DimensionsMm],
    ) -> Result<PackagingEvaluationDto, PortError>;
}

/// Austauschbarer Port für länderspezifische EPR-Exporte (LUCID, ARA, CITEO, CONAI, BDO, ...).
pub trait EprExporter: Send + Sync {
    /// ISO-2 Zielland (z. B. `DE`, `AT`, `FR`, `IT`).
    fn country_iso2(&self) -> &'static str;

    /// Erzeugt ein meldefähiges Export-Dokument (z. B. CSV/JSON) aus Materialmassen (Materialcode -> Gramm).
    fn export_declaration(
        &self,
        period: &str,
        material_grams: &BTreeMap<String, f64>,
    ) -> Result<String, PortError>;
}

// ============================================================================
// 5. Storage / Vault, Shop-Konnektoren, Privacy/ZK & Interne Proxy-Ports
// ============================================================================

/// Kundenart einer Verpackungsbuchung für nationale EPR-Meldungen (SD-05: Haushalt vs. gewerblich).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EprCustomerType {
    /// Privater Endverbraucher / Haushalt (z. B. LUCID Systembeteiligungspflicht, ARA Haushalt).
    #[default]
    Household,
    /// Gewerblicher Endverbraucher / B2B (z. B. ARA Gewerbe, abweichende Rücknahmepflicht).
    Commercial,
}

/// Einzelbuchung einer Verpackungs-Materialmasse für nationale EPR-Register (SD-05).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EprShipmentRecord {
    /// Optionale Sendungskennung für Idempotenz (`shipment_id` + `material_code` wird nur einmal verbucht).
    #[serde(default)]
    pub shipment_id: Option<String>,
    /// Buchungsdatum oder Periode (`YYYY-MM-DD`).
    pub booked_date: String,
    /// ISO-2 Zielland des Pakets (z. B. `DE`, `AT`, `FR`, `IT`).
    pub destination_country_iso2: String,
    /// EU-Materialcode (z. B. `PAP 20`, `PAP 21`, `LDPE 04`).
    pub material_code: String,
    /// Brutto-Masse in Gramm.
    pub mass_grams: f64,
    /// Kundenart (`household` | `commercial`; Standard: `household`).
    #[serde(default)]
    pub customer_type: EprCustomerType,
    /// Optionaler P-04 Rücknahme-Abzug in Gramm (zurückgenommene Verpackungsmasse).
    #[serde(default)]
    pub takeback_deduction_grams: f64,
}

/// Detaillierte EPR-Mengenauswertung je Land und Materialcode (SD-05 inkl. Haushalt/Gewerbe & P-04 Abzug).
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct EprMaterialBreakdown {
    /// Brutto in Verkehr gebrachte Masse in Gramm.
    pub gross_grams: f64,
    /// Abgezogene Rücknahmemasse in Gramm (P-04).
    pub takeback_deduction_grams: f64,
    /// Meldepflichtige Netto-Masse in Gramm (`max(0, gross - takeback)`).
    pub net_grams: f64,
    /// Brutto-Anteil Haushaltskunden in Gramm.
    pub household_grams: f64,
    /// Brutto-Anteil Gewerbekunden in Gramm.
    pub commercial_grams: f64,
}

/// Öffentliche, datensparsame Projektion für das Storefront-Widget `<cradipa-passport>`.
///
/// **Privacy-Garantie:** Enthält ausschließlich gesetzlich vorgeschriebene öffentliche
/// Produkt-, Sicherheits-, Verpackungs- und Passdaten – niemals Einkaufspreise,
/// Lieferantenbeziehungen, Lagerbestände oder vertrauliche Roh-SBOMs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublicPassportDto {
    /// GTIN / EAN des Produkts.
    pub gtin: String,
    /// Produktname.
    pub product_name: String,
    /// Optionale Hersteller-Artikelnummer.
    pub mpn: Option<String>,
    /// GS1 Digital Link URI.
    pub gs1_digital_link: String,
    /// EN 18220 QR-Code als SVG.
    pub qr_svg: String,
    /// Angefordertes Zielland (`DE`, `AT`, `FR`, `IT`, ...).
    pub country_iso2: String,
    /// Sprache (`de`, `en`, `fr`, `it`, ...).
    pub lang: String,
    /// Aggregierte Compliance-Ampel & Befunde.
    pub policy_decision: PolicyDecision,
    /// Öffentliche CRA-Zusammenfassung.
    pub cra: PublicCraSummary,
    /// Öffentliche DPP-/Batterie-Zusammenfassung.
    pub dpp: PublicDppSummary,
    /// Öffentliche PPWR-/Entsorgungs-Zusammenfassung.
    pub ppwr: PublicPpwrSummary,
    /// Öffentliche GPSR-Pflichtangaben.
    pub gpsr: PublicGpsrSummary,
    /// Optionale EmpCo- & Right-to-Repair-Verbraucherinfos (EU 2024/825, EU 2024/1799).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empco: Option<EmpcoConsumerInfo>,
    /// Optionale EU-Data-Act-IoT-Datenzugangsangaben (EU 2023/2854 Art. 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_act: Option<DataActIotInfo>,
    /// Optionale Angaben zur Maschinenverordnung (EU 2023/1230).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machinery: Option<MachineryRegulationInfo>,
    /// Optionale Einordnung nach der EU-KI-Verordnung (EU 2024/1689).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_act_scope: Option<AiActScope>,
}

/// Revisionssicherer Eintrag im lokalen Compliance-Audit-Log (z. B. Human-Approval,
/// Attestierungs-Widerruf, Lieferantenanfrage oder EPR-Export).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    /// Zeitstempel in UTC (RFC 3339, z. B. `2026-12-21T10:00:00Z`).
    pub timestamp_utc: String,
    /// Handelnde Person oder Systemkennung (z. B. `wolfgang.preier`, `cradipa-edge`).
    pub actor: String,
    /// Maschinenlesbare Aktion (z. B. `human_approval`, `attestation_revoked`, `epr_export`).
    pub action: String,
    /// Optional betroffene Produkt-GTIN.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gtin: Option<String>,
    /// Kurzbeschreibung der durchgeführten Maßnahme.
    pub detail: String,
    /// Optionaler SHA-256-Nachweis-Hash (z. B. EU-DoC oder Attestat-Digest).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_sha256: Option<String>,
}

/// Öffentliche CRA-Angaben für die Produktdetailseite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicCraSummary {
    /// CRA anwendbar?
    pub applicable: bool,
    /// CRA-Kategorie (`default`, `important_class_1`, ...).
    pub category: String,
    /// CE-Kennzeichnung bestätigt?
    pub ce_marked: Option<bool>,
    /// Support-Zeitraum-Ende (`YYYY-MM-DD`).
    pub support_period_end: Option<String>,
    /// Anzahl aktiv ausgenutzter Schwachstellen (KEV).
    pub active_exploited_cves: u32,
    /// Nur kryptografisches Commitment (kein Klartext-SBOM-Leak!).
    pub sbom_commitment_sha256: Option<String>,
}

/// Öffentliche DPP- und Batterie-Angaben für die Produktdetailseite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublicDppSummary {
    /// ESPR/DPP-Status.
    pub espr_scope: String,
    /// EU-DPP-Registry-UID (falls vorhanden).
    pub eu_dpp_registry_uid: Option<String>,
    /// Enthält Batterie?
    pub contains_battery: bool,
    /// Batterie-Typ.
    pub battery_type: Option<String>,
    /// Tragbare Batterie leicht entnehmbar (Art. 11)?
    pub user_replaceable_art11: Option<bool>,
    /// Optionale EPREL-ID.
    pub eprel_id: Option<String>,
    /// Französischer Reparierbarkeitsindex (0–10).
    pub repairability_score_fr: Option<f64>,
    /// Ersatzteilverfügbarkeit in Jahren.
    pub spare_parts_years: Option<u32>,
}

/// Öffentliche PPWR- und Entsorgungsangaben für die Produktdetailseite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PublicPpwrSummary {
    /// Materialcodes der Verkaufsverpackung (z. B. `PAP 21`, `LDPE 04`).
    pub material_codes: Vec<String>,
    /// Länderspezifischer Sortierhinweis für das angeforderte Zielland.
    pub country_sorting_label: Option<String>,
    /// Alle hinterlegten länderspezifischen Sortierhinweise.
    pub all_sorting_labels: BTreeMap<String, String>,
}

/// Öffentliche GPSR-Hersteller- und Sicherheitsangaben.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicGpsrSummary {
    /// Herstellername.
    pub manufacturer_name: String,
    /// Herstellerland (ISO-2).
    pub manufacturer_country: String,
    /// Hersteller-Postanschrift.
    pub manufacturer_address: Option<String>,
    /// Elektronische Kontaktadresse des Herstellers.
    pub manufacturer_contact: Option<String>,
    /// EU-verantwortliche Person (Name, falls Nicht-EU-Hersteller).
    pub eu_responsible_name: Option<String>,
    /// EU-verantwortliche Person (Anschrift).
    pub eu_responsible_address: Option<String>,
    /// EU-verantwortliche Person (elektronischer Kontakt).
    pub eu_responsible_contact: Option<String>,
    /// Warnhinweise in angeforderter Sprache (mit Fallback).
    pub warnings: Vec<String>,
}

/// Austauschbarer Speicher-Port (unabhängige Schnittstelle zwischen DB-Engine/Server und Zugriffen:
/// In-Memory, JSON-Datei, eingebettetes SQLite, künftig PostgreSQL- oder Remote-Vault-Proxy).
pub trait ComplianceVault: Send + Sync {
    /// Kennung des konkreten Speicher-Adapters (z. B. `sqlite-bundled`, `json-file`, `in-memory`).
    fn backend_id(&self) -> &'static str;

    /// Speichert oder aktualisiert ein `ComplianceEnvelope` anhand seiner GTIN.
    fn upsert_envelope(&self, envelope: ComplianceEnvelope) -> Result<(), PortError>;

    /// Liest ein `ComplianceEnvelope` anhand der GTIN.
    fn get_by_gtin(&self, gtin: &str) -> Result<Option<ComplianceEnvelope>, PortError>;

    /// Löscht ein `ComplianceEnvelope` anhand der GTIN (`true` wenn vorhanden).
    fn delete_by_gtin(&self, gtin: &str) -> Result<bool, PortError>;

    /// Listet alle gespeicherten GTINs deterministisch sortiert auf.
    fn list_gtins(&self) -> Result<Vec<String>, PortError>;

    /// Verbucht eine Verpackungs-Materialmasse für nationale EPR-Auswertungen.
    fn record_epr_entry(&self, entry: EprShipmentRecord) -> Result<(), PortError>;

    /// Aggregiert alle meldepflichtigen Netto-EPR-Massen in Gramm (`Zielland -> Materialcode -> Gramm`),
    /// optional gefiltert nach Periodenpräfix (z. B. `"2027"` oder `"2027-02"`).
    fn aggregate_epr_grams(
        &self,
        period_prefix: Option<&str>,
    ) -> Result<BTreeMap<String, BTreeMap<String, f64>>, PortError>;

    /// Detaillierte EPR-Aggregation je Zielland und Materialcode (inkl. Kundenart & P-04 Rücknahme-Abzug).
    fn aggregate_epr_detailed(
        &self,
        period_prefix: Option<&str>,
    ) -> Result<BTreeMap<String, BTreeMap<String, EprMaterialBreakdown>>, PortError> {
        let simple = self.aggregate_epr_grams(period_prefix)?;
        Ok(simple
            .into_iter()
            .map(|(country, mats)| {
                let converted = mats
                    .into_iter()
                    .map(|(mat, grams)| {
                        (
                            mat,
                            EprMaterialBreakdown {
                                gross_grams: grams,
                                takeback_deduction_grams: 0.0,
                                net_grams: grams,
                                household_grams: grams,
                                commercial_grams: 0.0,
                            },
                        )
                    })
                    .collect();
                (country, converted)
            })
            .collect())
    }

    /// Listet alle gespeicherten EPR-Einzelbuchungen (u. a. für 10-Jahres-Backup & Audit-Export).
    fn list_epr_entries(&self) -> Result<Vec<EprShipmentRecord>, PortError> {
        Ok(Vec::new())
    }

    /// Hängt einen unveränderlichen Eintrag an das lokale Compliance-Audit-Log an.
    fn append_audit_entry(&self, _entry: AuditLogEntry) -> Result<(), PortError> {
        Ok(())
    }

    /// Gibt alle gespeicherten Audit-Log-Einträge in chronologischer Einfügereihenfolge zurück.
    fn list_audit_entries(&self) -> Result<Vec<AuditLogEntry>, PortError> {
        Ok(Vec::new())
    }
}

/// Austauschbarer Eingangs-Port für Webshop-/WaWi-/ERP-Kataloge (CSV, JTL, Shopify, Shopware, Woo).
pub trait CatalogSource: Send + Sync {
    /// Kennung der Quelle (z. B. `csv`, `jtl-wawi`, `shopify`, `shopware6`, `woocommerce`).
    fn source_id(&self) -> &'static str;

    /// Lädt Produkt-Envelopes oder Roh-Stammdaten aus dem angebundenen System.
    fn fetch_envelopes(&self) -> Result<Vec<ComplianceEnvelope>, PortError>;
}

/// Verifiziertes Ergebnis einer kryptografischen Compliance-Attestierung.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifiedAttestation {
    /// Signatur und selektive Offenlegungen kryptografisch gültig?
    pub valid: bool,
    /// Kennung des Verifikations-Backends (z. B. `sd-jwt-ed25519`, künftig `zk-sp1`).
    pub verifier_backend: String,
    /// Aussteller-Identität (DID / EUBW).
    pub issuer_did: String,
    /// Geprüfte Produkt-GTIN.
    pub gtin: String,
    /// Verifizierte Compliance-Ampel.
    pub overall: TrafficLight,
    /// Versioniertes Regelpaket der zugrundeliegenden Prüfung.
    pub policy_pack_version: String,
    /// Selektiv offengelegte und gegen `_sd` verifizierte Claims.
    pub disclosed_claims: BTreeMap<String, serde_json::Value>,
    /// Anzahl kryptografisch gebundener, aber bewusst verborgener Claims.
    pub hidden_claim_count: usize,
    /// Optionaler SHA-256 Merkle-Root der lokalen SBOM (ohne Roh-SBOM-Leak).
    pub sbom_merkle_root: Option<String>,
    /// Optionaler SHA-256 Merkle-Root der Verpackungs-BOM.
    pub packaging_merkle_root: Option<String>,
}

/// Austauschbarer Privacy-/Attestierungs-Port (Aussteller-Seite:
/// Stufe 1 SD-JWT/Ed25519/BBS+, Stufe 2 SP1/Noir zkVM oder EUBW-QESeal-Proxy).
pub trait AttestationPort: Send + Sync {
    /// Kennung des kryptografischen Backends.
    fn backend_id(&self) -> &'static str;

    /// DID / Identität des Ausstellers.
    fn issuer_did(&self) -> &str;

    /// Erzeugt ein signiertes öffentliches Compliance-Attestat (ohne interne Rohdaten).
    ///
    /// Über `disclose_claims` kann optional eingeschränkt werden, welche selektiven
    /// Claims offengelegt werden (`None` = alle Standard-Disclosures anhängen).
    fn issue_public_attestation(
        &self,
        envelope: &ComplianceEnvelope,
        decision: &PolicyDecision,
        disclose_claims: Option<&[String]>,
    ) -> Result<String, PortError>;
}

/// Austauschbarer Verifikations-Port (Prüfer-Seite: Edge, Föderations-Node, Browser-WASM, CLI).
pub trait AttestationVerifier: Send + Sync {
    /// Kennung des Verifikations-Backends.
    fn backend_id(&self) -> &'static str;

    /// Prüft ein kryptografisches Attestat (Signatur, Integrität, Selective-Disclosure-Hashes).
    fn verify_attestation(&self, token: &str) -> Result<VerifiedAttestation, PortError>;
}

/// Inhaltsadressierte, signierte Produkt-Compliance-Card im föderierten GTIN Commons (ADR-0004).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedGtinCard {
    /// Deterministischer SHA-256-Hash über den kanonischen Karteninhalt (Content-Addressing).
    pub card_sha256: String,
    /// Produkt-GTIN.
    pub gtin: String,
    /// Kennung der ausstellenden Föderations-Node (z. B. `node-at-1.cradipa.eu`).
    pub origin_node_id: String,
    /// DID / Identität des Ausstellers.
    pub issuer_did: String,
    /// Zeitstempel (RFC 3339 / UTC).
    pub published_at_utc: String,
    /// Öffentlicher Produkt-Compliance-Envelope (ohne Shop-Interna).
    pub envelope: ComplianceEnvelope,
    /// Optionales signiertes SD-JWT-Attestat zur unabhängigen Verifikation.
    pub sd_jwt_attestation: Option<String>,
    /// Gemeldete Widersprüche / Dispute-Hinweise.
    #[serde(default)]
    pub dispute_reasons: Vec<String>,
}

/// Ergebnis der Vertrauens- und Quorum-Auflösung für eine GTIN über mehrere Nodes hinweg.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CommonsResolution {
    /// Angefragte GTIN.
    pub gtin: String,
    /// Beste ausgewählte Card gemäß Trust-Tier-Priorität (`Tier 1 > Tier 2 > Tier 3 > Tier 0`).
    pub recommended_card: Option<SignedGtinCard>,
    /// Anzahl unabhängiger Nodes, die Daten zu dieser GTIN beigetragen haben.
    pub distinct_node_count: usize,
    /// Ist das Community-Quorum (für Tier 3) bzw. eine direkte Signatur (Tier 1/2) erfüllt?
    pub quorum_met: bool,
    /// Alle bekannten Cards zu dieser GTIN (vollständige Transparenz).
    pub all_cards: Vec<SignedGtinCard>,
}

/// Austauschbares Sync-Bündel für die Node-zu-Node-Replikation ohne Blockchain-Overhead.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FederationSyncBundle {
    /// Quell-Node des Sync-Bündels.
    pub source_node_id: String,
    /// Exportierte inhaltsadressierte Cards.
    pub cards: Vec<SignedGtinCard>,
}

/// Austauschbarer Föderations-Port (In-Memory, HTTP-Sync, künftig PostgreSQL oder EDC/Tractus-X-Bridge).
pub trait FederationSyncPort: Send + Sync {
    /// Kennung dieser Föderations-Node.
    fn node_id(&self) -> &str;

    /// Veröffentlicht eine inhaltsadressierte Card lokal (idempotent über `card_sha256`).
    fn publish_card(&self, card: SignedGtinCard) -> Result<bool, PortError>;

    /// Löst alle bekannten Cards zu einer GTIN unter Berücksichtigung von Trust-Tiers & Quorum auf.
    fn resolve_gtin(
        &self,
        gtin: &str,
        community_quorum: usize,
    ) -> Result<CommonsResolution, PortError>;

    /// Markiert eine bestehende Card über ihren Content-Hash als strittig (`Dispute`).
    fn flag_dispute(&self, card_sha256: &str, reason: String) -> Result<bool, PortError>;

    /// Exportiert alle öffentlichen Cards als Sync-Bündel für andere Föderations-Nodes.
    fn export_sync_bundle(&self) -> Result<FederationSyncBundle, PortError>;

    /// Importiert ein Sync-Bündel einer Partner-Node (dedupliziert über `card_sha256`).
    fn import_sync_bundle(&self, bundle: FederationSyncBundle) -> Result<usize, PortError>;
}

/// Art einer eingehenden Sicherheits- oder Produktrückruf-Meldung.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    /// Aktiv ausgenutzte Schwachstelle (KEV – löst CRA Art. 14 24h-Frist aus!).
    ActivelyExploitedVulnerability,
    /// Bekannte, noch nicht aktiv ausgenutzte Schwachstelle (CVE).
    KnownVulnerability,
    /// Physischer Produktrückruf / Warnung (EU Safety Gate / GPSR).
    ProductSafetyRecall,
}

/// Normalisierte Sicherheits- oder Rückrufmeldung über alle Feed-Quellen hinweg
/// (CSAF 2.0/2.1, OpenVEX, CISA/ENISA KEV, EU Safety Gate).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityOrSafetyAlert {
    /// Eindeutige Kennung (z. B. `CVE-2026-41234` oder `A12/01420/26`).
    pub alert_id: String,
    /// Quellsystem (`csaf-2.0`, `openvex-0.2`, `enisa-kev`, `eu-safety-gate`).
    pub source: String,
    /// Klassifizierung der Meldung.
    pub kind: AlertKind,
    /// Direkt betroffene GTINs.
    #[serde(default)]
    pub affected_gtins: Vec<String>,
    /// Betroffene Hersteller-Artikelnummern (MPNs).
    #[serde(default)]
    pub affected_mpns: Vec<String>,
    /// VEX-Status (`affected`, `not_affected`, `fixed`, `under_investigation`).
    pub vex_status: String,
    /// Veröffentlichungszeitpunkt (RFC 3339 / UTC).
    pub published_at_utc: String,
    /// Kurzbeschreibung des Risikos.
    pub summary: String,
    /// Optionaler Link zum offiziellen Advisory / Rückruf.
    pub advisory_uri: Option<String>,
}

/// Treffer beim lokalen Abgleich eines Shop-Produkts gegen einen Advisory-/Rückruf-Feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitoringMatch {
    /// Betroffene Produkt-GTIN aus dem lokalen Vault.
    pub gtin: String,
    /// Produktname.
    pub product_name: String,
    /// Rechtliche Rolle des Webshops für dieses Produkt.
    pub shop_role: String,
    /// Zugrundeliegende Meldung.
    pub alert: SecurityOrSafetyAlert,
    /// Ist eine aktive Meldung über die ENISA Single Reporting Platform (24h/72h) erforderlich?
    pub enisa_srp_required: bool,
    /// Konkrete rollenbasierte Handlungsanweisung für den Shopbetreiber.
    pub recommended_action: String,
}

/// Meldestufe gemäß CRA Art. 14 (ENISA Single Reporting Platform).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnisaReportStage {
    /// Frühwarnung binnen 24 Stunden ab Kenntniserlangung.
    EarlyWarning24h,
    /// Schwachstellen-/Vorfallmeldung binnen 72 Stunden.
    Notification72h,
    /// Abschlussbericht binnen 14 Tagen (Schwachstelle) bzw. 1 Monat (Vorfall).
    FinalReport14d,
}

/// Strukturierter Export-Entwurf für die ENISA Single Reporting Platform (CRA Art. 14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnisaSrpReportDraft {
    /// Meldestufe.
    pub stage: EnisaReportStage,
    /// Zeitpunkt der Kenntniserlangung (UTC, RFC 3339).
    pub detected_at_utc: String,
    /// Gesetzliche Frist Frühwarnung (+24h UTC).
    pub deadline_early_warning_24h_utc: String,
    /// Gesetzliche Frist Meldung (+72h UTC).
    pub deadline_notification_72h_utc: String,
    /// Gesetzliche Frist Abschlussbericht (+14 Tage UTC).
    pub deadline_final_14d_utc: String,
    /// Betroffene GTIN.
    pub product_gtin: String,
    /// Produktname.
    pub product_name: String,
    /// Optionale MPN.
    pub mpn: Option<String>,
    /// Meldepflichtiges Unternehmen.
    pub reporting_entity_name: String,
    /// Sitzland des meldenden Unternehmens (ISO-2).
    pub reporting_entity_country: String,
    /// CVE- oder Vorfallskennung.
    pub vulnerability_id: String,
    /// Aktiv ausgenutzt?
    pub actively_exploited: bool,
    /// Betroffene EU-Mitgliedstaaten (ISO-2).
    pub affected_member_states: Vec<String>,
    /// Sachverhalts-Zusammenfassung.
    pub summary: String,
}

/// Austauschbarer Port für externe/lokale Schwachstellen- & Rückruf-Feeds
/// (CSAF 2.0/2.1, OpenVEX, OSV.dev-Proxy, CISA/ENISA KEV, EU Safety Gate).
pub trait AdvisoryFeedSource: Send + Sync {
    /// Eindeutige Kennung des Feed-Adapters.
    fn feed_id(&self) -> &str;

    /// Liefert normalisierte Sicherheits- und Rückrufmeldungen.
    fn fetch_alerts(&self) -> Result<Vec<SecurityOrSafetyAlert>, PortError>;
}

/// Austauschbarer Port zur Erzeugung behördlicher Melde-Entwürfe
/// (ENISA SRP JSON-Export, künftig CERT-Bund / CERT.at / NCSC-NL Proxy).
pub trait IncidentReportExporter: Send + Sync {
    /// Kennung des Export-Adapters.
    fn exporter_id(&self) -> &'static str;

    /// Erzeugt einen fristberechneten ENISA-SRP-Entwurf (24h / 72h / 14d) nach CRA Art. 14.
    fn build_enisa_draft(
        &self,
        envelope: &ComplianceEnvelope,
        alert: &SecurityOrSafetyAlert,
        detected_at_utc: &str,
        stage: EnisaReportStage,
        affected_member_states: Vec<String>,
    ) -> Result<EnisaSrpReportDraft, PortError>;
}

/// Generischer interner Proxy-Port für austauschbare externe Dienste
/// (z. B. EPREL, EU Safety Gate, ENISA-SRP-Bridge, EDC/Tractus-X oder optionale KI-Wissens-Node).
pub trait ExternalProxyPort: Send + Sync {
    /// Eindeutiger Name des gekapselten externen Dienstes.
    fn service_name(&self) -> &'static str;

    /// Sendet eine strukturierte JSON-Anfrage über den Proxy-Adapter und liefert JSON zurück.
    fn invoke(
        &self,
        operation: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, PortError>;
}

// ============================================================================
// 8. Stufe-2 Zero-Knowledge & WASM-Verifikations-Ports (ADR-0003 / ADR-0013)
// ============================================================================

/// Unterstützte Privacy-Preserving Beweisschaltungen (Guest-Programme für Commit-and-Prove / SP1 / Noir).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZkCircuitKind {
    /// Beweist SBOM-/VEX-Konformität (0 aktive KEVs) gegen ein SBOM-Merkle-Commitment ohne Offenlegung der SBOM.
    SbomVexCompliance,
    /// Beweist PPWR Art. 24 Leervolumen-Konformität über ein ganzes Versand-Batch ohne Offenlegung einzelner Pakete.
    PpwrArt24BatchCompliance,
}

/// Private SBOM-Komponente im lokalen Prover-Witness (verlässt niemals den Händler).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkSbomComponentInput {
    /// Komponentenname.
    pub name: String,
    /// Version.
    pub version: String,
    /// Optionale Package URL (PURL).
    pub purl: Option<String>,
    /// Optionale SHA-256-Prüfsumme.
    pub sha256: Option<String>,
}

/// Privates VEX-Statement im lokalen Prover-Witness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZkVexStatementInput {
    /// CVE-Kennung.
    pub cve_id: String,
    /// OpenVEX-Status (`affected`, `not_affected`, `fixed`, `under_investigation`).
    pub status: String,
}

/// Privater Witness für die CRA SBOM-/VEX-Beweisschaltung (bleibt 100 % lokal).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomVexProofWitness {
    /// Produkt-GTIN.
    pub gtin: String,
    /// Geheime SBOM-Komponentenliste.
    pub components: Vec<ZkSbomComponentInput>,
    /// Zugehörige VEX-Aussagen.
    pub vex_statements: Vec<ZkVexStatementInput>,
    /// Öffentliche Liste aktiv ausgenutzter KEV-CVEs zum Prüfzeitpunkt.
    pub active_kev_cves: Vec<String>,
}

/// Öffentliche, datensparsame Ausgaben der SBOM-/VEX-Beweisschaltung.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomVexPublicOutputs {
    /// Produkt-GTIN.
    pub gtin: String,
    /// Kanonischer SHA-256 Merkle-Root der privaten SBOM.
    pub sbom_merkle_root_sha256: String,
    /// SHA-256-Digest der verwendeten KEV-Liste.
    pub kev_feed_digest_sha256: String,
    /// Anzahl tatsächlich wirksamer, aktiv ausgenutzter Schwachstellen nach VEX-Filterung.
    pub active_exploited_cve_count: u32,
    /// `true`, wenn keine aktiv ausgenutzte Schwachstelle vorliegt (`== 0`).
    pub compliant_no_active_kev: bool,
    /// Grobes Größenband der Komponentenanzahl (z. B. `"1-9"`, `"10-99"`, `"100+"`) statt exakter Architektur.
    pub component_count_band: String,
}

/// Privates Einzelpaket im PPWR-Batch-Witness (bleibt 100 % lokal).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PpwrShipmentWitnessItem {
    /// Innenmaße des Versandkartons (mm).
    pub carton_inner_mm: DimensionsMm,
    /// Außenmaße der enthaltenen Verkaufsverpackungen (mm).
    pub sales_boxes_mm: Vec<DimensionsMm>,
}

/// Privater Witness für die PPWR-Art.-24-Batch-Beweisschaltung (bleibt 100 % lokal).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PpwrBatchProofWitness {
    /// Meldezeitraum (z. B. `"2027-Q1"`).
    pub period_id: String,
    /// Einzelne Versandvorgänge (werden niemals offengelegt).
    pub shipments: Vec<PpwrShipmentWitnessItem>,
}

/// Öffentliche, datensparsame Ausgaben der PPWR-Art.-24-Batch-Beweisschaltung.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PpwrBatchPublicOutputs {
    /// Meldezeitraum.
    pub period_id: String,
    /// Kanonisches SHA-256 Merkle-Commitment über das private Versand-Batch.
    pub batch_commitment_sha256: String,
    /// Grobes Mengenband der Sendungen (z. B. `"1-99"`, `"100-999"`, `"1000+"`), schützt Umsatzzahlen.
    pub shipment_count_band: String,
    /// `true`, wenn sämtliche Sendungen die 50-%-Leervolumen-Grenze nach PPWR Art. 24 einhalten.
    pub all_compliant_art24: bool,
    /// Höchste beobachtete Leervolumen-Quote im Batch in Basispunkten (`5000` = `50.00 %`).
    pub max_empty_space_bps: u32,
    /// Anteil konformer Sendungen in Basispunkten (`10000` = `100.00 %`).
    pub compliant_ratio_bps: u32,
}

/// Austauschbarer Beweis-Umschlag (kompatibel zu Commit-and-Prove, SP1 Groth16/PLONK & Noir UltraHonk).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZkProofEnvelope {
    /// Verwendetes Beweissystem (z. B. `"cradipa-commit-ed25519-v1"`, künftig `"sp1-groth16-v1"`).
    pub proof_system: String,
    /// Ausgeführte Beweisschaltung.
    pub circuit: ZkCircuitKind,
    /// SHA-256-Verifikationsschlüssel (vkey) des deterministischen Guest-Programms.
    pub program_vkey_sha256: String,
    /// Aussteller-Identität (DID / EUBW).
    pub issuer_did: String,
    /// Öffentliche, datensparsame Beweis-Ausgaben (JSON).
    pub public_outputs: serde_json::Value,
    /// Base64url-kodierter kryptografischer Beweis bzw. Signatur-Nachweis.
    pub proof_b64: String,
    /// Erstellungszeitpunkt (RFC 3339 / UTC).
    pub created_at_utc: String,
}

/// Ergebnis der unabhängigen Beweis-Verifikation (Edge, Browser-WASM, CLI).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ZkVerificationReport {
    /// Ist der Beweis kryptografisch gültig?
    pub valid: bool,
    /// Beweissystem.
    pub proof_system: String,
    /// Geprüfte Schaltung.
    pub circuit: ZkCircuitKind,
    /// Verifikationsschlüssel des Guest-Programms.
    pub program_vkey_sha256: String,
    /// Aussteller-Identität.
    pub issuer_did: String,
    /// Geprüfte öffentliche Ausgaben.
    pub public_outputs: serde_json::Value,
}

/// Austauschbarer Prover-Port (Stufe 2a Commit-and-Attest <-> Stufe 2b SP1 zkVM / Noir).
pub trait ZkProverPort: Send + Sync {
    /// Kennung des Prover-Backends.
    fn backend_id(&self) -> &'static str;

    /// Erzeugt einen datensparsamen CRA-SBOM-/VEX-Konformitätsbeweis.
    fn prove_sbom_vex(
        &self,
        witness: &SbomVexProofWitness,
        created_at_utc: &str,
    ) -> Result<ZkProofEnvelope, PortError>;

    /// Erzeugt einen datensparsamen PPWR-Art.-24-Batch-Konformitätsbeweis.
    fn prove_ppwr_batch(
        &self,
        witness: &PpwrBatchProofWitness,
        created_at_utc: &str,
    ) -> Result<ZkProofEnvelope, PortError>;
}

/// Austauschbarer Verifier-Port (Edge, Föderation, Browser-WASM, CLI `cradipa-verify`).
pub trait ZkVerifierPort: Send + Sync {
    /// Kennung des Verifier-Backends.
    fn backend_id(&self) -> &'static str;

    /// Verifiziert einen [`ZkProofEnvelope`] kryptografisch ohne Zugriff auf private Zeugen.
    fn verify_proof(&self, proof: &ZkProofEnvelope) -> Result<ZkVerificationReport, PortError>;
}

// ============================================================================
// 9. EUBW / eIDAS-2.0 & DID Trust-Anchor-Auflösung (WP 3.3 / ADR-0014)
// ============================================================================

/// Vertrauensniveau eines kryptografischen Trust-Anchors gemäß eIDAS 2.0 / EUBW.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EidasAssuranceLevel {
    /// Qualifiziertes elektronisches Unternehmenssiegel über EU Trusted List / EUBW (höchstes Niveau).
    EubwQesealHigh,
    /// Verifizierte Unternehmens-Domain via `did:web` (`/.well-known/did.json`).
    DidWebVerified,
    /// Selbst-adressierter öffentlicher Schlüssel (`did:key:ed25519:...`).
    SelfAssertedDidKey,
}

/// Aufgelöster Trust-Anchor für einen Hersteller, Einführer oder eine Föderations-Node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAnchorRecord {
    /// Dezentrale Kennung (z. B. `did:web:avm.de` oder `did:eubw:at:fn123456a`).
    pub did: String,
    /// Juristischer Name des Unternehmens.
    pub legal_name: String,
    /// Sitzland (ISO-3166-1 Alpha-2).
    pub country_iso2: String,
    /// eIDAS-2.0-/Vertrauensstufe.
    pub assurance_level: EidasAssuranceLevel,
    /// Öffentlicher Ed25519-Schlüssel (64 Hex-Zeichen / 32 Bytes).
    pub public_key_ed25519_hex: String,
    /// Optionale Referenz auf EU Trusted List (LOTL) oder `/.well-known/did.json`.
    pub trusted_list_uri: Option<String>,
    /// Widerrufsstatus (`true` = Zertifikat/Siegel widerrufen -> Verifikation zwingend ablehnen!).
    pub revoked: bool,
}

/// Austauschbarer Port zur Auflösung von EUBW-/eIDAS-2.0- und DID-Trust-Anchors
/// (Statischer LOTL-Cache, `did:web`-Proxy oder produktive EU Trusted List API).
pub trait TrustAnchorResolverPort: Send + Sync {
    /// Kennung des Resolver-Adapters.
    fn resolver_id(&self) -> &'static str;

    /// Löst einen Trust-Anchor anhand seiner DID auf (`None`, wenn unbekannt).
    fn resolve_anchor(&self, did: &str) -> Result<Option<TrustAnchorRecord>, PortError>;
}

// ============================================================================
// 10. Transparenz-Log- & Siegel-Anker-Port (SD-08 / ADR-0016)
// ============================================================================

/// Mindest-Aufbewahrungsdauer für Compliance-Siegel in Jahren (CRA H-09: 10 Jahre; deckt 7 Jahre BAO/UGB ab).
pub const DEFAULT_SEAL_MIN_RETENTION_YEARS: u16 = 10;

/// Aufbewahrungs- & Unveränderlichkeits-Vorgabe für einen externen Siegel-Anker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealRetentionPolicy {
    /// Mindest-Aufbewahrungsdauer in Jahren (Standard: 10 Jahre gemäß CRA H-09).
    pub min_retention_years: u16,
    /// Unlöschbare WORM-/Object-Lock-Ablage erforderlich?
    pub worm_required: bool,
}

impl Default for SealRetentionPolicy {
    fn default() -> Self {
        Self {
            min_retention_years: DEFAULT_SEAL_MIN_RETENTION_YEARS,
            worm_required: true,
        }
    }
}

/// Einzelner Nachweis-Hash (SHA-256), der ohne Klartext-Daten im Transparenz-Log verankert wird.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealHashEntry {
    /// 64-stelliger SHA-256-Hex-Hash (Kleinbuchstaben) des zu siegelnden Artefakts.
    pub hash_sha256: String,
    /// Art des Nachweises (z. B. `cce_envelope`, `sbom_commitment`, `sd_jwt`, `zk_proof`, `epr_summary`, `enisa_draft`).
    pub artifact_kind: String,
    /// Optionale interne Referenz (z. B. GTIN, Zeitraum oder Vorgangs-ID – niemals personenbezogene Daten).
    #[serde(default)]
    pub reference: Option<String>,
}

/// Bündel-Anfrage zur Einreichung von Hashes bei einem austauschbaren Siegel-/Transparenz-Anker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealSubmitRequest {
    /// Einzureichende Hashes (bei `ppc-sealservice` API v1 bis zu 1 000 Hashes pro Anfrage).
    pub entries: Vec<SealHashEntry>,
    /// Gewünschte Mindest-Aufbewahrungsfrist (Standard: 10 Jahre CRA).
    #[serde(default)]
    pub retention: SealRetentionPolicy,
}

/// Quittung für einen einzelnen im Transparenz-Log angenommenen Hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealReceipt {
    /// Eingereichter SHA-256-Hash.
    pub hash_sha256: String,
    /// Optionale Blatt-Position im Transparenz-Log (C2SP `tlog-tiles`).
    #[serde(default)]
    pub log_index: Option<u64>,
    /// Optionaler signierter Log-Checkpoint (`signed-note`).
    #[serde(default)]
    pub checkpoint: Option<String>,
    /// Zeitpunkt der Annahme (RFC 3339 / UTC).
    pub accepted_at_utc: String,
}

/// Antwort eines austauschbaren Siegel-/Transparenz-Ankers auf [`TransparencySealPort::submit_hashes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealSubmitResponse {
    /// Kennung des verwendeten Adapters (z. B. `ppc-sealservice-v1`, `noop-local`).
    pub anchor_id: String,
    /// Anzahl angenommener Hashes.
    pub accepted_count: usize,
    /// Einzelquittungen.
    pub receipts: Vec<SealReceipt>,
}

/// Unabhängig prüfbarer Einschluss- und Zeitnachweis (kompatibel zu `ppc-nachweis/1` & C2SP `tlog-tiles`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealProofRecord {
    /// Formatkennung (z. B. `ppc-nachweis/1` oder `c2sp-tlog-tiles/1`).
    pub format: String,
    /// Verankerter SHA-256-Hash (64 Zeichen hex).
    pub hash_sha256: String,
    /// Log-Ursprung (z. B. `seals.ppc.at/log/v1`).
    pub log_origin: String,
    /// Größe des Merkle-Baums zum Checkpoint-Zeitpunkt.
    pub tree_size: u64,
    /// Position dieses Eintrags im Baum (`0 <= leaf_index < tree_size`).
    pub leaf_index: u64,
    /// Merkle-Einschlusspfad (SHA-256-Hashes in Hex).
    #[serde(default)]
    pub inclusion_proof_hashes: Vec<String>,
    /// Signierter Checkpoint im C2SP-`signed-note`-Format.
    pub checkpoint_signed_note: String,
    /// Optionale klassische Ed25519-Signatur (Hex).
    #[serde(default)]
    pub ed25519_sig_hex: Option<String>,
    /// Optionale Post-Quanten-Signatur ML-DSA-65 (Hex, hybrides PQC-Siegel gemäß CR-03).
    #[serde(default)]
    pub ml_dsa_65_sig_hex: Option<String>,
    /// Optionales qualifiziertes RFC-3161-Zeitstempel-Token (Base64).
    #[serde(default)]
    pub rfc3161_timestamp_b64: Option<String>,
    /// Garantierte WORM-Aufbewahrungsfrist (RFC 3339 / UTC, mindestens +10 Jahre bei CRA).
    #[serde(default)]
    pub retention_until_utc: Option<String>,
}

/// Ergebnis der unabhängigen Prüfung eines [`SealProofRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealVerificationOutcome {
    /// Ist der Nachweis strukturell und kryptografisch gültig?
    pub valid: bool,
    /// Kennung des prüfenden Adapters.
    pub anchor_id: String,
    /// Geprüfter SHA-256-Hash.
    pub hash_sha256: String,
    /// Log-Ursprung.
    pub log_origin: String,
    /// Enthält der Nachweis eine hybride Post-Quanten-Signatur (Ed25519 + ML-DSA-65)?
    pub pqc_hybrid_present: bool,
    /// Kurzbeschreibung des Prüfergebnisses.
    pub detail: String,
}

/// Austauschbarer, anbieterneutraler Port für externe Transparenz-Logs & Zeitstempel-Siegel (SD-08).
///
/// Ermöglicht die herstellerunabhängige Anbindung von `ppc-sealservice` (`seals.ppc.at`, API v1),
/// Sigstore Rekor, OpenTimestamps, lokalen WORM-Ankern oder `NoOpSealAnchor` – ohne Klartext-Daten
/// aus CRADiPa herauszugeben (ausschließlich SHA-256-Hashes).
pub trait TransparencySealPort: Send + Sync {
    /// Eindeutige Kennung des konkreten Siegel-Adapters (z. B. `ppc-sealservice-v1`, `noop-seal-anchor`).
    fn anchor_id(&self) -> &'static str;

    /// Reicht einen oder mehrere SHA-256-Hashes zur unveränderlichen Verankerung ein.
    fn submit_hashes(&self, request: &SealSubmitRequest) -> Result<SealSubmitResponse, PortError>;

    /// Ruft den Einschluss- und Zeitnachweis zu einem eingereichten SHA-256-Hash ab.
    fn fetch_proof(&self, hash_sha256: &str) -> Result<Option<SealProofRecord>, PortError>;

    /// Prüft einen abgerufenen Nachweis unabhängig auf Gültigkeit und Integrität.
    fn verify_proof(&self, proof: &SealProofRecord) -> Result<SealVerificationOutcome, PortError>;
}

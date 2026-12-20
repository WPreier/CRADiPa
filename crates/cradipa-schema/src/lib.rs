// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! Normatives Rust-Datenmodell für das **CRADiPa Compliance Envelope (CCE v0.2, rückwärtskompatibel zu v0.1)**.
//!
//! Verknüpft CRA (SBOM/VEX/CE), Digitalen Produktpass (ESPR/BatterieVO/EN 18219),
//! PPWR (Verpackungs-BOM/EPR), GPSR sowie die 2026/2027-Erweiterungen (EmpCo/R2R,
//! EU Data Act, MaschinenVO EU 2023/1230, KI-VO, RED-DA EN 18031 und menschliche Freigabe)
//! in einer strikt typisierten Struktur.

pub mod gtin;

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Aktuelle CCE-Schema-Version (`0.2.0`).
pub const CCE_VERSION: &str = "0.2.0";

/// Weiterhin vollständig unterstützte Vorgänger-Schema-Version (`0.1.0`).
pub const CCE_VERSION_V01: &str = "0.1.0";

/// Alle von diesem Schema-Crate unterstützten CCE-Versionen.
pub const SUPPORTED_CCE_VERSIONS: &[&str] = &[CCE_VERSION_V01, CCE_VERSION];

/// Fehler bei der Validierung eines `ComplianceEnvelope`.
#[derive(Debug, Error)]
pub enum SchemaError {
    /// Ungültige Schema-Version.
    #[error(
        "Nicht unterstützte envelope_version '{0}', erwartet '{CCE_VERSION_V01}' oder '{CCE_VERSION}'"
    )]
    UnsupportedVersion(String),
    /// Ungültiges URN-Präfix der Envelope-ID.
    #[error("Envelope-ID '{0}' muss mit 'urn:cradipa:cce:' beginnen")]
    InvalidEnvelopeId(String),
    /// Ungültiges GTIN-Format.
    #[error("Ungültiges GTIN-Format: '{0}'")]
    InvalidGtinFormat(String),
    /// Falsche GS1-Prüfziffer.
    #[error("Ungültige GS1-Prüfziffer für GTIN '{gtin}': erwartet {expected}, gefunden {actual}")]
    InvalidGtinChecksum {
        /// Geprüfte GTIN.
        gtin: String,
        /// Erwartete GS1-Prüfziffer.
        expected: u8,
        /// Gefundene Prüfziffer.
        actual: u8,
    },
    /// Nicht-EU-Hersteller ohne EU-verantwortliche Person.
    #[error("Nicht-EU-Hersteller ({country}) erfordert eine EU-verantwortliche Person (GPSR/CRA)")]
    MissingEuResponsiblePerson {
        /// ISO-2-Ländercode des Herstellers.
        country: String,
    },
    /// Ungültige Verpackungsabmessungen oder -masse.
    #[error("Ungültiger Verpackungswert: {0}")]
    InvalidPackagingValue(String),
    /// Unvollständiger oder ungültiger menschlicher Freigabe-Nachweis.
    #[error("Ungültiger Freigabe-Datensatz (human_approval): {0}")]
    InvalidApproval(String),
}

/// Hauptcontainer: CRADiPa Compliance Envelope (CCE v0.2, kompatibel zu v0.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComplianceEnvelope {
    /// SemVer der Envelope-Spezifikation (`0.1.0` oder `0.2.0`).
    pub envelope_version: String,
    /// Eindeutige URN (`urn:cradipa:cce:...`).
    pub id: String,
    /// Produktidentifikation nach EN 18219 / GS1.
    pub product_identity: ProductIdentity,
    /// Hersteller und EU-verantwortliche Person.
    pub economic_operators: EconomicOperators,
    /// CRA Cybersicherheits-, SBOM- & VEX-Metadaten.
    pub cra_digital_security: CraDigitalSecurity,
    /// ESPR/DPP, BatterieVO, EPREL und WEEE.
    pub dpp_physical_circularity: DppPhysicalCircularity,
    /// PPWR Verkaufsverpackung, Maße und Sortierhinweise.
    pub ppwr_packaging: PpwrPackaging,
    /// GPSR Sicherheitshinweise.
    pub gpsr_safety: GpsrSafety,
    /// Vertrauensstufe, VC und optionaler ZK-Proof.
    pub trust_and_proofs: TrustAndProofs,
    /// Optionaler menschlicher Freigabe-Nachweis für Tier-0-/Tier-3-Entwürfe (CCE v0.2 / R-07).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub human_approval: Option<HumanApprovalRecord>,
    /// Optionale Verbraucherangaben nach EmpCo (EU 2024/825) und Right-to-Repair (EU 2024/1799).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empco_consumer_info: Option<EmpcoConsumerInfo>,
    /// Optionale Angaben nach EU Data Act (EU 2023/2854 Art. 3 Abs. 1) für vernetzte Produkte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_act_iot: Option<DataActIotInfo>,
    /// Optionale Angaben zur Maschinenverordnung (EU 2023/1230, ab 20.01.2027).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machinery_reg_2023_1230: Option<MachineryRegulationInfo>,
    /// Optionale KI-VO-Einordnung (EU 2024/1689).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_act_scope: Option<AiActScope>,
    /// Optionale Bestätigung der BatterieVO-Art.-48-Sorgfaltspflicht (Stichtag 18.08.2027).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub battery_due_diligence_2027_08: Option<bool>,
    /// Optionale Bestätigung der RED-DA-Übergangskonformität (EN 18031 bis 11.12.2027).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub red_da_en18031_compliant: Option<bool>,
}

impl ComplianceEnvelope {
    /// Führt strukturelle und regulatorische Basis-Validierungen am Envelope durch.
    pub fn validate(&self) -> Result<(), SchemaError> {
        if !SUPPORTED_CCE_VERSIONS.contains(&self.envelope_version.as_str()) {
            return Err(SchemaError::UnsupportedVersion(
                self.envelope_version.clone(),
            ));
        }
        if !self.id.starts_with("urn:cradipa:cce:") {
            return Err(SchemaError::InvalidEnvelopeId(self.id.clone()));
        }
        gtin::validate_gtin(&self.product_identity.gtin)?;

        for comp in &self.ppwr_packaging.sales_packaging_components {
            if comp.mass_grams <= 0.0 || !comp.mass_grams.is_finite() {
                return Err(SchemaError::InvalidPackagingValue(format!(
                    "Masse für Material '{}' muss > 0 sein",
                    comp.material_code
                )));
            }
        }
        if let Some(dims) = &self.ppwr_packaging.dimensions_mm
            && !dims.is_valid()
        {
            return Err(SchemaError::InvalidPackagingValue(
                "Abmessungen (l, w, h) müssen > 0 sein".to_string(),
            ));
        }
        if let Some(approval) = &self.human_approval {
            if approval.approved_by.trim().is_empty() {
                return Err(SchemaError::InvalidApproval(
                    "approved_by darf nicht leer sein".to_string(),
                ));
            }
            if approval.approved_at_utc.trim().is_empty() {
                return Err(SchemaError::InvalidApproval(
                    "approved_at_utc darf nicht leer sein".to_string(),
                ));
            }
        }

        Ok(())
    }

    /// Prüft, ob für einen Nicht-EU-Hersteller eine EU-verantwortliche Person hinterlegt ist (GPSR Art. 19 / CRA Art. 19).
    pub fn validate_eu_responsible_person(&self) -> Result<(), SchemaError> {
        if !is_eu_eea_country(&self.economic_operators.manufacturer.country_iso2)
            && self.economic_operators.eu_responsible_person.is_none()
        {
            return Err(SchemaError::MissingEuResponsiblePerson {
                country: self.economic_operators.manufacturer.country_iso2.clone(),
            });
        }
        Ok(())
    }
}

/// Produktidentifikation nach GS1 und EN 18219.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProductIdentity {
    /// GS1 GTIN / EAN (8/12/13/14 Ziffern).
    pub gtin: String,
    /// Produktbezeichnung.
    pub name: String,
    /// Hersteller-Artikelnummer (MPN).
    pub mpn: Option<String>,
    /// GS1 Digital Link URI.
    pub gs1_digital_link: Option<String>,
    /// Granularität nach EN 18219.
    pub granularity: Granularity,
    /// Unique Registration Identifier im EU DPP Registry.
    pub eu_dpp_registry_uid: Option<String>,
    /// Rechtliche Rolle des Webshops für dieses Produkt.
    pub shop_role: ShopRole,
}

/// EN 18219 Granularitätsstufen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Granularity {
    /// Modellebene.
    Model,
    /// Chargenebene.
    Batch,
    /// Einzelstück / Seriennummer.
    Item,
}

/// Rechtliche Rolle des Webshop-Betreibers je SKU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShopRole {
    /// Reiner EU-Händler.
    Distributor,
    /// EU-Einführer (Direktbezug außerhalb der EU).
    Importer,
    /// Eigenmarke / White-Label (Quasi-Hersteller nach CRA Art. 21).
    ManufacturerOwnBrand,
    /// Fulfillment-Dienstleister.
    Fulfillment,
}

/// Wirtschaftsakteure (Hersteller und EU-Verantwortlicher).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EconomicOperators {
    /// Hersteller.
    pub manufacturer: EconomicOperator,
    /// EU-verantwortliche Person / Einführer (Pflicht bei Nicht-EU-Hersteller).
    pub eu_responsible_person: Option<EconomicOperator>,
}

/// Stammdaten eines Wirtschaftsakteurs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EconomicOperator {
    /// Firmen- oder Markenname.
    pub name: String,
    /// ISO-3166-1 Alpha-2 Ländercode (z. B. `DE`, `AT`, `CN`).
    pub country_iso2: String,
    /// Postanschrift.
    pub postal_address: Option<String>,
    /// Elektronische Kontaktadresse (E-Mail oder Kontakt-URL).
    pub electronic_address: Option<String>,
    /// Optionale DID / EUBW-Identität.
    pub eubw_did: Option<String>,
}

/// CRA-Cybersicherheitsdaten.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CraDigitalSecurity {
    /// Fällt das Produkt unter den CRA?
    pub applicable: bool,
    /// CRA-Risikokategorie (Default, Annex III Class I/II, Annex IV Critical).
    pub category: CraCategory,
    /// Liegt eine CE-Kennzeichnung vor?
    pub ce_marked: Option<bool>,
    /// Referenz auf EU-Konformitätserklärung.
    pub eu_doc_ref: Option<DocumentRef>,
    /// Ende des Sicherheits-Support-Zeitraums (`YYYY-MM-DD`).
    pub support_period_end: Option<String>,
    /// Kryptografisches Commitment auf lokale/private SBOM.
    pub sbom_commitment: Option<SbomCommitment>,
    /// Aktueller VEX-/Schwachstellenstatus.
    pub vex_status: VexStatus,
}

/// CRA-Produktkategorien.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CraCategory {
    /// Nicht vom CRA erfasst (z. B. passives Kabel).
    NotApplicable,
    /// Grenzfall, manuelle Prüfung erforderlich.
    BoundaryReview,
    /// Standard-Kategorie (Selbstbewertung Modul A).
    Default,
    /// Annex III Klasse I (z. B. Router, Switch, Smart-Lock, Sicherheitskamera).
    #[serde(rename = "important_class_1")]
    ImportantClass1,
    /// Annex III Klasse II (z. B. Firewall, Hypervisor, PKI).
    #[serde(rename = "important_class_2")]
    ImportantClass2,
    /// Annex IV Kritische Produkte (z. B. Smart Meter Gateway, HSM).
    Critical,
}

/// Referenz auf ein verifiziertes Dokument (URI + optionaler SHA-256-Hash).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DocumentRef {
    /// Optionaler SHA-256-Hash (Hex, 64 Zeichen).
    pub sha256: Option<String>,
    /// URI zum Dokument.
    pub uri: String,
}

/// Privacy-Preserving Commitment auf eine SBOM (ohne Klartext-Inhalt).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SbomCommitment {
    /// SBOM-Format (`CycloneDX-1.6`, `CycloneDX-1.7`, `SPDX-3.0.1`).
    pub standard: String,
    /// SHA-256 Merkle-Root der SBOM.
    pub merkle_root_sha256: String,
    /// Offenlegungsmodus (`public`, `local_private_vc`, `local_private_zk_ready`).
    pub disclosure_mode: String,
}

/// VEX- und Schwachstellen-Status.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VexStatus {
    /// Verwendeter VEX/Advisory-Standard.
    pub standard: String,
    /// Zeitstempel des letzten Abgleichs (RFC 3339).
    pub last_checked: Option<String>,
    /// Anzahl bekannter aktiv ausgenutzter Schwachstellen (KEV).
    pub active_exploited_cves: u32,
    /// Optionaler CSAF/VEX-Provider-Feed.
    pub advisory_feed_uri: Option<String>,
}

/// Physische Zirkularitäts-, ESPR- und Batteriedaten.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DppPhysicalCircularity {
    /// ESPR/DPP-Geltungsstatus.
    pub espr_scope: EsprScope,
    /// Batterieverordnung (EU 2023/1542).
    pub battery_regulation: BatteryRegulationInfo,
    /// Optionale EPREL-Registrierungsnummer.
    pub eprel_id: Option<String>,
    /// Optionaler französischer Reparierbarkeitsindex (0–10).
    pub repairability_score_fr: Option<f64>,
    /// Ersatzteilverfügbarkeit in Jahren.
    pub spare_parts_years: Option<u32>,
    /// Unterliegt das Produkt WEEE / ElektroG?
    pub weee_applicable: bool,
    /// Länder mit verifizierter WEEE-Registrierung.
    #[serde(default)]
    pub weee_registered_countries: Vec<String>,
}

/// ESPR/DPP-Status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EsprScope {
    /// Kein DPP-Produkt.
    NotInScope,
    /// Pflicht-Batterie-DPP ab 18.02.2027.
    #[serde(rename = "battery_mandatory_2027_02")]
    BatteryMandatory202702,
    /// IKT/Elektronik im ESPR-Arbeitsplan vorgesehen.
    ElectronicsIctPlanned,
    /// Aktiver delegierter Rechtsakt.
    ActiveDelegatedAct,
}

/// Angaben zur EU-Batterieverordnung (EU 2023/1542).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatteryRegulationInfo {
    /// Enthält das Produkt eine Batterie / einen Akku?
    pub contains_battery: bool,
    /// Batterietyp (`portable`, `lmt`, `industrial_le_2kwh`, `industrial_gt_2kwh`, `ev`, `sli`).
    pub battery_type: Option<String>,
    /// Kapazität in Wattstunden (Wh).
    pub capacity_wh: Option<f64>,
    /// Ist eine tragbare Batterie nach Art. 11 leicht entnehmbar?
    pub user_replaceable_art11: Option<bool>,
    /// Optionale URI zum Batterie-DPP.
    pub battery_passport_uri: Option<String>,
}

/// PPWR Verkaufsverpackungsdaten.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PpwrPackaging {
    /// Einzelne Verpackungsbestandteile (Materialcode + Masse in Gramm).
    pub sales_packaging_components: Vec<PackagingComponent>,
    /// Außenmaße der Verkaufsverpackung in Millimetern.
    pub dimensions_mm: Option<DimensionsMm>,
    /// Referenz auf Verpackungs-Konformitätserklärung (DoC).
    pub ppwr_doc_ref: Option<DocumentRef>,
    /// Länderspezifische Sortier- und Entsorgungshinweise (ISO-2 -> Text).
    #[serde(default)]
    pub sorting_labels: BTreeMap<String, String>,
}

/// Materialkomponente einer Verpackung.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PackagingComponent {
    /// EU-Materialcode (z. B. `PAP 21`, `LDPE 04`, `PS 06`).
    pub material_code: String,
    /// Masse in Gramm.
    pub mass_grams: f64,
    /// Rezyklatanteil in Prozent (0–100).
    pub recycled_content_pct: Option<f64>,
}

/// Quader-Abmessungen in Millimetern.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DimensionsMm {
    /// Länge in mm.
    pub l: f64,
    /// Breite in mm.
    pub w: f64,
    /// Höhe in mm.
    pub h: f64,
}

impl DimensionsMm {
    /// Prüft, ob alle drei Maße endlich und strikt positiv sind.
    #[must_use]
    pub fn is_valid(self) -> bool {
        self.l.is_finite()
            && self.w.is_finite()
            && self.h.is_finite()
            && self.l > 0.0
            && self.w > 0.0
            && self.h > 0.0
    }

    /// Berechnet das Volumen in Kubikzentimetern (cm³).
    #[must_use]
    pub fn volume_cm3(self) -> f64 {
        (self.l * self.w * self.h) / 1_000.0
    }

    /// Gibt die drei Kantenlängen aufsteigend sortiert zurück (für rotationsfreie Einpassungsprüfung).
    #[must_use]
    pub fn sorted_edges(self) -> [f64; 3] {
        let mut edges = [self.l, self.w, self.h];
        edges.sort_by(f64::total_cmp);
        edges
    }
}

/// GPSR-Sicherheits- und Warnhinweise.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpsrSafety {
    /// Mehrsprachige Warnhinweise.
    pub warnings: Vec<LocalizedText>,
}

/// Sprachspezifischer Textbaustein.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocalizedText {
    /// ISO-639-1 Sprachcode (`de`, `en`, `fr`, `it`, ...).
    pub lang: String,
    /// Hinweistext.
    pub text: String,
}

/// Vertrauensstufe und kryptografische Nachweise.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TrustAndProofs {
    /// Vertrauensstufe im GTIN Compliance Commons (Tier 0–3).
    pub trust_tier: TrustTier,
    /// Nachweisverfahren (Stufe 1 VC/SD-JWT vs. Stufe 2 zkVM).
    pub attestation_mode: AttestationMode,
    /// Optionales signiertes SD-JWT / W3C VC.
    pub verifiable_credential_jwt: Option<String>,
    /// Optionale Referenz auf einen Zero-Knowledge-Proof.
    pub zk_proof_ref: Option<String>,
}

/// Vertrauensstufen gemäß ADR-0004.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    /// Ungeprüfter Entwurf / KI-Extraktion (niemals automatisch GRÜN).
    #[serde(rename = "tier_0_unverified_draft")]
    Tier0UnverifiedDraft,
    /// Hersteller-signiert (EUBW / did:web).
    #[serde(rename = "tier_1_manufacturer_signed")]
    Tier1ManufacturerSigned,
    /// EU-Einführer / Großhändler-signiert.
    #[serde(rename = "tier_2_importer_signed")]
    Tier2ImporterSigned,
    /// Community-verifizierte öffentliche Daten.
    #[serde(rename = "tier_3_community_verified")]
    Tier3CommunityVerified,
}

/// Nachweismodus gemäß ADR-0003.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationMode {
    /// Kein kryptografischer Nachweis.
    None,
    /// Signierte lokale Policy-Auswertung.
    SignedLocalEval,
    /// Selective Disclosure JWT (RFC 9901).
    SdJwtVc,
    /// Unverkettbare BBS+ Signatur.
    BbsPlusVc,
    /// Zero-Knowledge-Beweis via SP1 zkVM.
    #[serde(rename = "zk_sp1_verified")]
    ZkSp1Verified,
    /// Zero-Knowledge-Beweis via Noir.
    ZkNoirVerified,
}

/// Dokumentierte menschliche Prüfung und Freigabe eines Compliance-Datensatzes (CCE v0.2 / R-07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanApprovalRecord {
    /// Name oder interne Kennung der freigebenden Person.
    pub approved_by: String,
    /// Freigabezeitpunkt in UTC (RFC 3339, z. B. `2026-12-21T10:00:00Z`).
    #[serde(alias = "approved_at")]
    pub approved_at_utc: String,
    /// Optionaler SHA-256-Hash des geprüften Nachweisdokuments (z. B. EU-DoC, Hersteller-PDF).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_sha256: Option<String>,
    /// Optionale Freigabenotiz.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Verbraucherinformationen gemäß EmpCo (EU 2024/825) & Right-to-Repair (EU 2024/1799).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmpcoConsumerInfo {
    /// Freiwillige Haltbarkeitsgarantie in Monaten (für harmonisiertes EU-Garantielabel).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warranty_label_months: Option<u16>,
    /// Mindestzeitraum garantierter Software- und Sicherheitsupdates in Monaten.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_update_period_months: Option<u16>,
    /// URI zu Reparaturinformationen / Europäischem Reparaturformular (R2R).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repair_info_uri: Option<String>,
    /// Sind etwaige Nachhaltigkeits-/Umweltaussagen durch unabhängigen Nachweis belegt?
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sustainability_claim_verified: Option<bool>,
}

/// Vorvertragliche IoT-Datenzugangsangaben gemäß EU Data Act (EU 2023/2854 Art. 3 Abs. 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataActIotInfo {
    /// Ist das Produkt ein vernetztes Produkt im Sinne des EU Data Act?
    pub connected_product: bool,
    /// Kategorien der erzeugten Produktdaten (z. B. Telemetrie, Energieverbrauch).
    #[serde(default)]
    pub generated_data_categories: Vec<String>,
    /// URI zu Anleitung/Endpunkt für den Nutzer-Datenzugang.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_data_access_uri: Option<String>,
    /// Hinweis zum Speicherort (z. B. `on_device`, `eu_cloud`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_storage_location: Option<String>,
}

/// Angaben zur EU-Maschinenverordnung (EU 2023/1230, anwendbar ab 20.01.2027).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineryRegulationInfo {
    /// Fällt das Produkt unter die Maschinenverordnung (z. B. 3D-Drucker, CNC, Laser)?
    pub applicable: bool,
    /// Liegt eine digitale Betriebsanleitung (Art. 10 Abs. 7) vor?
    #[serde(default)]
    pub digital_manual_available: bool,
    /// Optionale URI zur digitalen Betriebsanleitung.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digital_manual_uri: Option<String>,
    /// Liegt der CE-/Konformitätsnachweis nach VO (EU) 2023/1230 vor?
    #[serde(default)]
    pub ce_evidence_available: bool,
}

/// Einordnung nach der EU-KI-Verordnung (EU 2024/1689).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiActScope {
    /// Kein KI-System im Anwendungsbereich der KI-VO.
    None,
    /// KI-System mit Transparenzpflichten (Art. 50 KI-VO, z. B. Chatbot/synthetische Inhalte).
    #[serde(rename = "transparency_art50")]
    TransparencyArt50,
    /// Eigenständiges Hochrisiko-KI-System nach Anhang III (Frist 02.12.2027 / Digital Omnibus).
    #[serde(rename = "high_risk_annex3")]
    HighRiskAnnex3,
    /// Eingebettete KI-Sicherheitskomponente in reguliertem Produkt nach Anhang I (Frist 02.08.2028).
    #[serde(rename = "embedded_annex1")]
    EmbeddedAnnex1,
}

/// Prüft, ob ein ISO-2-Ländercode zu den 27 EU-Mitgliedstaaten oder EWR (IS, LI, NO) gehört.
#[must_use]
pub fn is_eu_eea_country(iso2: &str) -> bool {
    matches!(
        iso2,
        "AT" | "BE"
            | "BG"
            | "HR"
            | "CY"
            | "CZ"
            | "DK"
            | "EE"
            | "FI"
            | "FR"
            | "DE"
            | "GR"
            | "HU"
            | "IE"
            | "IT"
            | "LV"
            | "LT"
            | "LU"
            | "MT"
            | "NL"
            | "PL"
            | "PT"
            | "RO"
            | "SK"
            | "SI"
            | "ES"
            | "SE"
            | "IS"
            | "LI"
            | "NO"
    )
}

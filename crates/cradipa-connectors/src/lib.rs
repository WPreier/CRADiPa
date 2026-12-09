// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # `cradipa-connectors` – Austauschbare Katalog- & ERP/WaWi-Konnektoren (`CatalogSource`)
//!
//! Kapselt alle Datenquellen (CSV/Excel/JTL-Ameise, CCE-JSON, Geizhals-Benchmark sowie
//! künftige Proxy-Adapter für JTL-Wawi, Shopify, Shopware 6 und WooCommerce) strikt
//! hinter dem austauschbaren [`CatalogSource`]-Port aus `cradipa-ports`.

use cradipa_ports::{CatalogSource, PortError};
use cradipa_schema::{
    AttestationMode, BatteryRegulationInfo, CCE_VERSION, ComplianceEnvelope, CraCategory,
    CraDigitalSecurity, DimensionsMm, DppPhysicalCircularity, EconomicOperator, EconomicOperators,
    EsprScope, GpsrSafety, Granularity, PackagingComponent, PpwrPackaging, ProductIdentity,
    ShopRole, TrustAndProofs, TrustTier, VexStatus, gtin,
};
use serde::Deserialize;
use std::collections::BTreeMap;

// ============================================================================
// Adapter 1: Universeller CSV-Importer (kompatibel mit Excel / JTL-Ameise / ERP)
// ============================================================================

/// Flache CSV-Zeile für universelle WaWi-/Shop-Exporte (Komma oder Semikolon als Trenner).
#[derive(Debug, Deserialize)]
struct CsvProductRow {
    gtin: String,
    name: String,
    #[serde(default)]
    mpn: Option<String>,
    #[serde(default)]
    shop_role: Option<String>,
    manufacturer_name: String,
    manufacturer_country: String,
    #[serde(default)]
    eu_responsible_name: Option<String>,
    #[serde(default)]
    eu_responsible_country: Option<String>,
    #[serde(default)]
    cra_category: Option<String>,
    #[serde(default)]
    ce_marked: Option<bool>,
    #[serde(default)]
    contains_battery: Option<bool>,
    #[serde(default)]
    battery_type: Option<String>,
    #[serde(default)]
    user_replaceable_art11: Option<bool>,
    #[serde(default)]
    packaging_material: Option<String>,
    #[serde(default)]
    packaging_mass_grams: Option<f64>,
    #[serde(default)]
    dim_l_mm: Option<f64>,
    #[serde(default)]
    dim_w_mm: Option<f64>,
    #[serde(default)]
    dim_h_mm: Option<f64>,
}

/// Universeller CSV-Katalog-Adapter (implementiert `CatalogSource`).
///
/// Erkennt automatisch Komma- (`,`) oder Semikolon-Trennung (`;`, Standard in DACH-Excel & JTL-Ameise).
#[derive(Debug, Clone)]
pub struct CsvCatalogAdapter {
    raw_csv: String,
    resolver_base_url: String,
}

impl CsvCatalogAdapter {
    /// Erzeugt einen neuen CSV-Konnektor aus einem CSV-Text-Payload.
    #[must_use]
    pub fn from_csv(raw_csv: impl Into<String>, resolver_base_url: impl Into<String>) -> Self {
        Self {
            raw_csv: raw_csv.into(),
            resolver_base_url: resolver_base_url.into(),
        }
    }
}

impl CatalogSource for CsvCatalogAdapter {
    fn source_id(&self) -> &'static str {
        "csv-universal"
    }

    fn fetch_envelopes(&self) -> Result<Vec<ComplianceEnvelope>, PortError> {
        let delimiter = detect_csv_delimiter(&self.raw_csv);
        let mut reader = csv::ReaderBuilder::new()
            .delimiter(delimiter)
            .trim(csv::Trim::All)
            .from_reader(self.raw_csv.as_bytes());

        let mut envelopes = Vec::new();
        for (idx, row_res) in reader.deserialize::<CsvProductRow>().enumerate() {
            let row = row_res.map_err(|err| PortError::InvalidInput {
                port: "CatalogSource",
                detail: format!("CSV-Zeile {} ungültig: {err}", idx + 2),
            })?;
            let env = map_csv_row(row, &self.resolver_base_url)?;
            env.validate().map_err(|err| PortError::InvalidInput {
                port: "CatalogSource",
                detail: format!("Validierungsfehler in CSV-Zeile {}: {err}", idx + 2),
            })?;
            envelopes.push(env);
        }
        Ok(envelopes)
    }
}

fn detect_csv_delimiter(raw: &str) -> u8 {
    let header = raw.lines().next().unwrap_or("");
    if header.matches(';').count() > header.matches(',').count() {
        b';'
    } else {
        b','
    }
}

fn parse_cra_category(raw: Option<&str>) -> CraCategory {
    match raw.unwrap_or("default") {
        "not_applicable" => CraCategory::NotApplicable,
        "boundary_review" => CraCategory::BoundaryReview,
        "important_class_1" => CraCategory::ImportantClass1,
        "important_class_2" => CraCategory::ImportantClass2,
        "critical" => CraCategory::Critical,
        _ => CraCategory::Default,
    }
}

fn parse_shop_role(raw: Option<&str>) -> ShopRole {
    match raw.unwrap_or("distributor") {
        "importer" => ShopRole::Importer,
        "manufacturer_own_brand" => ShopRole::ManufacturerOwnBrand,
        "fulfillment" => ShopRole::Fulfillment,
        _ => ShopRole::Distributor,
    }
}

fn build_packaging_from_row(row: &CsvProductRow) -> PpwrPackaging {
    let mut sales_packaging_components = Vec::new();
    if let (Some(mat), Some(mass)) = (&row.packaging_material, row.packaging_mass_grams)
        && !mat.is_empty()
        && mass > 0.0
    {
        sales_packaging_components.push(PackagingComponent {
            material_code: mat.clone(),
            mass_grams: mass,
            recycled_content_pct: None,
        });
    }
    let dimensions_mm = match (row.dim_l_mm, row.dim_w_mm, row.dim_h_mm) {
        (Some(l), Some(w), Some(h)) => Some(DimensionsMm { l, w, h }),
        _ => None,
    };
    PpwrPackaging {
        sales_packaging_components,
        dimensions_mm,
        ppwr_doc_ref: None,
        sorting_labels: BTreeMap::new(),
    }
}

fn map_csv_row(
    row: CsvProductRow,
    resolver_base_url: &str,
) -> Result<ComplianceEnvelope, PortError> {
    let gtin_clean = row.gtin.trim().to_string();
    let dl = gtin::build_gs1_digital_link(resolver_base_url, &gtin_clean).map_err(|err| {
        PortError::InvalidInput {
            port: "CatalogSource",
            detail: err.to_string(),
        }
    })?;

    let cra_category = parse_cra_category(row.cra_category.as_deref());
    let shop_role = parse_shop_role(row.shop_role.as_deref());
    let ppwr_packaging = build_packaging_from_row(&row);
    let eu_responsible_person = match (row.eu_responsible_name, row.eu_responsible_country) {
        (Some(name), Some(country)) if !name.is_empty() && !country.is_empty() => {
            Some(EconomicOperator {
                name,
                country_iso2: country.to_uppercase(),
                postal_address: None,
                electronic_address: None,
                eubw_did: None,
            })
        }
        _ => None,
    };

    Ok(ComplianceEnvelope {
        envelope_version: CCE_VERSION.to_string(),
        id: format!("urn:cradipa:cce:csv-{gtin_clean}"),
        product_identity: ProductIdentity {
            gtin: gtin_clean,
            name: row.name,
            mpn: row.mpn.filter(|s| !s.is_empty()),
            gs1_digital_link: Some(dl),
            granularity: Granularity::Model,
            eu_dpp_registry_uid: None,
            shop_role,
        },
        economic_operators: EconomicOperators {
            manufacturer: EconomicOperator {
                name: row.manufacturer_name,
                country_iso2: row.manufacturer_country.to_uppercase(),
                postal_address: None,
                electronic_address: None,
                eubw_did: None,
            },
            eu_responsible_person,
        },
        cra_digital_security: CraDigitalSecurity {
            applicable: cra_category != CraCategory::NotApplicable,
            category: cra_category,
            ce_marked: row.ce_marked,
            eu_doc_ref: None,
            support_period_end: None,
            sbom_commitment: None,
            vex_status: VexStatus {
                standard: "none".to_string(),
                last_checked: None,
                active_exploited_cves: 0,
                advisory_feed_uri: None,
            },
        },
        dpp_physical_circularity: DppPhysicalCircularity {
            espr_scope: if cra_category == CraCategory::NotApplicable {
                EsprScope::NotInScope
            } else {
                EsprScope::ElectronicsIctPlanned
            },
            battery_regulation: BatteryRegulationInfo {
                contains_battery: row.contains_battery.unwrap_or(false),
                battery_type: row.battery_type.filter(|s| !s.is_empty()),
                capacity_wh: None,
                user_replaceable_art11: row.user_replaceable_art11,
                battery_passport_uri: None,
            },
            eprel_id: None,
            repairability_score_fr: None,
            spare_parts_years: None,
            weee_applicable: cra_category != CraCategory::NotApplicable,
            weee_registered_countries: Vec::new(),
        },
        ppwr_packaging,
        gpsr_safety: GpsrSafety {
            warnings: Vec::new(),
        },
        trust_and_proofs: TrustAndProofs {
            trust_tier: TrustTier::Tier0UnverifiedDraft,
            attestation_mode: AttestationMode::None,
            verifiable_credential_jwt: None,
            zk_proof_ref: None,
        },
    })
}

// ============================================================================
// Adapter 2: CCE-JSON-Katalog-Adapter (direktes Laden von CCE-Arrays)
// ============================================================================

/// Lädt ein JSON-Array aus `ComplianceEnvelope`-Objekten (implementiert `CatalogSource`).
#[derive(Debug, Clone)]
pub struct JsonCatalogAdapter {
    raw_json: String,
}

impl JsonCatalogAdapter {
    /// Erzeugt einen neuen JSON-Katalog-Adapter.
    #[must_use]
    pub fn from_json(raw_json: impl Into<String>) -> Self {
        Self {
            raw_json: raw_json.into(),
        }
    }
}

impl CatalogSource for JsonCatalogAdapter {
    fn source_id(&self) -> &'static str {
        "json-cce"
    }

    fn fetch_envelopes(&self) -> Result<Vec<ComplianceEnvelope>, PortError> {
        let envelopes: Vec<ComplianceEnvelope> =
            serde_json::from_str(&self.raw_json).map_err(|err| PortError::InvalidInput {
                port: "CatalogSource",
                detail: format!("Ungültiges CCE-JSON-Array: {err}"),
            })?;
        for env in &envelopes {
            env.validate().map_err(|err| PortError::InvalidInput {
                port: "CatalogSource",
                detail: format!("Envelope '{}' ungültig: {err}", env.id),
            })?;
        }
        Ok(envelopes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_semicolon_csv_export_like_jtl_ameise() {
        let csv_data = "\
gtin;name;mpn;shop_role;manufacturer_name;manufacturer_country;eu_responsible_name;eu_responsible_country;cra_category;ce_marked;contains_battery;battery_type;user_replaceable_art11;packaging_material;packaging_mass_grams;dim_l_mm;dim_w_mm;dim_h_mm
4023125030574;AVM FRITZ!Box 7690;20003057;distributor;AVM GmbH;DE;;;important_class_1;true;false;;;PAP 20;210;295;240;85
5099206103726;Logitech MX Master 3S;910-006559;distributor;Logitech Europe S.A.;CH;Logitech Ireland Services Ltd.;IE;default;true;true;portable;false;PAP 21;78;175;140;60
";
        let adapter = CsvCatalogAdapter::from_csv(csv_data, "https://id.cradipa.eu");
        let items = adapter.fetch_envelopes().unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(
            items[0].cra_digital_security.category,
            CraCategory::ImportantClass1
        );
        assert_eq!(
            items[1]
                .dpp_physical_circularity
                .battery_regulation
                .user_replaceable_art11,
            Some(false)
        );
        assert_eq!(
            items[1].trust_and_proofs.trust_tier,
            TrustTier::Tier0UnverifiedDraft
        );
    }

    #[test]
    fn imports_cce_json_fixture_vectors() {
        let raw = include_str!("../../../fixtures/cce-v0.1-vectors.json");
        let adapter = JsonCatalogAdapter::from_json(raw);
        let items = adapter.fetch_envelopes().unwrap();
        assert_eq!(items.len(), 5);
    }

    #[test]
    fn rejects_malformed_csv_and_corrupted_gtin_without_panicking() {
        let bad_gtin_csv = "\
gtin;name;mpn;shop_role;manufacturer_name;manufacturer_country
4023125030579;Manipulierte Pruefziffer;X1;distributor;Test GmbH;DE
";
        let err = CsvCatalogAdapter::from_csv(bad_gtin_csv, "https://id.cradipa.eu")
            .fetch_envelopes()
            .unwrap_err();
        assert!(err.to_string().contains("Prüfziffer") || err.to_string().contains("Ungültige"));

        let broken_json = JsonCatalogAdapter::from_json("{not valid json[[[");
        assert!(broken_json.fetch_envelopes().is_err());
    }
}

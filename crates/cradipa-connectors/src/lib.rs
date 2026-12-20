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

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use cradipa_crypto::sd01_hmac::{Sd01ClientCredentials, current_unix_secs, sign_cradipa_request};
use cradipa_ports::{CatalogSource, ExternalProxyPort, PortError};
use cradipa_schema::{
    AttestationMode, BatteryRegulationInfo, CCE_VERSION, ComplianceEnvelope, CraCategory,
    CraDigitalSecurity, DimensionsMm, DppPhysicalCircularity, EconomicOperator, EconomicOperators,
    EsprScope, GpsrSafety, Granularity, PackagingComponent, PpwrPackaging, ProductIdentity,
    ShopRole, TrustAndProofs, TrustTier, VexStatus, gtin,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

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
        human_approval: None,
        empco_consumer_info: None,
        data_act_iot: None,
        machinery_reg_2023_1230: None,
        ai_act_scope: None,
        battery_due_diligence_2027_08: None,
        red_da_en18031_compliant: None,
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

// ============================================================================
// Adapter 3: Shopware 6 Admin-API Proxy-Adapter (100 % PHP-frei, WP 2.3)
// ============================================================================

/// Austauschbarer Shopware-6-Katalog-Adapter über jeden [`ExternalProxyPort`] (ohne PHP!).
pub struct Shopware6CatalogProxy {
    proxy: Arc<dyn ExternalProxyPort>,
    resolver_base_url: String,
    default_manufacturer_country: String,
}

impl Shopware6CatalogProxy {
    /// Erzeugt einen neuen Shopware-6-Katalog-Proxy.
    #[must_use]
    pub fn new(
        proxy: Arc<dyn ExternalProxyPort>,
        resolver_base_url: impl Into<String>,
        default_manufacturer_country: impl Into<String>,
    ) -> Self {
        Self {
            proxy,
            resolver_base_url: resolver_base_url.into(),
            default_manufacturer_country: default_manufacturer_country.into(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct Shopware6ProductList {
    #[serde(default)]
    data: Vec<Shopware6Product>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Shopware6Product {
    ean: Option<String>,
    name: String,
    product_number: Option<String>,
    length: Option<f64>,
    width: Option<f64>,
    height: Option<f64>,
    manufacturer: Option<Shopware6Manufacturer>,
}

#[derive(Debug, Deserialize)]
struct Shopware6Manufacturer {
    name: String,
}

impl CatalogSource for Shopware6CatalogProxy {
    fn source_id(&self) -> &'static str {
        "shopware6-proxy"
    }

    fn fetch_envelopes(&self) -> Result<Vec<ComplianceEnvelope>, PortError> {
        let val = self
            .proxy
            .invoke("/api/product", &serde_json::json!({ "limit": 500 }))?;
        let parsed: Shopware6ProductList =
            serde_json::from_value(val).map_err(|err| PortError::AdapterFailure {
                adapter: self.source_id().to_string(),
                detail: format!("Ungültige Shopware-6-Antwort: {err}"),
            })?;

        let mut out = Vec::new();
        for item in parsed.data {
            let Some(ean) = item.ean.filter(|s| !s.trim().is_empty()) else {
                continue;
            };
            let dims = match (item.length, item.width, item.height) {
                (Some(l), Some(w), Some(h)) if l > 0.0 && w > 0.0 && h > 0.0 => {
                    Some(DimensionsMm { l, w, h })
                }
                _ => None,
            };
            let manufacturer_name = item
                .manufacturer
                .map_or_else(|| "Unbekannter Hersteller".to_string(), |m| m.name);
            out.push(build_draft_envelope(
                "shopware6",
                &ean,
                item.name,
                item.product_number,
                manufacturer_name,
                &self.default_manufacturer_country,
                dims,
                &self.resolver_base_url,
            )?);
        }
        Ok(out)
    }
}

// ============================================================================
// Adapter 4: WooCommerce REST-v3 Proxy-Adapter (100 % PHP-frei, WP 2.3)
// ============================================================================

/// Austauschbarer WooCommerce-REST-v3-Adapter über jeden [`ExternalProxyPort`].
pub struct WooCommerceCatalogProxy {
    proxy: Arc<dyn ExternalProxyPort>,
    resolver_base_url: String,
    default_manufacturer_country: String,
}

impl WooCommerceCatalogProxy {
    /// Erzeugt einen neuen WooCommerce-Katalog-Proxy.
    #[must_use]
    pub fn new(
        proxy: Arc<dyn ExternalProxyPort>,
        resolver_base_url: impl Into<String>,
        default_manufacturer_country: impl Into<String>,
    ) -> Self {
        Self {
            proxy,
            resolver_base_url: resolver_base_url.into(),
            default_manufacturer_country: default_manufacturer_country.into(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct WooProduct {
    name: String,
    sku: Option<String>,
    global_unique_id: Option<String>,
    dimensions: Option<WooDimensions>,
    #[serde(default)]
    meta_data: Vec<WooMeta>,
}

#[derive(Debug, Deserialize)]
struct WooDimensions {
    length: Option<String>,
    width: Option<String>,
    height: Option<String>,
}

#[derive(Debug, Deserialize)]
struct WooMeta {
    key: String,
    value: serde_json::Value,
}

impl CatalogSource for WooCommerceCatalogProxy {
    fn source_id(&self) -> &'static str {
        "woocommerce-rest-proxy"
    }

    fn fetch_envelopes(&self) -> Result<Vec<ComplianceEnvelope>, PortError> {
        let val = self
            .proxy
            .invoke("/wp-json/wc/v3/products", &serde_json::json!({}))?;
        let items: Vec<WooProduct> =
            serde_json::from_value(val).map_err(|err| PortError::AdapterFailure {
                adapter: self.source_id().to_string(),
                detail: format!("Ungültige WooCommerce-Antwort: {err}"),
            })?;

        let mut out = Vec::new();
        for item in items {
            let gtin_val = item
                .global_unique_id
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    item.meta_data
                        .iter()
                        .find(|m| matches!(m.key.as_str(), "_gtin" | "_ean" | "gtin"))
                        .and_then(|m| m.value.as_str().map(ToString::to_string))
                });
            let Some(gtin_code) = gtin_val else {
                continue;
            };
            let manufacturer = item
                .meta_data
                .iter()
                .find(|m| matches!(m.key.as_str(), "_manufacturer" | "brand"))
                .and_then(|m| m.value.as_str().map(ToString::to_string))
                .unwrap_or_else(|| "Unbekannter Hersteller".to_string());

            // WooCommerce speichert Maße standardmäßig in Zentimetern -> Umrechnung in mm
            let dims = item.dimensions.and_then(|d| {
                let l = d.length?.parse::<f64>().ok()? * 10.0;
                let w = d.width?.parse::<f64>().ok()? * 10.0;
                let h = d.height?.parse::<f64>().ok()? * 10.0;
                (l > 0.0 && w > 0.0 && h > 0.0).then_some(DimensionsMm { l, w, h })
            });

            out.push(build_draft_envelope(
                "woocommerce",
                &gtin_code,
                item.name,
                item.sku,
                manufacturer,
                &self.default_manufacturer_country,
                dims,
                &self.resolver_base_url,
            )?);
        }
        Ok(out)
    }
}

// ============================================================================
// Adapter 5: Shopify Webhook-Parser & HMAC-SHA256 Signaturprüfung (WP 1.3)
// ============================================================================

#[derive(Debug, Deserialize)]
struct ShopifyWebhookProduct {
    title: String,
    vendor: Option<String>,
    #[serde(default)]
    variants: Vec<ShopifyVariant>,
}

#[derive(Debug, Deserialize)]
struct ShopifyVariant {
    barcode: Option<String>,
    sku: Option<String>,
    title: Option<String>,
}

/// Berechnet die Base64-kodierte RFC-2104-HMAC-SHA256-Signatur (Shopify `X-Shopify-Hmac-Sha256`).
#[must_use]
pub fn compute_shopify_hmac_sha256_b64(secret: &[u8], body: &[u8]) -> String {
    let mut key_block = [0u8; 64];
    if secret.len() > 64 {
        let digest = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(body);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mac = outer.finalize();
    BASE64_STD.encode(mac)
}

/// Prüft eine Shopify-Webhook-Signatur (`X-Shopify-Hmac-Sha256`) zeitkonstant.
#[must_use]
pub fn verify_shopify_hmac_sha256(secret: &[u8], body: &[u8], header_b64: &str) -> bool {
    let expected = compute_shopify_hmac_sha256_b64(secret, body);
    let a = expected.as_bytes();
    let b = header_b64.trim().as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Parst einen Shopify `products/create` oder `products/update` Webhook-Payload in
/// validierte CRADiPa-Entwurfs-Envelopes (`TrustTier::Tier0UnverifiedDraft`).
pub fn parse_shopify_product_webhook(
    raw_json: &str,
    resolver_base_url: &str,
    default_manufacturer_country: &str,
) -> Result<Vec<ComplianceEnvelope>, PortError> {
    let product: ShopifyWebhookProduct =
        serde_json::from_str(raw_json).map_err(|err| PortError::InvalidInput {
            port: "CatalogSource",
            detail: format!("Ungültiges Shopify-Webhook-JSON: {err}"),
        })?;
    let vendor = product
        .vendor
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Unbekannter Hersteller".to_string());

    let mut out = Vec::new();
    for variant in product.variants {
        let Some(barcode) = variant.barcode.filter(|s| !s.trim().is_empty()) else {
            continue;
        };
        let full_name = match variant.title.as_deref() {
            Some(t) if !t.is_empty() && t != "Default Title" => {
                format!("{} ({t})", product.title)
            }
            _ => product.title.clone(),
        };
        out.push(build_draft_envelope(
            "shopify",
            &barcode,
            full_name,
            variant.sku,
            vendor.clone(),
            default_manufacturer_country,
            None,
            resolver_base_url,
        )?);
    }
    Ok(out)
}

// ============================================================================
// Adapter 6: PPCShop Compliance-Katalog Pull-Adapter (SD-04, ETag + SD-01 HMAC)
// ============================================================================

/// Austauschbarer Pull-Adapter für `GET /api/v1/compliance/katalog` (ShopPlan Kap. 50 SD-04).
///
/// Unterstützt `ETag`-Abgleich (`If-None-Match` -> bei unverändertem Stand leere Liste ohne
/// Re-Import) sowie SD-01 HMAC-v1-Signierung über [`Sd01ClientCredentials`].
pub struct PpcShopCatalogSource {
    proxy: Arc<dyn ExternalProxyPort>,
    credentials: Option<Sd01ClientCredentials>,
    last_etag: Mutex<Option<String>>,
    nonce_counter: Mutex<u64>,
}

impl PpcShopCatalogSource {
    /// Erzeugt einen neuen PPCShop-Katalog-Adapter über einen austauschbaren [`ExternalProxyPort`].
    #[must_use]
    pub fn new(
        proxy: Arc<dyn ExternalProxyPort>,
        credentials: Option<Sd01ClientCredentials>,
    ) -> Self {
        Self {
            proxy,
            credentials,
            last_etag: Mutex::new(None),
            nonce_counter: Mutex::new(0),
        }
    }

    /// Liefert den zuletzt vom Shop empfangenen `ETag` (falls vorhanden).
    #[must_use]
    pub fn last_etag(&self) -> Option<String> {
        self.last_etag.lock().ok().and_then(|g| g.clone())
    }

    fn next_nonce(&self) -> String {
        let seq = self.nonce_counter.lock().map_or(0, |mut g| {
            *g = g.wrapping_add(1);
            *g
        });
        let digest =
            Sha256::digest(format!("cradipa-ppcshop:{}:{seq}", current_unix_secs()).as_bytes());
        let mut out = String::with_capacity(32);
        for b in &digest[..16] {
            let _ = write!(out, "{b:02x}");
        }
        out
    }
}

#[derive(Debug, Deserialize)]
struct PpcShopCatalogResponse {
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    not_modified: bool,
    #[serde(default, alias = "products")]
    envelopes: Vec<ComplianceEnvelope>,
}

impl CatalogSource for PpcShopCatalogSource {
    fn source_id(&self) -> &'static str {
        "ppcshop-katalog-sd04"
    }

    fn fetch_envelopes(&self) -> Result<Vec<ComplianceEnvelope>, PortError> {
        const PATH: &str = "/api/v1/compliance/katalog";
        let if_none_match = self.last_etag();
        let mut payload = serde_json::json!({
            "method": "GET",
            "path": PATH,
            "if_none_match": if_none_match
        });

        if let Some(ref creds) = self.credentials {
            let nonce = self.next_nonce();
            let headers =
                sign_cradipa_request(creds, "GET", PATH, current_unix_secs(), &nonce, b"")?;
            payload["sd01_headers"] = serde_json::json!({
                "PPC-Client": headers.client,
                "PPC-Zeit": headers.time,
                "PPC-Nonce": headers.nonce,
                "PPC-Signatur": headers.signature
            });
        }

        let raw = self.proxy.invoke(PATH, &payload)?;

        // Unterstützt sowohl strukturiertes `{ etag, not_modified, envelopes }` als auch direktes Array
        let envelopes = if raw.is_array() {
            serde_json::from_value::<Vec<ComplianceEnvelope>>(raw).map_err(|err| {
                PortError::AdapterFailure {
                    adapter: self.source_id().to_string(),
                    detail: format!("Ungültiges PPCShop-Katalog-Array: {err}"),
                }
            })?
        } else {
            let parsed: PpcShopCatalogResponse =
                serde_json::from_value(raw).map_err(|err| PortError::AdapterFailure {
                    adapter: self.source_id().to_string(),
                    detail: format!("Ungültige PPCShop-Katalog-Antwort: {err}"),
                })?;
            if let Some(new_etag) = parsed.etag
                && let Ok(mut guard) = self.last_etag.lock()
            {
                *guard = Some(new_etag);
            }
            if parsed.not_modified {
                return Ok(Vec::new());
            }
            parsed.envelopes
        };

        for env in &envelopes {
            env.validate().map_err(|err| PortError::InvalidInput {
                port: "CatalogSource",
                detail: format!("Ungültiges CCE-Envelope '{}' aus PPCShop: {err}", env.id),
            })?;
        }
        Ok(envelopes)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_draft_envelope(
    source_prefix: &str,
    raw_gtin: &str,
    name: String,
    mpn: Option<String>,
    manufacturer_name: String,
    manufacturer_country: &str,
    dimensions_mm: Option<DimensionsMm>,
    resolver_base_url: &str,
) -> Result<ComplianceEnvelope, PortError> {
    let gtin_clean = raw_gtin.trim().to_string();
    let dl = gtin::build_gs1_digital_link(resolver_base_url, &gtin_clean).map_err(|err| {
        PortError::InvalidInput {
            port: "CatalogSource",
            detail: err.to_string(),
        }
    })?;

    Ok(ComplianceEnvelope {
        envelope_version: CCE_VERSION.to_string(),
        id: format!("urn:cradipa:cce:{source_prefix}-{gtin_clean}"),
        product_identity: ProductIdentity {
            gtin: gtin_clean,
            name,
            mpn: mpn.filter(|s| !s.trim().is_empty()),
            gs1_digital_link: Some(dl),
            granularity: Granularity::Model,
            eu_dpp_registry_uid: None,
            shop_role: ShopRole::Distributor,
        },
        economic_operators: EconomicOperators {
            manufacturer: EconomicOperator {
                name: manufacturer_name,
                country_iso2: manufacturer_country.to_uppercase(),
                postal_address: None,
                electronic_address: None,
                eubw_did: None,
            },
            eu_responsible_person: None,
        },
        cra_digital_security: CraDigitalSecurity {
            applicable: true,
            category: CraCategory::Default,
            ce_marked: None,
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
            espr_scope: EsprScope::ElectronicsIctPlanned,
            battery_regulation: BatteryRegulationInfo {
                contains_battery: false,
                battery_type: None,
                capacity_wh: None,
                user_replaceable_art11: None,
                battery_passport_uri: None,
            },
            eprel_id: None,
            repairability_score_fr: None,
            spare_parts_years: None,
            weee_applicable: true,
            weee_registered_countries: Vec::new(),
        },
        ppwr_packaging: PpwrPackaging {
            sales_packaging_components: Vec::new(),
            dimensions_mm,
            ppwr_doc_ref: None,
            sorting_labels: BTreeMap::new(),
        },
        gpsr_safety: GpsrSafety {
            warnings: Vec::new(),
        },
        trust_and_proofs: TrustAndProofs {
            trust_tier: TrustTier::Tier0UnverifiedDraft,
            attestation_mode: AttestationMode::None,
            verifiable_credential_jwt: None,
            zk_proof_ref: None,
        },
        human_approval: None,
        empco_consumer_info: None,
        data_act_iot: None,
        machinery_reg_2023_1230: None,
        ai_act_scope: None,
        battery_due_diligence_2027_08: None,
        red_da_en18031_compliant: None,
    })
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

    #[test]
    fn imports_from_shopware6_woocommerce_proxies_and_verified_shopify_webhook() {
        struct MockShopProxy;
        impl ExternalProxyPort for MockShopProxy {
            fn service_name(&self) -> &'static str {
                "mock-ecommerce-proxy"
            }

            fn invoke(
                &self,
                operation: &str,
                _payload: &serde_json::Value,
            ) -> Result<serde_json::Value, PortError> {
                match operation {
                    "/api/product" => Ok(serde_json::json!({
                        "data": [
                            {
                                "ean": "4023125030574",
                                "name": "AVM FRITZ!Box 7690",
                                "productNumber": "20003057",
                                "length": 295.0,
                                "width": 240.0,
                                "height": 85.0,
                                "manufacturer": { "name": "AVM GmbH" }
                            }
                        ]
                    })),
                    "/wp-json/wc/v3/products" => Ok(serde_json::json!([
                        {
                            "name": "Logitech MX Master 3S",
                            "sku": "910-006559",
                            "global_unique_id": "5099206103726",
                            "dimensions": { "length": "17.5", "width": "14.0", "height": "6.0" },
                            "meta_data": [{ "key": "_manufacturer", "value": "Logitech Europe S.A." }]
                        }
                    ])),
                    other => Err(PortError::NotFound(other.to_string())),
                }
            }
        }

        let proxy: Arc<dyn ExternalProxyPort> = Arc::new(MockShopProxy);

        // 1. Shopware 6 Proxy
        let sw = Shopware6CatalogProxy::new(Arc::clone(&proxy), "https://id.cradipa.eu", "DE");
        let sw_items = sw.fetch_envelopes().unwrap();
        assert_eq!(sw_items.len(), 1);
        assert_eq!(sw_items[0].product_identity.gtin, "4023125030574");
        assert_eq!(sw_items[0].ppwr_packaging.dimensions_mm.unwrap().l, 295.0);

        // 2. WooCommerce REST Proxy (cm -> mm Konvertierung)
        let woo = WooCommerceCatalogProxy::new(proxy, "https://id.cradipa.eu", "CH");
        let woo_items = woo.fetch_envelopes().unwrap();
        assert_eq!(woo_items.len(), 1);
        assert_eq!(woo_items[0].product_identity.gtin, "5099206103726");
        assert_eq!(woo_items[0].ppwr_packaging.dimensions_mm.unwrap().l, 175.0);

        // 3. Shopify Webhook + HMAC-SHA256 Verifikation
        let body = r#"{
            "title": "Shelly Plus Plug S",
            "vendor": "Allterco Robotics",
            "variants": [
                { "barcode": "3800235265628", "sku": "SHPLG-S", "title": "White" }
            ]
        }"#;
        let secret = b"pilot-shopify-webhook-secret";
        let sig = compute_shopify_hmac_sha256_b64(secret, body.as_bytes());
        assert!(verify_shopify_hmac_sha256(secret, body.as_bytes(), &sig));
        assert!(!verify_shopify_hmac_sha256(
            secret,
            body.as_bytes(),
            "forged=="
        ));

        let shopify_items =
            parse_shopify_product_webhook(body, "https://id.cradipa.eu", "BG").unwrap();
        assert_eq!(shopify_items.len(), 1);
        assert_eq!(shopify_items[0].product_identity.gtin, "3800235265628");
        assert_eq!(
            shopify_items[0].product_identity.name,
            "Shelly Plus Plug S (White)"
        );
    }

    #[test]
    fn pulls_ppcshop_katalog_with_sd01_hmac_and_etag_caching() {
        struct MockPpcShopProxy;
        impl ExternalProxyPort for MockPpcShopProxy {
            fn service_name(&self) -> &'static str {
                "mock-ppcshop-katalog"
            }

            fn invoke(
                &self,
                operation: &str,
                payload: &serde_json::Value,
            ) -> Result<serde_json::Value, PortError> {
                assert_eq!(operation, "/api/v1/compliance/katalog");
                assert_eq!(
                    payload["sd01_headers"]["PPC-Client"].as_str(),
                    Some("cradipa")
                );
                let verifier = cradipa_crypto::Sd01HmacVerifier::new(vec![
                    Sd01ClientCredentials::from_hex("cradipa", &"77".repeat(32)).unwrap(),
                ])
                .unwrap();
                let verified_client = verifier
                    .verify_request(
                        "GET",
                        "/api/v1/compliance/katalog",
                        payload["sd01_headers"]["PPC-Client"].as_str().unwrap(),
                        payload["sd01_headers"]["PPC-Zeit"].as_str().unwrap(),
                        payload["sd01_headers"]["PPC-Nonce"].as_str().unwrap(),
                        payload["sd01_headers"]["PPC-Signatur"].as_str().unwrap(),
                        b"",
                        current_unix_secs(),
                    )
                    .unwrap();
                assert_eq!(verified_client, "cradipa");

                if payload["if_none_match"].as_str() == Some("\"etag-v1\"") {
                    return Ok(serde_json::json!({
                        "etag": "\"etag-v1\"",
                        "not_modified": true,
                        "products": []
                    }));
                }

                let raw = include_str!("../../../fixtures/cce-v0.1-vectors.json");
                let vectors: serde_json::Value = serde_json::from_str(raw).unwrap();
                Ok(serde_json::json!({
                    "envelope_version": "0.1.0",
                    "etag": "\"etag-v1\"",
                    "not_modified": false,
                    "count": 5,
                    "products": vectors
                }))
            }
        }

        let creds = Sd01ClientCredentials::from_hex("cradipa", &"77".repeat(32)).unwrap();
        let src = PpcShopCatalogSource::new(Arc::new(MockPpcShopProxy), Some(creds));
        assert_eq!(src.source_id(), "ppcshop-katalog-sd04");

        // Erster Abruf: liefert alle 5 CCE-Vektoren und merkt sich den ETag
        let first = src.fetch_envelopes().unwrap();
        assert_eq!(first.len(), 5);
        assert_eq!(src.last_etag().as_deref(), Some("\"etag-v1\""));

        // Zweiter Abruf mit If-None-Match -> 304 / not_modified -> leere Liste
        let second = src.fetch_envelopes().unwrap();
        assert_eq!(second.len(), 0);
    }
}

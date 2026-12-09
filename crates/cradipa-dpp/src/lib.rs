// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # `cradipa-dpp` – Digitaler Produktpass (ESPR & BatterieVO) Adapter
//!
//! Implementiert austauschbare Adapter für `cradipa-ports`:
//! - **EN 18220 / GS1 Digital Link** QR-Code-Erzeugung in reinem Rust (`DataCarrierEncoder`)
//!   ohne externe Skripte oder C-Bibliotheken (Ausgabe als SVG für Web/Druck oder UTF-8)
//! - **EU-Batterieverordnung (EU 2023/1542)** Prüfung für den Stichtag **18.02.2027**
//!   (Art. 11 Austauschbarkeit tragbarer Batterien + >2 kWh / LMT / EV Batterie-DPP)
//! - **Proxy-Adapter-Schnittstelle** (`StaticDppRegistryProxy`) für den späteren Austausch gegen
//!   die produktive EU DPP Registry API (EN 18222)

use cradipa_ports::{
    CarrierFormat, DataCarrierEncoder, DppRegistryPort, ExternalProxyPort, PortError,
    RegistryLookupResult,
};
use cradipa_schema::{BatteryRegulationInfo, gtin};
use qrcode::QrCode;
use qrcode::render::{svg, unicode};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Austauschbarer QR-Code-Adapter für EN 18220 (implementiert `DataCarrierEncoder`).
#[derive(Debug, Default, Clone, Copy)]
pub struct QrDataCarrierAdapter;

impl DataCarrierEncoder for QrDataCarrierAdapter {
    fn encode_uri(&self, uri: &str, format: CarrierFormat) -> Result<String, PortError> {
        if !uri.starts_with("https://") && !uri.starts_with("http://") {
            return Err(PortError::InvalidInput {
                port: "DataCarrierEncoder",
                detail: format!("GS1 Digital Link / DPP-URI muss mit http(s):// beginnen: '{uri}'"),
            });
        }

        let code = QrCode::new(uri.as_bytes()).map_err(|err| PortError::AdapterFailure {
            adapter: "qrcode-rust".to_string(),
            detail: format!("QR-Kodierung fehlgeschlagen: {err}"),
        })?;

        let rendered = match format {
            CarrierFormat::QrSvg => code
                .render::<svg::Color>()
                .min_dimensions(200, 200)
                .dark_color(svg::Color("#000000"))
                .light_color(svg::Color("#ffffff"))
                .build(),
            CarrierFormat::QrUtf8 => code
                .render::<unicode::Dense1x2>()
                .dark_color(unicode::Dense1x2::Light)
                .light_color(unicode::Dense1x2::Dark)
                .build(),
        };

        Ok(rendered)
    }
}

/// Erzeugt direkt aus einer GTIN und einer Resolver-Basis-URL einen GS1-Digital-Link-QR-Code.
pub fn generate_gtin_qr(
    encoder: &dyn DataCarrierEncoder,
    resolver_base_url: &str,
    gtin_code: &str,
    format: CarrierFormat,
) -> Result<(String, String), PortError> {
    let uri = gtin::build_gs1_digital_link(resolver_base_url, gtin_code).map_err(|err| {
        PortError::InvalidInput {
            port: "DataCarrierEncoder",
            detail: err.to_string(),
        }
    })?;
    let payload = encoder.encode_uri(&uri, format)?;
    Ok((uri, payload))
}

/// Ergebnis der Prüfung nach EU-Batterieverordnung (EU 2023/1542, Stichtag 18.02.2027).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatteryComplianceCheck {
    /// Gilt die Batterie-DPP-Pflicht ab 18.02.2027 (EV, LMT oder Industrie > 2 kWh)?
    pub dpp_mandatory_2027_02: bool,
    /// Liegt ein potenzieller Konflikt mit Art. 11 (Austauschbarkeit tragbarer Batterien) vor?
    pub art11_removability_risk: bool,
    /// Konkrete Hinweise für den Webshop-Betreiber.
    pub notes: Vec<String>,
}

/// Bewertet ein Produkt gegen die harten Schwellenwerte der EU-Batterieverordnung (EU 2023/1542).
#[must_use]
pub fn assess_battery_compliance(info: &BatteryRegulationInfo) -> BatteryComplianceCheck {
    if !info.contains_battery {
        return BatteryComplianceCheck {
            dpp_mandatory_2027_02: false,
            art11_removability_risk: false,
            notes: Vec::new(),
        };
    }

    let mut notes = Vec::new();
    let btype = info.battery_type.as_deref().unwrap_or("");
    let cap_wh = info.capacity_wh.unwrap_or(0.0);

    let dpp_mandatory = matches!(btype, "ev" | "lmt" | "industrial_gt_2kwh")
        || (btype.starts_with("industrial") && cap_wh > 2_000.0);

    if dpp_mandatory {
        notes.push(
            "Batterie-DPP Pflicht ab 18.02.2027 (EU 2023/1542): QR-Code & EU-Registry-Eintrag erforderlich."
                .to_string(),
        );
    } else if btype == "industrial_le_2kwh" && cap_wh >= 1_000.0 {
        notes.push(
            "Grenzfall Powerstation (1–2 kWh): Solo unter 2-kWh-Schwelle, aber mit Erweiterungsakku > 2 kWh DPP-pflichtig!"
                .to_string(),
        );
    }

    let art11_risk = btype == "portable" && info.user_replaceable_art11 == Some(false);
    if art11_risk {
        notes.push(
            "Art. 11 Risiko ab 18.02.2027: Tragbare Batterie ist laut Datensatz nicht leicht durch Endnutzer entnehmbar -> Hersteller-Nachweis / Ausnahmeregel prüfen."
                .to_string(),
        );
    }

    BatteryComplianceCheck {
        dpp_mandatory_2027_02: dpp_mandatory,
        art11_removability_risk: art11_risk,
        notes,
    }
}

/// Lokaler/Statischer Proxy-Adapter für `DppRegistryPort` (Phase 1 & Tests;
/// in Phase 3 nahtlos austauschbar gegen produktiven HTTP-Proxy zur EU DPP Registry API).
#[derive(Debug, Default, Clone)]
pub struct StaticDppRegistryProxy {
    entries: BTreeMap<String, String>,
}

impl StaticDppRegistryProxy {
    /// Fügt einen Test- oder Cache-Eintrag (`GTIN -> EU-DPP-Registry-UID`) hinzu.
    pub fn insert(&mut self, gtin_code: impl Into<String>, uid: impl Into<String>) {
        self.entries.insert(gtin_code.into(), uid.into());
    }
}

impl DppRegistryPort for StaticDppRegistryProxy {
    fn lookup_by_gtin(&self, gtin_code: &str) -> Result<RegistryLookupResult, PortError> {
        gtin::validate_gtin(gtin_code).map_err(|err| PortError::InvalidInput {
            port: "DppRegistryPort",
            detail: err.to_string(),
        })?;

        match self.entries.get(gtin_code) {
            Some(uid) => Ok(RegistryLookupResult {
                eu_dpp_registry_uid: Some(uid.clone()),
                status: "active".to_string(),
                source_endpoint: "local-static-proxy".to_string(),
            }),
            None => Ok(RegistryLookupResult {
                eu_dpp_registry_uid: None,
                status: "not_registered".to_string(),
                source_endpoint: "local-static-proxy".to_string(),
            }),
        }
    }
}

/// Austauschbarer EU-DPP-Registry-Proxy gemäß CEN-CENELEC **EN 18222** (WP 3.3 / ADR-0014).
///
/// Kommuniziert strikt über den generischen [`ExternalProxyPort`] mit einem internen
/// TLS-/mTLS-/OAuth2-Gateway zur offiziellen EU DPP Registry API (ESPR Art. 13).
pub struct En18222RegistryProxy {
    endpoint_label: String,
    proxy: Arc<dyn ExternalProxyPort>,
}

impl En18222RegistryProxy {
    /// Erstellt einen EN-18222-Adapter über einen beliebigen [`ExternalProxyPort`].
    #[must_use]
    pub fn new(endpoint_label: impl Into<String>, proxy: Arc<dyn ExternalProxyPort>) -> Self {
        Self {
            endpoint_label: endpoint_label.into(),
            proxy,
        }
    }
}

#[derive(Debug, Deserialize)]
struct En18222ResponseDto {
    eu_dpp_registry_uid: Option<String>,
    #[serde(default = "default_active_status")]
    status: String,
}

fn default_active_status() -> String {
    "active".to_string()
}

impl DppRegistryPort for En18222RegistryProxy {
    fn lookup_by_gtin(&self, gtin_code: &str) -> Result<RegistryLookupResult, PortError> {
        gtin::validate_gtin(gtin_code).map_err(|err| PortError::InvalidInput {
            port: "DppRegistryPort",
            detail: err.to_string(),
        })?;
        let gtin14 = format!("{gtin_code:0>14}");
        let operation = format!("/v1/passports/{gtin14}");

        match self.proxy.invoke(&operation, &serde_json::json!({})) {
            Ok(val) => {
                let parsed: En18222ResponseDto =
                    serde_json::from_value(val).map_err(|err| PortError::AdapterFailure {
                        adapter: "en18222-registry-proxy".to_string(),
                        detail: format!("Ungültiges EN-18222-Antwortformat: {err}"),
                    })?;
                Ok(RegistryLookupResult {
                    eu_dpp_registry_uid: parsed.eu_dpp_registry_uid,
                    status: parsed.status,
                    source_endpoint: self.endpoint_label.clone(),
                })
            }
            Err(PortError::NotFound(_)) => Ok(RegistryLookupResult {
                eu_dpp_registry_uid: None,
                status: "not_registered".to_string(),
                source_endpoint: self.endpoint_label.clone(),
            }),
            Err(other) => Err(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_svg_qr_for_gs1_digital_link() {
        let adapter = QrDataCarrierAdapter;
        let (uri, svg) = generate_gtin_qr(
            &adapter,
            "https://id.cradipa.eu",
            "4023125030574",
            CarrierFormat::QrSvg,
        )
        .unwrap();

        assert_eq!(uri, "https://id.cradipa.eu/01/04023125030574");
        assert!(svg.starts_with("<?xml") || svg.contains("<svg"));
        assert!(svg.contains("</svg>"));
    }

    #[test]
    fn flags_portable_non_replaceable_battery_under_art11() {
        let info = BatteryRegulationInfo {
            contains_battery: true,
            battery_type: Some("portable".to_string()),
            capacity_wh: Some(4.56),
            user_replaceable_art11: Some(false),
            battery_passport_uri: None,
        };
        let check = assess_battery_compliance(&info);
        assert!(!check.dpp_mandatory_2027_02);
        assert!(check.art11_removability_risk);
    }

    #[test]
    fn flags_ecoflow_delta2_expansion_boundary() {
        let info = BatteryRegulationInfo {
            contains_battery: true,
            battery_type: Some("industrial_le_2kwh".to_string()),
            capacity_wh: Some(1024.0),
            user_replaceable_art11: Some(false),
            battery_passport_uri: None,
        };
        let check = assess_battery_compliance(&info);
        assert!(!check.dpp_mandatory_2027_02);
        assert_eq!(check.notes.len(), 1);
    }

    #[test]
    fn resolves_eu_dpp_registry_via_en18222_proxy_port() {
        struct MockEn18222Proxy;
        impl ExternalProxyPort for MockEn18222Proxy {
            fn service_name(&self) -> &'static str {
                "mock-eu-dpp-registry"
            }

            fn invoke(
                &self,
                operation: &str,
                _payload: &serde_json::Value,
            ) -> Result<serde_json::Value, PortError> {
                if operation == "/v1/passports/04023125030574" {
                    Ok(serde_json::json!({
                        "eu_dpp_registry_uid": "EU-DPP-2027-AVM-7690",
                        "status": "active"
                    }))
                } else {
                    Err(PortError::NotFound(operation.to_string()))
                }
            }
        }

        let proxy =
            En18222RegistryProxy::new("eu-dpp-registry.europa.eu", Arc::new(MockEn18222Proxy));
        let hit = proxy.lookup_by_gtin("4023125030574").unwrap();
        assert_eq!(
            hit.eu_dpp_registry_uid.as_deref(),
            Some("EU-DPP-2027-AVM-7690")
        );
        assert_eq!(hit.status, "active");

        let miss = proxy.lookup_by_gtin("4043619838691").unwrap();
        assert!(miss.eu_dpp_registry_uid.is_none());
        assert_eq!(miss.status, "not_registered");
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! PPWR (Verordnung (EU) 2025/40) Berechnungs- & Aggregationsmodul.
//!
//! Implementiert:
//! - Leervolumen-Berechnung nach **PPWR Art. 24** (Füllmaterial zählt als Leervolumen; Grenzwert ≤ 50 %)
//! - Empfehlung des kleinsten passenden Versandkartons / der Versandtasche
//! - Lokale EPR-Materialgewichts-Aggregation nach `Zielland × Materialcode` (z. B. `DE / PAP 20`).

use cradipa_ports::{PackagingCompliancePort, PackagingEvaluationDto, PortError};
use cradipa_schema::{DimensionsMm, PackagingComponent};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Gesetzliche Leervolumen-Obergrenze gemäß PPWR Art. 24 (50,0 %).
pub const PPWR_MAX_EMPTY_SPACE_PCT: f64 = 50.0;

/// Fehler bei PPWR-Berechnungen.
#[derive(Debug, Error)]
pub enum PpwrError {
    /// Ungültige Abmessungen.
    #[error("Ungültige Verpackungsabmessungen: {0}")]
    InvalidDimensions(String),
    /// Produkt passt geometrisch nicht in den gewählten Versandkarton.
    #[error("Artikelvolumen / Kanten passen nicht in Versandkarton '{carton_id}'")]
    DoesNotFit {
        /// Kennung des Versandkartons.
        carton_id: String,
    },
    /// Keine Artikel übergeben.
    #[error("Mindestens eine Verkaufsverpackung erforderlich")]
    EmptyShipment,
}

/// Definition eines Versandkartons oder einer Versandtasche im Lager des Webshops.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShippingCarton {
    /// Interne Kennung (z. B. `MAILER-S`, `BOX-S`, `RETAIL-DIRECT`).
    pub id: String,
    /// Klartextname für Packtisch / Dashboard.
    pub name: String,
    /// Innenmaße in mm (`None` = Direktversand im Herstellerkarton / SIOC).
    pub inner_mm: Option<DimensionsMm>,
    /// Eigengewicht des leeren Versandkartons in Gramm.
    pub tare_grams: f64,
    /// EU-Materialcode (z. B. `PAP 20`).
    pub material_code: String,
}

/// Ergebnis der Leervolumen-Prüfung für einen Versandvorgang.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmptySpaceAssessment {
    /// Verwendeter Karton.
    pub carton_id: String,
    /// Karton-Innenvolumen in cm³.
    pub carton_volume_cm3: f64,
    /// Summe der Verkaufsverpackungs-Volumina in cm³.
    pub products_volume_cm3: f64,
    /// Berechnetes Leervolumen in Prozent (0.0 – 100.0). Füllmaterial zählt als Leervolumen!
    pub empty_space_pct: f64,
    /// Erfüllt die 50-%-Grenze aus PPWR Art. 24?
    pub compliant_art24: bool,
}

/// Prüft, ob eine einzelne Verkaufsverpackung (mit beliebiger 90°-Drehung) in einen Karton passt.
#[must_use]
pub fn single_item_fits(item: DimensionsMm, carton_inner: DimensionsMm) -> bool {
    let i = item.sorted_edges();
    let c = carton_inner.sorted_edges();
    i[0] <= c[0] && i[1] <= c[1] && i[2] <= c[2]
}

/// Berechnet die Leervolumen-Quote gemäß PPWR Art. 24 für eine oder mehrere Verkaufsverpackungen.
///
/// Hinweis: Bei `carton.inner_mm == None` (Direktversand im Herstellerkarton / SIOC) fällt
/// keine zusätzliche Umverpackung an -> 0 % Umverpackungs-Leervolumen.
pub fn assess_empty_space(
    carton: &ShippingCarton,
    sales_boxes: &[DimensionsMm],
) -> Result<EmptySpaceAssessment, PpwrError> {
    if sales_boxes.is_empty() {
        return Err(PpwrError::EmptyShipment);
    }
    for b in sales_boxes {
        if !b.is_valid() {
            return Err(PpwrError::InvalidDimensions(
                "Verkaufsverpackung hat ungültige Maße".to_string(),
            ));
        }
    }

    let products_volume_cm3: f64 = sales_boxes.iter().map(|b| b.volume_cm3()).sum();

    let Some(inner) = carton.inner_mm else {
        return Ok(EmptySpaceAssessment {
            carton_id: carton.id.clone(),
            carton_volume_cm3: products_volume_cm3,
            products_volume_cm3,
            empty_space_pct: 0.0,
            compliant_art24: true,
        });
    };

    if !inner.is_valid() {
        return Err(PpwrError::InvalidDimensions(format!(
            "Versandkarton '{}' hat ungültige Innenmaße",
            carton.id
        )));
    }

    if sales_boxes.len() == 1 && !single_item_fits(sales_boxes[0], inner) {
        return Err(PpwrError::DoesNotFit {
            carton_id: carton.id.clone(),
        });
    }

    let carton_volume_cm3 = inner.volume_cm3();
    if products_volume_cm3 > carton_volume_cm3 {
        return Err(PpwrError::DoesNotFit {
            carton_id: carton.id.clone(),
        });
    }

    let empty_space_pct = ((carton_volume_cm3 - products_volume_cm3) / carton_volume_cm3) * 100.0;

    Ok(EmptySpaceAssessment {
        carton_id: carton.id.clone(),
        carton_volume_cm3,
        products_volume_cm3,
        empty_space_pct,
        compliant_art24: empty_space_pct <= PPWR_MAX_EMPTY_SPACE_PCT,
    })
}

/// Wählt aus den verfügbaren Standardkartons (ohne SIOC-Fallback) den kleinsten passenden
/// Versandkarton mit dem geringsten Leervolumen aus.
#[must_use]
pub fn recommend_carton(
    cartons: &[ShippingCarton],
    sales_boxes: &[DimensionsMm],
) -> Option<EmptySpaceAssessment> {
    cartons
        .iter()
        .filter(|c| c.inner_mm.is_some())
        .filter_map(|c| assess_empty_space(c, sales_boxes).ok())
        .min_by(|a, b| a.empty_space_pct.total_cmp(&b.empty_space_pct))
}

/// Aggregator für nationale EPR-Mengenmeldungen (`Zielland ISO-2 -> Materialcode -> Gramm`).
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct EprLedger {
    /// Summierte Verpackungsmassen in Gramm je Zielland und EU-Materialcode.
    pub totals_grams: BTreeMap<String, BTreeMap<String, f64>>,
}

impl EprLedger {
    /// Verbucht eine Versandbuchung (Verkaufsverpackungs-Komponenten + Versandkarton + ggf. Füllmaterial)
    /// auf das jeweilige EU-Zielland (z. B. `DE`, `AT`, `FR`, `IT`).
    pub fn record_shipment(
        &mut self,
        destination_country_iso2: &str,
        sales_components: &[PackagingComponent],
        carton: &ShippingCarton,
        extra_dunnage: &[PackagingComponent],
    ) {
        let country_entry = self
            .totals_grams
            .entry(destination_country_iso2.to_uppercase())
            .or_default();

        for comp in sales_components.iter().chain(extra_dunnage.iter()) {
            *country_entry
                .entry(comp.material_code.clone())
                .or_insert(0.0) += comp.mass_grams;
        }

        if carton.tare_grams > 0.0 {
            *country_entry
                .entry(carton.material_code.clone())
                .or_insert(0.0) += carton.tare_grams;
        }
    }

    /// Liefert die Gesamtmasse in Kilogramm für ein Zielland und einen Materialcode.
    #[must_use]
    pub fn total_kg(&self, country_iso2: &str, material_code: &str) -> f64 {
        self.totals_grams
            .get(&country_iso2.to_uppercase())
            .and_then(|m| m.get(material_code))
            .copied()
            .unwrap_or(0.0)
            / 1_000.0
    }
}

/// Standard-Adapter für den austauschbaren `PackagingCompliancePort` (ADR-0008).
#[derive(Debug, Default, Clone, Copy)]
pub struct LocalPpwrAdapter;

impl PackagingCompliancePort for LocalPpwrAdapter {
    fn evaluate_empty_space(
        &self,
        carton_id: &str,
        carton_inner_mm: Option<DimensionsMm>,
        sales_boxes: &[DimensionsMm],
    ) -> Result<PackagingEvaluationDto, PortError> {
        let carton = ShippingCarton {
            id: carton_id.to_string(),
            name: carton_id.to_string(),
            inner_mm: carton_inner_mm,
            tare_grams: 0.0,
            material_code: "PAP 20".to_string(),
        };
        let res =
            assess_empty_space(&carton, sales_boxes).map_err(|err| PortError::InvalidInput {
                port: "PackagingCompliancePort",
                detail: err.to_string(),
            })?;
        Ok(PackagingEvaluationDto {
            carton_id: res.carton_id,
            empty_space_pct: res.empty_space_pct,
            compliant_art24: res.compliant_art24,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_excessive_empty_space_for_small_ssd_in_standard_box() {
        let box_s = ShippingCarton {
            id: "BOX-S".to_string(),
            name: "Standard-Versandkarton S".to_string(),
            inner_mm: Some(DimensionsMm {
                l: 250.0,
                w: 175.0,
                h: 100.0,
            }),
            tare_grams: 110.0,
            material_code: "PAP 20".to_string(),
        };
        let samsung_990_pro = DimensionsMm {
            l: 145.0,
            w: 98.0,
            h: 22.0,
        };

        let assessment = assess_empty_space(&box_s, &[samsung_990_pro]).unwrap();
        assert!(!assessment.compliant_art24);
        assert!(assessment.empty_space_pct > 90.0);
    }

    #[test]
    fn aggregates_epr_masses_per_country_and_material() {
        let mut ledger = EprLedger::default();
        let carton = ShippingCarton {
            id: "BOX-S".to_string(),
            name: "Karton S".to_string(),
            inner_mm: None,
            tare_grams: 110.0,
            material_code: "PAP 20".to_string(),
        };
        let sales = vec![
            PackagingComponent {
                material_code: "PAP 21".to_string(),
                mass_grams: 40.0,
                recycled_content_pct: Some(80.0),
            },
            PackagingComponent {
                material_code: "LDPE 04".to_string(),
                mass_grams: 5.0,
                recycled_content_pct: None,
            },
        ];

        ledger.record_shipment("DE", &sales, &carton, &[]);
        ledger.record_shipment("DE", &sales, &carton, &[]);
        ledger.record_shipment("AT", &sales, &carton, &[]);

        assert!((ledger.total_kg("DE", "PAP 20") - 0.220).abs() < 1e-6);
        assert!((ledger.total_kg("DE", "PAP 21") - 0.080).abs() < 1e-6);
        assert!((ledger.total_kg("AT", "LDPE 04") - 0.005).abs() < 1e-6);
    }
}

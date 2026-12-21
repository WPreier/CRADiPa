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

use cradipa_ports::{
    EprCustomerType, EprExporter, EprMaterialBreakdown, PackagingCompliancePort,
    PackagingEvaluationDto, PortError,
};
use cradipa_schema::{DimensionsMm, PackagingComponent};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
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

const FIT_EPS: f64 = 1e-6;

#[derive(Clone, Copy)]
struct PlacedBox {
    x: f64,
    y: f64,
    z: f64,
    dx: f64,
    dy: f64,
    dz: f64,
}

impl PlacedBox {
    fn overlaps(self, other: Self) -> bool {
        self.x < other.x + other.dx - FIT_EPS
            && other.x < self.x + self.dx - FIT_EPS
            && self.y < other.y + other.dy - FIT_EPS
            && other.y < self.y + self.dy - FIT_EPS
            && self.z < other.z + other.dz - FIT_EPS
            && other.z < self.z + self.dz - FIT_EPS
    }
}

fn unique_orientations(d: DimensionsMm) -> Vec<(f64, f64, f64)> {
    let candidates = [
        (d.l, d.w, d.h),
        (d.l, d.h, d.w),
        (d.w, d.l, d.h),
        (d.w, d.h, d.l),
        (d.h, d.l, d.w),
        (d.h, d.w, d.l),
    ];
    let mut out: Vec<(f64, f64, f64)> = Vec::with_capacity(6);
    for c in candidates {
        if !out.iter().any(|e| {
            (e.0 - c.0).abs() <= FIT_EPS
                && (e.1 - c.1).abs() <= FIT_EPS
                && (e.2 - c.2).abs() <= FIT_EPS
        }) {
            out.push(c);
        }
    }
    out
}

fn can_place_at(
    placed: &[PlacedBox],
    carton: (f64, f64, f64),
    origin: (f64, f64, f64),
    dims: (f64, f64, f64),
) -> Option<PlacedBox> {
    let (x, y, z) = origin;
    let (dx, dy, dz) = dims;
    if x + dx > carton.0 + FIT_EPS || y + dy > carton.1 + FIT_EPS || z + dz > carton.2 + FIT_EPS {
        return None;
    }
    let candidate = PlacedBox {
        x,
        y,
        z,
        dx,
        dy,
        dz,
    };
    if placed.iter().any(|p| p.overlaps(candidate)) {
        return None;
    }
    Some(candidate)
}

fn collect_extreme_points(placed: &[PlacedBox]) -> Vec<(f64, f64, f64)> {
    if placed.is_empty() {
        return vec![(0.0, 0.0, 0.0)];
    }
    let mut pts: Vec<(f64, f64, f64)> = Vec::with_capacity(placed.len() * 3);
    for p in placed {
        pts.push((p.x + p.dx, p.y, p.z));
        pts.push((p.x, p.y + p.dy, p.z));
        pts.push((p.x, p.y, p.z + p.dz));
    }
    pts
}

fn pack_recursive(
    items: &[DimensionsMm],
    idx: usize,
    carton: (f64, f64, f64),
    placed: &mut Vec<PlacedBox>,
    max_steps: &mut usize,
) -> bool {
    if idx >= items.len() {
        return true;
    }
    if *max_steps == 0 {
        return false;
    }
    *max_steps -= 1;

    let points = collect_extreme_points(placed);
    let orientations = unique_orientations(items[idx]);
    for pt in points {
        for dims in &orientations {
            if let Some(pbox) = can_place_at(placed, carton, pt, *dims) {
                placed.push(pbox);
                if pack_recursive(items, idx + 1, carton, placed, max_steps) {
                    return true;
                }
                placed.pop();
            }
        }
    }
    false
}

/// Prüft geometrisch in 3D (inkl. 90°-Rotationen und Mehrfachsendungen, ERR-0008),
/// ob sämtliche Verkaufsverpackungen ohne Überlappung in den Versandkarton passen.
#[must_use]
pub fn items_fit_in_carton_3d(sales_boxes: &[DimensionsMm], carton_inner: DimensionsMm) -> bool {
    if sales_boxes.is_empty() || !carton_inner.is_valid() {
        return false;
    }
    for item in sales_boxes {
        if !item.is_valid() || !single_item_fits(*item, carton_inner) {
            return false;
        }
    }
    let total_vol: f64 = sales_boxes.iter().map(|b| b.volume_cm3()).sum();
    if total_vol > carton_inner.volume_cm3() + FIT_EPS {
        return false;
    }
    if sales_boxes.len() == 1 {
        return true;
    }

    let mut sorted: Vec<DimensionsMm> = sales_boxes.to_vec();
    sorted.sort_by(|a, b| b.volume_cm3().total_cmp(&a.volume_cm3()));
    let carton = (carton_inner.l, carton_inner.w, carton_inner.h);

    if sorted.len() <= 8 {
        let mut placed = Vec::with_capacity(sorted.len());
        let mut budget = 4_096usize;
        return pack_recursive(&sorted, 0, carton, &mut placed, &mut budget);
    }

    // Deterministische Greedy-Extreme-Point-Platzierung für große Mehrfachsendungen (> 8 Artikel)
    let mut placed: Vec<PlacedBox> = Vec::with_capacity(sorted.len());
    for item in &sorted {
        let mut points = collect_extreme_points(&placed);
        points.sort_by(|a, b| {
            a.2.total_cmp(&b.2)
                .then_with(|| a.1.total_cmp(&b.1))
                .then_with(|| a.0.total_cmp(&b.0))
        });
        let orientations = unique_orientations(*item);
        let mut fit = None;
        'outer: for pt in points {
            for dims in &orientations {
                if let Some(pbox) = can_place_at(&placed, carton, pt, *dims) {
                    fit = Some(pbox);
                    break 'outer;
                }
            }
        }
        let Some(pbox) = fit else {
            return false;
        };
        placed.push(pbox);
    }
    true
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

    if !items_fit_in_carton_3d(sales_boxes, inner) {
        return Err(PpwrError::DoesNotFit {
            carton_id: carton.id.clone(),
        });
    }

    let carton_volume_cm3 = inner.volume_cm3();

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

/// Aggregator für nationale EPR-Mengenmeldungen (`Zielland ISO-2 -> Materialcode -> Gramm`)
/// inkl. SD-05 Kundenart (`household` | `commercial`), P-04 Rücknahme-Abzug & Sendungs-Idempotenz.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct EprLedger {
    /// Summierte meldepflichtige Netto-Verpackungsmassen in Gramm je Zielland und EU-Materialcode.
    pub totals_grams: BTreeMap<String, BTreeMap<String, f64>>,
    /// Detaillierte Aufschlüsselung je Zielland und Materialcode (Brutto, P-04 Abzug, Netto, Haushalt/Gewerbe).
    #[serde(default)]
    pub breakdown: BTreeMap<String, BTreeMap<String, EprMaterialBreakdown>>,
    /// Bereits verbuchte Sendungskennungen zur Idempotenz-Sicherung.
    #[serde(default)]
    pub recorded_shipment_ids: BTreeSet<String>,
}

impl EprLedger {
    /// Verbucht eine Versandbuchung (Verkaufsverpackungs-Komponenten + Versandkarton + ggf. Füllmaterial)
    /// auf das jeweilige EU-Zielland (z. B. `DE`, `AT`, `FR`, `IT`) als Haushaltssendung ohne Rücknahme-Abzug.
    pub fn record_shipment(
        &mut self,
        destination_country_iso2: &str,
        sales_components: &[PackagingComponent],
        carton: &ShippingCarton,
        extra_dunnage: &[PackagingComponent],
    ) {
        let _ = self.record_shipment_detailed(
            None,
            destination_country_iso2,
            EprCustomerType::Household,
            sales_components,
            carton,
            extra_dunnage,
            &[],
        );
    }

    /// Verbucht eine Versandbuchung mit optionaler `shipment_id` (idempotent), Kundenart
    /// (`Household` vs. `Commercial`) und optionalen P-04 Rücknahme-Abzügen.
    ///
    /// Gibt `false` zurück, wenn `shipment_id` bereits verbucht wurde (keine Doppelzählung).
    #[allow(clippy::too_many_arguments)]
    pub fn record_shipment_detailed(
        &mut self,
        shipment_id: Option<&str>,
        destination_country_iso2: &str,
        customer_type: EprCustomerType,
        sales_components: &[PackagingComponent],
        carton: &ShippingCarton,
        extra_dunnage: &[PackagingComponent],
        takeback_deductions: &[PackagingComponent],
    ) -> bool {
        if let Some(id) = shipment_id
            && !id.trim().is_empty()
            && !self.recorded_shipment_ids.insert(id.trim().to_string())
        {
            return false;
        }

        let country = destination_country_iso2.to_uppercase();
        let country_breakdown = self.breakdown.entry(country.clone()).or_default();

        for comp in sales_components.iter().chain(extra_dunnage.iter()) {
            Self::add_gross(
                country_breakdown,
                &comp.material_code,
                comp.mass_grams,
                customer_type,
            );
        }

        if carton.tare_grams > 0.0 {
            Self::add_gross(
                country_breakdown,
                &carton.material_code,
                carton.tare_grams,
                customer_type,
            );
        }

        for ded in takeback_deductions {
            if ded.mass_grams > 0.0 {
                let entry = country_breakdown
                    .entry(ded.material_code.clone())
                    .or_default();
                entry.takeback_deduction_grams += ded.mass_grams;
                entry.net_grams = (entry.gross_grams - entry.takeback_deduction_grams).max(0.0);
            }
        }

        let country_totals = self.totals_grams.entry(country).or_default();
        for (mat, detail) in country_breakdown.iter() {
            country_totals.insert(mat.clone(), detail.net_grams);
        }
        true
    }

    fn add_gross(
        country_breakdown: &mut BTreeMap<String, EprMaterialBreakdown>,
        material_code: &str,
        grams: f64,
        customer_type: EprCustomerType,
    ) {
        let entry = country_breakdown
            .entry(material_code.to_string())
            .or_default();
        entry.gross_grams += grams;
        match customer_type {
            EprCustomerType::Household => entry.household_grams += grams,
            EprCustomerType::Commercial => entry.commercial_grams += grams,
        }
        entry.net_grams = (entry.gross_grams - entry.takeback_deduction_grams).max(0.0);
    }

    /// Liefert die meldepflichtige Netto-Gesamtmasse in Kilogramm für ein Zielland und einen Materialcode.
    #[must_use]
    pub fn total_kg(&self, country_iso2: &str, material_code: &str) -> f64 {
        self.totals_grams
            .get(&country_iso2.to_uppercase())
            .and_then(|m| m.get(material_code))
            .copied()
            .unwrap_or(0.0)
            / 1_000.0
    }

    /// Liefert die detaillierte EPR-Aufschlüsselung (Brutto, P-04 Abzug, Netto, Haushalt/Gewerbe).
    #[must_use]
    pub fn material_breakdown(
        &self,
        country_iso2: &str,
        material_code: &str,
    ) -> EprMaterialBreakdown {
        self.breakdown
            .get(&country_iso2.to_uppercase())
            .and_then(|m| m.get(material_code))
            .cloned()
            .unwrap_or_default()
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
            carton_volume_cm3: res.carton_volume_cm3,
            products_volume_cm3: res.products_volume_cm3,
            empty_space_pct: res.empty_space_pct,
            compliant_art24: res.compliant_art24,
        })
    }
}

// ============================================================================
// Nationale EPR-Export-Adapter (DE LUCID, AT ARA, FR CITEO, IT CONAI, PL BDO)
// ============================================================================

/// Prüft, ob beim grenzüberschreitenden Fernabsatz eine Warnung zur Benennung eines
/// Bevollmächtigten nach **PPWR Art. 45** ausgegeben werden muss (Deutsch).
#[must_use]
pub fn ppwr_art45_ar_warning(
    destination_country_iso2: &str,
    seller_home_country_iso2: &str,
    total_net_kg: f64,
) -> Option<String> {
    ppwr_art45_ar_warning_localized(
        destination_country_iso2,
        seller_home_country_iso2,
        total_net_kg,
        "de",
    )
}

/// Lokalisierte Variante von [`ppwr_art45_ar_warning`] für Deutsch (`"de"`) und Englisch (`"en"`).
#[must_use]
pub fn ppwr_art45_ar_warning_localized(
    destination_country_iso2: &str,
    seller_home_country_iso2: &str,
    total_net_kg: f64,
    lang: &str,
) -> Option<String> {
    let dest = destination_country_iso2.trim().to_uppercase();
    let home = seller_home_country_iso2.trim().to_uppercase();
    if dest != home && total_net_kg > 0.0 {
        if lang.trim().to_ascii_lowercase().starts_with("en") {
            Some(format!(
                "PPWR Art. 45 Notice: Cross-border shipment from {home} to {dest} ({total_net_kg:.3} kg) may require a national EPR Authorized Representative in {dest}."
            ))
        } else {
            Some(format!(
                "PPWR Art. 45 Hinweis: Grenzüberschreitender Versand von {home} nach {dest} ({total_net_kg:.3} kg) erfordert in {dest} ggf. einen nationalen EPR-Bevollmächtigten (Authorized Representative)."
            ))
        }
    } else {
        None
    }
}

fn map_lucid_fraction(material_code: &str) -> &'static str {
    let upper = material_code.trim().to_uppercase();
    if upper.starts_with("PAP") {
        "Papier/Pappe/Karton"
    } else if upper.starts_with("GL") {
        "Glas"
    } else if upper.starts_with("FE") {
        "Eisenmetalle"
    } else if upper.starts_with("ALU") {
        "Aluminium"
    } else if upper.starts_with("LDPE")
        || upper.starts_with("HDPE")
        || upper.starts_with("PET")
        || upper.starts_with("PP")
        || upper.starts_with("PS")
        || upper.starts_with("PVC")
        || upper.starts_with("O 07")
    {
        "Kunststoffe"
    } else if upper.starts_with("C/") {
        "Sonstige Verbundverpackungen"
    } else {
        "Sonstige Materialien"
    }
}

fn map_ara_category(material_code: &str) -> &'static str {
    let upper = material_code.trim().to_uppercase();
    if upper.starts_with("PAP") {
        "Papier/Karton/Pappe/Wellpappe"
    } else if upper.starts_with("GL") {
        "Glas (Weiss/Bunt)"
    } else if upper.starts_with("FE") || upper.starts_with("ALU") {
        "Metallverpackungen"
    } else if upper.starts_with("LDPE")
        || upper.starts_with("HDPE")
        || upper.starts_with("PET")
        || upper.starts_with("PP")
        || upper.starts_with("PS")
    {
        "Kunststoffverpackungen"
    } else {
        "Sonstige Packstoffe"
    }
}

fn map_citeo_category(material_code: &str) -> &'static str {
    let upper = material_code.trim().to_uppercase();
    if upper.starts_with("PAP") {
        "Papiers-Cartons (CITEO)"
    } else if upper.starts_with("GL") {
        "Verre (CITEO)"
    } else if upper.starts_with("FE") || upper.starts_with("ALU") {
        "Acier/Aluminium (CITEO)"
    } else if upper.starts_with("LDPE")
        || upper.starts_with("HDPE")
        || upper.starts_with("PET")
        || upper.starts_with("PP")
        || upper.starts_with("PS")
    {
        "Plastiques (CITEO)"
    } else {
        "Autres materiaux (CITEO)"
    }
}

fn map_conai_consortium(material_code: &str) -> &'static str {
    let upper = material_code.trim().to_uppercase();
    if upper.starts_with("PAP") {
        "COMIECO"
    } else if upper.starts_with("GL") {
        "CoReVe"
    } else if upper.starts_with("FE") {
        "RICREA"
    } else if upper.starts_with("ALU") {
        "CIAL"
    } else if upper.starts_with("FOR") {
        "RILEGNO"
    } else {
        "COREPLA"
    }
}

fn map_bdo_code(material_code: &str) -> &'static str {
    let upper = material_code.trim().to_uppercase();
    if upper.starts_with("PAP") {
        "15 01 01 (Papier i tektura)"
    } else if upper.starts_with("GL") {
        "15 01 07 (Szklo)"
    } else if upper.starts_with("FE") || upper.starts_with("ALU") {
        "15 01 04 (Metale)"
    } else if upper.starts_with("FOR") {
        "15 01 03 (Drewno)"
    } else {
        "15 01 02 (Tworzywa sztuczne)"
    }
}

fn validate_period(period: &str) -> Result<&str, PortError> {
    let p = period.trim();
    if p.is_empty() {
        return Err(PortError::InvalidInput {
            port: "EprExporter",
            detail: "Meldezeitraum (period) darf nicht leer sein".to_string(),
        });
    }
    Ok(p)
}

fn escape_xml(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// ZSVR **LUCID** (Deutschland) EPR-Exporter (CSV & XML).
#[derive(Debug, Default, Clone, Copy)]
pub struct LucidDeExporter;

impl LucidDeExporter {
    /// Erzeugt eine ZSVR-LUCID-strukturierte XML-Mengenmeldung (DE).
    pub fn export_xml(
        &self,
        period: &str,
        material_grams: &BTreeMap<String, f64>,
        lucid_reg_id: Option<&str>,
    ) -> Result<String, PortError> {
        let p = validate_period(period)?;
        let reg = lucid_reg_id.unwrap_or("DE0000000000000-PLACEHOLDER");
        let mut out = String::new();
        let _ = writeln!(out, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
        let _ = writeln!(
            out,
            "<LucidMengenmeldung zeitraum=\"{}\" registrierungsnummer=\"{}\">",
            escape_xml(p),
            escape_xml(reg)
        );
        for (mat, grams) in material_grams {
            let kg = grams / 1_000.0;
            let fraction = map_lucid_fraction(mat);
            let _ = writeln!(
                out,
                "  <Material fraktion=\"{}\" euCode=\"{}\" masseKg=\"{kg:.3}\" />",
                escape_xml(fraction),
                escape_xml(mat)
            );
        }
        let _ = writeln!(out, "</LucidMengenmeldung>");
        Ok(out)
    }
}

impl EprExporter for LucidDeExporter {
    fn country_iso2(&self) -> &'static str {
        "DE"
    }

    fn export_declaration(
        &self,
        period: &str,
        material_grams: &BTreeMap<String, f64>,
    ) -> Result<String, PortError> {
        let p = validate_period(period)?;
        let mut out = String::from(
            "Meldezeitraum;Land;Register;EU_Materialcode;LUCID_Fraktion;Netto_Masse_kg\n",
        );
        for (mat, grams) in material_grams {
            let kg = grams / 1_000.0;
            let _ = writeln!(
                out,
                "{p};DE;ZSVR-LUCID;{mat};{};{kg:.3}",
                map_lucid_fraction(mat)
            );
        }
        Ok(out)
    }
}

/// **ARA** (Österreich) EPR-Exporter (CSV).
#[derive(Debug, Default, Clone, Copy)]
pub struct AraAtExporter;

impl EprExporter for AraAtExporter {
    fn country_iso2(&self) -> &'static str {
        "AT"
    }

    fn export_declaration(
        &self,
        period: &str,
        material_grams: &BTreeMap<String, f64>,
    ) -> Result<String, PortError> {
        let p = validate_period(period)?;
        let mut out = String::from(
            "Meldezeitraum;Land;System;EU_Materialcode;ARA_Tarifkategorie;Netto_Masse_kg\n",
        );
        for (mat, grams) in material_grams {
            let kg = grams / 1_000.0;
            let _ = writeln!(out, "{p};AT;ARA-AT;{mat};{};{kg:.3}", map_ara_category(mat));
        }
        Ok(out)
    }
}

/// **CITEO** (Frankreich, AGEC / Triman) EPR-Exporter (CSV).
#[derive(Debug, Default, Clone, Copy)]
pub struct CiteoFrExporter;

impl EprExporter for CiteoFrExporter {
    fn country_iso2(&self) -> &'static str {
        "FR"
    }

    fn export_declaration(
        &self,
        period: &str,
        material_grams: &BTreeMap<String, f64>,
    ) -> Result<String, PortError> {
        let p = validate_period(period)?;
        let mut out = String::from(
            "Periode;Pays;EcoOrganisme;Code_Materiau_UE;Categorie_CITEO;Masse_Nette_kg\n",
        );
        for (mat, grams) in material_grams {
            let kg = grams / 1_000.0;
            let _ = writeln!(
                out,
                "{p};FR;CITEO;{mat};{};{kg:.3}",
                map_citeo_category(mat)
            );
        }
        Ok(out)
    }
}

/// **CONAI** (Italien, Etichettatura ambientale) EPR-Exporter (CSV).
#[derive(Debug, Default, Clone, Copy)]
pub struct ConaiItExporter;

impl EprExporter for ConaiItExporter {
    fn country_iso2(&self) -> &'static str {
        "IT"
    }

    fn export_declaration(
        &self,
        period: &str,
        material_grams: &BTreeMap<String, f64>,
    ) -> Result<String, PortError> {
        let p = validate_period(period)?;
        let mut out = String::from(
            "Periodo;Paese;Sistema;Codice_Materiale_UE;Consorzio_CONAI;Massa_Netta_kg\n",
        );
        for (mat, grams) in material_grams {
            let kg = grams / 1_000.0;
            let _ = writeln!(
                out,
                "{p};IT;CONAI;{mat};{};{kg:.3}",
                map_conai_consortium(mat)
            );
        }
        Ok(out)
    }
}

/// **BDO** (Polen) EPR-Exporter (CSV).
#[derive(Debug, Default, Clone, Copy)]
pub struct BdoPlExporter;

impl EprExporter for BdoPlExporter {
    fn country_iso2(&self) -> &'static str {
        "PL"
    }

    fn export_declaration(
        &self,
        period: &str,
        material_grams: &BTreeMap<String, f64>,
    ) -> Result<String, PortError> {
        let p = validate_period(period)?;
        let mut out = String::from("Okres;Kraj;Rejestr;Kod_UE;Kod_BDO_Odpadu;Masa_Netto_kg\n");
        for (mat, grams) in material_grams {
            let kg = grams / 1_000.0;
            let _ = writeln!(out, "{p};PL;BDO;{mat};{};{kg:.3}", map_bdo_code(mat));
        }
        Ok(out)
    }
}

/// Liefert den passenden nationalen [`EprExporter`] für `DE`, `AT`, `FR`, `IT` oder `PL`.
#[must_use]
pub fn exporter_for_country(country_iso2: &str) -> Option<Box<dyn EprExporter>> {
    match country_iso2.trim().to_uppercase().as_str() {
        "DE" => Some(Box::new(LucidDeExporter)),
        "AT" => Some(Box::new(AraAtExporter)),
        "FR" => Some(Box::new(CiteoFrExporter)),
        "IT" => Some(Box::new(ConaiItExporter)),
        "PL" => Some(Box::new(BdoPlExporter)),
        _ => None,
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

    #[test]
    fn supports_customer_type_takeback_deduction_and_shipment_idempotency() {
        let mut ledger = EprLedger::default();
        let carton = ShippingCarton {
            id: "BOX-S".to_string(),
            name: "Karton S".to_string(),
            inner_mm: None,
            tare_grams: 100.0,
            material_code: "PAP 20".to_string(),
        };
        let takeback = vec![PackagingComponent {
            material_code: "PAP 20".to_string(),
            mass_grams: 25.0,
            recycled_content_pct: None,
        }];

        assert!(ledger.record_shipment_detailed(
            Some("SHP-2027-001"),
            "AT",
            EprCustomerType::Commercial,
            &[],
            &carton,
            &[],
            &takeback,
        ));
        // Idempotente Wiederholung derselben Sendung darf nicht doppelt zählen
        assert!(!ledger.record_shipment_detailed(
            Some("SHP-2027-001"),
            "AT",
            EprCustomerType::Commercial,
            &[],
            &carton,
            &[],
            &takeback,
        ));
        assert!(ledger.record_shipment_detailed(
            Some("SHP-2027-002"),
            "AT",
            EprCustomerType::Household,
            &[],
            &carton,
            &[],
            &[],
        ));

        let b = ledger.material_breakdown("AT", "PAP 20");
        assert!((b.gross_grams - 200.0).abs() < 1e-6);
        assert!((b.takeback_deduction_grams - 25.0).abs() < 1e-6);
        assert!((b.net_grams - 175.0).abs() < 1e-6);
        assert!((b.commercial_grams - 100.0).abs() < 1e-6);
        assert!((b.household_grams - 100.0).abs() < 1e-6);
        assert!((ledger.total_kg("AT", "PAP 20") - 0.175).abs() < 1e-6);
    }

    #[test]
    fn rejects_3d_impossible_multi_item_packing_even_when_volume_fits() {
        let cube_box = ShippingCarton {
            id: "CUBE-250".to_string(),
            name: "Würfelkarton 250mm".to_string(),
            inner_mm: Some(DimensionsMm {
                l: 250.0,
                w: 250.0,
                h: 250.0,
            }),
            tare_grams: 150.0,
            material_code: "PAP 20".to_string(),
        };

        // Zwei 150x150x150-mm-Würfel: Gesamtvolumen 6750 cm³ < 15625 cm³,
        // passen aber geometrisch NICHT (150 + 150 = 300 > 250 auf jeder Achse)!
        let two_cubes = [
            DimensionsMm {
                l: 150.0,
                w: 150.0,
                h: 150.0,
            },
            DimensionsMm {
                l: 150.0,
                w: 150.0,
                h: 150.0,
            },
        ];
        assert!(matches!(
            assess_empty_space(&cube_box, &two_cubes),
            Err(PpwrError::DoesNotFit { .. })
        ));

        // Ein langes Kabel (400mm) + kleines Teil in 250mm Karton -> unmöglich
        let long_item = [
            DimensionsMm {
                l: 400.0,
                w: 20.0,
                h: 20.0,
            },
            DimensionsMm {
                l: 50.0,
                w: 50.0,
                h: 50.0,
            },
        ];
        assert!(matches!(
            assess_empty_space(&cube_box, &long_item),
            Err(PpwrError::DoesNotFit { .. })
        ));

        // Zwei gedrehte Boxen (100x200x80) passen exakt nebeneinander in 200x200x100!
        let flat_box = ShippingCarton {
            id: "FLAT-200".to_string(),
            name: "Flachkarton".to_string(),
            inner_mm: Some(DimensionsMm {
                l: 200.0,
                w: 200.0,
                h: 100.0,
            }),
            tare_grams: 90.0,
            material_code: "PAP 20".to_string(),
        };
        let two_fitting = [
            DimensionsMm {
                l: 100.0,
                w: 200.0,
                h: 80.0,
            },
            DimensionsMm {
                l: 80.0,
                w: 100.0,
                h: 200.0,
            },
        ];
        let eval = assess_empty_space(&flat_box, &two_fitting).unwrap();
        assert!(eval.compliant_art24);
        assert!((eval.empty_space_pct - 20.0).abs() < 1e-6);
    }

    #[test]
    fn exports_national_epr_declarations_for_de_at_fr_it_pl_and_art45_warning() {
        let mut mats = BTreeMap::new();
        mats.insert("PAP 20".to_string(), 1_250.0);
        mats.insert("LDPE 04".to_string(), 80.0);

        for (code, expected_marker) in [
            ("DE", "ZSVR-LUCID"),
            ("AT", "ARA-AT"),
            ("FR", "CITEO"),
            ("IT", "COMIECO"),
            ("PL", "15 01 01"),
        ] {
            let exporter = exporter_for_country(code).expect("Exporter muss existieren");
            assert_eq!(exporter.country_iso2(), code);
            let csv = exporter.export_declaration("2027-Q1", &mats).unwrap();
            assert!(
                csv.contains(expected_marker),
                "Exporter {code} fehlte Marker '{expected_marker}': {csv}"
            );
            assert!(csv.contains("1.250"));
        }

        let xml = LucidDeExporter
            .export_xml("2027-Q1", &mats, Some("DE1234567890123"))
            .unwrap();
        assert!(xml.contains("<LucidMengenmeldung"));
        assert!(xml.contains("DE1234567890123"));
        assert!(xml.contains("Papier/Pappe/Karton"));

        assert!(ppwr_art45_ar_warning("FR", "AT", 1.25).is_some());
        assert!(ppwr_art45_ar_warning("AT", "AT", 1.25).is_none());
        let en_warn = ppwr_art45_ar_warning_localized("FR", "AT", 1.25, "en")
            .expect("Englische PPWR-Art.-45-Warnung erwartet");
        assert!(en_warn.contains("Authorized Representative"));
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! PPWR-Simulation über alle 20 realen Geizhals/Haym/Amazon Benchmark-Produkte.

use cradipa_ppwr::{ShippingCarton, assess_empty_space, recommend_carton};
use cradipa_schema::DimensionsMm;
use serde::Deserialize;

#[derive(Deserialize)]
struct BenchmarkDataset {
    shipping_cartons_reference: Vec<ShippingCarton>,
    products: Vec<BenchmarkProduct>,
}

#[derive(Deserialize)]
struct BenchmarkProduct {
    sku_index: u32,
    name: String,
    retail_box_estimated_mm: DimensionsMm,
}

#[test]
fn simulates_ppwr_empty_space_across_20_geizhals_products() {
    let raw = include_str!("../../../fixtures/benchmark-20-skus.json");
    let dataset: BenchmarkDataset =
        serde_json::from_str(raw).expect("20-SKU-Datensatz muss gültiges JSON sein");

    assert_eq!(dataset.products.len(), 20);

    let box_s = dataset
        .shipping_cartons_reference
        .iter()
        .find(|c| c.id == "BOX-S")
        .expect("BOX-S Referenzkarton fehlt");

    let mut non_compliant_in_standard_box_s = 0usize;
    let mut improved_by_recommender = 0usize;

    for p in &dataset.products {
        if let Ok(standard_eval) = assess_empty_space(box_s, &[p.retail_box_estimated_mm])
            && !standard_eval.compliant_art24
        {
            non_compliant_in_standard_box_s += 1;
            if let Some(best) = recommend_carton(
                &dataset.shipping_cartons_reference,
                &[p.retail_box_estimated_mm],
            ) && best.empty_space_pct < standard_eval.empty_space_pct
            {
                improved_by_recommender += 1;
            }
        }
        // Direktversand im Herstellerkarton (SIOC) muss immer 0 % Umverpackungs-Leervolumen ergeben.
        let sioc = dataset
            .shipping_cartons_reference
            .iter()
            .find(|c| c.id == "RETAIL-DIRECT")
            .unwrap();
        let sioc_eval = assess_empty_space(sioc, &[p.retail_box_estimated_mm])
            .unwrap_or_else(|e| panic!("SIOC-Fehler bei SKU #{} '{}': {e}", p.sku_index, p.name));
        assert!(sioc_eval.compliant_art24);
    }

    // Empirische Bestätigung aus WP 0.3: Mehrere kleine IT-Artikel (SSD, Kabel, Shelly, Pi)
    // verletzen in Standardkarton S die 50%-Grenze und profitieren von einer Versandtasche!
    assert!(
        non_compliant_in_standard_box_s >= 5,
        "Erwartet mindestens 5 kleine Artikel mit >50% Leervolumen in BOX-S, gefunden: {non_compliant_in_standard_box_s}"
    );
    assert!(
        improved_by_recommender >= 4,
        "Erwartet mindestens 4 Verbesserungen durch Versandtasche MAILER-S, gefunden: {improved_by_recommender}"
    );
}

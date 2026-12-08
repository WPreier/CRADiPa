// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! Integrationstests gegen die 5 kanonischen CCE v0.1 Vektoren und die 20 Geizhals-Benchmark-SKUs.

use cradipa_schema::{ComplianceEnvelope, gtin};
use serde::Deserialize;

#[derive(Deserialize)]
struct BenchmarkDataset {
    products: Vec<BenchmarkProduct>,
}

#[derive(Deserialize)]
struct BenchmarkProduct {
    sku_index: u32,
    name: String,
    gtin: String,
}

#[test]
fn all_five_reference_cce_vectors_deserialize_and_validate() {
    let raw = include_str!("../../../fixtures/cce-v0.1-vectors.json");
    let vectors: Vec<ComplianceEnvelope> =
        serde_json::from_str(raw).expect("CCE Referenzvektoren müssen gültiges JSON sein");

    assert_eq!(vectors.len(), 5);
    for env in &vectors {
        env.validate()
            .unwrap_or_else(|e| panic!("Vektor '{}' ungültig: {e}", env.id));
        env.validate_eu_responsible_person()
            .unwrap_or_else(|e| panic!("EU-Verantwortlicher fehlt für '{}': {e}", env.id));

        let expected_dl =
            gtin::build_gs1_digital_link("https://id.cradipa.eu", &env.product_identity.gtin)
                .unwrap();
        assert_eq!(
            env.product_identity.gs1_digital_link.as_deref(),
            Some(expected_dl.as_str())
        );
    }
}

#[test]
fn all_twenty_geizhals_benchmark_gtins_have_valid_gs1_checksums() {
    let raw = include_str!("../../../fixtures/benchmark-20-skus.json");
    let dataset: BenchmarkDataset =
        serde_json::from_str(raw).expect("20-SKU-Datensatz muss gültiges JSON sein");

    assert_eq!(dataset.products.len(), 20);
    for p in &dataset.products {
        gtin::validate_gtin(&p.gtin).unwrap_or_else(|e| {
            panic!(
                "SKU #{:02} '{}' hat ungültige GTIN '{}': {e}",
                p.sku_index, p.name, p.gtin
            )
        });
    }
}

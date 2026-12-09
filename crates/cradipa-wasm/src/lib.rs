// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # `cradipa-wasm` – WebAssembly Browser-Verifier (`wasm32-unknown-unknown`, WP 3.2)
//!
//! Kompiliert den kryptografischen Verifikationskern von CRADiPa (`cradipa-crypto`, `cradipa-zk`,
//! `cradipa-schema`) rein in Rust ohne OS-, Netzwerk- oder C-Abhängigkeiten direkt nach
//! **WebAssembly (`wasm32-unknown-unknown`)**.
//!
//! Dadurch können Browser, Storefront-Widgets (`<cradipa-passport>`) und Marktplatz-Prüfer
//! echte Ed25519-Signaturen, RFC-9901-SD-JWT-Offenlegungen, ZK-Beweis-Umschläge und
//! GS1-GTIN-Prüfziffern in **< 1 ms komplett offline im Browser** verifizieren.

use cradipa_schema::gtin;
use cradipa_zk::{verify_sd_jwt_json, verify_zk_envelope_json};
use serde_json::json;

/// Verifiziert ein RFC-9901-SD-JWT-Attestat kryptografisch gegen einen 64-Zeichen-Hex-Public-Key
/// und liefert ein stabiles JSON-Antwortobjekt (`{ "ok": true, "result": ... }` oder `{ "ok": false, "error": ... }`).
#[must_use]
pub fn verify_sd_jwt_for_browser(sd_jwt_token: &str, public_key_hex: &str) -> String {
    match verify_sd_jwt_json(sd_jwt_token, public_key_hex) {
        Ok(report) => json!({ "ok": true, "result": report }).to_string(),
        Err(err) => json!({ "ok": false, "error": err.to_string() }).to_string(),
    }
}

/// Verifiziert einen `ZkProofEnvelope` (JSON) kryptografisch gegen einen 64-Zeichen-Hex-Public-Key
/// und liefert ein stabiles JSON-Antwortobjekt.
#[must_use]
pub fn verify_zk_proof_for_browser(proof_json: &str, public_key_hex: &str) -> String {
    match verify_zk_envelope_json(proof_json, public_key_hex) {
        Ok(report) => json!({ "ok": true, "result": report }).to_string(),
        Err(err) => json!({ "ok": false, "error": err.to_string() }).to_string(),
    }
}

/// Prüft eine GS1 GTIN-8/12/13/14-Prüfziffer und baut die normalisierte GS1-Digital-Link-URI.
#[must_use]
pub fn verify_gtin_for_browser(gtin_code: &str, resolver_base_url: &str) -> String {
    match gtin::build_gs1_digital_link(resolver_base_url, gtin_code) {
        Ok(uri) => json!({
            "ok": true,
            "valid": true,
            "gtin": gtin_code.trim(),
            "gs1_digital_link": uri
        })
        .to_string(),
        Err(err) => json!({
            "ok": false,
            "valid": false,
            "error": err.to_string()
        })
        .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cradipa_crypto::{Ed25519IssuerKey, SdJwtAttestationEngine};
    use cradipa_ports::{
        AttestationPort, PolicyDecision, PpwrBatchProofWitness, PpwrShipmentWitnessItem,
        TrafficLight, ZkProverPort,
    };
    use cradipa_schema::{ComplianceEnvelope, DimensionsMm};
    use cradipa_zk::CommitAndAttestZkBackend;
    use serde_json::Value;

    #[test]
    fn browser_wasm_api_verifies_sd_jwt_zk_proof_and_gtin_in_json() {
        let key = Ed25519IssuerKey::from_seed([77u8; 32], Some("did:web:wasm-shop.eu".to_string()));
        let pub_hex = key.public_key_hex();

        // 1. SD-JWT Verifikation
        let raw = include_str!("../../../fixtures/cce-v0.1-vectors.json");
        let vectors: Vec<ComplianceEnvelope> = serde_json::from_str(raw).unwrap();
        let issuer = SdJwtAttestationEngine::new(key.clone());
        let decision = PolicyDecision {
            engine_id: "regorus-0.15".to_string(),
            policy_pack_version: "eu-core-2026.12".to_string(),
            overall: TrafficLight::Green,
            findings: Vec::new(),
        };
        let token = issuer
            .issue_public_attestation(&vectors[3], &decision, Some(&["ce_marked".to_string()]))
            .unwrap();
        let sd_res: Value =
            serde_json::from_str(&verify_sd_jwt_for_browser(&token, &pub_hex)).unwrap();
        assert_eq!(sd_res["ok"], json!(true));
        assert_eq!(sd_res["result"]["valid"], json!(true));

        // 2. ZK-Beweis-Verifikation
        let zk = CommitAndAttestZkBackend::new(key);
        let proof = zk
            .prove_ppwr_batch(
                &PpwrBatchProofWitness {
                    period_id: "2027-Q2".to_string(),
                    shipments: vec![PpwrShipmentWitnessItem {
                        carton_inner_mm: DimensionsMm {
                            l: 220.0,
                            w: 160.0,
                            h: 80.0,
                        },
                        sales_boxes_mm: vec![DimensionsMm {
                            l: 200.0,
                            w: 140.0,
                            h: 65.0,
                        }],
                    }],
                },
                "2026-12-09T01:40:00Z",
            )
            .unwrap();
        let proof_json = serde_json::to_string(&proof).unwrap();
        let zk_res: Value =
            serde_json::from_str(&verify_zk_proof_for_browser(&proof_json, &pub_hex)).unwrap();
        assert_eq!(zk_res["ok"], json!(true));
        assert_eq!(zk_res["result"]["valid"], json!(true));

        // 3. GS1 GTIN Check
        let gtin_ok: Value = serde_json::from_str(&verify_gtin_for_browser(
            "4023125030574",
            "https://id.cradipa.eu",
        ))
        .unwrap();
        assert_eq!(gtin_ok["ok"], json!(true));

        let gtin_bad: Value = serde_json::from_str(&verify_gtin_for_browser(
            "4023125030579",
            "https://id.cradipa.eu",
        ))
        .unwrap();
        assert_eq!(gtin_bad["ok"], json!(false));
    }
}

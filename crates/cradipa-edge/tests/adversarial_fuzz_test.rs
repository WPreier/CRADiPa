// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! WP 4.2 – Deterministische Adversarial- & Fuzzing-Suite für alle nicht vertrauenswürdigen
//! Eingabeparser von CRADiPa (GTIN, CSV, CCE-JSON, HMAC-Header, HTTP-Proxy-URLs, SD-JWT,
//! ZK-Envelopes, CycloneDX-1.6-SBOM und OpenVEX).
//!
//! Garantiert reproduzierbar und ohne externe Laufzeitabhängigkeiten, dass kein Parser bei
//! mutierten, abgeschnittenen oder feindlichen Eingaben jemals mit `panic!` abstürzt.

use cradipa_connectors::CsvCatalogAdapter;
use cradipa_cra::{CycloneDxParser, OpenVexEvaluator};
use cradipa_crypto::{
    Ed25519IssuerKey, Ed25519KeyRingVerifier, RevocationStatusList, Sd01ClientCredentials,
    Sd01HmacVerifier, attestation_id_sha256, parse_clients_env,
};
use cradipa_edge::HttpExternalProxy;
use cradipa_ports::{AttestationVerifier, CatalogSource, SbomParser, VexEvaluator};
use cradipa_ppwr::{
    LucidDeExporter, ShippingCarton, assess_empty_space, exporter_for_country,
    items_fit_in_carton_3d,
};
use cradipa_schema::{ComplianceEnvelope, DimensionsMm, gtin};
use cradipa_zk::{verify_sd_jwt_json, verify_zk_envelope_json};
use std::collections::BTreeMap;

struct DeterministicRng(u64);

impl DeterministicRng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn gen_adversarial_string(&mut self, max_len: usize) -> String {
        const ALPHABET: &[u8] =
            b"0123456789abcdefABCDEFxyzXYZ.,;:!@#$%^&*()[]{}<>/'\"\\\r\n\t -_=+~|";
        let len = usize::try_from(self.next_u64()).unwrap_or(0) % (max_len + 1);
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let idx = usize::try_from(self.next_u64()).unwrap_or(0) % ALPHABET.len();
            out.push(char::from(ALPHABET[idx]));
        }
        out
    }
}

#[test]
fn adversarial_fuzz_gtin_csv_cce_and_proxy_url_never_panic() {
    let mut rng = DeterministicRng::new(0xC0DE_4200_2026_0011);

    let edge_cases = [
        "",
        "0",
        "00000000000000",
        "402312502050\0",
        "http://127.0.0.1:8080\r\nX-Injected: 1",
        "https://seals.ppc.at",
        "file:///etc/passwd",
        "http://user:pass@127.0.0.1:8080",
        "{\"gtin\":",
        "gtin;name;manufacturer\n\"unterminated;quote",
    ];
    for sample in edge_cases {
        let _ = gtin::validate_gtin(sample);
        let _ = gtin::build_gs1_digital_link("https://id.cradipa.eu", sample);
        let _ = CsvCatalogAdapter::from_csv(sample, "https://id.cradipa.eu").fetch_envelopes();
        let _ = serde_json::from_str::<ComplianceEnvelope>(sample);
        let _ = HttpExternalProxy::new("fuzz", sample);
    }

    for _ in 0..500 {
        let s = rng.gen_adversarial_string(96);
        let _ = gtin::validate_gtin(&s);
        let _ = gtin::build_gs1_digital_link("https://id.cradipa.eu", &s);
        let _ = CsvCatalogAdapter::from_csv(&s, "https://id.cradipa.eu").fetch_envelopes();
        if let Ok(env) = serde_json::from_str::<ComplianceEnvelope>(&s) {
            let _ = env.validate();
        }
        let _ = HttpExternalProxy::new("fuzz", &s);
    }
}

#[test]
fn adversarial_fuzz_hmac_sdjwt_zk_and_cra_parsers_never_panic() {
    let mut rng = DeterministicRng::new(0xFEED_FACE_CAFE_BEEF);
    let creds = Sd01ClientCredentials::from_bytes("ppcshop", vec![0x55; 32]).unwrap();
    let verifier = Sd01HmacVerifier::new(vec![creds]).unwrap();

    // Bewusste Extremwerte für Zeitstempel, Nonces, alg:none und SBOM/VEX
    let _ = verifier.verify_request(
        "GET",
        "/api/v1/products",
        "ppcshop",
        &i64::MIN.to_string(),
        "00112233445566778899aabbccddeeff",
        &"00".repeat(32),
        b"",
        i64::MAX,
    );
    let _ = verify_sd_jwt_json(
        "eyJhbGciOiJub25lIn0.eyJndGluIjoiNDAyMzEyNTAyMDUwNiJ9.~",
        &"00".repeat(32),
    );
    let _ =
        CycloneDxParser.parse_and_validate("{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\"}");
    let _ = OpenVexEvaluator.evaluate_vex("{\"statements\":[]}");

    for _ in 0..400 {
        let a = rng.gen_adversarial_string(64);
        let b = rng.gen_adversarial_string(64);
        let c = rng.gen_adversarial_string(64);
        let d = rng.gen_adversarial_string(96);

        let _ = parse_clients_env(&a);
        let _ = verifier.verify_request("POST", &a, &b, &c, &d, &d, a.as_bytes(), 1_800_000_000);
        let _ = verify_sd_jwt_json(&d, &b);
        let _ = verify_zk_envelope_json(&d, &b);
        let _ = CycloneDxParser.parse_and_validate(&d);
        let _ = OpenVexEvaluator.evaluate_vex(&d);
    }
}

#[test]
fn adversarial_fuzz_3d_ppwr_epr_exporters_keyring_and_revocation_never_panic() {
    let mut rng = DeterministicRng::new(0x2027_0818_4542_0001);
    let key = Ed25519IssuerKey::from_seed([99u8; 32], None);
    let revocations = std::sync::Arc::new(RevocationStatusList::new());
    let keyring = Ed25519KeyRingVerifier::new(key.verifying_key())
        .with_revocations(std::sync::Arc::clone(&revocations));

    // Extreme Dimensionen (NaN, Infinity, 0, negativ)
    let bad_dims = [
        DimensionsMm {
            l: f64::NAN,
            w: 10.0,
            h: 10.0,
        },
        DimensionsMm {
            l: f64::INFINITY,
            w: 10.0,
            h: 10.0,
        },
        DimensionsMm {
            l: -5.0,
            w: 0.0,
            h: 10.0,
        },
        DimensionsMm {
            l: 1e30,
            w: 1e30,
            h: 1e30,
        },
    ];
    for d in bad_dims {
        let carton = ShippingCarton {
            id: "FUZZ".to_string(),
            name: "FUZZ".to_string(),
            inner_mm: Some(d),
            tare_grams: 50.0,
            material_code: "PAP 20".to_string(),
        };
        let _ = assess_empty_space(&carton, &bad_dims);
        let _ = items_fit_in_carton_3d(&bad_dims, d);
    }

    for _ in 0..300 {
        let s = rng.gen_adversarial_string(64);
        let _ = attestation_id_sha256(&s);
        let _ = revocations.revoke(&s, &s, "2027-01-01T00:00:00Z");
        let _ = revocations.is_revoked(&s);
        let _ = keyring.verify_attestation(&s);

        let mut mats = BTreeMap::new();
        mats.insert(s.clone(), 123.45);
        for country in ["DE", "AT", "FR", "IT", "PL", "XX"] {
            if let Some(exp) = exporter_for_country(country) {
                let _ = exp.export_declaration(&s, &mats);
            }
        }
        let _ = LucidDeExporter.export_xml(&s, &mats, Some(&s));
    }
}

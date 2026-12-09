// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # `cradipa-zk` – Privacy-Preserving Guest-Schaltungen, ZK-Adapter & WASM-fähiger Verifier (WP 3.1 / WP 3.2)
//!
//! Dieses Crate trennt strikt zwischen:
//! 1. **Deterministischen Guest-Schaltungen** ([`execute_sbom_vex_guest`] und
//!    [`execute_ppwr_batch_guest`]): Reines Rust ohne Dateisystem- oder Netzwerkzugriffe –
//!    1:1 kompilierbar sowohl nativ, als auch in `wasm32-unknown-unknown` oder künftig direkt
//!    in einer **SP1 Rust-zkVM** (`sp1_zkvm::io::read` / `commit`, ADR-0003).
//! 2. **Austauschbaren Prover-/Verifier-Adaptern** hinter [`ZkProverPort`] & [`ZkVerifierPort`]:
//!    - [`CommitAndAttestZkBackend`]: Sofort produktionsreifes, extrem schnelles (< 1 ms)
//!      Stufe-2a-Referenz-Backend auf Basis kanonischer SHA-256 Merkle-Commitments und
//!      Ed25519-Signaturbindung über `(proof_system || circuit || vkey || public_outputs)`.
//!    - Künftige Stufe-2b-Adapter (`Sp1ZkVmBackend` / `NoirUltraHonkBackend`) implementieren
//!      dieselben Traits ohne jede Änderung an `cradipa-edge`, `cradipa-verify` oder Browser-Clients.
//! 3. **WASM-fähigen JSON-Verifikationsfunktionen** ([`verify_zk_envelope_json`] und
//!    [`verify_sd_jwt_json`]) für Browser-Prüfungen (< 50 ms) und das CLI-Tool `cradipa-verify`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cradipa_crypto::Ed25519IssuerKey;
use cradipa_crypto::merkle::compute_canonical_merkle_root;
use cradipa_ports::{
    AttestationVerifier, PortError, PpwrBatchProofWitness, PpwrBatchPublicOutputs,
    SbomVexProofWitness, SbomVexPublicOutputs, VerifiedAttestation, ZkCircuitKind, ZkProofEnvelope,
    ZkProverPort, ZkVerificationReport, ZkVerifierPort,
};
use cradipa_ppwr::{ShippingCarton, assess_empty_space};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Kennung des Stufe-2a Commit-and-Attest-Referenzsystems (vorbereitet auf `sp1-groth16-v1`).
pub const PROOF_SYSTEM_COMMIT_ED25519_V1: &str = "cradipa-commit-ed25519-v1";

/// Deterministischer SHA-256-Verifikationsschlüssel (vkey) für eine Beweisschaltung.
#[must_use]
pub fn circuit_vkey_sha256(circuit: ZkCircuitKind) -> String {
    let tag = match circuit {
        ZkCircuitKind::SbomVexCompliance => "cradipa:zk:circuit:sbom-vex-compliance:v1",
        ZkCircuitKind::PpwrArt24BatchCompliance => "cradipa:zk:circuit:ppwr-art24-batch:v1",
    };
    sha256_hex(tag.as_bytes())
}

// ============================================================================
// 1. Deterministische Guest-Programme (1:1 portierbar in SP1 Rust-zkVM)
// ============================================================================

/// Deterministische CRA-SBOM-/VEX-Beweisschaltung (Zero-Plaintext-Leakage).
///
/// Berechnet aus der privaten SBOM-Liste, VEX-Aussagen und der öffentlichen KEV-Liste:
/// - Kanonisches SHA-256 Merkle-Commitment der SBOM,
/// - SHA-256-Digest der geprüften KEV-Liste,
/// - Anzahl wirksamer aktiv ausgenutzter CVEs nach Abzug von `not_affected`/`fixed` VEX-Statements,
/// - Grobes Komponenten-Größenband (schützt interne Software-Architektur).
pub fn execute_sbom_vex_guest(
    witness: &SbomVexProofWitness,
) -> Result<SbomVexPublicOutputs, PortError> {
    if witness.gtin.trim().is_empty() {
        return Err(PortError::InvalidInput {
            port: "ZkProverPort",
            detail: "GTIN im SBOM-/VEX-Witness darf nicht leer sein".to_string(),
        });
    }

    let sbom_entries: Vec<String> = witness
        .components
        .iter()
        .map(|c| {
            format!(
                "{}|{}|{}|{}",
                c.name,
                c.version,
                c.purl.as_deref().unwrap_or(""),
                c.sha256.as_deref().unwrap_or("")
            )
        })
        .collect();
    let sbom_merkle_root_sha256 = compute_canonical_merkle_root(&sbom_entries);

    let mut kev_sorted = witness.active_kev_cves.clone();
    kev_sorted.sort();
    kev_sorted.dedup();
    let kev_feed_digest_sha256 = compute_canonical_merkle_root(&kev_sorted);

    // VEX-Status je CVE auswerten: `not_affected` oder `fixed` entlasten das Produkt.
    let mut vex_by_cve: BTreeMap<&str, &str> = BTreeMap::new();
    for stmt in &witness.vex_statements {
        vex_by_cve.insert(stmt.cve_id.as_str(), stmt.status.as_str());
    }

    let kev_set: BTreeSet<&str> = kev_sorted.iter().map(String::as_str).collect();
    let mut active_exploited_cve_count = 0u32;
    for (cve, status) in &vex_by_cve {
        if kev_set.contains(cve) && !matches!(*status, "not_affected" | "fixed") {
            active_exploited_cve_count = active_exploited_cve_count.saturating_add(1);
        }
    }

    let component_count_band = match witness.components.len() {
        0 => "0",
        1..=9 => "1-9",
        10..=99 => "10-99",
        _ => "100+",
    }
    .to_string();

    Ok(SbomVexPublicOutputs {
        gtin: witness.gtin.clone(),
        sbom_merkle_root_sha256,
        kev_feed_digest_sha256,
        active_exploited_cve_count,
        compliant_no_active_kev: active_exploited_cve_count == 0,
        component_count_band,
    })
}

/// Deterministische PPWR-Art.-24-Batch-Beweisschaltung (Zero-Plaintext-Leakage).
///
/// Beweist über eine ganze Versandperiode (ohne einzelne Pakete, Kundendaten oder exakte
/// Sendungsmengen offenzulegen), dass die gesetzliche 50-%-Leervolumen-Grenze eingehalten wird.
pub fn execute_ppwr_batch_guest(
    witness: &PpwrBatchProofWitness,
) -> Result<PpwrBatchPublicOutputs, PortError> {
    if witness.period_id.trim().is_empty() || witness.shipments.is_empty() {
        return Err(PortError::InvalidInput {
            port: "ZkProverPort",
            detail:
                "period_id darf nicht leer sein und shipments muss mindestens 1 Sendung enthalten"
                    .to_string(),
        });
    }

    let mut commit_rows = Vec::with_capacity(witness.shipments.len());
    let mut max_empty_space_bps = 0u32;
    let mut compliant_count = 0usize;

    for (idx, item) in witness.shipments.iter().enumerate() {
        let carton = ShippingCarton {
            id: format!("batch-{idx}"),
            name: "batch-carton".to_string(),
            inner_mm: Some(item.carton_inner_mm),
            tare_grams: 0.0,
            material_code: "PAP 20".to_string(),
        };
        let assessment = assess_empty_space(&carton, &item.sales_boxes_mm).map_err(|err| {
            PortError::InvalidInput {
                port: "ZkProverPort",
                detail: format!("Ungültiges Paket #{idx} im PPWR-Batch: {err}"),
            }
        })?;

        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let empty_bps = (assessment.empty_space_pct * 100.0)
            .round()
            .clamp(0.0, 10_000.0) as u32;
        if empty_bps > max_empty_space_bps {
            max_empty_space_bps = empty_bps;
        }
        if assessment.compliant_art24 {
            compliant_count += 1;
        }

        commit_rows.push(format!(
            "{}|{idx}|{:.1}x{:.1}x{:.1}|{empty_bps}",
            witness.period_id,
            item.carton_inner_mm.l,
            item.carton_inner_mm.w,
            item.carton_inner_mm.h
        ));
    }

    let total = witness.shipments.len();
    let batch_commitment_sha256 = compute_canonical_merkle_root(&commit_rows);
    let all_compliant_art24 = compliant_count == total;

    #[allow(clippy::cast_possible_truncation)]
    let compliant_ratio_bps = ((compliant_count as u128 * 10_000) / (total as u128)) as u32;

    let shipment_count_band = match total {
        1..=99 => "1-99",
        100..=999 => "100-999",
        _ => "1000+",
    }
    .to_string();

    Ok(PpwrBatchPublicOutputs {
        period_id: witness.period_id.clone(),
        batch_commitment_sha256,
        shipment_count_band,
        all_compliant_art24,
        max_empty_space_bps,
        compliant_ratio_bps,
    })
}

// ============================================================================
// 2. Austauschbares Prover- & Verifier-Backend (Commit-and-Attest Stufe 2a)
// ============================================================================

/// Stufe-2a Commit-and-Attest-Backend hinter [`ZkProverPort`] und [`ZkVerifierPort`].
///
/// Bindet die öffentlichen Ausgaben der deterministischen Guest-Schaltungen kryptografisch
/// per SHA-256-Domain-Separation und Ed25519-Signatur. Kann nahtlos durch ein künftiges
/// `Sp1ZkVmBackend` oder `NoirUltraHonkBackend` hinter denselben Ports ersetzt werden.
#[derive(Clone)]
pub struct CommitAndAttestZkBackend {
    issuer_key: Ed25519IssuerKey,
}

impl CommitAndAttestZkBackend {
    /// Erzeugt ein neues Prover-/Verifier-Backend mit dem angegebenen Ed25519-Ausstellerschlüssel.
    #[must_use]
    pub fn new(issuer_key: Ed25519IssuerKey) -> Self {
        Self { issuer_key }
    }

    /// Liefert einen eigenständigen Verifier (enthält ausschließlich den öffentlichen Schlüssel –
    /// geeignet für Browser-WASM, CLI und föderierte Prüfknoten).
    #[must_use]
    pub fn verifier(&self) -> CommitAndAttestZkVerifier {
        CommitAndAttestZkVerifier {
            verifying_key: self.issuer_key.verifying_key(),
        }
    }

    fn sign_envelope(
        &self,
        circuit: ZkCircuitKind,
        public_outputs: serde_json::Value,
        created_at_utc: &str,
    ) -> Result<ZkProofEnvelope, PortError> {
        let program_vkey_sha256 = circuit_vkey_sha256(circuit);
        let issuer_did = self.issuer_key.issuer_did().to_string();
        let signing_payload = build_signing_payload(
            PROOF_SYSTEM_COMMIT_ED25519_V1,
            circuit,
            &program_vkey_sha256,
            &issuer_did,
            &public_outputs,
            created_at_utc,
        )?;
        let sig = self.issuer_key.sign_bytes(&signing_payload);
        let proof_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());

        Ok(ZkProofEnvelope {
            proof_system: PROOF_SYSTEM_COMMIT_ED25519_V1.to_string(),
            circuit,
            program_vkey_sha256,
            issuer_did,
            public_outputs,
            proof_b64,
            created_at_utc: created_at_utc.to_string(),
        })
    }
}

impl ZkProverPort for CommitAndAttestZkBackend {
    fn backend_id(&self) -> &'static str {
        PROOF_SYSTEM_COMMIT_ED25519_V1
    }

    fn prove_sbom_vex(
        &self,
        witness: &SbomVexProofWitness,
        created_at_utc: &str,
    ) -> Result<ZkProofEnvelope, PortError> {
        let outputs = execute_sbom_vex_guest(witness)?;
        let public_outputs =
            serde_json::to_value(&outputs).map_err(|err| PortError::AdapterFailure {
                adapter: PROOF_SYSTEM_COMMIT_ED25519_V1.to_string(),
                detail: format!("Serialisierung fehlgeschlagen: {err}"),
            })?;
        self.sign_envelope(
            ZkCircuitKind::SbomVexCompliance,
            public_outputs,
            created_at_utc,
        )
    }

    fn prove_ppwr_batch(
        &self,
        witness: &PpwrBatchProofWitness,
        created_at_utc: &str,
    ) -> Result<ZkProofEnvelope, PortError> {
        let outputs = execute_ppwr_batch_guest(witness)?;
        let public_outputs =
            serde_json::to_value(&outputs).map_err(|err| PortError::AdapterFailure {
                adapter: PROOF_SYSTEM_COMMIT_ED25519_V1.to_string(),
                detail: format!("Serialisierung fehlgeschlagen: {err}"),
            })?;
        self.sign_envelope(
            ZkCircuitKind::PpwrArt24BatchCompliance,
            public_outputs,
            created_at_utc,
        )
    }
}

/// Eigenständiger, rein öffentlicher Verifier (ohne geheimen Schlüssel – ideal für WASM & CLI).
#[derive(Debug, Clone)]
pub struct CommitAndAttestZkVerifier {
    verifying_key: VerifyingKey,
}

impl CommitAndAttestZkVerifier {
    /// Erstellt einen Verifier aus einem 32-Byte-Ed25519-Public-Key.
    pub fn from_public_key_bytes(bytes: [u8; 32]) -> Result<Self, PortError> {
        let verifying_key =
            VerifyingKey::from_bytes(&bytes).map_err(|err| PortError::InvalidInput {
                port: "ZkVerifierPort",
                detail: format!("Ungültiger Ed25519-Public-Key: {err}"),
            })?;
        Ok(Self { verifying_key })
    }

    /// Erstellt einen Verifier aus einem 64-Zeichen-Hex-Public-Key (z. B. CLI / Browser-Config).
    pub fn from_public_key_hex(hex_str: &str) -> Result<Self, PortError> {
        let bytes = parse_hex_32(hex_str).ok_or_else(|| PortError::InvalidInput {
            port: "ZkVerifierPort",
            detail: "Public-Key muss genau 64 Hex-Zeichen (32 Bytes) lang sein".to_string(),
        })?;
        Self::from_public_key_bytes(bytes)
    }
}

impl ZkVerifierPort for CommitAndAttestZkVerifier {
    fn backend_id(&self) -> &'static str {
        PROOF_SYSTEM_COMMIT_ED25519_V1
    }

    fn verify_proof(&self, proof: &ZkProofEnvelope) -> Result<ZkVerificationReport, PortError> {
        if proof.proof_system != PROOF_SYSTEM_COMMIT_ED25519_V1 {
            return Err(PortError::InvalidInput {
                port: "ZkVerifierPort",
                detail: format!("Unbekanntes proof_system '{}'", proof.proof_system),
            });
        }
        let expected_vkey = circuit_vkey_sha256(proof.circuit);
        if proof.program_vkey_sha256 != expected_vkey {
            return Err(PortError::InvalidInput {
                port: "ZkVerifierPort",
                detail: format!(
                    "Ungültiger program_vkey_sha256: erwartet '{expected_vkey}', erhalten '{}'",
                    proof.program_vkey_sha256
                ),
            });
        }

        let sig_bytes =
            URL_SAFE_NO_PAD
                .decode(&proof.proof_b64)
                .map_err(|err| PortError::InvalidInput {
                    port: "ZkVerifierPort",
                    detail: format!("Ungültige Base64url-Signatur: {err}"),
                })?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| PortError::InvalidInput {
            port: "ZkVerifierPort",
            detail: "Ed25519-Signatur muss exakt 64 Bytes lang sein".to_string(),
        })?;
        let signature = Signature::from_bytes(&sig_arr);

        let signing_payload = build_signing_payload(
            &proof.proof_system,
            proof.circuit,
            &proof.program_vkey_sha256,
            &proof.issuer_did,
            &proof.public_outputs,
            &proof.created_at_utc,
        )?;

        let valid = self
            .verifying_key
            .verify(&signing_payload, &signature)
            .is_ok();

        Ok(ZkVerificationReport {
            valid,
            proof_system: proof.proof_system.clone(),
            circuit: proof.circuit,
            program_vkey_sha256: proof.program_vkey_sha256.clone(),
            issuer_did: proof.issuer_did.clone(),
            public_outputs: proof.public_outputs.clone(),
        })
    }
}

impl ZkVerifierPort for CommitAndAttestZkBackend {
    fn backend_id(&self) -> &'static str {
        PROOF_SYSTEM_COMMIT_ED25519_V1
    }

    fn verify_proof(&self, proof: &ZkProofEnvelope) -> Result<ZkVerificationReport, PortError> {
        self.verifier().verify_proof(proof)
    }
}

// ============================================================================
// 3. WASM-fähige JSON-Verifikations-API (Browser & CLI, ohne IO-Abhängigkeit)
// ============================================================================

/// Verifiziert einen JSON-kodierten [`ZkProofEnvelope`] gegen einen Hex-Public-Key
/// (direkt geeignet für Browser-WASM-Bindings und das CLI `cradipa-verify`).
pub fn verify_zk_envelope_json(
    proof_json: &str,
    public_key_hex: &str,
) -> Result<ZkVerificationReport, PortError> {
    let envelope: ZkProofEnvelope =
        serde_json::from_str(proof_json).map_err(|err| PortError::InvalidInput {
            port: "ZkVerifierPort",
            detail: format!("Ungültiges ZkProofEnvelope-JSON: {err}"),
        })?;
    let verifier = CommitAndAttestZkVerifier::from_public_key_hex(public_key_hex)?;
    verifier.verify_proof(&envelope)
}

/// Verifiziert ein SD-JWT-Attestat gegen einen Hex-Public-Key (WASM- & CLI-Hilfsfunktion).
pub fn verify_sd_jwt_json(
    sd_jwt_token: &str,
    public_key_hex: &str,
) -> Result<VerifiedAttestation, PortError> {
    let verifier = cradipa_crypto::SdJwtVerifier::from_public_key_hex(public_key_hex)?;
    verifier.verify_attestation(sd_jwt_token)
}

fn build_signing_payload(
    proof_system: &str,
    circuit: ZkCircuitKind,
    program_vkey_sha256: &str,
    issuer_did: &str,
    public_outputs: &serde_json::Value,
    created_at_utc: &str,
) -> Result<Vec<u8>, PortError> {
    let circuit_str = match circuit {
        ZkCircuitKind::SbomVexCompliance => "sbom_vex_compliance",
        ZkCircuitKind::PpwrArt24BatchCompliance => "ppwr_art24_batch_compliance",
    };
    let canonical_outputs =
        serde_json::to_string(public_outputs).map_err(|err| PortError::AdapterFailure {
            adapter: PROOF_SYSTEM_COMMIT_ED25519_V1.to_string(),
            detail: format!("Public-Outputs-Serialisierung fehlgeschlagen: {err}"),
        })?;

    let mut hasher = Sha256::new();
    hasher.update(b"cradipa:zk:envelope:v1:");
    hasher.update(proof_system.as_bytes());
    hasher.update(b"|");
    hasher.update(circuit_str.as_bytes());
    hasher.update(b"|");
    hasher.update(program_vkey_sha256.as_bytes());
    hasher.update(b"|");
    hasher.update(issuer_did.as_bytes());
    hasher.update(b"|");
    hasher.update(created_at_utc.as_bytes());
    hasher.update(b"|");
    hasher.update(canonical_outputs.as_bytes());
    Ok(hasher.finalize().to_vec())
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn parse_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[idx] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cradipa_ports::{PpwrShipmentWitnessItem, ZkSbomComponentInput, ZkVexStatementInput};
    use cradipa_schema::DimensionsMm;
    use std::time::Instant;

    #[test]
    fn proves_and_verifies_sbom_vex_privacy_circuit_without_leaking_components() {
        let key =
            Ed25519IssuerKey::from_seed([21u8; 32], Some("did:web:beispiel-eu.at".to_string()));
        let pub_hex = key.public_key_hex();
        let backend = CommitAndAttestZkBackend::new(key);

        let witness = SbomVexProofWitness {
            gtin: "3800235265628".to_string(),
            components: vec![
                ZkSbomComponentInput {
                    name: "openssl-secret-internal".to_string(),
                    version: "3.3.2".to_string(),
                    purl: Some("pkg:generic/openssl@3.3.2".to_string()),
                    sha256: Some("aaaa".to_string()),
                },
                ZkSbomComponentInput {
                    name: "esp-idf-wifi".to_string(),
                    version: "5.2.1".to_string(),
                    purl: None,
                    sha256: None,
                },
            ],
            vex_statements: vec![ZkVexStatementInput {
                cve_id: "CVE-2026-41002".to_string(),
                status: "not_affected".to_string(),
            }],
            active_kev_cves: vec!["CVE-2026-41002".to_string()],
        };

        let proof = backend
            .prove_sbom_vex(&witness, "2026-12-09T01:00:00Z")
            .unwrap();
        let proof_json = serde_json::to_string(&proof).unwrap();

        // Zero-Plaintext-Leakage-Beweis: Geheimer Komponentenname darf NICHT im Beweis vorkommen!
        assert!(!proof_json.contains("openssl-secret-internal"));
        assert!(!proof_json.contains("esp-idf-wifi"));

        // Verifikation + Latenzprüfung (< 50 ms Ziel aus WP 3.2 / Issue #16)
        let started = Instant::now();
        let report = verify_zk_envelope_json(&proof_json, &pub_hex).unwrap();
        let elapsed_ms = started.elapsed().as_millis();
        assert!(report.valid);
        assert!(
            elapsed_ms < 50,
            "Verifikation dauerte {elapsed_ms} ms (Ziel < 50 ms)"
        );

        let outputs: SbomVexPublicOutputs = serde_json::from_value(report.public_outputs).unwrap();
        assert!(outputs.compliant_no_active_kev);
        assert_eq!(outputs.active_exploited_cve_count, 0);
        assert_eq!(outputs.component_count_band, "1-9");

        // Manipulations-Test: Geänderter Output muss sofort fehlschlagen!
        let mut tampered = proof;
        tampered.public_outputs["active_exploited_cve_count"] = serde_json::json!(99);
        let tampered_report = backend.verify_proof(&tampered).unwrap();
        assert!(!tampered_report.valid);
    }

    #[test]
    fn proves_and_verifies_ppwr_art24_batch_compliance_without_revealing_shipments() {
        let key = Ed25519IssuerKey::from_seed([42u8; 32], Some("did:web:shop-wien.at".to_string()));
        let backend = CommitAndAttestZkBackend::new(key);

        let witness = PpwrBatchProofWitness {
            period_id: "2027-Q1".to_string(),
            shipments: vec![
                // Gut passender Versandkarton (ca. 35 % Leervolumen <= 50 %)
                PpwrShipmentWitnessItem {
                    carton_inner_mm: DimensionsMm {
                        l: 300.0,
                        w: 250.0,
                        h: 100.0,
                    },
                    sales_boxes_mm: vec![DimensionsMm {
                        l: 280.0,
                        w: 230.0,
                        h: 75.0,
                    }],
                },
                // Zweites Paket (knapp 40 % Leervolumen <= 50 %)
                PpwrShipmentWitnessItem {
                    carton_inner_mm: DimensionsMm {
                        l: 200.0,
                        w: 150.0,
                        h: 80.0,
                    },
                    sales_boxes_mm: vec![DimensionsMm {
                        l: 180.0,
                        w: 135.0,
                        h: 60.0,
                    }],
                },
            ],
        };

        let proof = backend
            .prove_ppwr_batch(&witness, "2026-12-09T01:05:00Z")
            .unwrap();
        let report = backend.verify_proof(&proof).unwrap();
        assert!(report.valid);

        let outputs: PpwrBatchPublicOutputs =
            serde_json::from_value(report.public_outputs).unwrap();
        assert!(outputs.all_compliant_art24);
        assert_eq!(outputs.compliant_ratio_bps, 10_000);
        assert!(outputs.max_empty_space_bps <= 5_000);
        assert_eq!(outputs.shipment_count_band, "1-99");
    }
}

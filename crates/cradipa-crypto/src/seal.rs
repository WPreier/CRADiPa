// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # Transparenz-Log- & Siegel-Adapter (`TransparencySealPort`, SD-08)
//!
//! Stellt zwei austauschbare Adapter hinter dem anbieterneutralen Port [`TransparencySealPort`]
//! bereit:
//! 1. [`NoOpSealAnchor`] – Lokaler Offline-/Entwicklungs-Anker ohne externe Netzwerk-Abhängigkeit.
//! 2. [`PpcSealServiceProxy`] – Referenz-Adapter für `ppc-sealservice` (`seals.ppc.at`, API v1:
//!    `POST /v1/hashes`, `GET /v1/nachweis/{hash}`, C2SP `tlog-tiles` / `ppc-nachweis/1`,
//!    SD-01 Mandanten-HMAC, Mindest-Aufbewahrung >= 10 Jahre gemäß CRA H-09).
//!
//! **Markenrechtlicher Hinweis (Apache-2.0 §6):** Die Bezeichnungen „PPC“ und „PPC-Seals“ sind
//! Kennzeichen der jeweiligen Inhaber und nicht Bestandteil der Apache-2.0-Code-Lizenz. Die Nutzung
//! von [`PpcSealServiceProxy`] durch Dritte begründet weder eine PPC-Zertifizierung noch ein
//! Vertragsverhältnis mit PPC; jeder andere konforme Transparenz-Log-Anbieter kann über
//! [`TransparencySealPort`] nahtlos ausgetauscht werden.

use crate::sd01_hmac::{Sd01ClientCredentials, current_unix_secs, sign_sd01_request};
use cradipa_ports::{
    DEFAULT_SEAL_MIN_RETENTION_YEARS, ExternalProxyPort, PortError, SealProofRecord, SealReceipt,
    SealSubmitRequest, SealSubmitResponse, SealVerificationOutcome, TransparencySealPort,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Maximale Anzahl Hashes pro API-v1-Anfrage an `ppc-sealservice`.
pub const PPC_SEALS_MAX_BATCH_SIZE: usize = 1_000;

/// Prüft, ob ein String exakt 64 Kleinbuchstaben-Hex-Zeichen (SHA-256) umfasst.
#[must_use]
pub fn is_valid_sha256_hex(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// ============================================================================
// Adapter 1: NoOpSealAnchor (lokaler Standard-Fallback ohne externen Dienst)
// ============================================================================

/// Lokaler Offline-Anker hinter [`TransparencySealPort`] (für Entwicklung, Tests & Standalone).
///
/// Speichert eingereichte Hashes lokal im Arbeitsspeicher und erzeugt deterministische
/// Entwicklungs-Quittungen, ohne externe Dienste aufzurufen.
#[derive(Debug, Default)]
pub struct NoOpSealAnchor {
    proofs: Mutex<BTreeMap<String, SealProofRecord>>,
}

impl NoOpSealAnchor {
    /// Erzeugt einen neuen lokalen `NoOpSealAnchor`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl TransparencySealPort for NoOpSealAnchor {
    fn anchor_id(&self) -> &'static str {
        "noop-seal-anchor"
    }

    fn submit_hashes(&self, request: &SealSubmitRequest) -> Result<SealSubmitResponse, PortError> {
        validate_submit_request(request)?;
        let mut guard = self.proofs.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.anchor_id().to_string(),
            detail: "Mutex poisoned".to_string(),
        })?;

        let mut receipts = Vec::with_capacity(request.entries.len());
        for entry in &request.entries {
            let idx = guard.len() as u64;
            let tree_size = idx + 1;
            let checkpoint = format!(
                "local-noop.cradipa.invalid/log/v1\n{tree_size}\n{}\n",
                entry.hash_sha256
            );
            guard
                .entry(entry.hash_sha256.clone())
                .or_insert_with(|| SealProofRecord {
                    format: "noop-local/1".to_string(),
                    hash_sha256: entry.hash_sha256.clone(),
                    log_origin: "local-noop.cradipa.invalid/log/v1".to_string(),
                    tree_size,
                    leaf_index: idx,
                    inclusion_proof_hashes: Vec::new(),
                    checkpoint_signed_note: checkpoint.clone(),
                    ed25519_sig_hex: None,
                    ml_dsa_65_sig_hex: None,
                    rfc3161_timestamp_b64: None,
                    retention_until_utc: None,
                });
            receipts.push(SealReceipt {
                hash_sha256: entry.hash_sha256.clone(),
                log_index: Some(idx),
                checkpoint: Some(checkpoint),
                accepted_at_utc: "2026-12-10T00:00:00Z".to_string(),
            });
        }

        Ok(SealSubmitResponse {
            anchor_id: self.anchor_id().to_string(),
            accepted_count: receipts.len(),
            receipts,
        })
    }

    fn fetch_proof(&self, hash_sha256: &str) -> Result<Option<SealProofRecord>, PortError> {
        if !is_valid_sha256_hex(hash_sha256) {
            return Err(PortError::InvalidInput {
                port: "TransparencySealPort",
                detail: "hash_sha256 muss exakt 64 Kleinbuchstaben-Hex-Zeichen enthalten"
                    .to_string(),
            });
        }
        let guard = self.proofs.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.anchor_id().to_string(),
            detail: "Mutex poisoned".to_string(),
        })?;
        Ok(guard.get(hash_sha256).cloned())
    }

    fn verify_proof(&self, proof: &SealProofRecord) -> Result<SealVerificationOutcome, PortError> {
        Ok(verify_seal_proof_structure(self.anchor_id(), proof))
    }
}

// ============================================================================
// Adapter 2: PpcSealServiceProxy (API v1, SD-01 HMAC, C2SP tlog-tiles)
// ============================================================================

/// Austauschbarer Proxy-Adapter für `ppc-sealservice` (`seals.ppc.at`, API v1) über [`ExternalProxyPort`].
///
/// Übergibt ausschließlich SHA-256-Hashes (keinerlei Klartext-Daten), unterstützt SD-01
/// Mandanten-HMAC-Signierung und verlangt standardmäßig mindestens **10 Jahre** Aufbewahrung (CRA H-09).
pub struct PpcSealServiceProxy {
    proxy: Arc<dyn ExternalProxyPort>,
    credentials: Option<Sd01ClientCredentials>,
    nonce_counter: Mutex<u64>,
}

impl PpcSealServiceProxy {
    /// Erzeugt einen neuen `PpcSealServiceProxy` über den injizierten [`ExternalProxyPort`].
    #[must_use]
    pub fn new(
        proxy: Arc<dyn ExternalProxyPort>,
        credentials: Option<Sd01ClientCredentials>,
    ) -> Self {
        Self {
            proxy,
            credentials,
            nonce_counter: Mutex::new(0),
        }
    }

    fn next_nonce(&self, salt: &str) -> String {
        let seq = self.nonce_counter.lock().map_or(0, |mut g| {
            *g = g.wrapping_add(1);
            *g
        });
        let ts = current_unix_secs();
        let digest = Sha256::digest(format!("cradipa-seal:{ts}:{seq}:{salt}").as_bytes());
        crate::merkle::to_hex(&digest[..16])
    }

    fn wrap_with_sd01(&self, method: &str, path: &str, body: &Value) -> Result<Value, PortError> {
        let Some(ref creds) = self.credentials else {
            return Ok(body.clone());
        };
        let body_bytes = if method == "GET" {
            Vec::new()
        } else {
            serde_json::to_vec(body).map_err(|err| PortError::AdapterFailure {
                adapter: self.anchor_id().to_string(),
                detail: format!("Body-Serialisierung fehlgeschlagen: {err}"),
            })?
        };
        let nonce = self.next_nonce(path);
        let headers = sign_sd01_request(
            creds,
            method,
            path,
            current_unix_secs(),
            &nonce,
            &body_bytes,
        )?;
        Ok(json!({
            "method": method,
            "path": path,
            "sd01_headers": {
                "PPC-Client": headers.client,
                "PPC-Zeit": headers.time,
                "PPC-Nonce": headers.nonce,
                "PPC-Signatur": headers.signature
            },
            "body": body
        }))
    }
}

impl TransparencySealPort for PpcSealServiceProxy {
    fn anchor_id(&self) -> &'static str {
        "ppc-sealservice-v1"
    }

    fn submit_hashes(&self, request: &SealSubmitRequest) -> Result<SealSubmitResponse, PortError> {
        validate_submit_request(request)?;
        if request.entries.len() > PPC_SEALS_MAX_BATCH_SIZE {
            return Err(PortError::InvalidInput {
                port: "TransparencySealPort",
                detail: format!(
                    "Maximal {PPC_SEALS_MAX_BATCH_SIZE} Hashes je Anfrage erlaubt (erhalten: {})",
                    request.entries.len()
                ),
            });
        }
        let retention_years = request
            .retention
            .min_retention_years
            .max(DEFAULT_SEAL_MIN_RETENTION_YEARS);
        let payload_body = json!({
            "hashes": request.entries.iter().map(|e| json!({
                "sha256": e.hash_sha256,
                "artifact_kind": e.artifact_kind,
                "reference": e.reference
            })).collect::<Vec<_>>(),
            "retention": {
                "min_years": retention_years,
                "worm_required": request.retention.worm_required
            }
        });
        let wrapped = self.wrap_with_sd01("POST", "/v1/hashes", &payload_body)?;
        let resp_val = self.proxy.invoke("/v1/hashes", &wrapped)?;

        let receipts: Vec<SealReceipt> = resp_val
            .get("receipts")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|err| PortError::AdapterFailure {
                adapter: self.anchor_id().to_string(),
                detail: format!("Ungültige Quittungsliste von ppc-sealservice: {err}"),
            })?
            .unwrap_or_else(|| {
                request
                    .entries
                    .iter()
                    .map(|e| SealReceipt {
                        hash_sha256: e.hash_sha256.clone(),
                        log_index: None,
                        checkpoint: resp_val
                            .get("checkpoint")
                            .and_then(Value::as_str)
                            .map(ToString::to_string),
                        accepted_at_utc: resp_val
                            .get("accepted_at_utc")
                            .and_then(Value::as_str)
                            .unwrap_or("2026-12-10T00:00:00Z")
                            .to_string(),
                    })
                    .collect()
            });

        Ok(SealSubmitResponse {
            anchor_id: self.anchor_id().to_string(),
            accepted_count: receipts.len(),
            receipts,
        })
    }

    fn fetch_proof(&self, hash_sha256: &str) -> Result<Option<SealProofRecord>, PortError> {
        if !is_valid_sha256_hex(hash_sha256) {
            return Err(PortError::InvalidInput {
                port: "TransparencySealPort",
                detail: "hash_sha256 muss exakt 64 Kleinbuchstaben-Hex-Zeichen enthalten"
                    .to_string(),
            });
        }
        let path = format!("/v1/nachweis/{hash_sha256}");
        let wrapped = self.wrap_with_sd01("GET", &path, &json!({}))?;
        match self.proxy.invoke(&path, &wrapped) {
            Ok(val) => {
                let proof: SealProofRecord =
                    serde_json::from_value(val).map_err(|err| PortError::AdapterFailure {
                        adapter: self.anchor_id().to_string(),
                        detail: format!("Ungültiges Nachweis-Format (ppc-nachweis/1): {err}"),
                    })?;
                if proof.hash_sha256 != hash_sha256 {
                    return Err(PortError::InvalidInput {
                        port: "TransparencySealPort",
                        detail: format!(
                            "Zurückgegebener Hash '{}' stimmt nicht mit angefragtem Hash '{hash_sha256}' überein",
                            proof.hash_sha256
                        ),
                    });
                }
                Ok(Some(proof))
            }
            Err(PortError::NotFound(_)) => Ok(None),
            Err(other) => Err(other),
        }
    }

    fn verify_proof(&self, proof: &SealProofRecord) -> Result<SealVerificationOutcome, PortError> {
        Ok(verify_seal_proof_structure(self.anchor_id(), proof))
    }
}

fn validate_submit_request(request: &SealSubmitRequest) -> Result<(), PortError> {
    if request.entries.is_empty() {
        return Err(PortError::InvalidInput {
            port: "TransparencySealPort",
            detail: "Mindestens ein SHA-256-Hash erforderlich".to_string(),
        });
    }
    if request.retention.min_retention_years == 0 {
        return Err(PortError::InvalidInput {
            port: "TransparencySealPort",
            detail: "min_retention_years muss >= 1 sein (empfohlen >= 10 Jahre für CRA H-09)"
                .to_string(),
        });
    }
    for entry in &request.entries {
        if !is_valid_sha256_hex(&entry.hash_sha256) {
            return Err(PortError::InvalidInput {
                port: "TransparencySealPort",
                detail: format!(
                    "Ungültiger SHA-256-Hash '{}' (erwartet 64 Kleinbuchstaben-Hex-Zeichen)",
                    entry.hash_sha256
                ),
            });
        }
        if entry.artifact_kind.trim().is_empty() {
            return Err(PortError::InvalidInput {
                port: "TransparencySealPort",
                detail: "artifact_kind darf nicht leer sein".to_string(),
            });
        }
    }
    Ok(())
}

fn verify_seal_proof_structure(
    anchor_id: &'static str,
    proof: &SealProofRecord,
) -> SealVerificationOutcome {
    let pqc_hybrid_present = proof.ed25519_sig_hex.is_some() && proof.ml_dsa_65_sig_hex.is_some();

    if !is_valid_sha256_hex(&proof.hash_sha256) {
        return SealVerificationOutcome {
            valid: false,
            anchor_id: anchor_id.to_string(),
            hash_sha256: proof.hash_sha256.clone(),
            log_origin: proof.log_origin.clone(),
            pqc_hybrid_present,
            detail: "Ungültiger SHA-256-Hash im Nachweis".to_string(),
        };
    }
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return SealVerificationOutcome {
            valid: false,
            anchor_id: anchor_id.to_string(),
            hash_sha256: proof.hash_sha256.clone(),
            log_origin: proof.log_origin.clone(),
            pqc_hybrid_present,
            detail: format!(
                "Ungültige Baumposition: leaf_index {} >= tree_size {}",
                proof.leaf_index, proof.tree_size
            ),
        };
    }
    if proof.checkpoint_signed_note.trim().is_empty() || proof.log_origin.trim().is_empty() {
        return SealVerificationOutcome {
            valid: false,
            anchor_id: anchor_id.to_string(),
            hash_sha256: proof.hash_sha256.clone(),
            log_origin: proof.log_origin.clone(),
            pqc_hybrid_present,
            detail: "Signierter Checkpoint oder Log-Ursprung fehlt".to_string(),
        };
    }
    for sibling in &proof.inclusion_proof_hashes {
        if !is_valid_sha256_hex(sibling) {
            return SealVerificationOutcome {
                valid: false,
                anchor_id: anchor_id.to_string(),
                hash_sha256: proof.hash_sha256.clone(),
                log_origin: proof.log_origin.clone(),
                pqc_hybrid_present,
                detail: "Ungültiger Merkle-Pfad-Hash im Einschlussbeweis".to_string(),
            };
        }
    }

    let detail = if pqc_hybrid_present {
        "Strukturell gültiger Einschlussbeweis inkl. hybrider PQC-Signatur (Ed25519 + ML-DSA-65)"
    } else {
        "Strukturell gültiger Einschlussbeweis (klassisches/lokales Format)"
    };
    SealVerificationOutcome {
        valid: true,
        anchor_id: anchor_id.to_string(),
        hash_sha256: proof.hash_sha256.clone(),
        log_origin: proof.log_origin.clone(),
        pqc_hybrid_present,
        detail: detail.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cradipa_ports::{SealHashEntry, SealRetentionPolicy};

    #[test]
    fn noop_anchor_submits_fetches_and_verifies_hash() {
        let anchor = NoOpSealAnchor::new();
        let hash = "a".repeat(64);
        let resp = anchor
            .submit_hashes(&SealSubmitRequest {
                entries: vec![SealHashEntry {
                    hash_sha256: hash.clone(),
                    artifact_kind: "sd_jwt".to_string(),
                    reference: Some("4023125030574".to_string()),
                }],
                retention: SealRetentionPolicy::default(),
            })
            .unwrap();
        assert_eq!(resp.accepted_count, 1);

        let proof = anchor.fetch_proof(&hash).unwrap().unwrap();
        let outcome = anchor.verify_proof(&proof).unwrap();
        assert!(outcome.valid);
        assert!(!outcome.pqc_hybrid_present);
    }

    #[test]
    fn ppc_seal_service_proxy_signs_with_sd01_and_verifies_pqc_hybrid_proof() {
        struct MockSealProxy {
            hash: String,
        }
        impl ExternalProxyPort for MockSealProxy {
            fn service_name(&self) -> &'static str {
                "mock-ppc-sealservice"
            }

            fn invoke(&self, operation: &str, payload: &Value) -> Result<Value, PortError> {
                assert_eq!(
                    payload["sd01_headers"]["PPC-Client"].as_str(),
                    Some("cradipa-edge")
                );
                assert!(payload["sd01_headers"]["PPC-Signatur"].as_str().is_some());
                if operation == "/v1/hashes" {
                    assert!(payload["body"]["retention"]["min_years"].as_u64() >= Some(10));
                    Ok(json!({
                        "receipts": [{
                            "hash_sha256": self.hash,
                            "log_index": 42,
                            "checkpoint": "seals.ppc.at/log/v1\n43\nroot\n",
                            "accepted_at_utc": "2026-12-10T02:15:00Z"
                        }]
                    }))
                } else if operation == format!("/v1/nachweis/{}", self.hash) {
                    Ok(json!({
                        "format": "ppc-nachweis/1",
                        "hash_sha256": self.hash,
                        "log_origin": "seals.ppc.at/log/v1",
                        "tree_size": 43,
                        "leaf_index": 42,
                        "inclusion_proof_hashes": ["b".repeat(64)],
                        "checkpoint_signed_note": "seals.ppc.at/log/v1\n43\nroot\n\n— seals.ppc.at sig",
                        "ed25519_sig_hex": "c".repeat(128),
                        "ml_dsa_65_sig_hex": "d".repeat(128),
                        "rfc3161_timestamp_b64": "MIIBIjANBgkq",
                        "retention_until_utc": "2037-01-01T00:00:00Z"
                    }))
                } else {
                    Err(PortError::NotFound(operation.to_string()))
                }
            }
        }

        let hash = "f".repeat(64);
        let creds = Sd01ClientCredentials::from_hex("cradipa-edge", &"99".repeat(32)).unwrap();
        let proxy =
            PpcSealServiceProxy::new(Arc::new(MockSealProxy { hash: hash.clone() }), Some(creds));

        let submit = proxy
            .submit_hashes(&SealSubmitRequest {
                entries: vec![SealHashEntry {
                    hash_sha256: hash.clone(),
                    artifact_kind: "cce_envelope".to_string(),
                    reference: Some("4023125030574".to_string()),
                }],
                retention: SealRetentionPolicy::default(),
            })
            .unwrap();
        assert_eq!(submit.anchor_id, "ppc-sealservice-v1");
        assert_eq!(submit.accepted_count, 1);

        let proof = proxy.fetch_proof(&hash).unwrap().unwrap();
        assert_eq!(proof.format, "ppc-nachweis/1");
        let verified = proxy.verify_proof(&proof).unwrap();
        assert!(verified.valid);
        assert!(verified.pqc_hybrid_present);
    }
}

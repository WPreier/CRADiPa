// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # `cradipa-cra` – Cyber Resilience Act (EU 2024/2847) Adapter
//!
//! Implementiert die austauschbaren Ports `SbomParser` und `VexEvaluator` aus `cradipa-ports`:
//! - **CycloneDX ≥ 1.6** Parser & Validierung gegen **BSI TR-03183-2 v2.1.0** Mindestanforderungen
//! - **Privacy-by-Design:** Erzeugt lokal ein deterministisches **SHA-256 Commitment** über die
//!   kanonisierte Komponentenliste, sodass vertrauliche SBOM-Interna das Unternehmen nicht im Klartext verlassen
//! - **OpenVEX 0.2** Auswertung (`affected`, `not_affected`, `fixed`, offene CVEs)

use cradipa_ports::{PortError, SbomParser, SbomSummary, VexAssessment, VexEvaluator};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

/// Minimalmodell einer CycloneDX-1.6+-SBOM (JSON) für ressourcensparendes Edge-Parsing.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxBom {
    bom_format: String,
    spec_version: String,
    #[serde(default)]
    metadata: Option<CdxMetadata>,
    #[serde(default)]
    components: Vec<CdxComponent>,
}

#[derive(Debug, Deserialize)]
struct CdxMetadata {
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    component: Option<CdxComponent>,
}

#[derive(Debug, Deserialize)]
struct CdxComponent {
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    purl: Option<String>,
    #[serde(default)]
    hashes: Vec<CdxHash>,
}

#[derive(Debug, Deserialize)]
struct CdxHash {
    alg: String,
    content: String,
}

/// Austauschbarer Adapter für CycloneDX-1.6+-SBOMs (implementiert `SbomParser`).
#[derive(Debug, Default, Clone, Copy)]
pub struct CycloneDxParser;

impl SbomParser for CycloneDxParser {
    fn format_name(&self) -> &'static str {
        "CycloneDX-1.6+"
    }

    fn parse_and_validate(&self, raw_json: &str) -> Result<SbomSummary, PortError> {
        let bom: CycloneDxBom =
            serde_json::from_str(raw_json).map_err(|err| PortError::InvalidInput {
                port: "SbomParser",
                detail: format!("Ungültiges CycloneDX-JSON: {err}"),
            })?;

        if bom.bom_format != "CycloneDX" {
            return Err(PortError::InvalidInput {
                port: "SbomParser",
                detail: format!(
                    "Erwartet bomFormat 'CycloneDX', gefunden '{}'",
                    bom.bom_format
                ),
            });
        }

        let mut missing = Vec::new();
        if !is_supported_cyclonedx_version(&bom.spec_version) {
            missing.push(format!(
                "BSI TR-03183-2 erfordert CycloneDX >= 1.6 (gefunden: {})",
                bom.spec_version
            ));
        }

        match &bom.metadata {
            None => {
                missing
                    .push("metadata-Block fehlt (Creator/Timestamp/Hauptkomponente)".to_string());
            }
            Some(meta) => {
                if meta.timestamp.as_deref().unwrap_or("").is_empty() {
                    missing.push("metadata.timestamp fehlt".to_string());
                }
                if meta.component.is_none() {
                    missing.push("metadata.component (Hauptprodukt) fehlt".to_string());
                }
            }
        }

        let mut canonical_rows: Vec<String> = Vec::with_capacity(bom.components.len());
        for comp in &bom.components {
            let version = comp.version.as_deref().unwrap_or("");
            if version.is_empty() {
                missing.push(format!("Komponente '{}' hat keine Version", comp.name));
            }
            let has_strong_hash = comp.hashes.iter().any(|h| {
                let alg = h.alg.to_ascii_uppercase();
                (alg == "SHA-512" || alg == "SHA-256") && !h.content.is_empty()
            });
            if !has_strong_hash {
                missing.push(format!(
                    "Komponente '{}@{}' hat keinen SHA-256/SHA-512-Hash (BSI TR-03183-2)",
                    comp.name, version
                ));
            }
            let purl = comp.purl.as_deref().unwrap_or("");
            canonical_rows.push(format!("{}|{}|{}", comp.name, version, purl));
        }
        canonical_rows.sort();

        let mut hasher = Sha256::new();
        hasher.update(bom.spec_version.as_bytes());
        hasher.update(b"\n");
        for row in &canonical_rows {
            hasher.update(row.as_bytes());
            hasher.update(b"\n");
        }
        let digest = hasher.finalize();
        let commitment_sha256 = to_hex_lower(&digest);

        Ok(SbomSummary {
            format: format!("CycloneDX-{}", bom.spec_version),
            component_count: bom.components.len(),
            commitment_sha256,
            bsi_tr03183_2_compliant: missing.is_empty(),
            missing_requirements: missing,
        })
    }
}

fn is_supported_cyclonedx_version(spec: &str) -> bool {
    let mut parts = spec.split('.');
    let major: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor: u32 = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    major > 1 || (major == 1 && minor >= 6)
}

fn to_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

// ============================================================================
// OpenVEX 0.2 Evaluator
// ============================================================================

#[derive(Debug, Deserialize)]
struct OpenVexDoc {
    #[serde(default)]
    statements: Vec<OpenVexStatement>,
}

#[derive(Debug, Deserialize)]
struct OpenVexStatement {
    vulnerability: OpenVexVulnerability,
    status: String,
}

#[derive(Debug, Deserialize)]
struct OpenVexVulnerability {
    name: String,
}

/// Austauschbarer Adapter zur Auswertung von **OpenVEX 0.2** Dokumenten (implementiert `VexEvaluator`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OpenVexEvaluator;

impl VexEvaluator for OpenVexEvaluator {
    fn evaluate_vex(&self, raw_json: &str) -> Result<VexAssessment, PortError> {
        let doc: OpenVexDoc =
            serde_json::from_str(raw_json).map_err(|err| PortError::InvalidInput {
                port: "VexEvaluator",
                detail: format!("Ungültiges OpenVEX-JSON: {err}"),
            })?;

        let mut affected_count = 0usize;
        let mut not_affected_count = 0usize;
        let mut fixed_count = 0usize;
        let mut open_cves = Vec::new();

        for stmt in &doc.statements {
            match stmt.status.as_str() {
                "affected" => {
                    affected_count += 1;
                    open_cves.push(stmt.vulnerability.name.clone());
                }
                "not_affected" => not_affected_count += 1,
                "fixed" => fixed_count += 1,
                _ => {}
            }
        }

        Ok(VexAssessment {
            total_statements: doc.statements.len(),
            affected_count,
            not_affected_count,
            fixed_count,
            open_cves,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_compliant_cyclonedx_16_sbom_and_produces_deterministic_commitment() {
        let sbom = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "timestamp": "2026-12-08T18:00:00Z",
                "component": { "name": "smart-plug-fw", "version": "2.1.0" }
            },
            "components": [
                {
                    "name": "openssl",
                    "version": "3.3.2",
                    "purl": "pkg:generic/openssl@3.3.2",
                    "hashes": [{ "alg": "SHA-512", "content": "abcd1234" }]
                }
            ]
        }"#;

        let parser = CycloneDxParser;
        let summary_a = parser.parse_and_validate(sbom).unwrap();
        let summary_b = parser.parse_and_validate(sbom).unwrap();

        assert!(summary_a.bsi_tr03183_2_compliant);
        assert_eq!(summary_a.component_count, 1);
        assert_eq!(summary_a.commitment_sha256.len(), 64);
        assert_eq!(summary_a.commitment_sha256, summary_b.commitment_sha256);
    }

    #[test]
    fn flags_old_cyclonedx_14_and_missing_hashes() {
        let sbom = r#"{
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "components": [{ "name": "busybox", "version": "1.36.0" }]
        }"#;

        let summary = CycloneDxParser.parse_and_validate(sbom).unwrap();
        assert!(!summary.bsi_tr03183_2_compliant);
        assert!(summary.missing_requirements.len() >= 3);
    }

    #[test]
    fn evaluates_openvex_statements() {
        let vex = r#"{
            "@context": "https://openvex.dev/ns/v0.2.0",
            "statements": [
                { "vulnerability": { "name": "CVE-2026-0001" }, "status": "not_affected" },
                { "vulnerability": { "name": "CVE-2026-9999" }, "status": "affected" },
                { "vulnerability": { "name": "CVE-2025-1234" }, "status": "fixed" }
            ]
        }"#;

        let res = OpenVexEvaluator.evaluate_vex(vex).unwrap();
        assert_eq!(res.total_statements, 3);
        assert_eq!(res.affected_count, 1);
        assert_eq!(res.not_affected_count, 1);
        assert_eq!(res.fixed_count, 1);
        assert_eq!(res.open_cves, vec!["CVE-2026-9999"]);
    }

    #[test]
    fn dogfoods_cradipa_own_cyclonedx_16_sbom_and_rejects_malformed_inputs() {
        let own_sbom = include_str!("../../../sbom/cradipa-cyclonedx-1.6.json");
        let summary = CycloneDxParser.parse_and_validate(own_sbom).unwrap();
        assert!(
            summary.bsi_tr03183_2_compliant,
            "Eigene CRADiPa-SBOM verletzt BSI TR-03183-2: {:?}",
            summary.missing_requirements
        );
        assert!(summary.component_count >= 50);
        assert_eq!(summary.commitment_sha256.len(), 64);

        // Adversarial Robustness: kaputtes JSON / falsches Format darf nicht panicken
        assert!(CycloneDxParser.parse_and_validate("{broken").is_err());
        assert!(OpenVexEvaluator.evaluate_vex("not-json").is_err());
    }
}

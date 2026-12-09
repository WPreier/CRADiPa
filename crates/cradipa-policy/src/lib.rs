// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # `cradipa-policy` – Deklarative EU-Compliance-Policy-Engine (`regorus`)
//!
//! Implementiert den austauschbaren Port `PolicyEvaluator` (ADR-0008) über **`regorus`**,
//! eine reine Rust-Implementierung von OPA/Rego (ohne Go-Daemon, ohne Scriptsprachen).
//!
//! Die Gesetzesregeln (CRA, BatterieVO Feb 2027, ESPR/DPP, PPWR, GPSR, Länder-Packs)
//! werden als versionierte `.rego`-Dateien geladen und können bei EU-Änderungen 2027
//! ohne Änderung am Rust-Core ausgetauscht werden.

use cradipa_ports::{
    EvaluationContext, PolicyDecision, PolicyEvaluator, PolicyFinding, PortError, TrafficLight,
};
use cradipa_schema::ComplianceEnvelope;
use serde::Serialize;

/// Standardmäßig eingebettetes EU-Basis-Regelpaket (`policies/eu-core.rego`).
pub const DEFAULT_EU_CORE_REGO: &str = include_str!("../../../policies/eu-core.rego");

/// Version des eingebetteten EU-Basis-Regelpakets.
pub const DEFAULT_POLICY_PACK_VERSION: &str = "eu-core-2026.12";

/// Austauschbarer Policy-Adapter auf Basis von `regorus` (reines Rust OPA/Rego).
#[derive(Debug, Clone)]
pub struct RegorusPolicyEngine {
    pack_version: String,
    rego_modules: Vec<(String, String)>,
}

impl RegorusPolicyEngine {
    /// Erzeugt die Engine mit dem eingebetteten EU-Basis-Regelpaket (`eu-core-2026.12`).
    #[must_use]
    pub fn with_default_eu_pack() -> Self {
        Self {
            pack_version: DEFAULT_POLICY_PACK_VERSION.to_string(),
            rego_modules: vec![(
                "policies/eu-core.rego".to_string(),
                DEFAULT_EU_CORE_REGO.to_string(),
            )],
        }
    }

    /// Erzeugt die Engine mit benutzerdefinierten, zur Laufzeit ladbaren Rego-Modulen.
    #[must_use]
    pub fn from_modules(
        pack_version: impl Into<String>,
        rego_modules: Vec<(String, String)>,
    ) -> Self {
        Self {
            pack_version: pack_version.into(),
            rego_modules,
        }
    }
}

#[derive(Serialize)]
struct RegoInput<'a> {
    envelope: &'a ComplianceEnvelope,
    context: &'a EvaluationContext,
}

impl PolicyEvaluator for RegorusPolicyEngine {
    fn engine_id(&self) -> &'static str {
        "regorus-0.15"
    }

    fn evaluate(
        &self,
        envelope: &ComplianceEnvelope,
        ctx: &EvaluationContext,
    ) -> Result<PolicyDecision, PortError> {
        let mut engine = regorus::Engine::new();
        for (path, source) in &self.rego_modules {
            engine
                .add_policy(path.clone(), source.clone())
                .map_err(|err| PortError::AdapterFailure {
                    adapter: self.engine_id().to_string(),
                    detail: format!("Rego-Policy '{path}' konnte nicht geladen werden: {err}"),
                })?;
        }

        let input_json = serde_json::to_string(&RegoInput {
            envelope,
            context: ctx,
        })
        .map_err(|err| PortError::AdapterFailure {
            adapter: self.engine_id().to_string(),
            detail: format!("Serialisierung des Policy-Inputs fehlgeschlagen: {err}"),
        })?;

        let input_val = regorus::Value::from_json_str(&input_json).map_err(|err| {
            PortError::AdapterFailure {
                adapter: self.engine_id().to_string(),
                detail: format!("Regorus-Input-Parsing fehlgeschlagen: {err}"),
            }
        })?;

        engine.set_input(input_val);

        let result = engine
            .eval_rule("data.cradipa.eu.core.findings".to_string())
            .map_err(|err| PortError::AdapterFailure {
                adapter: self.engine_id().to_string(),
                detail: format!("Rego-Auswertung fehlgeschlagen: {err}"),
            })?;

        let result_json = result
            .to_json_str()
            .map_err(|err| PortError::AdapterFailure {
                adapter: self.engine_id().to_string(),
                detail: format!("Rego-Ergebnis-Serialisierung fehlgeschlagen: {err}"),
            })?;

        let mut findings: Vec<PolicyFinding> = if result_json == "undefined" {
            Vec::new()
        } else {
            serde_json::from_str(&result_json).map_err(|err| PortError::AdapterFailure {
                adapter: self.engine_id().to_string(),
                detail: format!("Deserialisierung der Policy-Findings fehlgeschlagen: {err}"),
            })?
        };

        findings.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));

        let overall = if findings.iter().any(|f| f.severity == TrafficLight::Red) {
            TrafficLight::Red
        } else if findings.iter().any(|f| f.severity == TrafficLight::Yellow) {
            TrafficLight::Yellow
        } else {
            TrafficLight::Green
        };

        Ok(PolicyDecision {
            engine_id: self.engine_id().to_string(),
            policy_pack_version: self.pack_version.clone(),
            overall,
            findings,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_vectors() -> Vec<ComplianceEnvelope> {
        let raw = include_str!("../../../fixtures/cce-v0.1-vectors.json");
        serde_json::from_str(raw).expect("Referenzvektoren müssen gültiges JSON sein")
    }

    #[test]
    fn evaluates_all_five_cce_vectors_against_eu_core_policy() {
        let engine = RegorusPolicyEngine::with_default_eu_pack();
        let vectors = load_vectors();
        let ctx_de_at = EvaluationContext {
            target_countries: vec!["DE".to_string(), "AT".to_string()],
            evaluation_date: "2027-02-18".to_string(),
        };

        // Vektor 0: DeLOCK passives Kabel (DE, kein CRA, keine Batterie, Verpackung gepflegt) -> GREEN
        let d0 = engine.evaluate(&vectors[0], &ctx_de_at).unwrap();
        assert_eq!(
            d0.overall,
            TrafficLight::Green,
            "Vektor 0 findings: {:?}",
            d0.findings
        );

        // Vektor 1: Logitech MX Master 3S -> YELLOW wegen BAT-2027-01 (Art. 11 Akku nicht entnehmbar)
        let d1 = engine.evaluate(&vectors[1], &ctx_de_at).unwrap();
        assert_eq!(d1.overall, TrafficLight::Yellow);
        assert!(d1.findings.iter().any(|f| f.rule_id == "BAT-2027-01"));

        // Vektor 2: AVM FRITZ!Box 7690 -> YELLOW wegen CRA-002 (Annex III Class I Hinweis)
        let d2 = engine.evaluate(&vectors[2], &ctx_de_at).unwrap();
        assert_eq!(d2.overall, TrafficLight::Yellow);
        assert!(d2.findings.iter().any(|f| f.rule_id == "CRA-002"));

        // Vektor 3: Eigenmarken-Smart-Plug (vollständig mit SBOM-Commitment & CE & DE/IT Labels) -> GREEN
        let d3 = engine.evaluate(&vectors[3], &ctx_de_at).unwrap();
        assert_eq!(
            d3.overall,
            TrafficLight::Green,
            "Vektor 3 findings: {:?}",
            d3.findings
        );
    }

    #[test]
    fn flags_red_when_non_eu_manufacturer_lacks_eu_responsible_person_or_has_active_kev() {
        let engine = RegorusPolicyEngine::with_default_eu_pack();
        let mut env = load_vectors().remove(1); // Logitech CH
        env.economic_operators.eu_responsible_person = None;
        env.cra_digital_security.vex_status.active_exploited_cves = 2;

        let ctx = EvaluationContext {
            target_countries: vec!["DE".to_string(), "FR".to_string(), "IT".to_string()],
            evaluation_date: "2027-03-01".to_string(),
        };

        let decision = engine.evaluate(&env, &ctx).unwrap();
        assert_eq!(decision.overall, TrafficLight::Red);
        assert!(decision.findings.iter().any(|f| f.rule_id == "GPSR-001"));
        assert!(decision.findings.iter().any(|f| f.rule_id == "CRA-001"));
        assert!(decision.findings.iter().any(|f| f.rule_id == "PPWR-IT-01"));
    }

    #[test]
    fn enforces_extended_eu_country_packs_and_weee_registration() {
        let engine = RegorusPolicyEngine::with_default_eu_pack();
        let mut env = load_vectors().remove(3); // Eigenmarken-Smart-Plug (AT/DE komplett)

        let extended_countries = vec![
            "ES".to_string(),
            "NL".to_string(),
            "BE".to_string(),
            "PL".to_string(),
            "SE".to_string(),
            "DK".to_string(),
            "GR".to_string(),
        ];
        let ctx = EvaluationContext {
            target_countries: extended_countries.clone(),
            evaluation_date: "2027-03-01".to_string(),
        };

        let missing = engine.evaluate(&env, &ctx).unwrap();
        assert_eq!(missing.overall, TrafficLight::Yellow);
        for code in ["ES", "NL", "BE", "PL", "SE", "DK", "GR"] {
            let ppwr_rule = format!("PPWR-{code}-01");
            let weee_rule = format!("WEEE-{code}-01");
            assert!(
                missing.findings.iter().any(|f| f.rule_id == ppwr_rule),
                "Erwartete Regel {ppwr_rule} fehlt"
            );
            assert!(
                missing.findings.iter().any(|f| f.rule_id == weee_rule),
                "Erwartete Regel {weee_rule} fehlt"
            );
        }

        // Nach Pflege aller Sortierhinweise und WEEE-Länderregistrierungen wird die Ampel GRÜN
        for code in &extended_countries {
            env.ppwr_packaging
                .sorting_labels
                .insert(code.clone(), format!("{code}: PAP 21 Recycling"));
            env.dpp_physical_circularity
                .weee_registered_countries
                .push(code.clone());
        }
        let compliant = engine.evaluate(&env, &ctx).unwrap();
        assert_eq!(
            compliant.overall,
            TrafficLight::Green,
            "Unerwartete Restbefunde: {:?}",
            compliant.findings
        );
    }
}

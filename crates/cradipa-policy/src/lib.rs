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
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Standardmäßig eingebettetes EU-Basis-Regelpaket (`policies/eu-core.rego`).
pub const DEFAULT_EU_CORE_REGO: &str = include_str!("../../../policies/eu-core.rego");

/// Version des eingebetteten EU-Basis-Regelpakets.
pub const DEFAULT_POLICY_PACK_VERSION: &str = "eu-core-2026.12.2";

/// Austauschbarer Policy-Adapter auf Basis von `regorus` (reines Rust OPA/Rego).
#[derive(Debug, Clone)]
pub struct RegorusPolicyEngine {
    pack_version: String,
    rego_modules: Vec<(String, String)>,
}

impl RegorusPolicyEngine {
    /// Erzeugt die Engine mit dem eingebetteten EU-Basis-Regelpaket (`eu-core-2026.12.1`).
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

    /// Fügt ein zusätzliches `.rego`-Modul (z. B. `ppc.rego` für shop-spezifische Regeln) hinzu.
    pub fn add_rego_module(&mut self, name: impl Into<String>, source: impl Into<String>) {
        self.rego_modules.push((name.into(), source.into()));
    }

    /// Lädt alle `.rego`-Dateien aus einem Verzeichnis (`CRADIPA_EXTRA_POLICY_DIR`) deterministisch
    /// sortiert nach Dateinamen zusätzlich zum Basis-Regelpaket.
    ///
    /// Gibt die Anzahl zusätzlich geladener `.rego`-Dateien zurück.
    pub fn load_extra_policy_dir(&mut self, dir: impl AsRef<Path>) -> Result<usize, PortError> {
        let dir_path = dir.as_ref();
        let entries = fs::read_dir(dir_path).map_err(|err| PortError::AdapterFailure {
            adapter: "regorus-0.15".to_string(),
            detail: format!(
                "Extra-Policy-Verzeichnis '{}' nicht lesbar: {err}",
                dir_path.display()
            ),
        })?;

        let mut rego_files = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| PortError::AdapterFailure {
                adapter: "regorus-0.15".to_string(),
                detail: format!("Verzeichniseintrag nicht lesbar: {err}"),
            })?;
            let path = entry.path();
            if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rego") {
                rego_files.push(path);
            }
        }
        rego_files.sort();

        let mut loaded = 0usize;
        for file_path in rego_files {
            let source =
                fs::read_to_string(&file_path).map_err(|err| PortError::AdapterFailure {
                    adapter: "regorus-0.15".to_string(),
                    detail: format!(
                        "Extra-Rego-Datei '{}' nicht lesbar: {err}",
                        file_path.display()
                    ),
                })?;
            let label = file_path.display().to_string();
            self.rego_modules.push((label, source));
            loaded += 1;
        }
        if loaded > 0 && !self.pack_version.contains("+extra") {
            self.pack_version = format!("{}+extra({loaded})", self.pack_version);
        }
        Ok(loaded)
    }

    /// Ermittelt alle eindeutigen `package ...`-Namen der geladenen Rego-Module.
    fn discovered_packages(&self) -> BTreeSet<String> {
        let mut pkgs = BTreeSet::new();
        pkgs.insert("cradipa.eu.core".to_string());
        for (_, source) in &self.rego_modules {
            for line in source.lines() {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("package ") {
                    let pkg = rest.split('#').next().unwrap_or("").trim();
                    if !pkg.is_empty() {
                        pkgs.insert(pkg.to_string());
                    }
                    break;
                }
            }
        }
        pkgs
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
        let date = time::macros::format_description!("[year]-[month]-[day]");
        for value in [
            Some(ctx.evaluation_date.as_str()),
            envelope.cra_digital_security.support_period_end.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if value.len() != 10 || time::Date::parse(value, date).is_err() {
                return Err(PortError::InvalidInput {
                    port: "PolicyEvaluator",
                    detail: "Ungültiges Prüf- oder Supportdatum (YYYY-MM-DD)".into(),
                });
            }
        }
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

        let mut findings: Vec<PolicyFinding> = Vec::new();
        for pkg in self.discovered_packages() {
            let rule_path = format!("data.{pkg}.findings");
            let result = engine
                .eval_rule(rule_path)
                .map_err(|err| PortError::AdapterFailure {
                    adapter: self.engine_id().to_string(),
                    detail: format!("Rego-Auswertung für '{pkg}' fehlgeschlagen: {err}"),
                })?;

            let result_json = result
                .to_json_str()
                .map_err(|err| PortError::AdapterFailure {
                    adapter: self.engine_id().to_string(),
                    detail: format!("Rego-Ergebnis-Serialisierung fehlgeschlagen: {err}"),
                })?;

            if result_json != "undefined" {
                let mut pkg_findings: Vec<PolicyFinding> = serde_json::from_str(&result_json)
                    .map_err(|err| PortError::AdapterFailure {
                        adapter: self.engine_id().to_string(),
                        detail: format!(
                            "Deserialisierung der Policy-Findings aus '{pkg}' fehlgeschlagen: {err}"
                        ),
                    })?;
                findings.append(&mut pkg_findings);
            }
        }

        findings.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
        findings.dedup();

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

/// Heutiger UTC-Kalendertag für die Standardbewertung.
#[must_use]
pub fn today_utc() -> String {
    time::OffsetDateTime::now_utc().date().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_vectors() -> Vec<ComplianceEnvelope> {
        let raw = include_str!("../../../fixtures/cce-v0.1-vectors.json");
        serde_json::from_str(raw).expect("Referenzvektoren müssen gültiges JSON sein")
    }

    #[test]
    fn machinery_deadline_with_prospective_input() {
        let mut engine = regorus::Engine::new();
        engine
            .add_policy("eu.rego".into(), DEFAULT_EU_CORE_REGO.into())
            .unwrap();
        for (day, evidence, expected) in [
            ("2027-01-19", false, Some(TrafficLight::Yellow)),
            ("2027-01-20", false, Some(TrafficLight::Red)),
            ("2027-01-20", true, None),
        ] {
            let input = serde_json::json!({"context":{"evaluation_date":day},"envelope":{
                "machinery_reg_2023_1230":{"applicable":true,"digital_manual_available":true,"ce_evidence_available":evidence}
            }});
            engine.set_input(regorus::Value::from_json_str(&input.to_string()).unwrap());
            let result = engine
                .eval_rule("data.cradipa.eu.core.findings".into())
                .unwrap();
            let findings: Vec<PolicyFinding> =
                serde_json::from_str(&result.to_json_str().unwrap()).unwrap();
            assert_eq!(
                findings
                    .into_iter()
                    .find(|f| f.rule_id == "MACH-2027-01")
                    .map(|f| f.severity),
                expected
            );
        }
    }

    #[test]
    fn checks_deadlines_and_support() {
        use cradipa_schema::{CraCategory, EsprScope};
        let engine = RegorusPolicyEngine::with_default_eu_pack();
        let context = |day: &str| EvaluationContext {
            target_countries: vec![],
            evaluation_date: day.into(),
        };
        let check = |env: &ComplianceEnvelope, day: &str, rule: &str| {
            engine
                .evaluate(env, &context(day))
                .unwrap()
                .findings
                .into_iter()
                .find(|f| f.rule_id == rule)
                .map(|f| f.severity)
        };
        let mut env = load_vectors().remove(1);
        env.dpp_physical_circularity.espr_scope = EsprScope::BatteryMandatory202702;
        for rule in ["BAT-2027-01", "BAT-2027-02"] {
            assert_eq!(check(&env, "2027-02-17", rule), Some(TrafficLight::Yellow));
            assert_eq!(check(&env, "2027-02-18", rule), Some(TrafficLight::Red));
        }
        let mut env = load_vectors().remove(3);
        for class in [
            CraCategory::ImportantClass1,
            CraCategory::ImportantClass2,
            CraCategory::Critical,
        ] {
            env.cra_digital_security.category = class;
            assert_eq!(
                check(&env, "2027-12-10", "CRA-002"),
                Some(TrafficLight::Yellow)
            );
            assert_eq!(
                check(&env, "2027-12-11", "CRA-002"),
                Some(TrafficLight::Red)
            );
        }
        env.cra_digital_security.support_period_end = Some("2028-02-29".into());
        assert_eq!(check(&env, "2028-02-29", "CRA-003"), None);
        assert_eq!(
            check(&env, "2028-03-01", "CRA-003"),
            Some(TrafficLight::Red)
        );
        env.cra_digital_security.support_period_end = None;
        assert_eq!(
            check(&env, "2028-03-01", "CRA-003"),
            Some(TrafficLight::Red)
        );
        assert!(engine.evaluate(&env, &context("2027-02-29")).is_err());
    }

    #[test]
    fn evaluates_all_five_cce_vectors_against_eu_core_policy() {
        let engine = RegorusPolicyEngine::with_default_eu_pack();
        let vectors = load_vectors();
        let ctx_de_at = EvaluationContext {
            target_countries: vec!["DE".to_string(), "AT".to_string()],
            evaluation_date: "2027-02-18".to_string(),
        };

        // Vektor 0: DeLOCK passives Kabel (DE, kein CRA, keine Batterie, Verpackung gepflegt) -> YELLOW (Tier 3)
        let d0 = engine.evaluate(&vectors[0], &ctx_de_at).unwrap();
        assert_eq!(
            d0.overall,
            TrafficLight::Yellow,
            "Vektor 0 findings: {:?}",
            d0.findings
        );

        // Vektor 1: Logitech MX Master 3S -> RED wegen BAT-2027-01 (Art. 11 Akku nicht entnehmbar)
        let d1 = engine.evaluate(&vectors[1], &ctx_de_at).unwrap();
        assert_eq!(d1.overall, TrafficLight::Red);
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

    #[test]
    fn loads_extra_policy_directory_like_ppc_rego_alongside_eu_core() {
        let dir =
            std::env::temp_dir().join(format!("cradipa-extra-policy-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let ppc_rego = r#"
package cradipa.ppc

import rego.v1

findings contains {
    "rule_id": "PPC-001",
    "regulation": "PPC/EIGENBAU",
    "severity": "yellow",
    "message": "Eigenmarke erfordert PPC Herstellerakte-Prüfung (Stufe 2).",
} if {
    input.envelope.product_identity.shop_role == "manufacturer_own_brand"
}
"#;
        fs::write(dir.join("ppc.rego"), ppc_rego).unwrap();

        let mut engine = RegorusPolicyEngine::with_default_eu_pack();
        let count = engine.load_extra_policy_dir(&dir).unwrap();
        assert_eq!(count, 1);

        let env = load_vectors().remove(3); // Eigenmarken-Smart-Plug
        let ctx = EvaluationContext {
            target_countries: vec!["DE".to_string(), "AT".to_string()],
            evaluation_date: "2027-02-18".to_string(),
        };
        let decision = engine.evaluate(&env, &ctx).unwrap();
        assert_eq!(decision.overall, TrafficLight::Yellow);
        assert!(decision.findings.iter().any(|f| f.rule_id == "PPC-001"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn evaluates_cce_v02_rules_and_human_approval_override() {
        use cradipa_schema::{
            AiActScope, DataActIotInfo, EmpcoConsumerInfo, HumanApprovalRecord,
            MachineryRegulationInfo,
        };
        let engine = RegorusPolicyEngine::with_default_eu_pack();
        let ctx = |day: &str| EvaluationContext {
            target_countries: vec!["DE".to_string()],
            evaluation_date: day.to_string(),
        };

        // 1. TRUST-001 wird durch human_approval (R-07) auf GRÜN freigegeben
        let mut cable = load_vectors().remove(0); // Tier 3 DeLOCK Kabel
        assert!(
            engine
                .evaluate(&cable, &ctx("2027-02-18"))
                .unwrap()
                .findings
                .iter()
                .any(|f| f.rule_id == "TRUST-001")
        );
        cable.human_approval = Some(HumanApprovalRecord {
            approved_by: "wolfgang.preier".to_string(),
            approved_at_utc: "2026-12-21T10:00:00Z".to_string(),
            evidence_sha256: Some("a".repeat(64)),
            notes: Some("Herstellerdatenblatt geprüft".to_string()),
        });
        let approved_dec = engine.evaluate(&cable, &ctx("2027-02-18")).unwrap();
        assert_eq!(approved_dec.overall, TrafficLight::Green);
        assert_eq!(approved_dec.findings.len(), 0);

        // 2. MaschinenVO, KI-VO, Data Act, EmpCo, RED-DA und BatterieVO Art. 48
        let mut plug = load_vectors().remove(3); // Eigenmarken-Smart-Plug (sonst GRÜN)
        plug.envelope_version = cradipa_schema::CCE_VERSION.to_string();
        plug.machinery_reg_2023_1230 = Some(MachineryRegulationInfo {
            applicable: true,
            digital_manual_available: false,
            digital_manual_uri: None,
            ce_evidence_available: true,
        });
        plug.ai_act_scope = Some(AiActScope::HighRiskAnnex3);
        plug.data_act_iot = Some(DataActIotInfo {
            connected_product: true,
            generated_data_categories: vec!["power_telemetry".to_string()],
            user_data_access_uri: None,
            data_storage_location: Some("eu_cloud".to_string()),
        });
        plug.empco_consumer_info = Some(EmpcoConsumerInfo {
            warranty_label_months: Some(24),
            software_update_period_months: None,
            repair_info_uri: None,
            sustainability_claim_verified: Some(false),
        });
        plug.dpp_physical_circularity
            .battery_regulation
            .contains_battery = true;
        plug.battery_due_diligence_2027_08 = Some(false);
        plug.red_da_en18031_compliant = Some(false);

        let d_pre = engine.evaluate(&plug, &ctx("2027-01-19")).unwrap();
        assert_eq!(d_pre.overall, TrafficLight::Red);
        let sev = |dec: &PolicyDecision, id: &str| {
            dec.findings
                .iter()
                .find(|f| f.rule_id == id)
                .map(|f| f.severity)
        };
        assert_eq!(sev(&d_pre, "MACH-2027-01"), Some(TrafficLight::Yellow));
        assert_eq!(sev(&d_pre, "BAT-2027-DD-01"), Some(TrafficLight::Yellow));
        assert_eq!(sev(&d_pre, "AI-ACT-01"), Some(TrafficLight::Yellow));
        assert_eq!(sev(&d_pre, "DATA-ACT-01"), Some(TrafficLight::Red));
        assert_eq!(sev(&d_pre, "EMPCO-01"), Some(TrafficLight::Red));
        assert_eq!(sev(&d_pre, "EMPCO-02"), Some(TrafficLight::Yellow));
        assert_eq!(sev(&d_pre, "RED-DA-01"), Some(TrafficLight::Red));

        // Nach Stichtagen 2027-01-20, 2027-08-18 und 2027-12-11
        let d_post = engine.evaluate(&plug, &ctx("2027-12-11")).unwrap();
        assert_eq!(sev(&d_post, "MACH-2027-01"), Some(TrafficLight::Red));
        assert_eq!(sev(&d_post, "BAT-2027-DD-01"), Some(TrafficLight::Red));
        assert_eq!(sev(&d_post, "AI-ACT-01"), Some(TrafficLight::Red));
        // Ab 2027-12-11 übernimmt der CRA vollständig von RED-DA
        assert_eq!(sev(&d_post, "RED-DA-01"), None);
    }
}

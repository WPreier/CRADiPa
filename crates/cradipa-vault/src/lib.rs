// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # `cradipa-vault` – Entkoppelte Speicher-Adapter (`ComplianceVault`)
//!
//! Implementiert die unabhängige Datenbank-/Speicher-Schnittstelle [`ComplianceVault`] aus
//! `cradipa-ports` mit mehreren vollständig austauschbaren Backends (ADR-0008):
//!
//! 1. [`InMemoryVault`] – Thread-sicherer RAM-Adapter (Tests, kurzlebige Proxies)
//! 2. [`JsonFileVault`] – Reiner Rust-Datei-Adapter ohne C-Abhängigkeiten (Zero-Ops-Fallback)
//! 3. `SqliteVault` (Feature `sqlite`) – Eingebettetes **SQLite** (WAL-Modus, Schema-Migrationen,
//!    indizierte GTIN- und EPR-Tabellen)
//!
//! Jedes Backend ist über `Box<dyn ComplianceVault>` / `Arc<dyn ComplianceVault>` ohne Änderung
//! an Geschäftslogik, API oder MCP austauschbar (auch künftig gegen PostgreSQL oder einen
//! internen DB-Proxy-Service).

use cradipa_ports::{
    AuditLogEntry, ComplianceVault, EprCustomerType, EprMaterialBreakdown, EprShipmentRecord,
    PortError,
};
use cradipa_schema::ComplianceEnvelope;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

#[cfg(feature = "sqlite")]
pub mod sqlite;

#[cfg(feature = "sqlite")]
pub use sqlite::SqliteVault;

// ============================================================================
// Adapter 1: InMemoryVault (Pure Rust, thread-safe)
// ============================================================================

#[derive(Debug, Default, Serialize, Deserialize)]
struct VaultState {
    envelopes: BTreeMap<String, ComplianceEnvelope>,
    epr_entries: Vec<EprShipmentRecord>,
    #[serde(default)]
    audit_log: Vec<AuditLogEntry>,
}

/// Thread-sicherer In-Memory-Speicher-Adapter (implementiert `ComplianceVault`).
#[derive(Debug, Default)]
pub struct InMemoryVault {
    state: RwLock<VaultState>,
}

impl InMemoryVault {
    /// Erzeugt einen neuen leeren In-Memory-Vault.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl ComplianceVault for InMemoryVault {
    fn backend_id(&self) -> &'static str {
        "in-memory"
    }

    fn upsert_envelope(&self, envelope: ComplianceEnvelope) -> Result<(), PortError> {
        envelope.validate().map_err(|err| PortError::InvalidInput {
            port: "ComplianceVault",
            detail: err.to_string(),
        })?;
        let mut guard = self.state.write().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "RwLock poisoned".to_string(),
        })?;
        guard
            .envelopes
            .insert(envelope.product_identity.gtin.clone(), envelope);
        Ok(())
    }

    fn get_by_gtin(&self, gtin: &str) -> Result<Option<ComplianceEnvelope>, PortError> {
        let guard = self.state.read().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "RwLock poisoned".to_string(),
        })?;
        Ok(guard.envelopes.get(gtin).cloned())
    }

    fn delete_by_gtin(&self, gtin: &str) -> Result<bool, PortError> {
        let mut guard = self.state.write().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "RwLock poisoned".to_string(),
        })?;
        Ok(guard.envelopes.remove(gtin).is_some())
    }

    fn list_gtins(&self) -> Result<Vec<String>, PortError> {
        let guard = self.state.read().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "RwLock poisoned".to_string(),
        })?;
        Ok(guard.envelopes.keys().cloned().collect())
    }

    fn record_epr_entry(&self, entry: EprShipmentRecord) -> Result<(), PortError> {
        validate_epr_entry(&entry)?;
        let mut guard = self.state.write().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "RwLock poisoned".to_string(),
        })?;
        if is_duplicate_epr_shipment(&guard.epr_entries, &entry) {
            return Ok(());
        }
        guard.epr_entries.push(entry);
        Ok(())
    }

    fn aggregate_epr_grams(
        &self,
        period_prefix: Option<&str>,
    ) -> Result<BTreeMap<String, BTreeMap<String, f64>>, PortError> {
        let guard = self.state.read().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "RwLock poisoned".to_string(),
        })?;
        Ok(aggregate_entries(&guard.epr_entries, period_prefix))
    }

    fn aggregate_epr_detailed(
        &self,
        period_prefix: Option<&str>,
    ) -> Result<BTreeMap<String, BTreeMap<String, EprMaterialBreakdown>>, PortError> {
        let guard = self.state.read().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "RwLock poisoned".to_string(),
        })?;
        Ok(aggregate_entries_detailed(
            &guard.epr_entries,
            period_prefix,
        ))
    }

    fn list_epr_entries(&self) -> Result<Vec<EprShipmentRecord>, PortError> {
        let guard = self.state.read().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "RwLock poisoned".to_string(),
        })?;
        Ok(guard.epr_entries.clone())
    }

    fn append_audit_entry(&self, entry: AuditLogEntry) -> Result<(), PortError> {
        validate_audit_entry(&entry)?;
        let mut guard = self.state.write().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "RwLock poisoned".to_string(),
        })?;
        guard.audit_log.push(entry);
        Ok(())
    }

    fn list_audit_entries(&self) -> Result<Vec<AuditLogEntry>, PortError> {
        let guard = self.state.read().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "RwLock poisoned".to_string(),
        })?;
        Ok(guard.audit_log.clone())
    }
}

// ============================================================================
// Adapter 2: JsonFileVault (Pure Rust, Zero-C-Dependencies, persistiert lokal)
// ============================================================================

/// Dateibasierter, rein in Rust geschriebener Speicher-Adapter (implementiert `ComplianceVault`).
///
/// Eignet sich besonders für Zero-Ops-Tests, transparente Datei-Audits und Umgebungen
/// ohne lokale C-Toolchain.
#[derive(Debug)]
pub struct JsonFileVault {
    path: PathBuf,
    lock: Mutex<VaultState>,
}

impl JsonFileVault {
    /// Öffnet eine bestehende JSON-Vault-Datei oder initialisiert eine neue Datei beim ersten Schreibzugriff.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, PortError> {
        let path_buf = path.as_ref().to_path_buf();
        let state = if path_buf.exists() {
            let raw = fs::read_to_string(&path_buf).map_err(|err| PortError::AdapterFailure {
                adapter: "json-file".to_string(),
                detail: format!("Vault-Datei '{}' nicht lesbar: {err}", path_buf.display()),
            })?;
            serde_json::from_str(&raw).map_err(|err| PortError::AdapterFailure {
                adapter: "json-file".to_string(),
                detail: format!("Vault-JSON beschädigt: {err}"),
            })?
        } else {
            VaultState::default()
        };

        Ok(Self {
            path: path_buf,
            lock: Mutex::new(state),
        })
    }

    fn persist(&self, state: &VaultState) -> Result<(), PortError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| PortError::AdapterFailure {
                adapter: "json-file".to_string(),
                detail: format!("Verzeichnis konnte nicht erstellt werden: {err}"),
            })?;
        }
        let serialized =
            serde_json::to_string_pretty(state).map_err(|err| PortError::AdapterFailure {
                adapter: "json-file".to_string(),
                detail: format!("Serialisierung fehlgeschlagen: {err}"),
            })?;
        let tmp_path = self.path.with_extension("json.tmp");
        fs::write(&tmp_path, serialized).map_err(|err| PortError::AdapterFailure {
            adapter: "json-file".to_string(),
            detail: format!("Temporäre Vault-Datei konnte nicht geschrieben werden: {err}"),
        })?;
        fs::rename(&tmp_path, &self.path).map_err(|err| PortError::AdapterFailure {
            adapter: "json-file".to_string(),
            detail: format!("Atomarer Datei-Austausch fehlgeschlagen: {err}"),
        })
    }
}

impl ComplianceVault for JsonFileVault {
    fn backend_id(&self) -> &'static str {
        "json-file"
    }

    fn upsert_envelope(&self, envelope: ComplianceEnvelope) -> Result<(), PortError> {
        envelope.validate().map_err(|err| PortError::InvalidInput {
            port: "ComplianceVault",
            detail: err.to_string(),
        })?;
        let mut guard = self.lock.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "Mutex poisoned".to_string(),
        })?;
        guard
            .envelopes
            .insert(envelope.product_identity.gtin.clone(), envelope);
        self.persist(&guard)
    }

    fn get_by_gtin(&self, gtin: &str) -> Result<Option<ComplianceEnvelope>, PortError> {
        let guard = self.lock.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "Mutex poisoned".to_string(),
        })?;
        Ok(guard.envelopes.get(gtin).cloned())
    }

    fn delete_by_gtin(&self, gtin: &str) -> Result<bool, PortError> {
        let mut guard = self.lock.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "Mutex poisoned".to_string(),
        })?;
        let removed = guard.envelopes.remove(gtin).is_some();
        if removed {
            self.persist(&guard)?;
        }
        Ok(removed)
    }

    fn list_gtins(&self) -> Result<Vec<String>, PortError> {
        let guard = self.lock.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "Mutex poisoned".to_string(),
        })?;
        Ok(guard.envelopes.keys().cloned().collect())
    }

    fn record_epr_entry(&self, entry: EprShipmentRecord) -> Result<(), PortError> {
        validate_epr_entry(&entry)?;
        let mut guard = self.lock.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "Mutex poisoned".to_string(),
        })?;
        if is_duplicate_epr_shipment(&guard.epr_entries, &entry) {
            return Ok(());
        }
        guard.epr_entries.push(entry);
        self.persist(&guard)
    }

    fn aggregate_epr_grams(
        &self,
        period_prefix: Option<&str>,
    ) -> Result<BTreeMap<String, BTreeMap<String, f64>>, PortError> {
        let guard = self.lock.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "Mutex poisoned".to_string(),
        })?;
        Ok(aggregate_entries(&guard.epr_entries, period_prefix))
    }

    fn aggregate_epr_detailed(
        &self,
        period_prefix: Option<&str>,
    ) -> Result<BTreeMap<String, BTreeMap<String, EprMaterialBreakdown>>, PortError> {
        let guard = self.lock.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "Mutex poisoned".to_string(),
        })?;
        Ok(aggregate_entries_detailed(
            &guard.epr_entries,
            period_prefix,
        ))
    }

    fn list_epr_entries(&self) -> Result<Vec<EprShipmentRecord>, PortError> {
        let guard = self.lock.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "Mutex poisoned".to_string(),
        })?;
        Ok(guard.epr_entries.clone())
    }

    fn append_audit_entry(&self, entry: AuditLogEntry) -> Result<(), PortError> {
        validate_audit_entry(&entry)?;
        let mut guard = self.lock.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "Mutex poisoned".to_string(),
        })?;
        guard.audit_log.push(entry);
        self.persist(&guard)
    }

    fn list_audit_entries(&self) -> Result<Vec<AuditLogEntry>, PortError> {
        let guard = self.lock.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "Mutex poisoned".to_string(),
        })?;
        Ok(guard.audit_log.clone())
    }
}

pub(crate) fn validate_audit_entry(entry: &AuditLogEntry) -> Result<(), PortError> {
    if entry.timestamp_utc.trim().is_empty()
        || entry.actor.trim().is_empty()
        || entry.action.trim().is_empty()
    {
        return Err(PortError::InvalidInput {
            port: "ComplianceVault",
            detail: "AuditLogEntry erfordert nicht-leere Felder timestamp_utc, actor und action"
                .to_string(),
        });
    }
    Ok(())
}

pub(crate) fn validate_epr_entry(entry: &EprShipmentRecord) -> Result<(), PortError> {
    if entry.destination_country_iso2.len() != 2 {
        return Err(PortError::InvalidInput {
            port: "ComplianceVault",
            detail: format!(
                "Ungültiger ISO-2-Ländercode '{}'",
                entry.destination_country_iso2
            ),
        });
    }
    if !entry.mass_grams.is_finite() || entry.mass_grams <= 0.0 {
        return Err(PortError::InvalidInput {
            port: "ComplianceVault",
            detail: "mass_grams muss > 0 sein".to_string(),
        });
    }
    if !entry.takeback_deduction_grams.is_finite() || entry.takeback_deduction_grams < 0.0 {
        return Err(PortError::InvalidInput {
            port: "ComplianceVault",
            detail: "takeback_deduction_grams muss >= 0 sein".to_string(),
        });
    }
    Ok(())
}

fn is_duplicate_epr_shipment(entries: &[EprShipmentRecord], candidate: &EprShipmentRecord) -> bool {
    let Some(ref shipment_id) = candidate.shipment_id else {
        return false;
    };
    if shipment_id.trim().is_empty() {
        return false;
    }
    entries.iter().any(|existing| {
        existing.shipment_id.as_deref() == Some(shipment_id.as_str())
            && existing.material_code == candidate.material_code
    })
}

fn aggregate_entries_detailed(
    entries: &[EprShipmentRecord],
    period_prefix: Option<&str>,
) -> BTreeMap<String, BTreeMap<String, EprMaterialBreakdown>> {
    let mut totals: BTreeMap<String, BTreeMap<String, EprMaterialBreakdown>> = BTreeMap::new();
    for entry in entries {
        if let Some(prefix) = period_prefix
            && !entry.booked_date.starts_with(prefix)
        {
            continue;
        }
        let slot = totals
            .entry(entry.destination_country_iso2.to_uppercase())
            .or_default()
            .entry(entry.material_code.clone())
            .or_default();
        slot.gross_grams += entry.mass_grams;
        slot.takeback_deduction_grams += entry.takeback_deduction_grams;
        match entry.customer_type {
            EprCustomerType::Household => slot.household_grams += entry.mass_grams,
            EprCustomerType::Commercial => slot.commercial_grams += entry.mass_grams,
        }
        slot.net_grams = (slot.gross_grams - slot.takeback_deduction_grams).max(0.0);
    }
    totals
}

fn aggregate_entries(
    entries: &[EprShipmentRecord],
    period_prefix: Option<&str>,
) -> BTreeMap<String, BTreeMap<String, f64>> {
    aggregate_entries_detailed(entries, period_prefix)
        .into_iter()
        .map(|(country, mats)| {
            let net = mats
                .into_iter()
                .map(|(mat, detail)| (mat, detail.net_grams))
                .collect();
            (country, net)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_envelopes() -> Vec<ComplianceEnvelope> {
        let raw = include_str!("../../../fixtures/cce-v0.1-vectors.json");
        serde_json::from_str(raw).expect("Referenzvektoren gültig")
    }

    /// Vertrags-Testsuite: Jeder austauschbare `ComplianceVault`-Adapter muss exakt dieses Verhalten erfüllen!
    pub(crate) fn run_vault_contract_suite(vault: &dyn ComplianceVault) {
        let vectors = sample_envelopes();
        for env in &vectors {
            vault.upsert_envelope(env.clone()).unwrap();
        }
        assert_eq!(vault.list_gtins().unwrap().len(), 5);

        let loaded = vault
            .get_by_gtin("4023125030574")
            .unwrap()
            .expect("FRITZ!Box 7690 muss vorhanden sein");
        assert_eq!(loaded.product_identity.name, "AVM FRITZ!Box 7690");

        vault
            .record_epr_entry(EprShipmentRecord {
                shipment_id: Some("SHP-2027-01".to_string()),
                booked_date: "2027-02-18".to_string(),
                destination_country_iso2: "de".to_string(),
                material_code: "PAP 20".to_string(),
                mass_grams: 110.0,
                customer_type: EprCustomerType::Household,
                takeback_deduction_grams: 10.0,
            })
            .unwrap();
        // Idempotente Wiederholung derselben Sendung + Materialcode darf nicht doppelt zählen
        vault
            .record_epr_entry(EprShipmentRecord {
                shipment_id: Some("SHP-2027-01".to_string()),
                booked_date: "2027-02-18".to_string(),
                destination_country_iso2: "de".to_string(),
                material_code: "PAP 20".to_string(),
                mass_grams: 110.0,
                customer_type: EprCustomerType::Household,
                takeback_deduction_grams: 10.0,
            })
            .unwrap();
        vault
            .record_epr_entry(EprShipmentRecord {
                shipment_id: Some("SHP-2027-02".to_string()),
                booked_date: "2027-02-19".to_string(),
                destination_country_iso2: "DE".to_string(),
                material_code: "PAP 20".to_string(),
                mass_grams: 50.0,
                customer_type: EprCustomerType::Commercial,
                takeback_deduction_grams: 0.0,
            })
            .unwrap();
        vault
            .record_epr_entry(EprShipmentRecord {
                shipment_id: None,
                booked_date: "2026-12-08".to_string(),
                destination_country_iso2: "AT".to_string(),
                material_code: "LDPE 04".to_string(),
                mass_grams: 12.0,
                customer_type: EprCustomerType::Household,
                takeback_deduction_grams: 0.0,
            })
            .unwrap();

        let agg_2027 = vault.aggregate_epr_grams(Some("2027")).unwrap();
        assert!((agg_2027["DE"]["PAP 20"] - 150.0).abs() < 1e-6);
        assert!(!agg_2027.contains_key("AT"));

        let detailed = vault.aggregate_epr_detailed(Some("2027")).unwrap();
        let de_pap = &detailed["DE"]["PAP 20"];
        assert!((de_pap.gross_grams - 160.0).abs() < 1e-6);
        assert!((de_pap.takeback_deduction_grams - 10.0).abs() < 1e-6);
        assert!((de_pap.net_grams - 150.0).abs() < 1e-6);
        assert!((de_pap.household_grams - 110.0).abs() < 1e-6);
        assert!((de_pap.commercial_grams - 50.0).abs() < 1e-6);

        assert!(vault.delete_by_gtin("4023125030574").unwrap());
        assert!(!vault.delete_by_gtin("4023125030574").unwrap());
        assert_eq!(vault.list_gtins().unwrap().len(), 4);
        assert_eq!(vault.list_epr_entries().unwrap().len(), 3);

        vault
            .append_audit_entry(AuditLogEntry {
                timestamp_utc: "2026-12-21T10:00:00Z".to_string(),
                actor: "wolfgang.preier".to_string(),
                action: "human_approval".to_string(),
                gtin: Some("4023125030574".to_string()),
                detail: "EU-DoC geprüft und freigegeben".to_string(),
                evidence_sha256: Some("a".repeat(64)),
            })
            .unwrap();
        let audit = vault.list_audit_entries().unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].action, "human_approval");
    }

    #[test]
    fn in_memory_vault_passes_contract_suite() {
        let vault = InMemoryVault::new();
        run_vault_contract_suite(&vault);
    }

    #[test]
    fn json_file_vault_persists_and_passes_contract_suite() {
        let tmp = std::env::temp_dir().join(format!(
            "cradipa-json-vault-test-{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);
        {
            let vault = JsonFileVault::open(&tmp).unwrap();
            run_vault_contract_suite(&vault);
        }
        // Reload from disk to verify persistence
        let reloaded = JsonFileVault::open(&tmp).unwrap();
        assert_eq!(reloaded.list_gtins().unwrap().len(), 4);
        assert_eq!(reloaded.list_epr_entries().unwrap().len(), 3);
        assert_eq!(reloaded.list_audit_entries().unwrap().len(), 1);
        let _ = fs::remove_file(&tmp);
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! Eingebetteter **SQLite**-Adapter für den unabhängigen [`ComplianceVault`]-Port.
//!
//! Aktiviert über Cargo-Feature `sqlite` (`rusqlite` mit `bundled`). Durch die Kapselung
//! hinter [`ComplianceVault`] lässt sich SQLite jederzeit durch PostgreSQL, SQLCipher oder
//! einen abgesetzten DB-Proxy-Service ersetzen, ohne Business-Code anzufassen.

use crate::{validate_audit_entry, validate_epr_entry};
use cradipa_ports::{
    AuditLogEntry, ComplianceVault, EprCustomerType, EprMaterialBreakdown, EprShipmentRecord,
    PortError,
};
use cradipa_schema::ComplianceEnvelope;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

const MIGRATION_V1_SQL: &str = "
CREATE TABLE IF NOT EXISTS compliance_envelopes (
    gtin TEXT PRIMARY KEY NOT NULL,
    envelope_version TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS epr_ledger_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    shipment_id TEXT,
    booked_date TEXT NOT NULL,
    destination_country_iso2 TEXT NOT NULL,
    material_code TEXT NOT NULL,
    mass_grams REAL NOT NULL,
    customer_type TEXT NOT NULL DEFAULT 'household',
    takeback_deduction_grams REAL NOT NULL DEFAULT 0.0
);

CREATE INDEX IF NOT EXISTS idx_epr_date_country
    ON epr_ledger_entries (booked_date, destination_country_iso2);
";

const MIGRATION_V2_INDEX_SQL: &str = "
CREATE UNIQUE INDEX IF NOT EXISTS idx_epr_shipment_material
    ON epr_ledger_entries (shipment_id, material_code)
    WHERE shipment_id IS NOT NULL;
";

const MIGRATION_V3_AUDIT_SQL: &str = "
CREATE TABLE IF NOT EXISTS audit_log_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    gtin TEXT,
    detail TEXT NOT NULL,
    evidence_sha256 TEXT
);

CREATE INDEX IF NOT EXISTS idx_audit_gtin_action
    ON audit_log_entries (gtin, action);
";

/// SQLite-Speicher-Adapter (implementiert `ComplianceVault`).
pub struct SqliteVault {
    conn: Mutex<Connection>,
}

impl SqliteVault {
    /// Öffnet oder erstellt eine lokale SQLite-Datenbankdatei (inkl. WAL-Modus & Schema-Migration).
    pub fn open_file(path: impl AsRef<Path>) -> Result<Self, PortError> {
        let conn = Connection::open(path).map_err(|err| PortError::AdapterFailure {
            adapter: "sqlite-bundled".to_string(),
            detail: format!("SQLite-Datei konnte nicht geöffnet werden: {err}"),
        })?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-bundled".to_string(),
                detail: format!("SQLite WAL-Modus fehlgeschlagen: {err}"),
            })?;
        Self::init(conn)
    }

    /// Erzeugt eine reine In-Memory-SQLite-Instanz (ideal für Integrationstests).
    pub fn open_in_memory() -> Result<Self, PortError> {
        let conn = Connection::open_in_memory().map_err(|err| PortError::AdapterFailure {
            adapter: "sqlite-bundled".to_string(),
            detail: format!("SQLite In-Memory fehlgeschlagen: {err}"),
        })?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, PortError> {
        conn.execute_batch(MIGRATION_V1_SQL)
            .map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-bundled".to_string(),
                detail: format!("Schema-Migration v1 fehlgeschlagen: {err}"),
            })?;
        Self::migrate_epr_v2(&conn)?;
        conn.execute_batch(MIGRATION_V3_AUDIT_SQL)
            .map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-bundled".to_string(),
                detail: format!("Schema-Migration v3 Audit-Log fehlgeschlagen: {err}"),
            })?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn migrate_epr_v2(conn: &Connection) -> Result<(), PortError> {
        let mut cols = BTreeSet::new();
        {
            let mut stmt = conn
                .prepare("PRAGMA table_info(epr_ledger_entries)")
                .map_err(|err| PortError::AdapterFailure {
                    adapter: "sqlite-bundled".to_string(),
                    detail: format!("Schema-Inspektion fehlgeschlagen: {err}"),
                })?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|err| PortError::AdapterFailure {
                    adapter: "sqlite-bundled".to_string(),
                    detail: format!("Schema-Inspektion Query fehlgeschlagen: {err}"),
                })?;
            for col in rows {
                cols.insert(col.map_err(|err| PortError::AdapterFailure {
                    adapter: "sqlite-bundled".to_string(),
                    detail: format!("Schema-Inspektion Spalte fehlgeschlagen: {err}"),
                })?);
            }
        }
        if !cols.contains("shipment_id") {
            conn.execute(
                "ALTER TABLE epr_ledger_entries ADD COLUMN shipment_id TEXT",
                [],
            )
            .map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-bundled".to_string(),
                detail: format!("Migration shipment_id fehlgeschlagen: {err}"),
            })?;
        }
        if !cols.contains("customer_type") {
            conn.execute(
                "ALTER TABLE epr_ledger_entries ADD COLUMN customer_type TEXT NOT NULL DEFAULT 'household'",
                [],
            )
            .map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-bundled".to_string(),
                detail: format!("Migration customer_type fehlgeschlagen: {err}"),
            })?;
        }
        if !cols.contains("takeback_deduction_grams") {
            conn.execute(
                "ALTER TABLE epr_ledger_entries ADD COLUMN takeback_deduction_grams REAL NOT NULL DEFAULT 0.0",
                [],
            )
            .map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-bundled".to_string(),
                detail: format!("Migration takeback_deduction_grams fehlgeschlagen: {err}"),
            })?;
        }
        conn.execute_batch(MIGRATION_V2_INDEX_SQL)
            .map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-bundled".to_string(),
                detail: format!("Schema-Migration v2 Index fehlgeschlagen: {err}"),
            })?;
        Ok(())
    }
}

impl ComplianceVault for SqliteVault {
    fn backend_id(&self) -> &'static str {
        "sqlite-bundled"
    }

    fn upsert_envelope(&self, envelope: ComplianceEnvelope) -> Result<(), PortError> {
        envelope.validate().map_err(|err| PortError::InvalidInput {
            port: "ComplianceVault",
            detail: err.to_string(),
        })?;
        let payload =
            serde_json::to_string(&envelope).map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("JSON-Serialisierung fehlgeschlagen: {err}"),
            })?;
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "SQLite Mutex poisoned".to_string(),
        })?;
        conn.execute(
            "INSERT INTO compliance_envelopes (gtin, envelope_version, payload_json, updated_at)
             VALUES (?1, ?2, ?3, datetime('now'))
             ON CONFLICT(gtin) DO UPDATE SET
                 envelope_version = excluded.envelope_version,
                 payload_json = excluded.payload_json,
                 updated_at = datetime('now')",
            params![
                envelope.product_identity.gtin,
                envelope.envelope_version,
                payload
            ],
        )
        .map_err(|err| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: format!("SQLite Upsert fehlgeschlagen: {err}"),
        })?;
        Ok(())
    }

    fn get_by_gtin(&self, gtin: &str) -> Result<Option<ComplianceEnvelope>, PortError> {
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "SQLite Mutex poisoned".to_string(),
        })?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT payload_json FROM compliance_envelopes WHERE gtin = ?1",
                params![gtin],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite SELECT fehlgeschlagen: {err}"),
            })?;

        match raw {
            Some(json) => {
                serde_json::from_str(&json)
                    .map(Some)
                    .map_err(|err| PortError::AdapterFailure {
                        adapter: self.backend_id().to_string(),
                        detail: format!("Gespeichertes Envelope-JSON ungültig: {err}"),
                    })
            }
            None => Ok(None),
        }
    }

    fn delete_by_gtin(&self, gtin: &str) -> Result<bool, PortError> {
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "SQLite Mutex poisoned".to_string(),
        })?;
        let affected = conn
            .execute(
                "DELETE FROM compliance_envelopes WHERE gtin = ?1",
                params![gtin],
            )
            .map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite DELETE fehlgeschlagen: {err}"),
            })?;
        Ok(affected > 0)
    }

    fn list_gtins(&self) -> Result<Vec<String>, PortError> {
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "SQLite Mutex poisoned".to_string(),
        })?;
        let mut stmt = conn
            .prepare("SELECT gtin FROM compliance_envelopes ORDER BY gtin ASC")
            .map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite PREPARE fehlgeschlagen: {err}"),
            })?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite QUERY fehlgeschlagen: {err}"),
            })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite Row-Fehler: {err}"),
            })?);
        }
        Ok(out)
    }

    fn record_epr_entry(&self, entry: EprShipmentRecord) -> Result<(), PortError> {
        validate_epr_entry(&entry)?;
        let shipment_id = entry
            .shipment_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let customer_type_str = match entry.customer_type {
            EprCustomerType::Household => "household",
            EprCustomerType::Commercial => "commercial",
        };
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "SQLite Mutex poisoned".to_string(),
        })?;
        conn.execute(
            "INSERT OR IGNORE INTO epr_ledger_entries
             (shipment_id, booked_date, destination_country_iso2, material_code, mass_grams, customer_type, takeback_deduction_grams)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                shipment_id,
                entry.booked_date,
                entry.destination_country_iso2.to_uppercase(),
                entry.material_code,
                entry.mass_grams,
                customer_type_str,
                entry.takeback_deduction_grams
            ],
        )
        .map_err(|err| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: format!("SQLite EPR-Insert fehlgeschlagen: {err}"),
        })?;
        Ok(())
    }

    fn aggregate_epr_grams(
        &self,
        period_prefix: Option<&str>,
    ) -> Result<BTreeMap<String, BTreeMap<String, f64>>, PortError> {
        let detailed = self.aggregate_epr_detailed(period_prefix)?;
        Ok(detailed
            .into_iter()
            .map(|(country, mats)| {
                let net = mats
                    .into_iter()
                    .map(|(mat, detail)| (mat, detail.net_grams))
                    .collect();
                (country, net)
            })
            .collect())
    }

    fn aggregate_epr_detailed(
        &self,
        period_prefix: Option<&str>,
    ) -> Result<BTreeMap<String, BTreeMap<String, EprMaterialBreakdown>>, PortError> {
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "SQLite Mutex poisoned".to_string(),
        })?;
        let pattern = format!("{}%", period_prefix.unwrap_or(""));
        let mut stmt = conn
            .prepare(
                "SELECT destination_country_iso2,
                        material_code,
                        SUM(mass_grams),
                        SUM(takeback_deduction_grams),
                        SUM(CASE WHEN customer_type = 'commercial' THEN 0.0 ELSE mass_grams END),
                        SUM(CASE WHEN customer_type = 'commercial' THEN mass_grams ELSE 0.0 END)
                 FROM epr_ledger_entries
                 WHERE booked_date LIKE ?1
                 GROUP BY destination_country_iso2, material_code
                 ORDER BY destination_country_iso2 ASC, material_code ASC",
            )
            .map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite EPR-Aggregation fehlgeschlagen: {err}"),
            })?;
        let rows = stmt
            .query_map(params![pattern], |row| {
                let gross: f64 = row.get(2)?;
                let takeback: f64 = row.get(3)?;
                let household: f64 = row.get(4)?;
                let commercial: f64 = row.get(5)?;
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    EprMaterialBreakdown {
                        gross_grams: gross,
                        takeback_deduction_grams: takeback,
                        net_grams: (gross - takeback).max(0.0),
                        household_grams: household,
                        commercial_grams: commercial,
                    },
                ))
            })
            .map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite EPR-Query fehlgeschlagen: {err}"),
            })?;

        let mut totals: BTreeMap<String, BTreeMap<String, EprMaterialBreakdown>> = BTreeMap::new();
        for r in rows {
            let (country, mat, breakdown) = r.map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite EPR-Row-Fehler: {err}"),
            })?;
            totals.entry(country).or_default().insert(mat, breakdown);
        }
        Ok(totals)
    }

    fn list_epr_entries(&self) -> Result<Vec<EprShipmentRecord>, PortError> {
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "SQLite Mutex poisoned".to_string(),
        })?;
        let mut stmt = conn
            .prepare(
                "SELECT shipment_id, booked_date, destination_country_iso2, material_code,
                        mass_grams, customer_type, takeback_deduction_grams
                 FROM epr_ledger_entries
                 ORDER BY id ASC",
            )
            .map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite EPR-List fehlgeschlagen: {err}"),
            })?;
        let rows = stmt
            .query_map([], |row| {
                let ct: String = row.get(5)?;
                Ok(EprShipmentRecord {
                    shipment_id: row.get(0)?,
                    booked_date: row.get(1)?,
                    destination_country_iso2: row.get(2)?,
                    material_code: row.get(3)?,
                    mass_grams: row.get(4)?,
                    customer_type: if ct == "commercial" {
                        EprCustomerType::Commercial
                    } else {
                        EprCustomerType::Household
                    },
                    takeback_deduction_grams: row.get(6)?,
                })
            })
            .map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite EPR-List Query fehlgeschlagen: {err}"),
            })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite EPR-List Row-Fehler: {err}"),
            })?);
        }
        Ok(out)
    }

    fn append_audit_entry(&self, entry: AuditLogEntry) -> Result<(), PortError> {
        validate_audit_entry(&entry)?;
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "SQLite Mutex poisoned".to_string(),
        })?;
        conn.execute(
            "INSERT INTO audit_log_entries (timestamp_utc, actor, action, gtin, detail, evidence_sha256)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                entry.timestamp_utc,
                entry.actor,
                entry.action,
                entry.gtin,
                entry.detail,
                entry.evidence_sha256
            ],
        )
        .map_err(|err| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: format!("SQLite Audit-Insert fehlgeschlagen: {err}"),
        })?;
        Ok(())
    }

    fn list_audit_entries(&self) -> Result<Vec<AuditLogEntry>, PortError> {
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "SQLite Mutex poisoned".to_string(),
        })?;
        let mut stmt = conn
            .prepare(
                "SELECT timestamp_utc, actor, action, gtin, detail, evidence_sha256
                 FROM audit_log_entries
                 ORDER BY id ASC",
            )
            .map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite Audit-List fehlgeschlagen: {err}"),
            })?;
        let rows = stmt
            .query_map([], |row| {
                Ok(AuditLogEntry {
                    timestamp_utc: row.get(0)?,
                    actor: row.get(1)?,
                    action: row.get(2)?,
                    gtin: row.get(3)?,
                    detail: row.get(4)?,
                    evidence_sha256: row.get(5)?,
                })
            })
            .map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite Audit-Query fehlgeschlagen: {err}"),
            })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite Audit-Row-Fehler: {err}"),
            })?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::run_vault_contract_suite;

    #[test]
    fn sqlite_vault_passes_exact_same_contract_suite() {
        let vault = SqliteVault::open_in_memory().unwrap();
        run_vault_contract_suite(&vault);
    }
}

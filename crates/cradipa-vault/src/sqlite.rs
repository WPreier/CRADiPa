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

use crate::validate_epr_entry;
use cradipa_ports::{ComplianceVault, EprShipmentRecord, PortError};
use cradipa_schema::ComplianceEnvelope;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::BTreeMap;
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
    booked_date TEXT NOT NULL,
    destination_country_iso2 TEXT NOT NULL,
    material_code TEXT NOT NULL,
    mass_grams REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_epr_date_country
    ON epr_ledger_entries (booked_date, destination_country_iso2);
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
        Ok(Self {
            conn: Mutex::new(conn),
        })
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
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "SQLite Mutex poisoned".to_string(),
        })?;
        conn.execute(
            "INSERT INTO epr_ledger_entries
             (booked_date, destination_country_iso2, material_code, mass_grams)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                entry.booked_date,
                entry.destination_country_iso2.to_uppercase(),
                entry.material_code,
                entry.mass_grams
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
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: self.backend_id().to_string(),
            detail: "SQLite Mutex poisoned".to_string(),
        })?;
        let pattern = format!("{}%", period_prefix.unwrap_or(""));
        let mut stmt = conn
            .prepare(
                "SELECT destination_country_iso2, material_code, SUM(mass_grams)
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
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, f64>(2)?,
                ))
            })
            .map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite EPR-Query fehlgeschlagen: {err}"),
            })?;

        let mut totals: BTreeMap<String, BTreeMap<String, f64>> = BTreeMap::new();
        for r in rows {
            let (country, mat, grams) = r.map_err(|err| PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: format!("SQLite EPR-Row-Fehler: {err}"),
            })?;
            totals.entry(country).or_default().insert(mat, grams);
        }
        Ok(totals)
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

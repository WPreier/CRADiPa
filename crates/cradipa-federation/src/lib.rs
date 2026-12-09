// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # `cradipa-federation` – Föderiertes GTIN Compliance Commons (ADR-0004 / WP 2.2)
//!
//! Löst das Daten-Kaltstartproblem für kleine EU-Webshops ohne zentrales Monopol und ohne
//! Blockchain-Overhead:
//! - **Content-Addressed Cards:** Jede Produkt-Compliance-Card erhält einen deterministischen
//!   SHA-256-Hash (`card_sha256`) über GTIN, Aussteller-DID und Envelope-Inhalt.
//! - **4-Stufen-Vertrauensmodell (`TrustTier`):**
//!   `Tier 1 (Hersteller-signiert) > Tier 2 (Einführer-signiert) > Tier 3 (Community-Quorum) > Tier 0 (Entwurf)`.
//! - **Dispute-Mechanismus:** Fehlerhafte oder veraltete Cards können transparent markiert werden
//!   und verlieren automatisch ihre Vorrangstellung gegenüber unstrittigen Cards.
//! - **Austauschbare Schnittstellen (ADR-0008):** Implementiert [`FederationSyncPort`] und bietet
//!   einen schlanken Axum-HTTP-Sync-Router für Node-zu-Node-Replikation.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use cradipa_ports::{
    AttestationVerifier, CommonsResolution, FederationSyncBundle, FederationSyncPort, PortError,
    SignedGtinCard,
};
use cradipa_schema::{ComplianceEnvelope, TrustTier};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use tower_http::cors::CorsLayer;

/// Berechnet den deterministischen SHA-256 Content-Hash einer GTIN-Card.
pub fn compute_card_sha256(
    origin_node_id: &str,
    issuer_did: &str,
    envelope: &ComplianceEnvelope,
) -> Result<String, PortError> {
    let canonical_env = serde_json::to_vec(envelope).map_err(|err| PortError::AdapterFailure {
        adapter: "cradipa-federation".to_string(),
        detail: format!("Canonical-JSON-Fehler: {err}"),
    })?;
    let mut hasher = Sha256::new();
    hasher.update(b"cradipa:gtin-card:v1:");
    hasher.update(origin_node_id.as_bytes());
    hasher.update(b"|");
    hasher.update(issuer_did.as_bytes());
    hasher.update(b"|");
    hasher.update(&canonical_env);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

/// Erstellt eine gültige, inhaltsadressierte [`SignedGtinCard`].
pub fn build_gtin_card(
    origin_node_id: impl Into<String>,
    issuer_did: impl Into<String>,
    published_at_utc: impl Into<String>,
    envelope: ComplianceEnvelope,
    sd_jwt_attestation: Option<String>,
) -> Result<SignedGtinCard, PortError> {
    envelope.validate().map_err(|err| PortError::InvalidInput {
        port: "FederationSyncPort",
        detail: err.to_string(),
    })?;
    let origin = origin_node_id.into();
    let issuer = issuer_did.into();
    let card_sha256 = compute_card_sha256(&origin, &issuer, &envelope)?;
    Ok(SignedGtinCard {
        card_sha256,
        gtin: envelope.product_identity.gtin.clone(),
        origin_node_id: origin,
        issuer_did: issuer,
        published_at_utc: published_at_utc.into(),
        envelope,
        sd_jwt_attestation,
        dispute_reasons: Vec::new(),
    })
}

fn verify_card_integrity(
    card: &SignedGtinCard,
    verifier: Option<&Arc<dyn AttestationVerifier>>,
) -> Result<(), PortError> {
    card.envelope
        .validate()
        .map_err(|err| PortError::InvalidInput {
            port: "FederationSyncPort",
            detail: err.to_string(),
        })?;
    if card.gtin != card.envelope.product_identity.gtin {
        return Err(PortError::InvalidInput {
            port: "FederationSyncPort",
            detail: "Card-GTIN stimmt nicht mit Envelope-GTIN überein".to_string(),
        });
    }
    let expected_hash =
        compute_card_sha256(&card.origin_node_id, &card.issuer_did, &card.envelope)?;
    if expected_hash != card.card_sha256 {
        return Err(PortError::InvalidInput {
            port: "FederationSyncPort",
            detail: format!(
                "Content-Hash-Fehler: erwartet '{expected_hash}', erhalten '{}'",
                card.card_sha256
            ),
        });
    }
    if let (Some(verifier), Some(token)) = (verifier, &card.sd_jwt_attestation) {
        let outcome = verifier.verify_attestation(token)?;
        if !outcome.valid || outcome.gtin != card.gtin {
            return Err(PortError::InvalidInput {
                port: "FederationSyncPort",
                detail: "Angehängtes SD-JWT-Attestat passt nicht zur GTIN oder ist ungültig"
                    .to_string(),
            });
        }
    }
    Ok(())
}

fn trust_tier_rank(tier: TrustTier) -> u8 {
    match tier {
        TrustTier::Tier1ManufacturerSigned => 4,
        TrustTier::Tier2ImporterSigned => 3,
        TrustTier::Tier3CommunityVerified => 2,
        TrustTier::Tier0UnverifiedDraft => 1,
    }
}

fn resolve_cards_for_gtin(
    gtin: &str,
    mut matching: Vec<SignedGtinCard>,
    community_quorum: usize,
) -> CommonsResolution {
    // Sortierung: unstrittig vor strittig, höherer Trust-Tier zuerst, neuestes Datum zuerst
    matching.sort_by(|a, b| {
        let a_disputed = !a.dispute_reasons.is_empty();
        let b_disputed = !b.dispute_reasons.is_empty();
        a_disputed
            .cmp(&b_disputed)
            .then_with(|| {
                trust_tier_rank(b.envelope.trust_and_proofs.trust_tier)
                    .cmp(&trust_tier_rank(a.envelope.trust_and_proofs.trust_tier))
            })
            .then_with(|| b.published_at_utc.cmp(&a.published_at_utc))
    });

    let distinct_nodes: BTreeSet<&str> = matching
        .iter()
        .filter(|c| c.dispute_reasons.is_empty())
        .map(|c| c.origin_node_id.as_str())
        .collect();
    let distinct_node_count = distinct_nodes.len();

    let recommended_card = matching.first().cloned();
    let quorum_met = recommended_card.as_ref().is_some_and(|best| {
        if !best.dispute_reasons.is_empty() {
            return false;
        }
        match best.envelope.trust_and_proofs.trust_tier {
            TrustTier::Tier1ManufacturerSigned | TrustTier::Tier2ImporterSigned => true,
            TrustTier::Tier3CommunityVerified => distinct_node_count >= community_quorum.max(1),
            TrustTier::Tier0UnverifiedDraft => false,
        }
    });

    CommonsResolution {
        gtin: gtin.to_string(),
        recommended_card,
        distinct_node_count,
        quorum_met,
        all_cards: matching,
    }
}

/// In-Memory-Referenz-Adapter für [`FederationSyncPort`] (austauschbar gegen JSON-File/SQLite/Postgres/EDC).
pub struct InMemoryCommonsNode {
    node_id: String,
    cards_by_hash: RwLock<BTreeMap<String, SignedGtinCard>>,
    verifier: Option<Arc<dyn AttestationVerifier>>,
}

impl InMemoryCommonsNode {
    /// Erzeugt eine neue Föderations-Node (optional mit strenger SD-JWT-Verifikation beim Import).
    #[must_use]
    pub fn new(node_id: impl Into<String>, verifier: Option<Arc<dyn AttestationVerifier>>) -> Self {
        Self {
            node_id: node_id.into(),
            cards_by_hash: RwLock::new(BTreeMap::new()),
            verifier,
        }
    }
}

impl FederationSyncPort for InMemoryCommonsNode {
    fn node_id(&self) -> &str {
        &self.node_id
    }

    fn publish_card(&self, card: SignedGtinCard) -> Result<bool, PortError> {
        verify_card_integrity(&card, self.verifier.as_ref())?;
        let mut guard = self
            .cards_by_hash
            .write()
            .map_err(|_| PortError::AdapterFailure {
                adapter: "cradipa-federation".to_string(),
                detail: "RwLock poisoned".to_string(),
            })?;
        if guard.contains_key(&card.card_sha256) {
            return Ok(false);
        }
        guard.insert(card.card_sha256.clone(), card);
        Ok(true)
    }

    fn resolve_gtin(
        &self,
        gtin: &str,
        community_quorum: usize,
    ) -> Result<CommonsResolution, PortError> {
        let guard = self
            .cards_by_hash
            .read()
            .map_err(|_| PortError::AdapterFailure {
                adapter: "cradipa-federation".to_string(),
                detail: "RwLock poisoned".to_string(),
            })?;

        let matching: Vec<SignedGtinCard> =
            guard.values().filter(|c| c.gtin == gtin).cloned().collect();
        Ok(resolve_cards_for_gtin(gtin, matching, community_quorum))
    }

    fn flag_dispute(&self, card_sha256: &str, reason: String) -> Result<bool, PortError> {
        let mut guard = self
            .cards_by_hash
            .write()
            .map_err(|_| PortError::AdapterFailure {
                adapter: "cradipa-federation".to_string(),
                detail: "RwLock poisoned".to_string(),
            })?;
        let Some(card) = guard.get_mut(card_sha256) else {
            return Ok(false);
        };
        card.dispute_reasons.push(reason);
        Ok(true)
    }

    fn export_sync_bundle(&self) -> Result<FederationSyncBundle, PortError> {
        let guard = self
            .cards_by_hash
            .read()
            .map_err(|_| PortError::AdapterFailure {
                adapter: "cradipa-federation".to_string(),
                detail: "RwLock poisoned".to_string(),
            })?;
        Ok(FederationSyncBundle {
            source_node_id: self.node_id.clone(),
            cards: guard.values().cloned().collect(),
        })
    }

    fn import_sync_bundle(&self, bundle: FederationSyncBundle) -> Result<usize, PortError> {
        let mut added = 0usize;
        for card in bundle.cards {
            if self.publish_card(card)? {
                added += 1;
            }
        }
        Ok(added)
    }
}

/// Persistenter, rein in Rust implementierter JSON-Datei-Adapter für [`FederationSyncPort`].
///
/// Schreibt atomar über eine temporäre Datei und überlebt Neustarts ohne C-Abhängigkeiten.
pub struct JsonFileCommonsNode {
    node_id: String,
    path: PathBuf,
    cards_by_hash: Mutex<BTreeMap<String, SignedGtinCard>>,
    verifier: Option<Arc<dyn AttestationVerifier>>,
}

impl JsonFileCommonsNode {
    /// Öffnet oder erstellt eine persistente JSON-Föderations-Node unter `path`.
    pub fn open(
        node_id: impl Into<String>,
        path: impl AsRef<FsPath>,
        verifier: Option<Arc<dyn AttestationVerifier>>,
    ) -> Result<Self, PortError> {
        let path_buf = path.as_ref().to_path_buf();
        let initial = if path_buf.exists() {
            let raw = fs::read_to_string(&path_buf).map_err(|err| PortError::AdapterFailure {
                adapter: "json-file-commons".to_string(),
                detail: format!(
                    "Datei '{}' konnte nicht gelesen werden: {err}",
                    path_buf.display()
                ),
            })?;
            serde_json::from_str::<BTreeMap<String, SignedGtinCard>>(&raw).map_err(|err| {
                PortError::AdapterFailure {
                    adapter: "json-file-commons".to_string(),
                    detail: format!("Ungültiges Commons-JSON: {err}"),
                }
            })?
        } else {
            BTreeMap::new()
        };

        Ok(Self {
            node_id: node_id.into(),
            path: path_buf,
            cards_by_hash: Mutex::new(initial),
            verifier,
        })
    }

    fn persist(&self, state: &BTreeMap<String, SignedGtinCard>) -> Result<(), PortError> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|err| PortError::AdapterFailure {
                adapter: "json-file-commons".to_string(),
                detail: format!("Verzeichnis konnte nicht erstellt werden: {err}"),
            })?;
        }
        let tmp_path = self.path.with_extension("json.tmp");
        let serialized =
            serde_json::to_string_pretty(state).map_err(|err| PortError::AdapterFailure {
                adapter: "json-file-commons".to_string(),
                detail: format!("Serialisierung fehlgeschlagen: {err}"),
            })?;
        fs::write(&tmp_path, serialized).map_err(|err| PortError::AdapterFailure {
            adapter: "json-file-commons".to_string(),
            detail: format!("Temporäre Datei konnte nicht geschrieben werden: {err}"),
        })?;
        fs::rename(&tmp_path, &self.path).map_err(|err| PortError::AdapterFailure {
            adapter: "json-file-commons".to_string(),
            detail: format!("Atomares Umbenennen fehlgeschlagen: {err}"),
        })?;
        Ok(())
    }
}

impl FederationSyncPort for JsonFileCommonsNode {
    fn node_id(&self) -> &str {
        &self.node_id
    }

    fn publish_card(&self, card: SignedGtinCard) -> Result<bool, PortError> {
        verify_card_integrity(&card, self.verifier.as_ref())?;
        let mut guard = self
            .cards_by_hash
            .lock()
            .map_err(|_| PortError::AdapterFailure {
                adapter: "json-file-commons".to_string(),
                detail: "Mutex poisoned".to_string(),
            })?;
        if guard.contains_key(&card.card_sha256) {
            return Ok(false);
        }
        guard.insert(card.card_sha256.clone(), card);
        self.persist(&guard)?;
        Ok(true)
    }

    fn resolve_gtin(
        &self,
        gtin: &str,
        community_quorum: usize,
    ) -> Result<CommonsResolution, PortError> {
        let guard = self
            .cards_by_hash
            .lock()
            .map_err(|_| PortError::AdapterFailure {
                adapter: "json-file-commons".to_string(),
                detail: "Mutex poisoned".to_string(),
            })?;
        let matching: Vec<SignedGtinCard> =
            guard.values().filter(|c| c.gtin == gtin).cloned().collect();
        Ok(resolve_cards_for_gtin(gtin, matching, community_quorum))
    }

    fn flag_dispute(&self, card_sha256: &str, reason: String) -> Result<bool, PortError> {
        let mut guard = self
            .cards_by_hash
            .lock()
            .map_err(|_| PortError::AdapterFailure {
                adapter: "json-file-commons".to_string(),
                detail: "Mutex poisoned".to_string(),
            })?;
        let Some(card) = guard.get_mut(card_sha256) else {
            return Ok(false);
        };
        card.dispute_reasons.push(reason);
        self.persist(&guard)?;
        Ok(true)
    }

    fn export_sync_bundle(&self) -> Result<FederationSyncBundle, PortError> {
        let guard = self
            .cards_by_hash
            .lock()
            .map_err(|_| PortError::AdapterFailure {
                adapter: "json-file-commons".to_string(),
                detail: "Mutex poisoned".to_string(),
            })?;
        Ok(FederationSyncBundle {
            source_node_id: self.node_id.clone(),
            cards: guard.values().cloned().collect(),
        })
    }

    fn import_sync_bundle(&self, bundle: FederationSyncBundle) -> Result<usize, PortError> {
        let mut added = 0usize;
        for card in bundle.cards {
            if self.publish_card(card)? {
                added += 1;
            }
        }
        Ok(added)
    }
}

/// Persistenter SQLite-Adapter (WAL-Modus, Schema-Migration v1) für [`FederationSyncPort`].
///
/// Aktiviert über Cargo-Feature `sqlite` (analog zu `cradipa-vault::SqliteVault`).
#[cfg(feature = "sqlite")]
pub struct SqliteCommonsNode {
    node_id: String,
    conn: Mutex<rusqlite::Connection>,
    verifier: Option<Arc<dyn AttestationVerifier>>,
}

#[cfg(feature = "sqlite")]
impl SqliteCommonsNode {
    /// Öffnet oder erstellt eine SQLite-Datenbank für diese Föderations-Node.
    pub fn open(
        node_id: impl Into<String>,
        path: impl AsRef<FsPath>,
        verifier: Option<Arc<dyn AttestationVerifier>>,
    ) -> Result<Self, PortError> {
        let conn = rusqlite::Connection::open(path).map_err(|err| PortError::AdapterFailure {
            adapter: "sqlite-commons".to_string(),
            detail: format!("SQLite-Verbindung fehlgeschlagen: {err}"),
        })?;
        Self::init_schema(&conn)?;
        Ok(Self {
            node_id: node_id.into(),
            conn: Mutex::new(conn),
            verifier,
        })
    }

    fn init_schema(conn: &rusqlite::Connection) -> Result<(), PortError> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS gtin_cards (
                 card_sha256 TEXT PRIMARY KEY,
                 gtin TEXT NOT NULL,
                 card_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_gtin_cards_gtin ON gtin_cards(gtin);",
        )
        .map_err(|err| PortError::AdapterFailure {
            adapter: "sqlite-commons".to_string(),
            detail: format!("SQLite-Schema-Initialisierung fehlgeschlagen: {err}"),
        })
    }
}

#[cfg(feature = "sqlite")]
impl FederationSyncPort for SqliteCommonsNode {
    fn node_id(&self) -> &str {
        &self.node_id
    }

    fn publish_card(&self, card: SignedGtinCard) -> Result<bool, PortError> {
        verify_card_integrity(&card, self.verifier.as_ref())?;
        let json = serde_json::to_string(&card).map_err(|err| PortError::AdapterFailure {
            adapter: "sqlite-commons".to_string(),
            detail: format!("Card-Serialisierung fehlgeschlagen: {err}"),
        })?;
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: "sqlite-commons".to_string(),
            detail: "SQLite-Mutex poisoned".to_string(),
        })?;
        let changed = conn
            .execute(
                "INSERT OR IGNORE INTO gtin_cards (card_sha256, gtin, card_json) VALUES (?1, ?2, ?3)",
                rusqlite::params![card.card_sha256, card.gtin, json],
            )
            .map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-commons".to_string(),
                detail: format!("SQLite INSERT fehlgeschlagen: {err}"),
            })?;
        Ok(changed > 0)
    }

    fn resolve_gtin(
        &self,
        gtin: &str,
        community_quorum: usize,
    ) -> Result<CommonsResolution, PortError> {
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: "sqlite-commons".to_string(),
            detail: "SQLite-Mutex poisoned".to_string(),
        })?;
        let mut stmt = conn
            .prepare("SELECT card_json FROM gtin_cards WHERE gtin = ?1")
            .map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-commons".to_string(),
                detail: format!("SQLite SELECT fehlgeschlagen: {err}"),
            })?;
        let rows = stmt
            .query_map(rusqlite::params![gtin], |row| row.get::<_, String>(0))
            .map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-commons".to_string(),
                detail: format!("SQLite Query fehlgeschlagen: {err}"),
            })?;
        let mut matching = Vec::new();
        for row in rows {
            let raw = row.map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-commons".to_string(),
                detail: format!("SQLite Row-Fehler: {err}"),
            })?;
            let card: SignedGtinCard =
                serde_json::from_str(&raw).map_err(|err| PortError::AdapterFailure {
                    adapter: "sqlite-commons".to_string(),
                    detail: format!("Deserialisierung aus SQLite fehlgeschlagen: {err}"),
                })?;
            matching.push(card);
        }
        Ok(resolve_cards_for_gtin(gtin, matching, community_quorum))
    }

    fn flag_dispute(&self, card_sha256: &str, reason: String) -> Result<bool, PortError> {
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: "sqlite-commons".to_string(),
            detail: "SQLite-Mutex poisoned".to_string(),
        })?;
        let existing: Option<String> = conn
            .query_row(
                "SELECT card_json FROM gtin_cards WHERE card_sha256 = ?1",
                rusqlite::params![card_sha256],
                |row| row.get(0),
            )
            .ok();
        let Some(raw) = existing else {
            return Ok(false);
        };
        let mut card: SignedGtinCard =
            serde_json::from_str(&raw).map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-commons".to_string(),
                detail: format!("Deserialisierung fehlgeschlagen: {err}"),
            })?;
        card.dispute_reasons.push(reason);
        let updated = serde_json::to_string(&card).map_err(|err| PortError::AdapterFailure {
            adapter: "sqlite-commons".to_string(),
            detail: format!("Serialisierung fehlgeschlagen: {err}"),
        })?;
        conn.execute(
            "UPDATE gtin_cards SET card_json = ?1 WHERE card_sha256 = ?2",
            rusqlite::params![updated, card_sha256],
        )
        .map_err(|err| PortError::AdapterFailure {
            adapter: "sqlite-commons".to_string(),
            detail: format!("SQLite UPDATE fehlgeschlagen: {err}"),
        })?;
        Ok(true)
    }

    fn export_sync_bundle(&self) -> Result<FederationSyncBundle, PortError> {
        let conn = self.conn.lock().map_err(|_| PortError::AdapterFailure {
            adapter: "sqlite-commons".to_string(),
            detail: "SQLite-Mutex poisoned".to_string(),
        })?;
        let mut stmt = conn
            .prepare("SELECT card_json FROM gtin_cards ORDER BY card_sha256 ASC")
            .map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-commons".to_string(),
                detail: format!("SQLite SELECT fehlgeschlagen: {err}"),
            })?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-commons".to_string(),
                detail: format!("SQLite Query fehlgeschlagen: {err}"),
            })?;
        let mut cards = Vec::new();
        for row in rows {
            let raw = row.map_err(|err| PortError::AdapterFailure {
                adapter: "sqlite-commons".to_string(),
                detail: format!("SQLite Row-Fehler: {err}"),
            })?;
            let card: SignedGtinCard =
                serde_json::from_str(&raw).map_err(|err| PortError::AdapterFailure {
                    adapter: "sqlite-commons".to_string(),
                    detail: format!("Deserialisierung fehlgeschlagen: {err}"),
                })?;
            cards.push(card);
        }
        Ok(FederationSyncBundle {
            source_node_id: self.node_id.clone(),
            cards,
        })
    }

    fn import_sync_bundle(&self, bundle: FederationSyncBundle) -> Result<usize, PortError> {
        let mut added = 0usize;
        for card in bundle.cards {
            if self.publish_card(card)? {
                added += 1;
            }
        }
        Ok(added)
    }
}

/// Einheitliche Vertrags-Testsuite für jeden austauschbaren [`FederationSyncPort`]-Adapter.
pub fn run_federation_contract_suite(
    node: &dyn FederationSyncPort,
    sample_envelope: &ComplianceEnvelope,
) -> Result<(), PortError> {
    let mut env_t3 = sample_envelope.clone();
    env_t3.trust_and_proofs.trust_tier = TrustTier::Tier3CommunityVerified;
    let card_a = build_gtin_card(
        "contract-node-a.cradipa.eu",
        "did:web:shop-a.eu",
        "2026-12-09T00:10:00Z",
        env_t3.clone(),
        None,
    )?;
    let hash_a = card_a.card_sha256.clone();

    assert!(node.publish_card(card_a.clone())?);
    // Idempotenz über Content-Hash
    assert!(!node.publish_card(card_a)?);

    let res_before = node.resolve_gtin(&env_t3.product_identity.gtin, 2)?;
    assert!(!res_before.quorum_met);

    let card_b = build_gtin_card(
        "contract-node-b.cradipa.eu",
        "did:web:shop-b.eu",
        "2026-12-09T00:15:00Z",
        env_t3.clone(),
        None,
    )?;
    let bundle = FederationSyncBundle {
        source_node_id: "contract-node-b.cradipa.eu".to_string(),
        cards: vec![card_b],
    };
    assert_eq!(node.import_sync_bundle(bundle)?, 1);

    let res_after = node.resolve_gtin(&env_t3.product_identity.gtin, 2)?;
    assert!(res_after.quorum_met);
    assert_eq!(res_after.distinct_node_count, 2);

    assert!(node.flag_dispute(&hash_a, "Vertrags-Dispute-Test".to_string())?);
    let exported = node.export_sync_bundle()?;
    assert_eq!(exported.cards.len(), 2);
    Ok(())
}

// ============================================================================
// Austauschbarer HTTP-Sync-Router für Föderations-Nodes
// ============================================================================

/// Gemeinsamer Zustand des Föderations-HTTP-Servers (injiziert über `FederationSyncPort`).
#[derive(Clone)]
pub struct FederationHttpState {
    /// Austauschbares Föderations-Backend.
    pub node: Arc<dyn FederationSyncPort>,
}

/// Erstellt den HTTP/JSON-Router für eine CRADiPa-Föderations-Node.
pub fn build_federation_router(node: Arc<dyn FederationSyncPort>) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/federation/v1/cards", post(handle_publish_card))
        .route("/federation/v1/cards/{gtin}", get(handle_resolve_gtin))
        .route(
            "/federation/v1/cards/{card_sha256}/dispute",
            post(handle_flag_dispute),
        )
        .route(
            "/federation/v1/sync/bundle",
            get(handle_export_bundle).post(handle_import_bundle),
        )
        .layer(CorsLayer::permissive())
        .with_state(FederationHttpState { node })
}

async fn handle_health(State(state): State<FederationHttpState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "cradipa-federation",
        "node_id": state.node.node_id(),
        "version": env!("CARGO_PKG_VERSION")
    }))
}

async fn handle_publish_card(
    State(state): State<FederationHttpState>,
    Json(card): Json<SignedGtinCard>,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    let hash = card.card_sha256.clone();
    let inserted = state.node.publish_card(card).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
    })?;
    Ok((
        if inserted {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(json!({ "card_sha256": hash, "inserted": inserted })),
    ))
}

#[derive(Debug, Deserialize)]
struct ResolveQuery {
    #[serde(default = "default_quorum")]
    quorum: usize,
}

fn default_quorum() -> usize {
    2
}

async fn handle_resolve_gtin(
    State(state): State<FederationHttpState>,
    Path(gtin): Path<String>,
    Query(query): Query<ResolveQuery>,
) -> Result<Json<CommonsResolution>, (StatusCode, Json<Value>)> {
    let res = state
        .node
        .resolve_gtin(&gtin, query.quorum)
        .map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
        })?;
    Ok(Json(res))
}

#[derive(Debug, Deserialize)]
struct DisputeRequest {
    reason: String,
}

async fn handle_flag_dispute(
    State(state): State<FederationHttpState>,
    Path(card_sha256): Path<String>,
    Json(req): Json<DisputeRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let flagged = state
        .node
        .flag_dispute(&card_sha256, req.reason)
        .map_err(|err| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": err.to_string() })),
            )
        })?;
    Ok(Json(
        json!({ "card_sha256": card_sha256, "flagged": flagged }),
    ))
}

async fn handle_export_bundle(
    State(state): State<FederationHttpState>,
) -> Result<Json<FederationSyncBundle>, (StatusCode, Json<Value>)> {
    let bundle = state.node.export_sync_bundle().map_err(|err| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": err.to_string() })),
        )
    })?;
    Ok(Json(bundle))
}

async fn handle_import_bundle(
    State(state): State<FederationHttpState>,
    Json(bundle): Json<FederationSyncBundle>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let imported = state.node.import_sync_bundle(bundle).map_err(|err| {
        (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
    })?;
    Ok(Json(json!({ "imported_cards": imported })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, header};
    use cradipa_crypto::{Ed25519IssuerKey, SdJwtAttestationEngine};
    use cradipa_ports::{AttestationPort, PolicyDecision, TrafficLight};
    use tower::ServiceExt;

    fn load_fritz_envelope() -> ComplianceEnvelope {
        let raw = include_str!("../../../fixtures/cce-v0.1-vectors.json");
        let mut vectors: Vec<ComplianceEnvelope> = serde_json::from_str(raw).unwrap();
        vectors.remove(2) // AVM FRITZ!Box 7690 (Tier 1)
    }

    #[test]
    fn resolves_trust_tiers_quorum_sync_and_disputes_between_two_nodes() {
        let key = Ed25519IssuerKey::from_seed([9u8; 32], Some("did:web:avm.de".to_string()));
        let crypto = SdJwtAttestationEngine::new(key);
        let verifier: Arc<dyn AttestationVerifier> = Arc::new(crypto.verifier());

        let node_at = InMemoryCommonsNode::new("node-at.cradipa.eu", Some(Arc::clone(&verifier)));
        let node_de = InMemoryCommonsNode::new("node-de.cradipa.eu", Some(verifier));

        // 1. Community-Card (Tier 3) auf Node AT allein -> Quorum (2) noch nicht erreicht
        let mut env_t3 = load_fritz_envelope();
        env_t3.trust_and_proofs.trust_tier = TrustTier::Tier3CommunityVerified;
        let card_t3_at = build_gtin_card(
            "node-at.cradipa.eu",
            "did:web:shop-wien.at",
            "2026-12-08T20:00:00Z",
            env_t3.clone(),
            None,
        )
        .unwrap();
        assert!(node_at.publish_card(card_t3_at).unwrap());
        let res_single = node_at.resolve_gtin("4023125030574", 2).unwrap();
        assert!(!res_single.quorum_met);

        // 2. Zweite unabhängige Node DE bestätigt Tier 3 + Sync -> Quorum erreicht!
        let card_t3_de = build_gtin_card(
            "node-de.cradipa.eu",
            "did:web:shop-berlin.de",
            "2026-12-08T20:10:00Z",
            env_t3,
            None,
        )
        .unwrap();
        node_de.publish_card(card_t3_de).unwrap();
        let bundle_from_de = node_de.export_sync_bundle().unwrap();
        assert_eq!(node_at.import_sync_bundle(bundle_from_de).unwrap(), 1);
        let res_quorum = node_at.resolve_gtin("4023125030574", 2).unwrap();
        assert!(res_quorum.quorum_met);
        assert_eq!(res_quorum.distinct_node_count, 2);

        // 3. Hersteller-signierte Tier-1-Card inkl. SD-JWT schlägt Tier 3 sofort!
        let env_t1 = load_fritz_envelope();
        let decision = PolicyDecision {
            engine_id: "regorus-0.15".to_string(),
            policy_pack_version: "eu-core-2026.12".to_string(),
            overall: TrafficLight::Yellow,
            findings: Vec::new(),
        };
        let sd_jwt = crypto
            .issue_public_attestation(&env_t1, &decision, None)
            .unwrap();
        let card_t1 = build_gtin_card(
            "node-de.cradipa.eu",
            "did:web:avm.de",
            "2026-12-08T21:00:00Z",
            env_t1,
            Some(sd_jwt),
        )
        .unwrap();
        let t1_hash = card_t1.card_sha256.clone();
        node_at.publish_card(card_t1).unwrap();
        let res_t1 = node_at.resolve_gtin("4023125030574", 2).unwrap();
        assert_eq!(
            res_t1.recommended_card.as_ref().unwrap().card_sha256,
            t1_hash
        );

        // 4. Dispute-Flag auf Tier-1-Card degradiert diese hinter unstrittige Tier-3-Cards
        assert!(
            node_at
                .flag_dispute(&t1_hash, "Support-Datum aktualisiert".to_string())
                .unwrap()
        );
        let res_after_dispute = node_at.resolve_gtin("4023125030574", 2).unwrap();
        assert_ne!(
            res_after_dispute
                .recommended_card
                .as_ref()
                .unwrap()
                .card_sha256,
            t1_hash
        );
    }

    #[tokio::test]
    async fn http_sync_endpoints_publish_export_and_resolve() {
        let node: Arc<dyn FederationSyncPort> =
            Arc::new(InMemoryCommonsNode::new("node-eu-1.cradipa.eu", None));
        let app = build_federation_router(node);

        let card = build_gtin_card(
            "node-eu-1.cradipa.eu",
            "did:web:avm.de",
            "2026-12-08T22:00:00Z",
            load_fritz_envelope(),
            None,
        )
        .unwrap();

        let post_resp = app
            .clone()
            .oneshot(
                Request::post("/federation/v1/cards")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_string(&card).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(post_resp.status(), StatusCode::CREATED);

        let get_resp = app
            .oneshot(
                Request::get("/federation/v1/cards/4023125030574")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);
    }

    #[test]
    fn json_file_commons_node_persists_across_reopen_and_passes_contract_suite() {
        let temp_path = std::env::temp_dir().join(format!(
            "cradipa-federation-test-{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&temp_path);

        let env = load_fritz_envelope();
        {
            let node = JsonFileCommonsNode::open("node-json-at.cradipa.eu", &temp_path, None)
                .expect("JSON-Node muss öffnen");
            run_federation_contract_suite(&node, &env).expect("Vertragstest muss bestehen");
        }

        // Neustart-Simulation: frisch von Platte laden und prüfen, ob Cards + Disputes erhalten blieben
        let reopened = JsonFileCommonsNode::open("node-json-at.cradipa.eu", &temp_path, None)
            .expect("JSON-Node muss erneut laden");
        let bundle = reopened.export_sync_bundle().unwrap();
        assert_eq!(bundle.cards.len(), 2);
        assert!(bundle.cards.iter().any(|c| !c.dispute_reasons.is_empty()));

        let _ = fs::remove_file(&temp_path);
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn sqlite_commons_node_persists_with_wal_and_passes_contract_suite() {
        let temp_path = std::env::temp_dir().join(format!(
            "cradipa-federation-test-{}.sqlite",
            std::process::id()
        ));
        let _ = fs::remove_file(&temp_path);

        let env = load_fritz_envelope();
        {
            let node = SqliteCommonsNode::open("node-sqlite-at.cradipa.eu", &temp_path, None)
                .expect("SQLite-Node muss öffnen");
            run_federation_contract_suite(&node, &env).expect("Vertragstest muss bestehen");
        }

        let reopened = SqliteCommonsNode::open("node-sqlite-at.cradipa.eu", &temp_path, None)
            .expect("SQLite-Node muss erneut laden");
        let bundle = reopened.export_sync_bundle().unwrap();
        assert_eq!(bundle.cards.len(), 2);
        assert!(bundle.cards.iter().any(|c| !c.dispute_reasons.is_empty()));

        let _ = fs::remove_file(&temp_path);
    }
}

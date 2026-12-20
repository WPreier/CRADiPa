// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # `cradipa-crypto` – Stufe-1 Privacy-Preserving Attestierung (Ed25519 + SD-JWT RFC 9901)
//!
//! Implementiert die austauschbaren Ports [`AttestationPort`] und [`AttestationVerifier`]
//! aus `cradipa-ports` (ADR-0003, ADR-0008, ADR-0010):
//! - **Reines Rust, `no_std`/WASM-kompatibel:** `ed25519-dalek` (`EdDSA`) + `sha2` + `base64`
//! - **RFC 9901 SD-JWT VC (`typ: "dc+sd-jwt"`):** Selektive Offenlegung einzelner Compliance-Claims
//!   über kryptografische SHA-256-Disclosures (`_sd`), sodass ein Händler oder Lieferant aus
//!   *einem* signierten Nachweis maßgeschneiderte Teil-Präsentationen (Storefront vs. Marktplatz
//!   vs. Behörde) ohne privaten Schlüssel ableiten kann
//! - **Merkle-Commitments ([`merkle`]):** Bindet lokale SBOM- und Verpackungs-BOM-Daten
//!   kryptografisch, ohne Klartext-Stücklisten in die Cloud auszulagern
//! - **EUBW-/eIDAS-2.0-Anschlussfähigkeit:** Aussteller-Identität über `did:key` / `did:web`;
//!   die Signatur-/Verifikationsschicht bleibt vollständig gegen `BBS+`, `QESeal` oder Stufe 2
//!   (`SP1` / `Noir` zkVM) austauschbar.

pub mod merkle;
pub mod sd01_hmac;
pub mod seal;

pub use sd01_hmac::{
    DOMAIN_PPC_CRADIPA_V1, DOMAIN_PPC_SIGNER_V1, HEADER_CLIENT, HEADER_IDEMPOTENCY_KEY,
    HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIME, MAX_CLOCK_SKEW_SECS, MIN_SECRET_BYTES,
    Sd01AuthError, Sd01AuthHeaders, Sd01ClientCredentials, Sd01HmacVerifier,
    canonical_cradipa_signing_line, canonical_signing_line, canonical_signing_line_with_domain,
    current_unix_secs, hmac_sha256_hex, is_valid_nonce, parse_clients_env, sign_cradipa_request,
    sign_sd01_request, sign_sd01_request_with_domain, verify_hmac_sha256_hex,
};
pub use seal::{
    NoOpSealAnchor, PPC_SEALS_MAX_BATCH_SIZE, PpcSealServiceProxy, is_valid_sha256_hex,
};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use cradipa_ports::{
    AttestationPort, AttestationVerifier, EidasAssuranceLevel, ExternalProxyPort, PolicyDecision,
    PortError, TrafficLight, TrustAnchorRecord, TrustAnchorResolverPort, VerifiedAttestation,
};
use cradipa_schema::ComplianceEnvelope;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

/// Kanonischer Verifiable-Credential-Typ (SD-JWT VC `vct`) für CRADiPa-Attestate.
pub const CRADIPA_VCT_V01: &str = "https://cradipa.eu/credentials/compliance-attestation/v0.1";

/// Ed25519-Schlüsselpaar für Aussteller (Edge-Agent, Einführer, Hersteller oder Föderations-Node).
#[derive(Clone)]
pub struct Ed25519IssuerKey {
    signing_key: SigningKey,
    issuer_did: String,
}

impl Ed25519IssuerKey {
    /// Erzeugt einen Aussteller-Schlüssel aus einem 32-Byte-Seed (z. B. aus KMS, HSM oder Datei)
    /// und einer expliziten DID (`did:web:...` oder automatisch abgeleiteter `did:key:ed25519:...`).
    #[must_use]
    pub fn from_seed(seed: [u8; 32], issuer_did: Option<String>) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let pub_hex = merkle::to_hex(signing_key.verifying_key().as_bytes());
        let did = issuer_did.unwrap_or_else(|| format!("did:key:ed25519:{pub_hex}"));
        Self {
            signing_key,
            issuer_did: did,
        }
    }

    /// Liefert den öffentlichen Verifikationsschlüssel (32 Bytes).
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Liefert den öffentlichen Schlüssel hex-kodiert (64 Zeichen).
    #[must_use]
    pub fn public_key_hex(&self) -> String {
        merkle::to_hex(self.signing_key.verifying_key().as_bytes())
    }

    /// Liefert die Aussteller-DID.
    #[must_use]
    pub fn issuer_did(&self) -> &str {
        &self.issuer_did
    }

    /// Signiert beliebige Bytes deterministisch mit dem privaten Ed25519-Schlüssel.
    #[must_use]
    pub fn sign_bytes(&self, payload: &[u8]) -> Signature {
        self.signing_key.sign(payload)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct JwtHeader {
    alg: String,
    typ: String,
    kid: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SdJwtPayload {
    iss: String,
    vct: String,
    gtin: String,
    overall: TrafficLight,
    policy_pack_version: String,
    trust_tier: String,
    sbom_merkle_root: Option<String>,
    packaging_merkle_root: Option<String>,
    #[serde(rename = "_sd_alg")]
    sd_alg: String,
    #[serde(rename = "_sd")]
    sd: Vec<String>,
}

/// Austauschbarer Aussteller-Adapter für RFC 9901 SD-JWT VC mit Ed25519 (`AttestationPort`).
#[derive(Clone)]
pub struct SdJwtAttestationEngine {
    key: Ed25519IssuerKey,
}

impl SdJwtAttestationEngine {
    /// Erzeugt eine neue SD-JWT-Aussteller-Instanz mit dem übergebenen Ed25519-Schlüssel.
    #[must_use]
    pub fn new(key: Ed25519IssuerKey) -> Self {
        Self { key }
    }

    /// Liefert einen passenden Verifier für diesen Aussteller-Schlüssel.
    #[must_use]
    pub fn verifier(&self) -> SdJwtVerifier {
        SdJwtVerifier::from_verifying_key(self.key.verifying_key())
    }
}

impl AttestationPort for SdJwtAttestationEngine {
    fn backend_id(&self) -> &'static str {
        "sd-jwt-ed25519"
    }

    fn issuer_did(&self) -> &str {
        self.key.issuer_did()
    }

    fn issue_public_attestation(
        &self,
        envelope: &ComplianceEnvelope,
        decision: &PolicyDecision,
        disclose_claims: Option<&[String]>,
    ) -> Result<String, PortError> {
        envelope.validate().map_err(|err| PortError::InvalidInput {
            port: "AttestationPort",
            detail: err.to_string(),
        })?;

        let raw_claims = collect_selective_claims(envelope, decision);
        let mut sd_digests = Vec::with_capacity(raw_claims.len());
        let mut encoded_disclosures = Vec::with_capacity(raw_claims.len());

        for (claim_name, claim_value) in raw_claims {
            let salt = derive_deterministic_salt(&envelope.product_identity.gtin, &claim_name);
            let triple = json!([salt, claim_name, claim_value]);
            let triple_bytes =
                serde_json::to_vec(&triple).map_err(|err| PortError::AdapterFailure {
                    adapter: self.backend_id().to_string(),
                    detail: format!("Disclosure-Serialisierung fehlgeschlagen: {err}"),
                })?;
            let encoded = URL_SAFE_NO_PAD.encode(triple_bytes);
            let digest = sha256_b64url(encoded.as_bytes());
            sd_digests.push(digest);
            encoded_disclosures.push((claim_name, encoded));
        }

        let trust_tier_str = serde_json::to_value(envelope.trust_and_proofs.trust_tier)
            .ok()
            .and_then(|v| v.as_str().map(ToString::to_string))
            .unwrap_or_else(|| "unknown".to_string());

        let header = JwtHeader {
            alg: "EdDSA".to_string(),
            typ: "dc+sd-jwt".to_string(),
            kid: self.key.public_key_hex(),
        };

        let payload = SdJwtPayload {
            iss: self.key.issuer_did().to_string(),
            vct: CRADIPA_VCT_V01.to_string(),
            gtin: envelope.product_identity.gtin.clone(),
            overall: decision.overall,
            policy_pack_version: decision.policy_pack_version.clone(),
            trust_tier: trust_tier_str,
            sbom_merkle_root: envelope
                .cra_digital_security
                .sbom_commitment
                .as_ref()
                .map(|c| c.merkle_root_sha256.clone()),
            packaging_merkle_root: merkle::commit_packaging_bom(
                &envelope.ppwr_packaging.sales_packaging_components,
            ),
            sd_alg: "sha-256".to_string(),
            sd: sd_digests,
        };

        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).map_err(|err| {
            PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: err.to_string(),
            }
        })?);
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).map_err(|err| {
            PortError::AdapterFailure {
                adapter: self.backend_id().to_string(),
                detail: err.to_string(),
            }
        })?);

        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig: Signature = self.key.signing_key.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());

        let allowed: Option<BTreeSet<&str>> =
            disclose_claims.map(|list| list.iter().map(String::as_str).collect());

        let mut token = format!("{signing_input}.{sig_b64}~");
        for (claim_name, encoded) in encoded_disclosures {
            let include = match &allowed {
                Some(set) => set.contains(claim_name.as_str()),
                None => true,
            };
            if include {
                token.push_str(&encoded);
                token.push('~');
            }
        }
        Ok(token)
    }
}

/// Leitet aus einem vollständigen SD-JWT eine datensparsamere Präsentation ab,
/// die **nur** die gewünschten Claims offenlegt – ohne den privaten Schlüssel des Ausstellers!
pub fn present_sd_jwt(full_sd_jwt: &str, allowed_claims: &[&str]) -> Result<String, PortError> {
    let parts: Vec<&str> = full_sd_jwt.split('~').collect();
    if parts.len() < 2 {
        return Err(PortError::InvalidInput {
            port: "AttestationPort",
            detail: "Ungültiges SD-JWT-Format (Trennzeichen '~' fehlt)".to_string(),
        });
    }

    let allowed: BTreeSet<&str> = allowed_claims.iter().copied().collect();
    let mut out = format!("{}~", parts[0]);

    for disc in &parts[1..] {
        if disc.is_empty() {
            continue;
        }
        let (claim_name, _) = decode_disclosure(disc)?;
        if allowed.contains(claim_name.as_str()) {
            out.push_str(disc);
            out.push('~');
        }
    }
    Ok(out)
}

/// Austauschbarer Verifikations-Adapter für RFC 9901 SD-JWT VC (`AttestationVerifier`).
#[derive(Clone)]
pub struct SdJwtVerifier {
    trusted_key: VerifyingKey,
}

impl SdJwtVerifier {
    /// Erzeugt einen Verifier mit explizit vertrauenswürdigem Ed25519-Public-Key.
    #[must_use]
    pub fn from_verifying_key(trusted_key: VerifyingKey) -> Self {
        Self { trusted_key }
    }

    /// Erzeugt einen Verifier aus einem hex-kodierten 32-Byte-Public-Key.
    pub fn from_public_key_hex(hex: &str) -> Result<Self, PortError> {
        let bytes = merkle::from_hex_32(hex).ok_or_else(|| PortError::InvalidInput {
            port: "AttestationVerifier",
            detail: "Ungültiger 64-Zeichen-Hex-Public-Key".to_string(),
        })?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|err| PortError::InvalidInput {
            port: "AttestationVerifier",
            detail: format!("Ungültiger Ed25519-Public-Key: {err}"),
        })?;
        Ok(Self { trusted_key: key })
    }
}

impl AttestationVerifier for SdJwtVerifier {
    fn backend_id(&self) -> &'static str {
        "sd-jwt-ed25519"
    }

    fn verify_attestation(&self, token: &str) -> Result<VerifiedAttestation, PortError> {
        let parts: Vec<&str> = token.split('~').collect();
        if parts.len() < 2 {
            return Err(PortError::InvalidInput {
                port: "AttestationVerifier",
                detail: "Ungültiges SD-JWT (kein '~' Separator)".to_string(),
            });
        }

        let jwt_parts: Vec<&str> = parts[0].split('.').collect();
        if jwt_parts.len() != 3 {
            return Err(PortError::InvalidInput {
                port: "AttestationVerifier",
                detail: "Ungültiges JWS-Format (erwartet header.payload.signature)".to_string(),
            });
        }

        let header_bytes = URL_SAFE_NO_PAD
            .decode(jwt_parts[0])
            .map_err(|e| invalid_verify(format!("Header Base64-Fehler: {e}")))?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|e| invalid_verify(format!("Header JSON-Fehler: {e}")))?;
        if header.alg != "EdDSA" || header.typ != "dc+sd-jwt" {
            return Err(invalid_verify(format!(
                "Nicht unterstützter Header alg='{}', typ='{}'",
                header.alg, header.typ
            )));
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(jwt_parts[2])
            .map_err(|e| invalid_verify(format!("Signatur Base64-Fehler: {e}")))?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            invalid_verify("Ed25519-Signatur muss exakt 64 Bytes lang sein".to_string())
        })?;
        let signature = Signature::from_bytes(&sig_arr);
        let signing_input = format!("{}.{}", jwt_parts[0], jwt_parts[1]);

        self.trusted_key
            .verify(signing_input.as_bytes(), &signature)
            .map_err(|err| {
                invalid_verify(format!("Ed25519-Signaturprüfung fehlgeschlagen: {err}"))
            })?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(jwt_parts[1])
            .map_err(|e| invalid_verify(format!("Payload Base64-Fehler: {e}")))?;
        let payload: SdJwtPayload = serde_json::from_slice(&payload_bytes)
            .map_err(|e| invalid_verify(format!("Payload JSON-Fehler: {e}")))?;
        if payload.sd_alg != "sha-256" {
            return Err(invalid_verify(format!(
                "Nicht unterstützter _sd_alg '{}'",
                payload.sd_alg
            )));
        }

        let committed_digests: BTreeSet<&str> = payload.sd.iter().map(String::as_str).collect();
        let mut disclosed_claims = BTreeMap::new();
        let mut matched_digests = BTreeSet::new();

        for disc in &parts[1..] {
            if disc.is_empty() {
                continue;
            }
            let digest = sha256_b64url(disc.as_bytes());
            if !committed_digests.contains(digest.as_str()) {
                return Err(invalid_verify(
                    "Manipulation erkannt: Disclosure-Hash ist nicht in signiertem '_sd' enthalten"
                        .to_string(),
                ));
            }
            let (name, val) = decode_disclosure(disc)?;
            matched_digests.insert(digest);
            disclosed_claims.insert(name, val);
        }

        let hidden_claim_count = committed_digests
            .len()
            .saturating_sub(matched_digests.len());

        Ok(VerifiedAttestation {
            valid: true,
            verifier_backend: self.backend_id().to_string(),
            issuer_did: payload.iss,
            gtin: payload.gtin,
            overall: payload.overall,
            policy_pack_version: payload.policy_pack_version,
            disclosed_claims,
            hidden_claim_count,
            sbom_merkle_root: payload.sbom_merkle_root,
            packaging_merkle_root: payload.packaging_merkle_root,
        })
    }
}

/// Berechnet die stabile SHA-256-Attestat-ID (Hex, 64 Zeichen) über den signierten JWS-Kern
/// (`header.payload.signature` vor dem ersten `~`), sodass der Widerruf eines SD-JWT
/// automatisch auch alle abgeleiteten selektiven Präsentationen erfasst.
pub fn attestation_id_sha256(sd_jwt_token: &str) -> Result<String, PortError> {
    let trimmed = sd_jwt_token.trim();
    if trimmed.is_empty() {
        return Err(invalid_verify("Leeres SD-JWT-Attestat".to_string()));
    }
    let jws_core = trimmed.split('~').next().unwrap_or(trimmed);
    if jws_core.split('.').count() != 3 {
        return Err(invalid_verify(
            "Ungültiges JWS-Format zur Bestimmung der Attestat-ID".to_string(),
        ));
    }
    let digest = Sha256::digest(jws_core.as_bytes());
    Ok(merkle::to_hex(&digest))
}

/// Einzelner Widerrufseintrag in einer [`RevocationStatusList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationEntry {
    /// Zeitpunkt des Widerrufs (UTC, RFC 3339).
    pub revoked_at_utc: String,
    /// Begründung des Widerrufs (z. B. Rückruf, KEV, Schlüsselkompromittierung).
    pub reason: String,
}

/// Serialisierbarer Schnappschuss einer kompakten Widerrufs-Statusliste (W3C-StatusList-kompatibel).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationStatusListSnapshot {
    /// Spezifikationskennung.
    pub spec: String,
    /// Gesamtanzahl widerrufener Attestate.
    pub revoked_count: usize,
    /// Map von Attestat-SHA-256 (Hex) -> Widerrufseintrag.
    pub entries: BTreeMap<String, RevocationEntry>,
}

/// Thread-sichere Widerrufs-Statusliste für SD-JWT-Attestate (ADR-0018 P2).
#[derive(Debug, Default)]
pub struct RevocationStatusList {
    entries: RwLock<BTreeMap<String, RevocationEntry>>,
}

impl RevocationStatusList {
    /// Erzeugt eine neue leere Widerrufsliste.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Widerruft ein Attestat anhand seiner 64-Zeichen-SHA-256-ID oder direkt anhand des SD-JWT-Tokens.
    pub fn revoke(
        &self,
        token_or_id: &str,
        reason: impl Into<String>,
        revoked_at_utc: impl Into<String>,
    ) -> Result<String, PortError> {
        let trimmed = token_or_id.trim();
        let id = if is_valid_sha256_hex(trimmed) {
            trimmed.to_ascii_lowercase()
        } else {
            attestation_id_sha256(trimmed)?
        };
        let reason_str = reason.into();
        if reason_str.trim().is_empty() {
            return Err(PortError::InvalidInput {
                port: "RevocationStatusList",
                detail: "Widerrufsgrund (reason) darf nicht leer sein".to_string(),
            });
        }
        let mut guard = self
            .entries
            .write()
            .map_err(|_| PortError::AdapterFailure {
                adapter: "revocation-status-list".to_string(),
                detail: "RwLock poisoned".to_string(),
            })?;
        guard.insert(
            id.clone(),
            RevocationEntry {
                revoked_at_utc: revoked_at_utc.into(),
                reason: reason_str,
            },
        );
        Ok(id)
    }

    /// Prüft, ob eine Attestat-ID (Hex) oder ein SD-JWT-Token widerrufen wurde.
    #[must_use]
    pub fn is_revoked(&self, token_or_id: &str) -> bool {
        let trimmed = token_or_id.trim();
        let id = if is_valid_sha256_hex(trimmed) {
            trimmed.to_ascii_lowercase()
        } else if let Ok(derived) = attestation_id_sha256(trimmed) {
            derived
        } else {
            return false;
        };
        self.entries
            .read()
            .is_ok_and(|guard| guard.contains_key(&id))
    }

    /// Liefert die Anzahl der aktuell widerrufenen Attestate.
    #[must_use]
    pub fn count(&self) -> usize {
        self.entries.read().map_or(0, |g| g.len())
    }

    /// Erzeugt einen unveränderlichen JSON-fähigen Schnappschuss der Widerrufsliste.
    #[must_use]
    pub fn snapshot(&self) -> RevocationStatusListSnapshot {
        let entries = self
            .entries
            .read()
            .map_or_else(|_| BTreeMap::new(), |g| g.clone());
        RevocationStatusListSnapshot {
            spec: "cradipa-status-list-v1".to_string(),
            revoked_count: entries.len(),
            entries,
        }
    }
}

/// Multi-Key-Verifier für nahtlose Ed25519-Schlüsselrotation (aktiver Schlüssel + Grace-Period-Schlüssel)
/// sowie optionale Widerrufsprüfung über [`RevocationStatusList`].
#[derive(Clone)]
pub struct Ed25519KeyRingVerifier {
    keys: BTreeMap<String, VerifyingKey>,
    revocations: Option<Arc<RevocationStatusList>>,
}

impl Ed25519KeyRingVerifier {
    /// Erstellt einen KeyRing-Verifier mit dem aktuellen aktiven Verifikationsschlüssel.
    #[must_use]
    pub fn new(active_key: VerifyingKey) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(merkle::to_hex(active_key.as_bytes()), active_key);
        Self {
            keys,
            revocations: None,
        }
    }

    /// Fügt einen weiteren zulässigen Schlüssel (z. B. Vorgängerschlüssel in der Grace-Period) hinzu.
    #[must_use]
    pub fn with_additional_key(mut self, key: VerifyingKey) -> Self {
        self.keys.insert(merkle::to_hex(key.as_bytes()), key);
        self
    }

    /// Fügt einen weiteren zulässigen Schlüssel als 64-Zeichen-Hex-Public-Key hinzu.
    pub fn with_additional_key_hex(mut self, hex: &str) -> Result<Self, PortError> {
        let bytes = merkle::from_hex_32(hex.trim()).ok_or_else(|| PortError::InvalidInput {
            port: "AttestationVerifier",
            detail: format!("Ungültiger 64-Zeichen-Hex-Public-Key im KeyRing: '{hex}'"),
        })?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|err| PortError::InvalidInput {
            port: "AttestationVerifier",
            detail: format!("Ungültiger Ed25519-Public-Key im KeyRing: {err}"),
        })?;
        self.keys.insert(merkle::to_hex(key.as_bytes()), key);
        Ok(self)
    }

    /// Verbindet den KeyRing-Verifier mit einer [`RevocationStatusList`].
    #[must_use]
    pub fn with_revocations(mut self, revocations: Arc<RevocationStatusList>) -> Self {
        self.revocations = Some(revocations);
        self
    }

    /// Liefert die Anzahl der im KeyRing registrierten öffentlichen Schlüssel.
    #[must_use]
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }
}

impl AttestationVerifier for Ed25519KeyRingVerifier {
    fn backend_id(&self) -> &'static str {
        "sd-jwt-ed25519-keyring"
    }

    fn verify_attestation(&self, token: &str) -> Result<VerifiedAttestation, PortError> {
        let jws_part = token
            .split('~')
            .next()
            .ok_or_else(|| invalid_verify("Leeres SD-JWT".to_string()))?;
        let header_b64 = jws_part
            .split('.')
            .next()
            .ok_or_else(|| invalid_verify("JWS-Header fehlt".to_string()))?;
        let header_bytes = URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|e| invalid_verify(format!("Header Base64-Fehler: {e}")))?;
        let header: JwtHeader = serde_json::from_slice(&header_bytes)
            .map_err(|e| invalid_verify(format!("Header JSON-Fehler: {e}")))?;

        let key = self.keys.get(&header.kid).ok_or_else(|| {
            invalid_verify(format!(
                "Signierschlüssel (kid='{}') ist nicht im aktiven oder Grace-Period-KeyRing",
                header.kid
            ))
        })?;

        if let Some(ref revocations) = self.revocations
            && revocations.is_revoked(token)
        {
            return Err(invalid_verify(
                "Attestat wurde widerrufen (RevocationStatusList)".to_string(),
            ));
        }

        let mut verified = SdJwtVerifier::from_verifying_key(*key).verify_attestation(token)?;
        verified.verifier_backend = self.backend_id().to_string();
        Ok(verified)
    }
}

fn collect_selective_claims(
    env: &ComplianceEnvelope,
    decision: &PolicyDecision,
) -> Vec<(String, Value)> {
    let cra_cat = serde_json::to_value(env.cra_digital_security.category)
        .unwrap_or_else(|_| json!("unknown"));
    let material_codes: Vec<String> = env
        .ppwr_packaging
        .sales_packaging_components
        .iter()
        .map(|c| c.material_code.clone())
        .collect();

    vec![
        ("product_name".to_string(), json!(env.product_identity.name)),
        (
            "cra_applicable".to_string(),
            json!(env.cra_digital_security.applicable),
        ),
        ("cra_category".to_string(), cra_cat),
        (
            "ce_marked".to_string(),
            json!(env.cra_digital_security.ce_marked),
        ),
        (
            "support_period_end".to_string(),
            json!(env.cra_digital_security.support_period_end),
        ),
        (
            "active_exploited_cves".to_string(),
            json!(env.cra_digital_security.vex_status.active_exploited_cves),
        ),
        (
            "contains_battery".to_string(),
            json!(
                env.dpp_physical_circularity
                    .battery_regulation
                    .contains_battery
            ),
        ),
        (
            "user_replaceable_art11".to_string(),
            json!(
                env.dpp_physical_circularity
                    .battery_regulation
                    .user_replaceable_art11
            ),
        ),
        (
            "manufacturer_name".to_string(),
            json!(env.economic_operators.manufacturer.name),
        ),
        (
            "manufacturer_country".to_string(),
            json!(env.economic_operators.manufacturer.country_iso2),
        ),
        (
            "eu_responsible_name".to_string(),
            json!(
                env.economic_operators
                    .eu_responsible_person
                    .as_ref()
                    .map(|o| o.name.as_str())
            ),
        ),
        (
            "packaging_material_codes".to_string(),
            json!(material_codes),
        ),
        ("findings_count".to_string(), json!(decision.findings.len())),
    ]
}

fn derive_deterministic_salt(gtin: &str, claim_name: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"cradipa:sd-salt:v1:");
    hasher.update(gtin.as_bytes());
    hasher.update(b":");
    hasher.update(claim_name.as_bytes());
    let digest = hasher.finalize();
    URL_SAFE_NO_PAD.encode(&digest[..16])
}

fn sha256_b64url(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    URL_SAFE_NO_PAD.encode(digest)
}

fn decode_disclosure(encoded: &str) -> Result<(String, Value), PortError> {
    let raw = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|e| invalid_verify(format!("Disclosure Base64-Fehler: {e}")))?;
    let arr: Vec<Value> = serde_json::from_slice(&raw)
        .map_err(|e| invalid_verify(format!("Disclosure JSON-Fehler: {e}")))?;
    if arr.len() != 3 {
        return Err(invalid_verify(
            "RFC 9901 Disclosure muss ein 3-Element-Array [salt, name, value] sein".to_string(),
        ));
    }
    let name = arr[1]
        .as_str()
        .ok_or_else(|| invalid_verify("Disclosure-Claim-Name muss ein String sein".to_string()))?
        .to_string();
    Ok((name, arr[2].clone()))
}

fn invalid_verify(detail: String) -> PortError {
    PortError::InvalidInput {
        port: "AttestationVerifier",
        detail,
    }
}

// ============================================================================
// EUBW / eIDAS-2.0 & DID Trust-Anchor-Brücke (WP 3.3 / ADR-0014)
// ============================================================================

/// Statischer EU-Trusted-List- / LOTL-Adapter hinter [`TrustAnchorResolverPort`].
///
/// Löst registrierte `did:eubw:...` / `did:web:...`-Trust-Anchors deterministisch auf und
/// unterstützt zusätzlich die automatische Selbst-Auflösung für `did:key:ed25519:<64-hex>`.
#[derive(Debug, Default, Clone)]
pub struct StaticTrustAnchorRegistry {
    anchors: BTreeMap<String, TrustAnchorRecord>,
}

impl StaticTrustAnchorRegistry {
    /// Fügt einen Trust-Anchor (z. B. aus EU Trusted List / EUBW) hinzu.
    pub fn register(&mut self, record: TrustAnchorRecord) {
        self.anchors.insert(record.did.clone(), record);
    }
}

impl TrustAnchorResolverPort for StaticTrustAnchorRegistry {
    fn resolver_id(&self) -> &'static str {
        "static-eu-trusted-list"
    }

    fn resolve_anchor(&self, did: &str) -> Result<Option<TrustAnchorRecord>, PortError> {
        if let Some(record) = self.anchors.get(did) {
            return Ok(Some(record.clone()));
        }
        if let Some(hex_key) = did.strip_prefix("did:key:ed25519:")
            && hex_key.len() == 64
        {
            return Ok(Some(TrustAnchorRecord {
                did: did.to_string(),
                legal_name: "Self-Asserted Ed25519 Key".to_string(),
                country_iso2: "EU".to_string(),
                assurance_level: EidasAssuranceLevel::SelfAssertedDidKey,
                public_key_ed25519_hex: hex_key.to_string(),
                trusted_list_uri: None,
                revoked: false,
            }));
        }
        Ok(None)
    }
}

/// Austauschbarer `did:web` / EUBW-Resolver-Proxy über jeden beliebigen [`ExternalProxyPort`].
///
/// Übersetzt `did:web:<domain>` gemäß W3C-Spezifikation auf `/.well-known/did.json` und
/// extrahiert Ed25519-Public-Key, eIDAS-Assurance-Level und Widerrufsstatus.
pub struct DidWebTrustAnchorProxy {
    proxy: Arc<dyn ExternalProxyPort>,
}

impl DidWebTrustAnchorProxy {
    /// Erstellt einen `did:web`-Proxy-Resolver.
    #[must_use]
    pub fn new(proxy: Arc<dyn ExternalProxyPort>) -> Self {
        Self { proxy }
    }
}

#[derive(Debug, Deserialize)]
struct DidWebDocumentDto {
    id: String,
    legal_name: String,
    country_iso2: String,
    #[serde(default = "default_did_web_level")]
    assurance_level: EidasAssuranceLevel,
    public_key_ed25519_hex: String,
    trusted_list_uri: Option<String>,
    #[serde(default)]
    revoked: bool,
}

fn default_did_web_level() -> EidasAssuranceLevel {
    EidasAssuranceLevel::DidWebVerified
}

impl TrustAnchorResolverPort for DidWebTrustAnchorProxy {
    fn resolver_id(&self) -> &'static str {
        "did-web-eubw-proxy"
    }

    fn resolve_anchor(&self, did: &str) -> Result<Option<TrustAnchorRecord>, PortError> {
        let Some(domain) = did.strip_prefix("did:web:") else {
            return Ok(None);
        };
        if domain.is_empty() || domain.contains('/') || domain.contains("..") {
            return Err(PortError::InvalidInput {
                port: "TrustAnchorResolverPort",
                detail: format!("Ungültige did:web-Domain '{did}'"),
            });
        }
        let operation = format!("/{domain}/.well-known/did.json");
        match self.proxy.invoke(&operation, &json!({ "did": did })) {
            Ok(val) => {
                let doc: DidWebDocumentDto =
                    serde_json::from_value(val).map_err(|err| PortError::AdapterFailure {
                        adapter: self.resolver_id().to_string(),
                        detail: format!("Ungültiges DID-Dokument: {err}"),
                    })?;
                if doc.id != did {
                    return Err(PortError::InvalidInput {
                        port: "TrustAnchorResolverPort",
                        detail: format!(
                            "DID-Dokument-ID '{}' stimmt nicht mit angefragter DID '{did}' überein",
                            doc.id
                        ),
                    });
                }
                Ok(Some(TrustAnchorRecord {
                    did: doc.id,
                    legal_name: doc.legal_name,
                    country_iso2: doc.country_iso2,
                    assurance_level: doc.assurance_level,
                    public_key_ed25519_hex: doc.public_key_ed25519_hex,
                    trusted_list_uri: doc.trusted_list_uri,
                    revoked: doc.revoked,
                }))
            }
            Err(PortError::NotFound(_)) => Ok(None),
            Err(other) => Err(other),
        }
    }
}

/// Extrahiert die Aussteller-DID (`iss`) aus einem SD-JWT, löst den zugehörigen Trust-Anchor
/// über [`TrustAnchorResolverPort`] auf, prüft den Widerrufsstatus und verifiziert das SD-JWT.
pub fn verify_sd_jwt_with_trust_anchor(
    sd_jwt_token: &str,
    resolver: &dyn TrustAnchorResolverPort,
) -> Result<(VerifiedAttestation, TrustAnchorRecord), PortError> {
    let jwt_part = sd_jwt_token
        .split('~')
        .next()
        .ok_or_else(|| invalid_verify("Leeres SD-JWT".to_string()))?;
    let mut parts = jwt_part.split('.');
    let _hdr = parts
        .next()
        .ok_or_else(|| invalid_verify("JWT-Header fehlt".to_string()))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| invalid_verify("JWT-Payload fehlt".to_string()))?;
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|err| invalid_verify(format!("Ungültige Base64url-Payload: {err}")))?;
    let payload: SdJwtPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|err| invalid_verify(format!("Ungültiges SD-JWT-Payload-JSON: {err}")))?;

    let anchor = resolver.resolve_anchor(&payload.iss)?.ok_or_else(|| {
        PortError::NotFound(format!("Unbekannter Trust-Anchor '{}'", payload.iss))
    })?;

    if anchor.revoked {
        return Err(invalid_verify(format!(
            "Trust-Anchor '{}' ist widerrufen (EUBW/LOTL-Revocation)",
            anchor.did
        )));
    }

    let verifier = SdJwtVerifier::from_public_key_hex(&anchor.public_key_ed25519_hex)?;
    let outcome = verifier.verify_attestation(sd_jwt_token)?;
    Ok((outcome, anchor))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cradipa_ports::PolicyFinding;

    fn sample_envelope() -> ComplianceEnvelope {
        let raw = include_str!("../../../fixtures/cce-v0.1-vectors.json");
        let mut vectors: Vec<ComplianceEnvelope> = serde_json::from_str(raw).unwrap();
        vectors.remove(3) // Eigenmarken-Smart-Plug inkl. SBOM-Commitment & Verpackungs-BOM
    }

    fn sample_decision() -> PolicyDecision {
        PolicyDecision {
            engine_id: "regorus-0.15".to_string(),
            policy_pack_version: "eu-core-2026.12".to_string(),
            overall: TrafficLight::Green,
            findings: Vec::<PolicyFinding>::new(),
        }
    }

    #[test]
    fn issues_selectively_presents_and_verifies_sd_jwt_attestation() {
        let key =
            Ed25519IssuerKey::from_seed([7u8; 32], Some("did:web:beispiel-eu.at".to_string()));
        let issuer = SdJwtAttestationEngine::new(key);
        let verifier = issuer.verifier();

        let env = sample_envelope();
        let decision = sample_decision();

        // 1. Vollständiges SD-JWT ausstellen
        let full_token = issuer
            .issue_public_attestation(&env, &decision, None)
            .unwrap();
        let verified_full = verifier.verify_attestation(&full_token).unwrap();
        assert!(verified_full.valid);
        assert_eq!(verified_full.issuer_did, "did:web:beispiel-eu.at");
        assert_eq!(verified_full.gtin, "3800235265628");
        assert_eq!(verified_full.hidden_claim_count, 0);
        assert!(verified_full.sbom_merkle_root.is_some());
        assert!(verified_full.packaging_merkle_root.is_some());

        // 2. Datensparsame Präsentation ableiten (OHNE privaten Schlüssel!) -> nur 2 Claims offen
        let minimized = present_sd_jwt(&full_token, &["ce_marked", "support_period_end"]).unwrap();
        let verified_min = verifier.verify_attestation(&minimized).unwrap();
        assert!(verified_min.valid);
        assert_eq!(verified_min.disclosed_claims.len(), 2);
        assert_eq!(verified_min.disclosed_claims["ce_marked"], json!(true));
        assert_eq!(
            verified_min.disclosed_claims["support_period_end"],
            json!("2032-06-30")
        );
        assert!(verified_min.hidden_claim_count >= 10);
    }

    #[test]
    fn rejects_forged_disclosure_and_wrong_key() {
        let key_a = Ed25519IssuerKey::from_seed([1u8; 32], None);
        let key_b = Ed25519IssuerKey::from_seed([2u8; 32], None);
        let issuer = SdJwtAttestationEngine::new(key_a);
        let wrong_verifier = SdJwtVerifier::from_verifying_key(key_b.verifying_key());

        let token = issuer
            .issue_public_attestation(&sample_envelope(), &sample_decision(), None)
            .unwrap();

        // Falscher Public Key muss scheitern
        assert!(wrong_verifier.verify_attestation(&token).is_err());

        // Eingeschmuggelte, nicht in `_sd` enthaltene Disclosure muss scheitern
        let fake_disc = URL_SAFE_NO_PAD.encode(br#"["salt","ce_marked",false]"#);
        let tampered = format!("{token}{fake_disc}~");
        assert!(issuer.verifier().verify_attestation(&tampered).is_err());
    }

    #[test]
    fn resolves_eubw_and_did_web_trust_anchors_and_rejects_revoked_and_alg_none() {
        struct MockDidWebProxy(String);
        impl ExternalProxyPort for MockDidWebProxy {
            fn service_name(&self) -> &'static str {
                "mock-did-web"
            }

            fn invoke(&self, operation: &str, _payload: &Value) -> Result<Value, PortError> {
                if operation == "/avm.de/.well-known/did.json" {
                    Ok(json!({
                        "id": "did:web:avm.de",
                        "legal_name": "AVM GmbH",
                        "country_iso2": "DE",
                        "assurance_level": "did_web_verified",
                        "public_key_ed25519_hex": self.0,
                        "revoked": false
                    }))
                } else {
                    Err(PortError::NotFound(operation.to_string()))
                }
            }
        }

        let key = Ed25519IssuerKey::from_seed([55u8; 32], Some("did:web:avm.de".to_string()));
        let pub_hex = key.public_key_hex();
        let issuer = SdJwtAttestationEngine::new(key);
        let token = issuer
            .issue_public_attestation(&sample_envelope(), &sample_decision(), None)
            .unwrap();

        // 1. Positivfall: EUBW QESeal Trust-Anchor im StaticTrustAnchorRegistry
        let mut registry = StaticTrustAnchorRegistry::default();
        registry.register(TrustAnchorRecord {
            did: "did:web:avm.de".to_string(),
            legal_name: "AVM GmbH".to_string(),
            country_iso2: "DE".to_string(),
            assurance_level: EidasAssuranceLevel::EubwQesealHigh,
            public_key_ed25519_hex: pub_hex.clone(),
            trusted_list_uri: Some("https://eidas.ec.europa.eu/efda/tl-browser/".to_string()),
            revoked: false,
        });

        let (verified, anchor) = verify_sd_jwt_with_trust_anchor(&token, &registry).unwrap();
        assert!(verified.valid);
        assert_eq!(anchor.assurance_level, EidasAssuranceLevel::EubwQesealHigh);

        // 2. Widerrufener Trust-Anchor muss zwingend abgelehnt werden!
        let mut revoked_registry = StaticTrustAnchorRegistry::default();
        revoked_registry.register(TrustAnchorRecord {
            did: "did:web:avm.de".to_string(),
            legal_name: "AVM GmbH".to_string(),
            country_iso2: "DE".to_string(),
            assurance_level: EidasAssuranceLevel::EubwQesealHigh,
            public_key_ed25519_hex: pub_hex.clone(),
            trusted_list_uri: None,
            revoked: true,
        });
        assert!(verify_sd_jwt_with_trust_anchor(&token, &revoked_registry).is_err());

        // 3. did:web Proxy-Auflösung über ExternalProxyPort
        let proxy_resolver = DidWebTrustAnchorProxy::new(Arc::new(MockDidWebProxy(pub_hex)));
        let (proxy_verified, proxy_anchor) =
            verify_sd_jwt_with_trust_anchor(&token, &proxy_resolver).unwrap();
        assert!(proxy_verified.valid);
        assert_eq!(
            proxy_anchor.assurance_level,
            EidasAssuranceLevel::DidWebVerified
        );

        // 4. Adversarial Security Hardening: alg=none Attacke & abgeschnittene Signatur
        let alg_none_header =
            URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"dc+sd-jwt","kid":"did:web:avm.de"}"#);
        let jwt_parts: Vec<&str> = token.split('~').next().unwrap().split('.').collect();
        let forged_alg_none = format!("{alg_none_header}.{}.~", jwt_parts[1]);
        assert!(
            issuer
                .verifier()
                .verify_attestation(&forged_alg_none)
                .is_err()
        );

        let truncated_sig = format!("{}.{}.AAAA~", jwt_parts[0], jwt_parts[1]);
        assert!(
            issuer
                .verifier()
                .verify_attestation(&truncated_sig)
                .is_err()
        );
    }

    #[test]
    fn keyring_supports_grace_period_rotation_and_enforces_revocation_across_presentations() {
        let old_key = Ed25519IssuerKey::from_seed([10u8; 32], Some("did:web:shop.eu".to_string()));
        let new_key = Ed25519IssuerKey::from_seed([20u8; 32], Some("did:web:shop.eu".to_string()));
        let unknown_key =
            Ed25519IssuerKey::from_seed([30u8; 32], Some("did:web:evil.eu".to_string()));

        let old_token = SdJwtAttestationEngine::new(old_key.clone())
            .issue_public_attestation(&sample_envelope(), &sample_decision(), None)
            .unwrap();
        let new_token = SdJwtAttestationEngine::new(new_key.clone())
            .issue_public_attestation(&sample_envelope(), &sample_decision(), None)
            .unwrap();
        let unknown_token = SdJwtAttestationEngine::new(unknown_key)
            .issue_public_attestation(&sample_envelope(), &sample_decision(), None)
            .unwrap();

        let revocations = Arc::new(RevocationStatusList::new());
        let keyring = Ed25519KeyRingVerifier::new(new_key.verifying_key())
            .with_additional_key_hex(&old_key.public_key_hex())
            .unwrap()
            .with_revocations(Arc::clone(&revocations));
        assert_eq!(keyring.key_count(), 2);

        // Sowohl neuer als auch alter Grace-Period-Schlüssel werden akzeptiert
        assert!(keyring.verify_attestation(&new_token).unwrap().valid);
        assert!(keyring.verify_attestation(&old_token).unwrap().valid);
        // Unbekannter Schlüssel wird abgelehnt
        assert!(keyring.verify_attestation(&unknown_token).is_err());

        // Widerruf des alten Tokens sperrt auch abgeleitete Minimal-Präsentationen
        let minimized_old = present_sd_jwt(&old_token, &["ce_marked"]).unwrap();
        assert!(keyring.verify_attestation(&minimized_old).unwrap().valid);
        revocations
            .revoke(
                &old_token,
                "Schlüsselrotation abgeschlossen",
                "2027-01-15T00:00:00Z",
            )
            .unwrap();
        assert!(keyring.verify_attestation(&old_token).is_err());
        assert!(keyring.verify_attestation(&minimized_old).is_err());
        // Neues Token bleibt gültig
        assert!(keyring.verify_attestation(&new_token).unwrap().valid);
    }
}

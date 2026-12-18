// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # HMAC-SHA256 Protokoll v1 (`PPC-CRADIPA-v1` & `SD-01` / `PPC-SIGNER-v1`)
//!
//! Implementiert das zwischen CRADiPa und PPCShop vereinbarte interne Authentisierungs-Protokoll
//! (Vertrag `PPCShop ↔ CRADiPa` Fassung 1 §2, Kap. 49/50 `SD-01` & `CR-01`) byte-genau in reinem
//! Rust (`unsafe_code = "forbid"`):
//!
//! - Kopfzeilen: `PPC-Client`, `PPC-Zeit` (±120 s), `PPC-Nonce` (32 Kleinbuchstaben-Hex, einmalig
//!   je Client im Zeitfenster), `PPC-Signatur` (HMAC-SHA256 in Kleinbuchstaben-Hex)
//! - Domänentrennung in Zeile 1, sodass Signaturen für den Signier-/Siegeldienst niemals gegen
//!   CRADiPa wiederverwendet werden können und umgekehrt:
//!   - **`PPC-CRADIPA-v1`**: PPCShop ↔ CRADiPa (beide Richtungen: `ppcshop` → `cradipa-edge`,
//!     `cradipa` → `/api/v1/compliance/katalog`)
//!   - **`PPC-SIGNER-v1`**: `SD-01` Signier-/Siegeldienst (`ppc-signer` / `ppc-sealservice`)
//! - Kanonische Signierzeile (`\n` ohne abschließendes Zeilenende):
//!   `<DOMÄNE>\n<METHODE>\n<PFAD>\n<client>\n<zeit>\n<nonce>\n<sha256(körper) hex>`
//! - Mindestlänge je Client-Geheimnis: **32 Bytes** (64 Hex-Zeichen)
//! - Signaturvergleich in konstanter Zeit; Replay-Schutz über Nonce-Cache je `(client, nonce)`.

use crate::merkle::to_hex;
use cradipa_ports::PortError;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Domänen-Präfix für PPCShop ↔ CRADiPa (Vertrag Fassung 1 §2, beide Richtungen).
pub const DOMAIN_PPC_CRADIPA_V1: &str = "PPC-CRADIPA-v1";
/// Domänen-Präfix für SD-01 `ppc-signer` / `ppc-sealservice`.
pub const DOMAIN_PPC_SIGNER_V1: &str = "PPC-SIGNER-v1";
/// HTTP-Header für die Client-Kennung (z. B. `ppcshop`, `cradipa`).
pub const HEADER_CLIENT: &str = "PPC-Client";
/// HTTP-Header für den Unix-Zeitstempel in Sekunden.
pub const HEADER_TIME: &str = "PPC-Zeit";
/// HTTP-Header für die 32-stellige Einmal-Nonce (Kleinbuchstaben-Hex).
pub const HEADER_NONCE: &str = "PPC-Nonce";
/// HTTP-Header für die HMAC-SHA256-Signatur (64 Zeichen Kleinbuchstaben-Hex).
pub const HEADER_SIGNATURE: &str = "PPC-Signatur";
/// HTTP-Header für idempotente Schreibanfragen (SD-04 / SD-05).
pub const HEADER_IDEMPOTENCY_KEY: &str = "Idempotency-Key";
/// Maximal zulässige Uhrzeitabweichung in Sekunden (±120 s).
pub const MAX_CLOCK_SKEW_SECS: i64 = 120;
/// Mindestlänge eines Client-Geheimnisses in Bytes.
pub const MIN_SECRET_BYTES: usize = 32;

/// Fehler bei der SD-01 HMAC-Authentisierung einer eingehenden Anfrage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sd01AuthError {
    /// Einer oder mehrere Pflicht-Header fehlen.
    MissingHeaders,
    /// Client-Kennung unbekannt oder Signatur ungültig.
    InvalidCredentials,
    /// `PPC-Zeit` nicht als Ganzzahl lesbar oder außerhalb ±120 s.
    InvalidTimestamp,
    /// `PPC-Nonce` entspricht nicht 32 Kleinbuchstaben-Hex-Zeichen.
    InvalidNonce,
    /// Nonce wurde für diesen Client innerhalb des Zeitfensters bereits verwendet (Replay).
    NonceReplayed,
    /// Interner Sperrfehler.
    InternalError(String),
}

impl fmt::Display for Sd01AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHeaders => write!(f, "Anmeldung fehlt"),
            Self::InvalidCredentials => write!(f, "Anmeldung ungültig"),
            Self::InvalidTimestamp => write!(f, "Zeit außerhalb des Fensters"),
            Self::InvalidNonce => write!(f, "Nonce ungültig"),
            Self::NonceReplayed => write!(f, "Nonce schon verwendet"),
            Self::InternalError(detail) => write!(f, "Interner Anmeldefehler: {detail}"),
        }
    }
}

impl std::error::Error for Sd01AuthError {}

/// Geheimnis eines autorisierten Clients (mindestens 32 Bytes; wird in `Debug` niemals ausgegeben).
#[derive(Clone)]
pub struct Sd01ClientCredentials {
    /// Eindeutige Client-Kennung (z. B. `ppc-cradipa`, `ppc-sitegen`).
    pub client_id: String,
    secret: Vec<u8>,
}

impl fmt::Debug for Sd01ClientCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sd01ClientCredentials")
            .field("client_id", &self.client_id)
            .field("secret_len", &self.secret.len())
            .finish()
    }
}

impl Sd01ClientCredentials {
    /// Erstellt Client-Zugangsdaten aus Rohbytes (prüft Mindestlänge >= 32 Bytes).
    pub fn from_bytes(client_id: impl Into<String>, secret: Vec<u8>) -> Result<Self, PortError> {
        let id = client_id.into().trim().to_string();
        if id.is_empty() {
            return Err(PortError::InvalidInput {
                port: "Sd01HmacAuth",
                detail: "Client-Kennung darf nicht leer sein".to_string(),
            });
        }
        if secret.len() < MIN_SECRET_BYTES {
            return Err(PortError::InvalidInput {
                port: "Sd01HmacAuth",
                detail: format!("Geheimnis für Client '{id}' kürzer als {MIN_SECRET_BYTES} Bytes"),
            });
        }
        Ok(Self {
            client_id: id,
            secret,
        })
    }

    /// Erstellt Client-Zugangsdaten aus einem Hex-String (mindestens 64 Hex-Zeichen / 32 Bytes).
    pub fn from_hex(client_id: impl Into<String>, secret_hex: &str) -> Result<Self, PortError> {
        let bytes = decode_hex(secret_hex.trim()).ok_or_else(|| PortError::InvalidInput {
            port: "Sd01HmacAuth",
            detail: "Client-Geheimnis muss gültiges Hex sein".to_string(),
        })?;
        Self::from_bytes(client_id, bytes)
    }

    /// Liefert das Geheimnis als Byte-Slice.
    #[must_use]
    pub fn secret_bytes(&self) -> &[u8] {
        &self.secret
    }
}

/// Parst `CRADIPA_HMAC_CLIENTS` im Format `client1=<hex>,client2=<hex>` (oder `;`-getrennt).
pub fn parse_clients_env(raw: &str) -> Result<Vec<Sd01ClientCredentials>, PortError> {
    let mut clients = Vec::new();
    for part in raw.split([',', ';']) {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((id, hex_secret)) = trimmed.split_once('=') else {
            return Err(PortError::InvalidInput {
                port: "Sd01HmacAuth",
                detail: format!("Ungültiger Eintrag '{trimmed}' (erwartet 'client_id=<hex>')"),
            });
        };
        clients.push(Sd01ClientCredentials::from_hex(id, hex_secret)?);
    }
    Ok(clients)
}

/// Vier HTTP-Header für eine signierte SD-01 Anfrage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sd01AuthHeaders {
    /// Wert für `PPC-Client`.
    pub client: String,
    /// Wert für `PPC-Zeit`.
    pub time: String,
    /// Wert für `PPC-Nonce`.
    pub nonce: String,
    /// Wert für `PPC-Signatur`.
    pub signature: String,
}

/// Bildet die kanonische Signierzeile mit expliziter Domäne (`PPC-CRADIPA-v1` oder `PPC-SIGNER-v1`).
#[must_use]
pub fn canonical_signing_line_with_domain(
    domain: &str,
    method: &str,
    path: &str,
    client_id: &str,
    timestamp_secs: i64,
    nonce: &str,
    body: &[u8],
) -> String {
    let body_hash = to_hex(&Sha256::digest(body));
    format!("{domain}\n{method}\n{path}\n{client_id}\n{timestamp_secs}\n{nonce}\n{body_hash}")
}

/// Bildet die kanonische SD-01 Signierzeile (`PPC-SIGNER-v1`) für `ppc-signer` / `ppc-sealservice`.
#[must_use]
pub fn canonical_signing_line(
    method: &str,
    path: &str,
    client_id: &str,
    timestamp_secs: i64,
    nonce: &str,
    body: &[u8],
) -> String {
    canonical_signing_line_with_domain(
        DOMAIN_PPC_SIGNER_V1,
        method,
        path,
        client_id,
        timestamp_secs,
        nonce,
        body,
    )
}

/// Bildet die kanonische Signierzeile (`PPC-CRADIPA-v1`) für PPCShop ↔ CRADiPa (Vertrag Fassung 1 §2).
#[must_use]
pub fn canonical_cradipa_signing_line(
    method: &str,
    path: &str,
    client_id: &str,
    timestamp_secs: i64,
    nonce: &str,
    body: &[u8],
) -> String {
    canonical_signing_line_with_domain(
        DOMAIN_PPC_CRADIPA_V1,
        method,
        path,
        client_id,
        timestamp_secs,
        nonce,
        body,
    )
}

/// Berechnet RFC-2104 HMAC-SHA256 in reinem Rust (Kleinbuchstaben-Hex, 64 Zeichen).
#[must_use]
pub fn hmac_sha256_hex(secret: &[u8], message: &[u8]) -> String {
    let mut key_block = [0u8; 64];
    if secret.len() > 64 {
        let digest = Sha256::digest(secret);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let mac = outer.finalize();
    to_hex(&mac)
}

/// Prüft eine Hex-kodierte HMAC-SHA256-Signatur in konstanter Zeit.
#[must_use]
pub fn verify_hmac_sha256_hex(secret: &[u8], message: &[u8], signature_hex: &str) -> bool {
    let Some(provided) = decode_hex(signature_hex.trim()) else {
        return false;
    };
    if provided.len() != 32 {
        return false;
    }
    let expected_hex = hmac_sha256_hex(secret, message);
    let Some(expected) = decode_hex(&expected_hex) else {
        return false;
    };
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(provided.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Prüft, ob eine Nonce exakt 32 Kleinbuchstaben-Hex-Zeichen enthält.
#[must_use]
pub fn is_valid_nonce(nonce: &str) -> bool {
    nonce.len() == 32
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Signiert eine ausgehende HTTP-Anfrage mit expliziter Protokoll-Domäne.
pub fn sign_sd01_request_with_domain(
    domain: &str,
    creds: &Sd01ClientCredentials,
    method: &str,
    path: &str,
    timestamp_secs: i64,
    nonce: &str,
    body: &[u8],
) -> Result<Sd01AuthHeaders, PortError> {
    if !is_valid_nonce(nonce) {
        return Err(PortError::InvalidInput {
            port: "Sd01HmacAuth",
            detail: "Nonce muss exakt 32 Kleinbuchstaben-Hex-Zeichen lang sein".to_string(),
        });
    }
    let line = canonical_signing_line_with_domain(
        domain,
        method,
        path,
        &creds.client_id,
        timestamp_secs,
        nonce,
        body,
    );
    let signature = hmac_sha256_hex(&creds.secret, line.as_bytes());
    Ok(Sd01AuthHeaders {
        client: creds.client_id.clone(),
        time: timestamp_secs.to_string(),
        nonce: nonce.to_string(),
        signature,
    })
}

/// Signiert eine ausgehende HTTP-Anfrage gemäß SD-01 (`PPC-SIGNER-v1`) für `ppc-signer` / `ppc-sealservice`.
pub fn sign_sd01_request(
    creds: &Sd01ClientCredentials,
    method: &str,
    path: &str,
    timestamp_secs: i64,
    nonce: &str,
    body: &[u8],
) -> Result<Sd01AuthHeaders, PortError> {
    sign_sd01_request_with_domain(
        DOMAIN_PPC_SIGNER_V1,
        creds,
        method,
        path,
        timestamp_secs,
        nonce,
        body,
    )
}

/// Signiert eine ausgehende HTTP-Anfrage gemäß Vertrag `PPCShop ↔ CRADiPa` (`PPC-CRADIPA-v1`).
pub fn sign_cradipa_request(
    creds: &Sd01ClientCredentials,
    method: &str,
    path: &str,
    timestamp_secs: i64,
    nonce: &str,
    body: &[u8],
) -> Result<Sd01AuthHeaders, PortError> {
    sign_sd01_request_with_domain(
        DOMAIN_PPC_CRADIPA_V1,
        creds,
        method,
        path,
        timestamp_secs,
        nonce,
        body,
    )
}

/// Liefert aktuelle Unix-Sekunden (UTC).
#[must_use]
pub fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Thread-sicherer HMAC-v1 Verifier mit Zeitfenster- (±120 s), Domänen- und Nonce-Replay-Schutz.
pub struct Sd01HmacVerifier {
    domain: String,
    clients: BTreeMap<String, Vec<u8>>,
    seen_nonces: Mutex<HashMap<(String, String), i64>>,
}

impl fmt::Debug for Sd01HmacVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids: Vec<&String> = self.clients.keys().collect();
        f.debug_struct("Sd01HmacVerifier")
            .field("domain", &self.domain)
            .field("clients", &ids)
            .finish_non_exhaustive()
    }
}

impl Sd01HmacVerifier {
    /// Erzeugt einen neuen Verifier für CRADiPa (`PPC-CRADIPA-v1`) aus einer Client-Liste.
    pub fn new(clients: Vec<Sd01ClientCredentials>) -> Result<Self, PortError> {
        Self::with_domain(DOMAIN_PPC_CRADIPA_V1, clients)
    }

    /// Erzeugt einen neuen Verifier mit expliziter Protokoll-Domäne (`PPC-CRADIPA-v1` | `PPC-SIGNER-v1`).
    pub fn with_domain(
        domain: impl Into<String>,
        clients: Vec<Sd01ClientCredentials>,
    ) -> Result<Self, PortError> {
        let mut map = BTreeMap::new();
        for c in clients {
            map.insert(c.client_id, c.secret);
        }
        Ok(Self {
            domain: domain.into(),
            clients: map,
            seen_nonces: Mutex::new(HashMap::new()),
        })
    }

    /// Protokoll-Domäne dieses Verifiers (Standard: `PPC-CRADIPA-v1`).
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Anzahl konfigurierter Clients.
    #[must_use]
    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    /// Prüft eine eingehende Anfrage gegen Client-Liste, ±120-s-Zeitfenster, HMAC und Nonce-Cache.
    ///
    /// Gibt bei Erfolg die verifizierte Client-Kennung zurück.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_request(
        &self,
        method: &str,
        path: &str,
        client_id: &str,
        time_header: &str,
        nonce: &str,
        signature_hex: &str,
        body: &[u8],
        now_unix_secs: i64,
    ) -> Result<String, Sd01AuthError> {
        let Some(secret) = self.clients.get(client_id) else {
            return Err(Sd01AuthError::InvalidCredentials);
        };
        let Ok(ts) = time_header.trim().parse::<i64>() else {
            return Err(Sd01AuthError::InvalidTimestamp);
        };
        let max_skew = u64::try_from(MAX_CLOCK_SKEW_SECS).unwrap_or(120);
        if ts.abs_diff(now_unix_secs) > max_skew {
            return Err(Sd01AuthError::InvalidTimestamp);
        }
        if !is_valid_nonce(nonce) {
            return Err(Sd01AuthError::InvalidNonce);
        }

        let line = canonical_signing_line_with_domain(
            &self.domain,
            method,
            path,
            client_id,
            ts,
            nonce,
            body,
        );
        if !verify_hmac_sha256_hex(secret, line.as_bytes(), signature_hex) {
            return Err(Sd01AuthError::InvalidCredentials);
        }

        let mut cache = self
            .seen_nonces
            .lock()
            .map_err(|_| Sd01AuthError::InternalError("Nonce-Cache Mutex poisoned".to_string()))?;
        cache.retain(|_, seen_at| now_unix_secs.abs_diff(*seen_at) <= max_skew);
        let key = (client_id.to_owned(), nonce.to_owned());
        if cache.contains_key(&key) {
            return Err(Sd01AuthError::NonceReplayed);
        }
        if cache.len() >= 8192 {
            return Err(Sd01AuthError::InternalError("Nonce-Cache voll".into()));
        }
        // Keep the nonce for the full validity window of the signed timestamp.
        cache.insert(key, ts);
        Ok(client_id.to_string())
    }
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(chunk).ok()?;
        let byte = u8::from_str_radix(s, 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_rfc4231_test_case_2_and_ppc_signer_canonical_line() {
        // RFC 4231 Test Case 2 (identisch zum Referenztest in PPCShop/crates/ppc-signer/src/protokoll.rs)
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let line =
            canonical_signing_line("POST", "/v1/journal-siegel", "c", 1, &"0".repeat(32), b"{}");
        assert!(line.starts_with("PPC-SIGNER-v1\nPOST\n/v1/journal-siegel\nc\n1\n"));
        assert!(!line.ends_with('\n'));
        let sig = hmac_sha256_hex(&[1u8; 32], line.as_bytes());
        assert!(verify_hmac_sha256_hex(&[1u8; 32], line.as_bytes(), &sig));
        assert!(!verify_hmac_sha256_hex(&[2u8; 32], line.as_bytes(), &sig));
        assert!(is_valid_nonce(&"a1".repeat(16)));
        assert!(!is_valid_nonce("A1"));
        assert!(!is_valid_nonce(&"A1".repeat(16)));
    }

    #[test]
    fn enforces_clock_skew_replay_protection_and_secret_length() {
        // Kurzes Geheimnis (< 32 Bytes) wird abgewiesen
        assert!(Sd01ClientCredentials::from_hex("short", &"11".repeat(16)).is_err());

        let creds = Sd01ClientCredentials::from_hex("ppcshop", &"aa".repeat(32)).unwrap();
        let verifier = Sd01HmacVerifier::new(vec![creds.clone()]).unwrap();
        assert_eq!(verifier.domain(), DOMAIN_PPC_CRADIPA_V1);
        let n1 = "0123456789abcdef0123456789abcdef";
        let headers =
            sign_cradipa_request(&creds, "POST", "/api/v1/epr/record", 1_000, n1, b"{}").unwrap();

        // Eine PPC-SIGNER-v1 Signatur darf vom PPC-CRADIPA-v1 Verifier NICHT akzeptiert werden!
        let cross_domain =
            sign_sd01_request(&creds, "POST", "/api/v1/epr/record", 1_000, n1, b"{}").unwrap();
        assert_eq!(
            verifier
                .verify_request(
                    "POST",
                    "/api/v1/epr/record",
                    &cross_domain.client,
                    &cross_domain.time,
                    &cross_domain.nonce,
                    &cross_domain.signature,
                    b"{}",
                    1_000,
                )
                .unwrap_err(),
            Sd01AuthError::InvalidCredentials
        );

        {
            let mut cache = verifier.seen_nonces.lock().unwrap();
            for i in 0..8192 {
                cache.insert(("ppcshop".into(), i.to_string()), 1000);
            }
        }
        assert!(matches!(
            verifier.verify_request(
                "POST",
                "/api/v1/epr/record",
                &headers.client,
                &headers.time,
                &headers.nonce,
                &headers.signature,
                b"{}",
                1050
            ),
            Err(Sd01AuthError::InternalError(_))
        ));
        assert_eq!(verifier.seen_nonces.lock().unwrap().len(), 8192);
        verifier.seen_nonces.lock().unwrap().clear();

        // Gültig im Zeitfenster
        let ok = verifier.verify_request(
            "POST",
            "/api/v1/epr/record",
            &headers.client,
            &headers.time,
            &headers.nonce,
            &headers.signature,
            b"{}",
            1_050,
        );
        assert_eq!(ok.unwrap(), "ppcshop");

        // Replay derselben Nonce muss scheitern
        let replay = verifier.verify_request(
            "POST",
            "/api/v1/epr/record",
            &headers.client,
            &headers.time,
            &headers.nonce,
            &headers.signature,
            b"{}",
            1_051,
        );
        assert_eq!(replay.unwrap_err(), Sd01AuthError::NonceReplayed);

        // Zeitstempel außerhalb ±120 s muss scheitern
        let n2 = "fedcba9876543210fedcba9876543210";
        let h2 = sign_cradipa_request(&creds, "GET", "/api/v1/products", 1_000, n2, b"").unwrap();
        let skew = verifier.verify_request(
            "GET",
            "/api/v1/products",
            &h2.client,
            &h2.time,
            &h2.nonce,
            &h2.signature,
            b"",
            1_121,
        );
        assert_eq!(skew.unwrap_err(), Sd01AuthError::InvalidTimestamp);

        // Manipulierter Body muss scheitern
        let n3 = "11112222333344445555666677778888";
        let h3 = sign_cradipa_request(&creds, "POST", "/api/v1/products", 1_000, n3, b"{\"a\":1}")
            .unwrap();
        let tampered = verifier.verify_request(
            "POST",
            "/api/v1/products",
            &h3.client,
            &h3.time,
            &h3.nonce,
            &h3.signature,
            b"{\"a\":2}",
            1_000,
        );
        assert_eq!(tampered.unwrap_err(), Sd01AuthError::InvalidCredentials);
    }

    #[test]
    fn matches_ppcshop_cradipa_contract_v1_test_vector() {
        // Testvektor aus 03-vertrag-ppcshop-cradipa-fassung1.md §2
        let creds = Sd01ClientCredentials::from_bytes("ppcshop", vec![0x07u8; 32]).unwrap();
        let headers = sign_cradipa_request(
            &creds,
            "GET",
            "/api/v1/epr/summary?period=2027-01",
            1_800_000_000,
            "00112233445566778899aabbccddeeff",
            b"",
        )
        .unwrap();
        assert_eq!(
            headers.signature,
            "1b687fecc198654d7feb618a045740473cf9adca1cf156143c7fbc4e9f833cf6"
        );
        let verifier = Sd01HmacVerifier::new(vec![creds]).unwrap();
        assert_eq!(
            verifier
                .verify_request(
                    "GET",
                    "/api/v1/epr/summary?period=2027-01",
                    &headers.client,
                    &headers.time,
                    &headers.nonce,
                    &headers.signature,
                    b"",
                    1_800_000_000,
                )
                .unwrap(),
            "ppcshop"
        );
    }

    #[test]
    fn parses_multiple_clients_from_env_string() {
        let raw = format!(
            "ppc-cradipa={}, ppc-sitegen={}",
            "11".repeat(32),
            "22".repeat(32)
        );
        let list = parse_clients_env(&raw).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].client_id, "ppc-cradipa");
        assert_eq!(list[1].client_id, "ppc-sitegen");
    }
}

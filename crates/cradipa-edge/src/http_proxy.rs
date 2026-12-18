// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # `HttpExternalProxy` – Gehärteter HTTP/1.1-Adapter für [`ExternalProxyPort`]
//!
//! Reiner Rust-HTTP/1.1-Client (`unsafe_code = "forbid"`, null C-Abhängigkeiten) für die
//! interne Zone (Loopback, Docker/LAN, WireGuard oder lokalen TLS-Sidecar):
//!
//! - Harte Zeitgrenzen (`timeout`, Standard 5 s) und Antwortgrößen-Deckel (4 MiB)
//! - Keine automatischen Redirects (SSRF-Schutz)
//! - Vollständige Weiterleitung von `PPC-CRADIPA-v1` / `SD-01` HMAC-Headern, `If-None-Match`
//!   und `Idempotency-Key`
//! - Korrekte Übersetzung von HTTP `304 Not Modified` (`{ "not_modified": true, ... }`) und
//!   `404 Not Found` (`PortError::NotFound`) für [`cradipa_connectors::PpcShopCatalogSource`]
//!   und [`cradipa_crypto::PpcSealServiceProxy`].

use cradipa_ports::{ExternalProxyPort, PortError};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Standard-Zeitgrenze je interner HTTP-Anfrage (5 Sekunden, gemäß Vertrag §1).
pub const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 5;
/// Maximal zulässige HTTP-Antwortgröße in Bytes (4 MiB).
pub const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Gehärteter HTTP/1.1-Proxy-Adapter für [`ExternalProxyPort`].
#[derive(Debug, Clone)]
pub struct HttpExternalProxy {
    service_label: &'static str,
    host_header: String,
    connect_addr: String,
    networks: Vec<ipnet::IpNet>,
    host_allowed: bool,
    base_path: String,
    timeout: Duration,
    max_response_bytes: usize,
}

impl HttpExternalProxy {
    /// Erzeugt einen neuen HTTP/1.1-Proxy aus einer Basis-URL (`http://host[:port][/prefix]`).
    ///
    /// Für direkte `https://`-Ziele außerhalb einer internen Zone sollte ein lokaler
    /// TLS-/mTLS-Sidecar (`http://127.0.0.1:...`) vorgeschaltet oder ein TLS-Adapter
    /// hinter [`ExternalProxyPort`] eingehängt werden (ADR-0008).
    pub fn new(service_label: &'static str, base_url: &str) -> Result<Self, PortError> {
        Self::with_allowlist(service_label, base_url, "127.0.0.1,::1")
    }

    /// Erlaubt nur exakte Hostnamen oder aufgelöste IP-Adressen in den angegebenen Netzen.
    pub fn with_allowlist(
        service_label: &'static str,
        base_url: &str,
        list: &str,
    ) -> Result<Self, PortError> {
        let trimmed = base_url.trim().trim_end_matches('/');
        if trimmed.starts_with("https://") {
            return Err(PortError::InvalidInput {
                port: "ExternalProxyPort",
                detail: format!(
                    "HttpExternalProxy unterstützt direkt nur http:// in der internen Zone; \
                     für '{trimmed}' bitte lokalen TLS-Sidecar (http://127.0.0.1:...) oder \
                     TLS-Proxy-Adapter verwenden"
                ),
            });
        }
        let Some(rest) = trimmed.strip_prefix("http://") else {
            return Err(PortError::InvalidInput {
                port: "ExternalProxyPort",
                detail: format!("Ungültige Basis-URL '{trimmed}' (erwartet http://host[:port])"),
            });
        };
        if rest.is_empty() || rest.contains('@') || rest.contains(char::is_whitespace) {
            return Err(PortError::InvalidInput {
                port: "ExternalProxyPort",
                detail: format!("Ungültiger Host in Basis-URL '{trimmed}'"),
            });
        }

        let (authority, base_path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_string()),
            None => (rest, String::new()),
        };
        if authority.is_empty() {
            return Err(PortError::InvalidInput {
                port: "ExternalProxyPort",
                detail: "Leerer Host in Basis-URL".to_string(),
            });
        }

        let invalid = || PortError::InvalidInput {
            port: "ExternalProxyPort",
            detail: "Ungültiger Host, Port oder CRADIPA_PROXY_ALLOWLIST".into(),
        };
        let parsed = authority
            .parse::<axum::http::uri::Authority>()
            .map_err(|_| invalid())?;
        let host = parsed.host();
        let valid_name = |s: &str| {
            !s.is_empty()
                && s.split('.').all(|label| {
                    !label.is_empty()
                        && label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
        };
        let is_ip = host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok();
        if !is_ip && !valid_name(host) {
            return Err(invalid());
        }
        let port = if host == authority {
            80
        } else {
            parsed.port_u16().ok_or_else(invalid)?
        };
        let connect_addr = format!("{host}:{port}");
        let mut networks = Vec::new();
        let mut host_allowed = false;
        for entry in list.split(',').map(str::trim) {
            if let Ok(net) = entry.parse::<ipnet::IpNet>() {
                networks.push(net);
            } else if let Ok(ip) = entry.parse::<std::net::IpAddr>() {
                networks.push(ip.into());
            } else if valid_name(entry) {
                host_allowed |= !is_ip && entry.eq_ignore_ascii_case(host);
            } else {
                return Err(invalid());
            }
        }
        if !host_allowed && networks.is_empty() {
            return Err(invalid());
        }

        Ok(Self {
            service_label,
            host_header: authority.to_string(),
            connect_addr,
            networks,
            host_allowed,
            base_path,
            timeout: Duration::from_secs(DEFAULT_HTTP_TIMEOUT_SECS),
            max_response_bytes: MAX_HTTP_RESPONSE_BYTES,
        })
    }

    /// Konfiguriert das Anfrage-Timeout (Standard: 5 Sekunden).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn build_request_path(&self, operation: &str, payload: &Value) -> String {
        let raw_path = payload
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or(operation);
        if raw_path.starts_with('/') {
            format!("{}{raw_path}", self.base_path)
        } else {
            format!("{}/{raw_path}", self.base_path)
        }
    }

    fn execute_http(
        &self,
        method: &str,
        request_path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<RawHttpResponse, PortError> {
        let addr = self
            .connect_addr
            .to_socket_addrs()
            .map_err(|err| self.adapter_err(format!("DNS/Adresse '{}': {err}", self.connect_addr)))?
            .find(|addr| {
                self.host_allowed || self.networks.iter().any(|net| net.contains(&addr.ip()))
            })
            .ok_or_else(|| {
                self.adapter_err(format!(
                    "Keine freigegebene Socket-Adresse für '{}'",
                    self.connect_addr
                ))
            })?;

        let mut stream = TcpStream::connect_timeout(&addr, self.timeout).map_err(|err| {
            self.adapter_err(format!("Verbindung zu {addr} fehlgeschlagen: {err}"))
        })?;
        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|err| self.adapter_err(format!("Read-Timeout fehlgeschlagen: {err}")))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|err| self.adapter_err(format!("Write-Timeout fehlgeschlagen: {err}")))?;

        let mut req_buf = Vec::with_capacity(256 + body.len());
        let _ = write!(
            req_buf,
            "{method} {request_path} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n",
            self.host_header
        );
        for (k, v) in headers {
            if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
                return Err(PortError::InvalidInput {
                    port: "ExternalProxyPort",
                    detail: "CRLF-Zeichen in HTTP-Header unzulässig".to_string(),
                });
            }
            let _ = write!(req_buf, "{k}: {v}\r\n");
        }
        if !body.is_empty() {
            let _ = write!(
                req_buf,
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            );
        }
        req_buf.extend_from_slice(b"\r\n");
        req_buf.extend_from_slice(body);

        stream
            .write_all(&req_buf)
            .map_err(|err| self.adapter_err(format!("HTTP-Senden fehlgeschlagen: {err}")))?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len().saturating_add(n) > self.max_response_bytes {
                        return Err(self.adapter_err(format!(
                            "HTTP-Antwort überschreitet Maximalgröße ({} Bytes)",
                            self.max_response_bytes
                        )));
                    }
                    raw.extend_from_slice(&chunk[..n]);
                }
                Err(err) => {
                    return Err(self.adapter_err(format!("HTTP-Lesefehler: {err}")));
                }
            }
        }

        parse_http_response(&raw).map_err(|msg| self.adapter_err(msg))
    }

    fn adapter_err(&self, detail: String) -> PortError {
        PortError::AdapterFailure {
            adapter: self.service_label.to_string(),
            detail,
        }
    }
}

impl ExternalProxyPort for HttpExternalProxy {
    fn service_name(&self) -> &'static str {
        self.service_label
    }

    fn invoke(&self, operation: &str, payload: &Value) -> Result<Value, PortError> {
        let method = payload
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("POST");
        let request_path = self.build_request_path(operation, payload);

        let mut headers: Vec<(String, String)> = Vec::new();
        if let Some(obj) = payload.get("sd01_headers").and_then(Value::as_object) {
            for (k, v) in obj {
                if let Some(s) = v.as_str() {
                    headers.push((k.clone(), s.to_string()));
                }
            }
        }
        let if_none_match = payload
            .get("if_none_match")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        if let Some(ref etag) = if_none_match {
            headers.push(("If-None-Match".to_string(), etag.clone()));
        }
        if let Some(idem) = payload.get("idempotency_key").and_then(Value::as_str) {
            headers.push(("Idempotency-Key".to_string(), idem.to_string()));
        }

        let body_bytes = if method.eq_ignore_ascii_case("GET") {
            Vec::new()
        } else if let Some(body_val) = payload.get("body") {
            serde_json::to_vec(body_val)
                .map_err(|err| self.adapter_err(format!("Body-JSON-Fehler: {err}")))?
        } else {
            serde_json::to_vec(payload)
                .map_err(|err| self.adapter_err(format!("Payload-JSON-Fehler: {err}")))?
        };

        let resp = self.execute_http(method, &request_path, &headers, &body_bytes)?;

        if resp.status == 304 {
            let etag = resp.headers.get("etag").cloned().or(if_none_match);
            return Ok(json!({
                "not_modified": true,
                "etag": etag,
                "products": []
            }));
        }
        if resp.status == 404 {
            return Err(PortError::NotFound(format!(
                "{}{request_path}",
                self.service_label
            )));
        }
        if !(200..300).contains(&resp.status) {
            let preview = String::from_utf8_lossy(&resp.body);
            let short: String = preview.chars().take(200).collect();
            return Err(
                self.adapter_err(format!("HTTP {} von {request_path}: {short}", resp.status))
            );
        }

        let mut parsed: Value = if resp.body.is_empty() {
            json!({})
        } else {
            serde_json::from_slice(&resp.body)
                .map_err(|err| self.adapter_err(format!("Ungültiges Antwort-JSON: {err}")))?
        };
        if let Some(etag) = resp.headers.get("etag")
            && let Some(obj) = parsed.as_object_mut()
            && !obj.contains_key("etag")
        {
            obj.insert("etag".to_string(), Value::String(etag.clone()));
        }
        Ok(parsed)
    }
}

#[derive(Debug)]
struct RawHttpResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn parse_http_response(raw: &[u8]) -> Result<RawHttpResponse, String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Unvollständige HTTP-Antwort (Header-Ende fehlt)".to_string())?;
    let head = std::str::from_utf8(&raw[..sep])
        .map_err(|_| "Ungültiges UTF-8 im HTTP-Header".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "Leere HTTP-Statuszeile".to_string())?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("Ungültige HTTP-Statuszeile: '{status_line}'"))?;

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let raw_body = &raw[sep + 4..];
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    Ok(RawHttpResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err("Ungültiges Chunked-Encoding (Längenzeile fehlt)".to_string());
        };
        let size_str = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "Ungültige Chunk-Länge (UTF-8)".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| format!("Ungültige Chunk-Größe '{size_str}'"))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            return Err("Abgeschnittener HTTP-Chunk".to_string());
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::Path as AxumPath;
    use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use cradipa_connectors::PpcShopCatalogSource;
    use cradipa_crypto::{
        DOMAIN_PPC_SIGNER_V1, HEADER_CLIENT, HEADER_NONCE, HEADER_SIGNATURE, HEADER_TIME,
        PpcSealServiceProxy, Sd01ClientCredentials, Sd01HmacVerifier, current_unix_secs,
    };
    use cradipa_ports::{
        CatalogSource, SealHashEntry, SealRetentionPolicy, SealSubmitRequest, TransparencySealPort,
    };
    use std::sync::Arc;

    #[test]
    fn limits_destinations() {
        let proxy =
            |list| HttpExternalProxy::with_allowlist("test", "http://shop.internal:80", list);
        assert!(proxy("SHOP.internal").unwrap().host_allowed);
        assert!(proxy("other.internal").is_err());
        assert!(proxy("*.internal").is_err());
        assert!(proxy("10.0.0.0/99").is_err());
        let denied =
            HttpExternalProxy::with_allowlist("test", "http://127.0.0.1:80", "10.0.0.0/8").unwrap();
        assert!(
            denied
                .execute_http("GET", "/", &[], &[])
                .err()
                .unwrap()
                .to_string()
                .contains("freigegebene")
        );
    }

    #[test]
    fn validates_base_url_and_rejects_direct_https_without_sidecar() {
        assert!(HttpExternalProxy::new("test", "http://127.0.0.1:8080").is_ok());
        assert!(HttpExternalProxy::new("test", "https://seals.ppc.at").is_err());
        assert!(HttpExternalProxy::new("test", "ftp://example.invalid").is_err());
        assert!(HttpExternalProxy::new("test", "http://user@127.0.0.1:8080").is_err());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_tcp_roundtrip_for_ppcshop_katalog_and_ppc_sealservice() {
        let shop_secret_hex = "33".repeat(32);
        let seal_secret_hex = "44".repeat(32);
        let shop_verifier = Arc::new(
            Sd01HmacVerifier::new(vec![
                Sd01ClientCredentials::from_hex("cradipa", &shop_secret_hex).unwrap(),
            ])
            .unwrap(),
        );
        let seal_verifier = Arc::new(
            Sd01HmacVerifier::with_domain(
                DOMAIN_PPC_SIGNER_V1,
                vec![Sd01ClientCredentials::from_hex("cradipa", &seal_secret_hex).unwrap()],
            )
            .unwrap(),
        );

        let v_shop = Arc::clone(&shop_verifier);
        let v_seal_post = Arc::clone(&seal_verifier);
        let v_seal_get = Arc::clone(&seal_verifier);

        let app = Router::new()
            .route(
                "/api/v1/compliance/katalog",
                get(move |headers: HeaderMap| {
                    let v = Arc::clone(&v_shop);
                    async move {
                        let client = headers.get(HEADER_CLIENT).unwrap().to_str().unwrap();
                        let time = headers.get(HEADER_TIME).unwrap().to_str().unwrap();
                        let nonce = headers.get(HEADER_NONCE).unwrap().to_str().unwrap();
                        let sig = headers.get(HEADER_SIGNATURE).unwrap().to_str().unwrap();
                        v.verify_request(
                            "GET",
                            "/api/v1/compliance/katalog",
                            client,
                            time,
                            nonce,
                            sig,
                            b"",
                            current_unix_secs(),
                        )
                        .unwrap();

                        if headers
                            .get(header::IF_NONE_MATCH)
                            .and_then(|v| v.to_str().ok())
                            == Some("\"sha256-live-v1\"")
                        {
                            return (
                                StatusCode::NOT_MODIFIED,
                                [(header::ETAG, HeaderValue::from_static("\"sha256-live-v1\""))],
                                String::new(),
                            )
                                .into_response();
                        }

                        let vectors: Value = serde_json::from_str(include_str!(
                            "../../../fixtures/cce-v0.1-vectors.json"
                        ))
                        .unwrap();
                        let body = json!({
                            "envelope_version": "0.1.0",
                            "etag": "\"sha256-live-v1\"",
                            "count": 5,
                            "products": vectors
                        });
                        (
                            StatusCode::OK,
                            [(header::ETAG, HeaderValue::from_static("\"sha256-live-v1\""))],
                            axum::Json(body),
                        )
                            .into_response()
                    }
                }),
            )
            .route(
                "/v1/hashes",
                post(move |headers: HeaderMap, body: Bytes| {
                    let v = Arc::clone(&v_seal_post);
                    async move {
                        let client = headers.get(HEADER_CLIENT).unwrap().to_str().unwrap();
                        let time = headers.get(HEADER_TIME).unwrap().to_str().unwrap();
                        let nonce = headers.get(HEADER_NONCE).unwrap().to_str().unwrap();
                        let sig = headers.get(HEADER_SIGNATURE).unwrap().to_str().unwrap();
                        v.verify_request(
                            "POST",
                            "/v1/hashes",
                            client,
                            time,
                            nonce,
                            sig,
                            &body,
                            current_unix_secs(),
                        )
                        .unwrap();
                        (
                            StatusCode::CREATED,
                            axum::Json(json!({
                                "checkpoint": "live-cp-001",
                                "accepted_at_utc": "2026-12-10T03:30:00Z"
                            })),
                        )
                    }
                }),
            )
            .route(
                "/v1/nachweis/{hash}",
                get(
                    move |headers: HeaderMap, AxumPath(hash): AxumPath<String>| {
                        let v = Arc::clone(&v_seal_get);
                        async move {
                            let path = format!("/v1/nachweis/{hash}");
                            let client = headers.get(HEADER_CLIENT).unwrap().to_str().unwrap();
                            let time = headers.get(HEADER_TIME).unwrap().to_str().unwrap();
                            let nonce = headers.get(HEADER_NONCE).unwrap().to_str().unwrap();
                            let sig = headers.get(HEADER_SIGNATURE).unwrap().to_str().unwrap();
                            v.verify_request(
                                "GET",
                                &path,
                                client,
                                time,
                                nonce,
                                sig,
                                b"",
                                current_unix_secs(),
                            )
                            .unwrap();

                            if hash.starts_with('0') {
                                return StatusCode::NOT_FOUND.into_response();
                            }
                            axum::Json(json!({
                                "format": "ppc-nachweis/1",
                                "hash_sha256": hash,
                                "log_origin": "seals.ppc.at/log/v1",
                                "tree_size": 99,
                                "leaf_index": 42,
                                "inclusion_proof_hashes": ["c".repeat(64)],
                                "checkpoint_signed_note": "seals.ppc.at/log/v1\n99\nroot\n\n— seals.ppc.at sig",
                                "ed25519_sig_hex": "d".repeat(128),
                                "ml_dsa_65_sig_hex": "e".repeat(128),
                                "rfc3161_timestamp_b64": "MIIBIjANBgkq",
                                "retention_until_utc": "2037-01-01T00:00:00Z"
                            }))
                            .into_response()
                        }
                    },
                ),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let base_url = format!("http://{addr}");
        let shop_proxy = Arc::new(HttpExternalProxy::new("ppcshop-http", &base_url).unwrap());
        let seal_proxy = Arc::new(HttpExternalProxy::new("ppc-seal-http", &base_url).unwrap());

        let catalog = PpcShopCatalogSource::new(
            shop_proxy,
            Some(Sd01ClientCredentials::from_hex("cradipa", &shop_secret_hex).unwrap()),
        );
        let seal = PpcSealServiceProxy::new(
            seal_proxy,
            Some(Sd01ClientCredentials::from_hex("cradipa", &seal_secret_hex).unwrap()),
        );

        let (first_len, second_len, etag, accepted_count, proof_valid, missing_is_none) =
            tokio::task::spawn_blocking(move || {
                let first = catalog.fetch_envelopes().unwrap();
                let etag = catalog.last_etag();
                let second = catalog.fetch_envelopes().unwrap();

                let h = "a".repeat(64);
                let submit = seal
                    .submit_hashes(&SealSubmitRequest {
                        entries: vec![SealHashEntry {
                            hash_sha256: h.clone(),
                            artifact_kind: "cce_envelope".to_string(),
                            reference: Some("4023125020506".to_string()),
                        }],
                        retention: SealRetentionPolicy::default(),
                    })
                    .unwrap();
                let proof = seal.fetch_proof(&h).unwrap().unwrap();
                let outcome = seal.verify_proof(&proof).unwrap();
                let missing = seal.fetch_proof(&"0".repeat(64)).unwrap().is_none();

                (
                    first.len(),
                    second.len(),
                    etag,
                    submit.accepted_count,
                    outcome.valid && outcome.pqc_hybrid_present,
                    missing,
                )
            })
            .await
            .unwrap();

        server.abort();
        assert_eq!(first_len, 5);
        assert_eq!(second_len, 0);
        assert_eq!(etag.as_deref(), Some("\"sha256-live-v1\""));
        assert_eq!(accepted_count, 1);
        assert!(proof_valid);
        assert!(missing_is_none);
    }
}

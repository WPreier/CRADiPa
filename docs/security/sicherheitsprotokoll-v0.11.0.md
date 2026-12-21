<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# Sicherheits- & Prüfprotokoll – CRADiPa `v0.11.0`

> 🌐 **Sprache / Language:** **Deutsch** · [English](../en/security/security-protocol-v0.11.0.md)  
> **Prüfdatum:** 2026-12-10 · **Software-Version:** `CRADiPa v0.11.0` · **Status:** ✅ Freigegeben für Tag & GitHub-Release  
> **Prüfer / Co-Autoren:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)  
> **Rechts- & Normbezug:** EU CRA (EU 2024/2847), BSI TR-03183-2, RFC 9901 (SD-JWT), RFC 4231 (HMAC-SHA256), OWASP ASVS L2, EN 18219–18222

---

## 1. Prüfgegenstand & Systemgrenzen

Geprüft wurde der gesamte Rust-Workspace **`WPreier/CRADiPa` (`v0.11.0`, 16 Crates + Web-Component + CI/Release-Pipelines)** inkl. der Live-Anbindungen an **PPCShop (`PPC-CRADIPA-v1`)** und **ppc-sealservice (`PPC-SIGNER-v1`, `ppc-nachweis/1` Ed25519+ML-DSA-65)**:

| Vertrauensgrenze | Richtung | Schutzmechanismus | Nachweis |
| :--- | :--- | :--- | :--- |
| **Edge-API (`/api/v1/*`, `/01/{gtin14}`, `/mcp`)** | Eingehend (Shop/Proxy/Admin) | `SD-01` HMAC-SHA256 (`PPC-CRADIPA-v1`), ±120 s Zeitfenster, 32-Hex-Nonce Replay-Cache, Body-Cap, `CR-01` Fail-Closed Startup | `crates/cradipa-crypto/src/sd01_hmac.rs`, `crates/cradipa-edge/src/lib.rs` |
| **Offene Betriebs-/Webhook-Endpunkte (`GET /health`, `POST /api/v1/webhooks/shopify`)** | Eingehend | `/health` liefert nur Status/Adapter-IDs (keine Secrets); Shopify-Webhook erzwingt `X-Shopify-Hmac-Sha256` bei gesetztem Secret | `crates/cradipa-edge/src/lib.rs`, `crates/cradipa-connectors/src/lib.rs` |
| **Öffentliche Daten-Projektion (`PublicPassportDto`)** | Ausgehend (über Same-Origin-Proxy ans Widget) | Zero-Plaintext-Projektion ohne interne SBOM-, Lieferanten- oder EK-Daten | `crates/cradipa-edge/src/lib.rs`, `web/passport-widget/` |
| **Ausgehende HTTP-Aufrufe (`HttpExternalProxy`)** | Ausgehend (PPCShop, `ppc-sealservice`, CSAF, EN 18222) | Pure Rust `TcpStream`, `unsafe_code = "forbid"`, 5 s Timeout, 4 MiB Body-Cap, CRLF-Header-Guard, kein Redirect-Follow, Ablehnung direkter `https://` ohne lokalen TLS/mTLS-Sidecar | `crates/cradipa-edge/src/http_proxy.rs` |
| **Storefront-Widget (`<cradipa-passport>`)** | Browser (Untrusted DOM) | Shadow DOM, strikte CSP (`style-src 'self'`, keine Inline-Styles, kein `eval`, kein externes Tracking), Same-Origin-JSON-Option, Offline-WASM-Verifier | `web/passport-widget/cradipa-passport.js`, `crates/cradipa-wasm/` |
| **Supply Chain & Build** | Build / CI / Release | `deny.toml` (`cargo-deny`), deterministische CycloneDX-1.6-SBOM (133 Komponenten), `cargo --locked`, `SHA256SUMS.txt` | `deny.toml`, `sbom/cradipa-cyclonedx-1.6.json`, `.github/workflows/release.yml` |

---

## 2. Vollständige Sicherheits- & Härtungsmatrix (`CR-01`..`CR-09`, `SD-01`..`SD-08`, `WP 4.2`)

| Kontrolle | Anforderung | Umsetzung in `v0.11.0` | Verifiziert durch | Status |
| :--- | :--- | :--- | :--- | :---: |
| **Memory Safety** | Keine unsicheren Speicheroperationen | Workspace-weites `#![forbid(unsafe_code)]`, reine Rust-Parser & `HttpExternalProxy` | `cargo clippy --workspace --all-targets -- -D warnings` | ✅ |
| **`CR-01` Fail-Closed Auth** | Kein ungeschützter Produktiv- oder Netzwerkstart | Startabbruch (`validate_startup_security`) ohne `CRADIPA_HMAC_CLIENTS` bei `CRADIPA_ENV=production` oder Nicht-Loopback-`CRADIPA_BIND` | `enforces_cr01_and_cr02_fail_closed_startup_guards` | ✅ |
| **`CR-02` Issuer-Key-Schutz** | Kein hartcodierter Dev-Key in Produktion | Startabbruch ohne `CRADIPA_ISSUER_SEED_HEX` (64 Hex) bei `CRADIPA_ENV=production` | `enforces_cr01_and_cr02_fail_closed_startup_guards` | ✅ |
| **`CR-03` PQC-Hybrid-Seals** | Post-Quantum-fähige Nachweis-Erkennung | `TransparencySealPort` + `PpcSealServiceProxy` (`POST /v1/hashes`, `GET /v1/nachweis/{hash}`, `ppc-nachweis/1` Ed25519+ML-DSA-65, ≥ 10 Jahre Aufbewahrung) | `ppc_seal_service_proxy_signs_with_sd01_and_verifies_pqc_hybrid_proof`, `live_tcp_roundtrip_for_ppcshop_katalog_and_ppc_sealservice` | ✅ |
| **`CR-04` Versions-Konsistenz** | Einheitliche Version in Build, Doku & SBOM | Automatischer `xtask check` gegen `Cargo.toml`, `README.md`, `CHANGELOG.md` + `xtask sbom` | `cargo xtask check` (`v0.11.0`) | ✅ |
| **`SD-01` HMAC-Protokoll v1** | Kanonische Signatur + Replay-Schutz + Multi-Client | `PPC-CRADIPA-v1` (exakter PPCShop-Testvektor `1b687fe...`) & `PPC-SIGNER-v1` (RFC 4231), `CRADIPA_HMAC_CLIENTS=id=<64+hex>,...`, zeitkonstant, ±120 s, `abs_diff` | `matches_ppcshop_cradipa_contract_v1_test_vector`, `parses_multiple_clients_from_env_string`, `enforces_clock_skew_replay_protection_and_secret_length` | ✅ |
| **`CR-06` CSP-Härtung Widget** | Kompatibilität mit `style-src 'self'` | Auslagerung in `cradipa-passport.css` / `demo.css`, keine Inline-`<style>`-Injektionen | Manuelle & automatische Prüfung + Lizenz-Check `.css` | ✅ |
| **`CR-07` Extra-Rego-Policies** | Erweiterbare Länder-/Shop-Regeln | `CRADIPA_EXTRA_POLICY_DIR` lädt zusätzliche `.rego`-Dateien neben `eu-core.rego` | `loads_extra_policy_directory_like_ppc_rego_alongside_eu_core` | ✅ |
| **`SD-05` EPR-Idempotenz** | Keine Doppelbuchung bei Retries | `Idempotency-Key`-Deduplizierung im `EprLedger` & Haushalt/Gewerbe/P-04-Abzug | `supports_customer_type_takeback_deduction_and_shipment_idempotency` | ✅ |
| **Live-Sync `PPCShop` (`SD-04`)** | Katalog-Abruf mit ETag & `304 Not Modified` | `PpcShopCatalogSource` + `HttpExternalProxy` + `POST /api/v1/sync/ppcshop` via `spawn_blocking` | `live_tcp_roundtrip_for_ppcshop_katalog_and_ppc_sealservice` | ✅ |
| **Adversarial Fuzzing (`WP 4.2`)** | Panikfreie Parser unter bösartigen Eingaben | Deterministische Xorshift64-Fuzz-Suite gegen 10 untrusted Parser-Einstiegspunkte | `adversarial_fuzz_test.rs` (2 Suites, tausende Fälle) | ✅ |
| **Supply Chain (`WP 4.2`)** | Keine bekannten CVEs / Copyleft-Leaks | `deny.toml` + CI-Job `supply-chain` (`EmbarkStudios/cargo-deny-action@v2`) | `.github/workflows/ci.yml` | ✅ |
| **SBOM-Dogfooding (`WP 4.2`)** | Eigene BSI-TR-03183-2 CycloneDX-1.6-SBOM | `cargo xtask sbom` (133 Komponenten, PURL + SHA-256) + Selbstprüfung in `cradipa-cra` | `dogfoods_cradipa_own_cyclonedx_16_sbom_and_rejects_malformed_inputs` | ✅ |
| **Reproduzierbare Releases (`WP 4.2`)** | Prüfbare Release-Artefakte | `.github/workflows/release.yml` (`--locked`, Linux-Binaries, WASM, SBOM, `SHA256SUMS.txt`) | Tag-Trigger `v*` auf GitHub Actions | ✅ |

---

## 3. Sicherheitsfunde während der `v0.11.0`-Prüfung (und Behebung)

### Befund `SEC-01` / `ERR-0006` – Potenzieller `i64`-Überlauf bei extremen HMAC-Zeitstempeln (`Behoben`)
- **Ort:** `crates/cradipa-crypto/src/sd01_hmac.rs` (`Sd01HmacVerifier::verify_at`)
- **Befund:** Beim Entwurf der Adversarial-Fuzz-Suite (`adversarial_fuzz_test.rs`) fiel auf, dass `(ts - now_unix_secs).abs()` bei extremen oder manipulierten Zeitstempeln (`ts = i64::MIN`, `now = i64::MAX`) einen signierten Integer-Überlauf und damit im Debug-Profil eine Panic (DoS-Vektor bei `overflow-checks = true`) ausgelöst hätte.
- **Maßnahme:** Beide Zeitdifferenz-Berechnungen (Clock-Skew-Prüfung und Replay-Cache-Ablauf) wurden auf das überlaufsichere `ts.abs_diff(now_unix_secs)` bzw. `now_unix_secs.abs_diff(*seen_at)` (Rückgabewert `u64`) umgestellt.
- **Verifikation:** Abgesichert durch `adversarial_fuzz_hmac_sdjwt_zk_and_cra_parsers_never_panic` inkl. `i64::MIN`/`i64::MAX`-Randwerten.

### Befund `SEC-02` – Supply-Chain-Prüfung (`cargo-deny`): `RUSTSEC-2026-0620` (OpenVEX `not_affected`) & `serde` Yank-Update
- **Auslöser:** Erster produktiver CI-Lauf des neuen `supply-chain` (`cargo-deny`) Jobs in `.github/workflows/ci.yml`.
- **Befund 1 (`serde 1.0.229` yanked):** `serde`, `serde_core` und `serde_derive` lagen in `Cargo.lock` auf der zurückgezogenen Version `1.0.229`.
  - **Maßnahme:** Per `cargo update -p serde` auf **`1.0.230`** aktualisiert und `sbom/cradipa-cyclonedx-1.6.json` neu generiert.
- **Befund 2 (`RUSTSEC-2026-0620` in `curve25519-dalek 4.1.3` via `ed25519-dalek 2.2.0`):** Arithmetik-Fehler ausschließlich im experimentellen **AVX-512-Backend** bei Kompilierung mit **Nightly-Rust** (`4.0.0–4.1.3`).
  - **OpenVEX-Bewertung:** **`not_affected`** (`justification: vulnerable_code_not_in_execute_path`) — CRADiPa baut in CI, Release-Pipeline und lokal ausschließlich mit **Stable-Rust** ohne AVX-512-Backend (offizieller RustSec-Workaround: *„compile on stable"*). Dokumentiert in `deny.toml` bis `ed25519-dalek` auf `curve25519-dalek >= 5.0.1` anhebt.
- **Befund 3 (`wildcards = "deny"` auf lokale Workspace-Pfade):** `allow-wildcard-paths = true` in `deny.toml` gesetzt, sodass externe `*`-Wildcards weiterhin strikt verboten bleiben, interne Workspace-`path`-Abhängigkeiten aber sauber erlaubt sind.

---

## 4. Verifikations-Ergebnisse (`v0.11.0`, Stand 2026-12-10)

| Prüf-Befehl / Gate | Ergebnis | Detailnachweis |
| :--- | :---: | :--- |
| `cargo xtask license-check` | ✅ Exit 0 | Apache-2.0 + Co-Autoren-Header in allen `.rs`, `.md`, `.rego`, `.js`, `.css`, `.html` |
| `cargo xtask check` (CR-04 Version-Check) | ✅ Exit 0 | Konsistent **`v0.11.0`** in `Cargo.toml`, `README.md`, `CHANGELOG.md` |
| `cargo fmt --all -- --check` | ✅ Exit 0 | Keine Formatierungsabweichungen |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ Exit 0 | 0 Warnungen unter `clippy::pedantic` |
| `cargo test --workspace` | ✅ Exit 0 | **61 bestanden, 0 fehlgeschlagen** (inkl. Live-TCP-Proxy & Adversarial-Fuzzing) |
| `cargo check -p cradipa-wasm --target wasm32-unknown-unknown` | ✅ Exit 0 | Reiner `wasm32`-Browser-Verifier baut warnungsfrei |
| `cargo xtask sbom` | ✅ Exit 0 | `sbom/cradipa-cyclonedx-1.6.json` mit **133 Komponenten**, selbstgeprüft gegen BSI TR-03183-2 |
| GitHub Actions CI (`ci.yml`, Linux `--all-features` SQLite + `cargo-deny`) | 🔄 Bei Push | Wird auf Push von `main` und Tag `v0.11.0` automatisch vollständig ausgeführt |
| GitHub Actions Release (`release.yml`, `SHA256SUMS.txt`) | 🔄 Bei Tag | Wird bei Push von Tag `v0.11.0` automatisch erzeugt |

---

## 5. Produktive Betriebs-Checkliste (Restrisiken & Betreiberpflichten)

Vor dem produktiven Einsatz von `cradipa-edge` sind durch den Betreiber folgende organisatorische und betriebliche Maßnahmen einzuhalten:

1. **Produktionsmodus aktivieren:** In produktiven Umgebungen immer `CRADIPA_ENV=production` setzen — dadurch greifen `CR-01` (Pflicht-`CRADIPA_HMAC_CLIENTS`) und `CR-02` (Pflicht-`CRADIPA_ISSUER_SEED_HEX`) automatisch.
2. **Schlüssel- & Secret-Management:** `CRADIPA_ISSUER_SEED_HEX`, `CRADIPA_HMAC_CLIENTS`, `CRADIPA_SEAL_SECRET_HEX`, `CRADIPA_PPCSHOP_SECRET_HEX` und `CRADIPA_SHOPIFY_WEBHOOK_SECRET` sind über einen Secret-Manager/KMS (≥ 256 Bit Entropie) bereitzustellen und regelmäßig zu rotieren.
3. **TLS/mTLS-Terminierung:** `HttpExternalProxy` terminiert bewusst kein direktes TLS (`ADR-0008`). Externe Endpunkte jenseits von Loopback/Container-Netz sind über einen lokalen TLS/mTLS-Sidecar (z. B. Caddy, Envoy, Nginx oder WireGuard) anzubinden.
4. **Reverse-Proxy & Rate-Limiting:** Öffentliche Routen (`/api/v1/public/*`, `/01/{gtin14}`, `/api/v1/verify/*`, `/api/v1/zk/verify`) sollten hinter einem Reverse-Proxy mit Rate-Limiting und strikten Sicherheits-Headern (`Content-Security-Policy: default-src 'self'; style-src 'self'`) betrieben werden.
5. **Integritätsprüfung von Releases:** Heruntergeladene Release-Binaries vor dem Deployment gegen `SHA256SUMS.txt` prüfen und `sbom/cradipa-cyclonedx-1.6.json` im eigenen CRA-Nachweisarchiv ablegen.

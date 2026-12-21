<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# Changelog

> 🌐 **Sprache / Language:** **Deutsch** · [English](CHANGELOG.en.md)

Alle wesentlichen Änderungen an der Implementierung von **CRADiPa** werden in dieser Datei dokumentiert.

## [0.14.0] - 2026-12-21

### Hinzugefügt & Verifiziert (Vollständige Zweisprachigkeit DE / EN & Dokumenten-Komplettprüfung)
- **Zweisprachige Software (Deutsch Standard + vollständiges Englisch):**
  - **`cradipa-policy`:** Neue Funktion `localize_policy_decision(&mut PolicyDecision, lang)` übersetzt sämtliche 26 EU- & Länder-Policy-Befunde (`GPSR-001`, `CRA-001..004`, `MACH-2027-01`, `BAT-2027-01/02/DD-01`, `AI-ACT-01`, `DATA-ACT-01`, `EMPCO-01/02`, `RED-DA-01`, `PPWR-001`, `PPWR-FR..GR-01`, `WEEE-<LAND>-01`, `TRUST-001`) sauber ins Englische bei vollständigem Erhalt der deutschen Standardtexte (inkl. neuem Unit-Test).
  - **`cradipa-ppwr`:** Neue Funktion `ppwr_art45_ar_warning_localized(dest, home, kg, lang)` liefert die PPWR-Art.-45-Fernabsatzwarnung wahlweise auf Deutsch oder Englisch.
  - **`cradipa-mcp`:** `tools/list` unterstützt optional `params.lang` (`"de"` Standard / `"en"`) mit aktualisierten Beschreibungen für `CCE v0.1/v0.2`, 3D-PPWR & 2027-Regeln.
  - **`cradipa-edge` HTTP-API & CLI:** Automatische Sprachauflösung (`?lang=en|de` und `Accept-Language`-Header) für `/api/v1/products/{gtin}`, `/api/v1/public/passport/{gtin}`, `/api/v1/products/{gtin}/approve`, `/api/v1/epr/export/{country}` (`X-PPWR-Art45-Warning`) und GS1 Digital Link `GET /01/{gtin14}` HTML; Fehlerbehebung in `POST /api/v1/products/{gtin}/supplier-request`, sodass `body_en` jetzt echte englische Policy-Aufzählungspunkte enthält; CLI (`cradipa-edge`, `cradipa-verify`, `cradipa-federation`, `xtask`) unterstützt `--lang en|de` und `CRADIPA_LANG=en|de`.
  - **Web-UI (100 % strikte CSP `style-src 'self'; script-src 'self'`):** `<cradipa-passport>` Web Component (`web/passport-widget/`) und KMU-Admin-Dashboard (`web/edge-dashboard/`) mit interaktivem `DE | EN`-Umschalter, vollständiger Oberflächen-Lokalisierung und aktualisierter `demo.html` (`CCE v0.2`).
  - **Shopware-6-App-Manifest:** `integrations/shopware6-app/manifest.xml` auf Version `0.14.0` synchronisiert (bereits zweisprachig EN + `de-DE`).
- **Vollständige englische Dokumentations-Spiegelung & Qualitätsprüfung (beide Sprachen erhalten):**
  - Alle deutschen Handbuch- & Sicherheitsdokumente (`SECURITY.md`, `docs/handbook/00`–`04`, `docs/security/sicherheitsprotokoll-v0.14.0.md`) auf konsistenten Stand `v0.14.0` bereinigt (16 Crates, 76 lokale / 78 CI-Tests, 26 Regeln, 140 SBOM-Komponenten).
  - Komplette englische Spiegelung angelegt: `README.en.md`, `CHANGELOG.en.md`, `SECURITY.en.md`, `docs/en/handbook/00`–`04` und `docs/en/security/security-protocol-v0.11.0.md`, `v0.13.0`, `v0.14.0`.
  - `cargo xtask version-check` (`CR-04`) prüft nun konsistent `Cargo.toml`, `README.md`, `README.en.md`, `CHANGELOG.md` und `CHANGELOG.en.md`.

## [0.13.0] - 2026-12-21

### Hinzugefügt & Umgesetzt (`ADR-0018` Pakete P1 & P2 vollständig)
- **`CCE v0.2` (abwärtskompatibel zu `v0.1`) & JSON Schema (`schemas/cce-v0.2.schema.json`):**
  - `ComplianceEnvelope` in `crates/cradipa-schema` um optionale 2027-Blöcke erweitert: `human_approval` (`HumanApprovalRecord`), `empco_consumer_info` (`EmpcoConsumerInfo`), `data_act_iot` (`DataActIotInfo`), `machinery_reg_2023_1230` (`MachineryRegulationInfo`), `ai_act_scope` (`AiActScope`), `battery_due_diligence_2027_08` und `red_da_en18031_compliant`. Alle `CCE v0.1`-Referenzvektoren bleiben unverändert gültig.
- **2027-Regelwerk `eu-core-2026.12.2` (`policies/eu-core.rego` & `crates/cradipa-policy`):**
  - Neue Stichtags- & Pflichtregeln: `BAT-2027-DD-01` (BatterieVO Art. 48 ab `2027-08-18`), `AI-ACT-01` (Art. 50 / Anhang III `2027-12-02` / Anhang I `2028-08-02`), `DATA-ACT-01` (IoT Art. 3), `EMPCO-01`/`EMPCO-02` (Umweltaussagen & Update-Zeitraum) sowie `RED-DA-01` (EN 18031 Übergang bis `2027-12-11`).
  - `TRUST-001` erkennt nun eine gültige, dokumentierte menschliche Freigabe (`human_approval`) und schaltet den Befund nach Prüfung frei (`R-07`).
- **Exakte 3D-PPWR-Packprüfung (`ERR-0008`) & nationale EPR-Exporter (`crates/cradipa-ppwr`):**
  - `items_fit_in_carton_3d` prüft echte 3D-Orthogonalpackbarkeit inkl. aller 6 Rotationen (exakte Extreme-Point-Suche bis 8 Artikel + deterministischer Greedy-Fallback) vor der Leervolumen-Quote.
  - Fünf nationale `EprExporter`-Adapter: `LucidDeExporter` (DE CSV & XML `<LucidMengenmeldung>`), `AraAtExporter` (AT), `CiteoFrExporter` (FR), `ConaiItExporter` (IT), `BdoPlExporter` (PL) sowie `ppwr_art45_ar_warning` für grenzüberschreitenden Fernabsatz.
- **Compliance-Audit-Log, Human-Approval, Lieferantenanfrage & EPR-Export-API (`cradipa-ports`, `cradipa-vault`, `cradipa-edge`):**
  - `AuditLogEntry` und Persistenz in `InMemoryVault`, `JsonFileVault` und `SqliteVault` (inkl. Migration `v3`).
  - Neue geschützte Edge-Endpunkte: `POST /api/v1/products/{gtin}/approve`, `GET /api/v1/audit-log`, `POST /api/v1/products/{gtin}/supplier-request` (DE/EN), `GET /api/v1/epr/export/{country}` (inkl. ASCII-sicherem `X-PPWR-Art45-Warning`-Header).
- **Widget-Update & strikt CSP-konformes KMU-Dashboard (`web/passport-widget/`, `web/edge-dashboard/`):**
  - `<cradipa-passport>` zeigt optionale EmpCo-, R2R-, EU-Data-Act-, AI-Act- und MaschinenVO-Blöcke (100 % `style-src 'self'`).
  - Neues lokales KMU-Admin-Dashboard `web/edge-dashboard/` (`index.html`, `dashboard.css`, `dashboard.js`, WCAG 2.1 AA, null Inline-Skripte/Styles) für SKU-Ampel, 1-Klick-Freigabe, Lieferantenanfrage, ENISA-SRP-Assistent, EPR-Exporte und Audit-Log.
- **Key-Rotation, Widerrufs-StatusList, 10-Jahres-Backup/Restore, OpenMetrics `/metrics` & Betriebshärtung (P2):**
  - `Ed25519KeyRingVerifier` (aktiver Schlüssel + Grace-Period-Schlüssel über `CRADIPA_ISSUER_PREVIOUS_PUBLIC_KEYS_HEX`) und `RevocationStatusList` (Widerruf via `POST /api/v1/attestations/revoke`, Abruf via `GET /api/v1/status-list`; sperrt automatisch auch abgeleitete selektive SD-JWT-Präsentationen).
  - 10-Jahres-Archiv-CLI `cradipa-edge backup <ordner>` und `cradipa-edge restore <ordner>` mit strenger Fail-Closed-`SHA256SUMS.txt`-Prüfung (CRA Art. 13 Abs. 13 & PLD 2024/2853).
  - OpenMetrics-/Prometheus-Endpunkt `GET /metrics`, geordnetes Herunterfahren (`Graceful Shutdown` für `CTRL+C`/`SIGTERM`), Vault-Dateirechte-Startprüfung sowie erweiterte deterministische Adversarial-Fuzz-Tests für 3D-PPWR, EPR-Exporter, KeyRing und Widerrufslisten.

## [0.12.0] - 2026-12-18

- Regelpaket `eu-core-2026.12.1` prüft Tier 0 und 3, CRA-Klassen I, II und Critical sowie das Support-Ende bei Eigenmarken. Der letzte Supporttag zählt noch. Fehlende SBOM oder fehlender bzw. abgelaufener Support bleiben rot.
- Edge und MCP verwenden standardmäßig den UTC-Tag. Ungültige Kalenderdaten werden abgewiesen. Die Batteriehinweise werden ab 18.02.2027 rot, CRA-002 ab 11.12.2027. Rot bedeutet Prüfbedarf und ist keine automatische rechtliche Entscheidung.
- MACH-2027-01 ist ab 20.01.2027 rot, zuvor gelb. Nur mit simuliertem Rego-Input getestet. CCE v0.1 transportiert weder Maschinendaten noch menschliche Freigaben.
- HTTP-Ziele über `CRADIPA_PROXY_ALLOWLIST` freigeben (siehe README). Pro Prozess maximal zwei parallele Beweise und ein PPCShop-Sync, sonst HTTP 429. Pro SD-01-Verifier maximal 8192 aktive Nonces. Bei voller Kapazität werden neue Anfragen abgewiesen.
- CycloneDX-Inventar mit 140 Komponenten neu erzeugt.

## [0.11.0] - 2026-12-10

### Hinzugefügt & Gehärtet (Live-HTTP-Proxy-Verdrahtung & WP 4.2 Supply-Chain-/Fuzzing-Härtung)
- **Gehärteter reiner Rust HTTP/1.1-Proxy (`HttpExternalProxy` in `crates/cradipa-edge/src/http_proxy.rs`):**
  - Null zusätzliche Crates, null C-Abhängigkeiten, `unsafe_code = "forbid"`, harte 5-s-Timeouts, 4-MiB-Antwortdeckel, keine Redirects (SSRF-Schutz), vollständige `PPC-CRADIPA-v1`/`SD-01`-Header-, `If-None-Match`-, `304 Not Modified`- und `404`-Behandlung.
  - Live-TCP-Integrationstest gegen echten Axum-Mock-Server prüft sowohl `PpcShopCatalogSource` (`PPC-CRADIPA-v1` + `ETag`/`304`) als auch `PpcSealServiceProxy` (`PPC-SIGNER-v1` + `POST /v1/hashes` + `GET /v1/nachweis/{hash}` inkl. Ed25519+ML-DSA-65-Nachweis).
- **Live-Umgebungsvariablen-Verdrahtung & Sync-Endpunkt in `cradipa-edge`:**
  - `CRADIPA_SEAL_SERVICE_URL` (+ `CRADIPA_SEAL_CLIENT_ID` / `CRADIPA_SEAL_SECRET_HEX`) aktiviert live `PpcSealServiceProxy` hinter `TransparencySealPort` (statt `NoOpSealAnchor`).
  - `CRADIPA_PPCSHOP_URL` (+ `CRADIPA_PPCSHOP_CLIENT_ID` / `CRADIPA_PPCSHOP_SECRET_HEX`) aktiviert live `PpcShopCatalogSource` und den neuen geschützten Endpunkt **`POST /api/v1/sync/ppcshop`** (nicht-blockierend über `spawn_blocking`, ETag-gecachtes Upsert in `ComplianceVault`).
- **WP 4.2 Supply-Chain-Policy, deterministische Adversarial-Fuzz-Suite & Release-Automation:**
  - `deny.toml` (`cargo-deny`: SPDX-Allowlist ohne GPL/AGPL-Kontamination, RustSec-Advisories, crates.io-Quellenbindung) + eigener CI-Job `supply-chain` in `.github/workflows/ci.yml`.
  - Deterministische Adversarial-/Fuzz-Testsuite (`crates/cradipa-edge/tests/adversarial_fuzz_test.rs`) gegen alle nicht vertrauenswürdigen Parser (GTIN, CSV, CCE-JSON, HMAC-Header, HTTP-Proxy-URLs, SD-JWT, ZK-Envelopes, CycloneDX 1.6, OpenVEX) – fand und schloss sofort einen potenziellen `i64`-Differenz-Überlauf in `Sd01HmacVerifier` (`abs_diff` statt `(ts - now).abs()`).
  - Neuer Release-Workflow `.github/workflows/release.yml` für Git-Tags `v*`: baut gelockte Linux-Release-Binaries (`cradipa-edge`, `cradipa-federation`, `cradipa-verify`) + `cradipa-wasm.wasm` + `cradipa-cyclonedx-1.6.json` + `SHA256SUMS.txt` und veröffentlicht automatisch ein GitHub-Release.
- **Sicherheitsrichtlinie, Sicherheitsprotokoll & Handbuch `v0.11.0`:**
  - CRA-konforme Sicherheitsrichtlinie [`SECURITY.md`](SECURITY.md) (Responsible Disclosure, ENISA-SRP 24h/72h/14d, Fail-Closed- & Supply-Chain-Garantien).
  - Formales Sicherheits- & Prüfprotokoll [`docs/security/sicherheitsprotokoll-v0.11.0.md`](docs/security/sicherheitsprotokoll-v0.11.0.md) inkl. Bedrohungsmodell, Härtungsmatrix, Fuzzing-Befund `SEC-01`/`ERR-0006` und Betriebs-Checkliste.
  - Handbuch (`docs/handbook/00-index.md`, `03-software-module-und-api-referenz.md`) und `README.md` auf `v0.11.0` aktualisiert.

## [0.10.0] - 2026-12-10

### Hinzugefügt & Gehärtet (PPCShop-Integration Kap. 50 & Sicherheits-Härtung `CR-01`..`CR-09`)
- **HMAC-SHA256 Protokoll v1 (`PPC-CRADIPA-v1` & `PPC-SIGNER-v1`) & Fail-Closed-Härtung (`CR-01`, `CR-02`):**
  - Byte-genaue, reine Rust-Implementierung mit Domänentrennung (`PPC-CRADIPA-v1` für PPCShop ↔ CRADiPa nach Vertrag Fassung 1 §2, `PPC-SIGNER-v1` für `ppc-signer`/`ppc-sealservice`; Kopfzeilen `PPC-Client`, `PPC-Zeit` ±120 s, `PPC-Nonce` 32 Hex einmalig je Client, `PPC-Signatur` zeitkonstant) in `crates/cradipa-crypto/src/sd01_hmac.rs` (verifiziert gegen RFC 4231 & Vertragstestvektor §2).
  - Bei gesetztem `CRADIPA_HMAC_CLIENTS` schützt die `cradipa-edge`-Middleware alle Endpunkte außer `GET /health` (sowie den eigenständig per Shopify-HMAC geschützten Webhook) und liefert exakt die vereinbarten 401-Fehlertexte (`Anmeldung fehlt`, `Anmeldung ungültig`, `Zeit außerhalb des Fensters`, `Nonce ungültig`, `Nonce schon verwendet`).
  - **Fail-Closed-Startprüfungen (`validate_startup_security`):** Verweigert den Start ohne `CRADIPA_HMAC_CLIENTS`, wenn `CRADIPA_BIND` nicht Loopback ist oder `CRADIPA_ENV=production` aktiv ist (`CR-01`), sowie ohne `CRADIPA_ISSUER_SEED_HEX` in Produktion (`CR-02`, kein Entwicklungs-Schlüssel-Fallback).
- **Transparenz-Log- & Siegel-Port (`SD-08`, `TransparencySealPort`):**
  - Anbieterneutraler Port `TransparencySealPort` (`submit_hashes`, `fetch_proof`, `verify_proof`, Standard-Aufbewahrung >= 10 Jahre gemäß CRA H-09, inkl. PQC-Hybrid-Erkennung Ed25519 + ML-DSA-65 gemäß `CR-03`) in `crates/cradipa-ports`.
  - Zwei austauschbare Adapter in `crates/cradipa-crypto/src/seal.rs`: `NoOpSealAnchor` (lokal) und `PpcSealServiceProxy` (API v1 `/v1/hashes` & `/v1/nachweis/{hash}`, SD-01 HMAC, Apache-2.0-§6-Markenhinweis) sowie Edge-Endpunkte `POST /api/v1/seals/anchor` und `GET /api/v1/seals/proof/{hash}`.
- **PPCShop Katalog-Adapter & dynamischer Policy-Loader (`SD-04`):**
  - `PpcShopCatalogSource` (`CatalogSource` über `ExternalProxyPort`) in `crates/cradipa-connectors` für `GET /api/v1/compliance/katalog` mit `ETag`/`If-None-Match`, `PPC-CRADIPA-v1` HMAC (`cradipa`) und `products`/`envelopes`-Antwortformat.
  - `RegorusPolicyEngine::load_extra_policy_dir` (`CRADIPA_EXTRA_POLICY_DIR`) in `crates/cradipa-policy` zum dynamischen Nachladen shop-spezifischer `.rego`-Pakete (z. B. `ppc.rego`) inkl. automatischer Package-Erkennung neben `eu-core.rego`.
  - `POST /api/v1/products` unterstützt `Idempotency-Key` und liefert direkt die evaluierte Compliance-Ampel (`policy_decision`).
- **Packplatz-Volumina & EPR-Idempotenz (`SD-05`, `CR-08`, `CR-09`):**
  - `POST /api/v1/ppwr/assess` (`PackagingEvaluationDto`) liefert jetzt zusätzlich `carton_volume_cm3` und `products_volume_cm3` als Nachweisgrößen (`CR-09`).
  - `EprShipmentRecord`, `EprLedger` (`cradipa-ppwr`) und alle drei `ComplianceVault`-Adapter (`InMemoryVault`, `JsonFileVault`, `SqliteVault` inkl. Online-Schema-Migration) um Kundenart (`household` | `commercial`), P-04 Rücknahme-Abzug (`takeback_deduction_grams`) und Sendungs-Idempotenz (`shipment_id` bzw. `Idempotency-Key`, `CR-08`) erweitert; `GET /api/v1/epr/summary` liefert sowohl `totals_grams` (Netto) als auch `breakdown`.
- **Strikte CSP & statischer Offline-WASM-Betrieb für `<cradipa-passport>` (`CR-06`, `CR-07`, `SD-07`):**
  - Alle Shadow-DOM-Stile in externe `web/passport-widget/cradipa-passport.css` ausgelagert (null Inline-`<style>`, 100 % `style-src 'self'`).
  - Statisches Same-Origin-JSON (`passport-url="/pass/{gtin}.json"`), Light-DOM-`<slot>`-Fallback für Zero-JS-SSR-Pflichtblöcke und 100 % Offline-Prüfung via `cradipa-wasm` (`wasm-url` + `issuer-public-key-hex`, keine Laufzeit-POSTs gegen `cradipa-edge`).
- **Einheitliche Versionierung (`CR-04`):**
  - Workspace, `GET /health` (inkl. `envelope_version` & `auth_mode`), `README.md` und `CHANGELOG.md` auf `0.10.0` vereinheitlicht; automatische Prüfung `version-check` in `cargo xtask check` ergänzt (inkl. `.css` im `license-check`).

## [0.9.0] - 2026-12-09

### Hinzugefügt
- **Container- & Single-Binary-Deployment (`Dockerfile`, `compose.yml`, `crates/cradipa-federation/src/main.rs`):**
  - Eigenständiges Server-Binary `cradipa-federation` (Umgebungsvariablen für `memory` / `json` / `sqlite` WAL).
  - Multi-Stage-`Dockerfile` (reines Rust Release-Build inkl. `cradipa-edge`, `cradipa-federation` & `cradipa-verify`, Non-Root-User) und `compose.yml` zum Ein-Befehl-Start von Edge + Federation + Storefront-Widget-Demo.
- **Echtes WebAssembly-Browser-Verifier-Modul (`crates/cradipa-wasm`, WP 3.2 / `#16`):**
  - Neues `cdylib`+`rlib`-Crate für `wasm32-unknown-unknown` (kompiliert & geprüft in GitHub Actions CI!), exponiert `verify_sd_jwt_for_browser`, `verify_zk_proof_for_browser` und `verify_gtin_for_browser` ohne OS- oder C-Abhängigkeiten.
- **PHP-freie E-Commerce-Connectors (`crates/cradipa-connectors`, `integrations/shopware6-app/manifest.xml`, WP 2.3 / `#12`):**
  - **`Shopware6CatalogProxy`** (`/api/product` über `ExternalProxyPort`) + 100 % PHP-freies Shopware-6-App-Manifest (`integrations/shopware6-app/manifest.xml`).
  - **`WooCommerceCatalogProxy`** (`/wp-json/wc/v3/products` über `ExternalProxyPort` inkl. cm->mm-Konvertierung).
  - **`parse_shopify_product_webhook`** & zeitkonstante **`verify_shopify_hmac_sha256`**-Signaturprüfung + neuer Edge-Endpunkt **`POST /api/v1/webhooks/shopify`**.

## [0.8.0] - 2026-12-09

### Hinzugefügt
- **WP 3.3 – EU DPP Registry API (EN 18222) & EUBW/eIDAS-2.0-Trust-Anchor-Brücke (ADR-0014 / `#17`):**
  - Neuer Port **`TrustAnchorResolverPort`** (`EidasAssuranceLevel`, `TrustAnchorRecord`) in `crates/cradipa-ports`.
  - **`En18222RegistryProxy`** in `crates/cradipa-dpp` über `ExternalProxyPort` für GTIN-14-Abfragen gegen das EU DPP Registry (`/v1/passports/{gtin14}`).
  - **`StaticTrustAnchorRegistry`** (EU Trusted List / LOTL + `did:key`-Selbstauflösung), **`DidWebTrustAnchorProxy`** (`/.well-known/did.json` über `ExternalProxyPort`) und **`verify_sd_jwt_with_trust_anchor`** (inkl. Widerrufsprüfung `revoked == false`) in `crates/cradipa-crypto`.
  - Neue `cradipa-edge`-Endpunkte `GET /api/v1/trust/resolve/{did}` und `POST /api/v1/verify/attestation/trusted`.
- **WP 4.2 – Security-Härtung & eigene CRADiPa-SBOM (ADR-0014 / `#20`):**
  - Neuer reiner Rust-Task **`cargo xtask sbom`**: Erzeugt deterministisch `sbom/cradipa-cyclonedx-1.6.json` (132 Komponenten, PURLs + SHA-256 Hashes) direkt aus `Cargo.lock` – eingebunden in GitHub Actions CI.
  - **Dogfooding-Test** in `crates/cradipa-cra`: CRADiPa validiert seine eigene CycloneDX-1.6-SBOM automatisch gegen BSI TR-03183-2.
  - **Adversarial Parser- & Krypto-Tests** in `cradipa-crypto` (`alg=none` Angriff, abgeschnittene Signatur, widerrufener EUBW-Anchor), `cradipa-connectors` (manipulierte GTIN/CSV/JSON) und `cradipa-cra`.
- **Storefront-Widget `<cradipa-passport>` & `demo.html`:**
  - Interaktive Länderauswahl für alle **11 EU-Märkte** (`DE`, `AT`, `FR`, `IT`, `ES`, `NL`, `BE`, `PL`, `SE`, `DK`, `GR`) und neuer barrierefreier (WCAG 2.1 AA) **„Krypto & ZK"-Prüf-Tab** (Live-API-Verifikation & Offline-Inspektor im Browser).

## [0.7.0] - 2026-12-09

### Hinzugefügt
- **Erweiterte EU-Länder-Policy-Packs (`policies/eu-core.rego` & `crates/cradipa-policy`):**
  - Auf **19 aktive Regeln** erweitert: vollständige Abdeckung aller 11 analysierten EU-Märkte (`DE`, `AT`, `FR`, `IT`, **`ES` RD 1055**, **`NL` Verpact**, **`BE` Fost Plus**, **`PL` BDO**, **`SE` NPA**, **`DK` DPA**, **`GR` HERRCO**) sowie dynamische länderübergreifende WEEE-/ElektroG-Prüfung (`WEEE-<LAND>-01`).
- **Persistente Föderation (`crates/cradipa-federation`):**
  - Neue persistente Adapter hinter `FederationSyncPort`: **`JsonFileCommonsNode`** (reines Rust, atomar) und **`SqliteCommonsNode`** (Feature `sqlite`, WAL-Modus) inkl. gemeinsamer Vertrags-Testsuite (`run_federation_contract_suite`).
- **Austauschbarer HTTP-Feed-Proxy (`crates/cradipa-monitor`):**
  - Neuer **`ProxyAdvisoryFeedAdapter`** über den generischen `ExternalProxyPort` sowie reiner Rust **`HttpJsonGetProxy`** für interne Sidecar-/Reverse-Proxies (CSAF 2.0/2.1 & EU Safety Gate), Ende-zu-Ende gegen einen lokalen TCP-Mock-Server getestet.
- **Phase-3-Einstieg: `crates/cradipa-zk` & CLI `cradipa-verify` (ADR-0013 / WP 3.1 & WP 3.2):**
  - Neue Ports **`ZkProverPort`** & **`ZkVerifierPort`** in `crates/cradipa-ports`.
  - Zwei deterministische, Zero-Plaintext-Leakage Guest-Schaltungen (`execute_sbom_vex_guest` für CRA SBOM/VEX & `execute_ppwr_batch_guest` für PPWR Art. 24 Versand-Batches), 1:1 portierbar in `SP1` Rust-zkVM.
  - Sofort lauffähiges Stufe-2a Referenz-Backend **`CommitAndAttestZkBackend`** & öffentlicher **`CommitAndAttestZkVerifier`** (< 1 ms Verifikationslatenz, Ziel < 50 ms).
  - WASM-fähige JSON-Verifikationsfunktionen (`verify_zk_envelope_json`, `verify_sd_jwt_json`), eigenständiges CLI-Binary **`cradipa-verify`** und neue `cradipa-edge`-Endpunkte (`POST /api/v1/zk/prove/sbom-vex`, `POST /api/v1/zk/prove/ppwr-batch`, `POST /api/v1/zk/verify`).

## [0.6.0] - 2026-12-08

### Hinzugefügt
- **`crates/cradipa-ports` (ADR-0012):** Neue austauschbare Monitoring- & Melde-Ports (`AdvisoryFeedSource`, `IncidentReportExporter`) sowie standardisierte DTOs (`AlertKind`, `SecurityOrSafetyAlert`, `MonitoringMatch`, `EnisaReportStage`, `EnisaSrpReportDraft`).
- **`crates/cradipa-monitor` (WP 2.4 / Issue #13):** Lokales, datensparsames CRA- & EU-Safety-Gate-Monitoring ohne Katalog-Abfluss an Dritte:
  - `CsafFeedAdapter` (OASIS CSAF 2.0/2.1 Parser inkl. KEV-/Aktiv-Ausnutzungs-Erkennung), `SafetyGateFeedAdapter` (EU-Safety-Gate-Rückrufe nach GTIN/MPN/Hersteller) und `StaticFeedAdapter`.
  - `scan_vault_against_feeds`: Lokaler Abgleich gegen alle Produkte im `ComplianceVault`, automatische Falschalarm-Unterdrückung über OpenVEX (`not_affected`/`fixed`) und rollenabhängige Handlungsempfehlungen (Händler vs. Einführer/Quasi-Hersteller).
  - `EnisaSrpExporter`: Exakte Berechnung der gesetzlichen CRA-Art.-14-Meldefristen (**24 Stunden** Frühwarnung, **72 Stunden** Schwachstellenmeldung, **14 Tage** Abschlussbericht in UTC inkl. Jahreswechsel-/Schaltjahr-Arithmetik) für die ENISA Single Reporting Platform (SRP).
- **`crates/cradipa-edge`:** Neue Endpunkte `GET /api/v1/monitoring/scan` (lokaler Scan gegen alle injizierten `AdvisoryFeedSource`-Feeds) und `POST /api/v1/monitoring/enisa-draft` (Erstellung strukturierter ENISA-SRP-Entwürfe über `IncidentReportExporter`) inkl. erweitertem End-to-End-Integrationstest.
- **Handbuch-Update (`docs/handbook/`):** Alle 5 Handbuch-Kapitel auf `v0.6.0` (14 Crates, 32 lokale / 33 CI-Tests) inkl. Schulklassen-Erklärung zu CSAF/VEX/EU-Safety-Gate-Monitoring & ENISA-SRP-Fristen erweitert.

## [0.5.0] - 2026-12-08

### Hinzugefügt
- **`crates/cradipa-federation` (WP 2.2 / ADR-0011):** Föderiertes GTIN Compliance Commons hinter dem unabhängigen Port `FederationSyncPort`:
  - Content-Addressed `SignedGtinCard` (SHA-256 Integritätsprüfung), Trust-Tier-Rangfolge (`Tier 1 > 2 > 3 > 0`), konfigurierbares Community-Quorum, Dispute-Flagging, optionale SD-JWT-Importverifikation und Axum HTTP-Sync-Router (`/federation/v1/...`).
- **Vollständiges Software- & Technik-Handbuch (`docs/handbook/`):**
  - `00-index.md`, `01-einfuehrung-und-gesetze-einfach-erklaert.md` (mit Rechenbeispielen), `02-technologien-einfach-erklaert.md` (Schulklassen-Analogien & End-to-End-Sequenzdiagramm), `03-software-module-und-api-referenz.md` (alle 13 Crates, APIs, Umgebungsvariablen, Austauschbarkeits-Nachweis) und `04-glossar-a-bis-z.md`.

## [0.4.0] - 2026-12-08

### Hinzugefügt
- **`crates/cradipa-crypto` (WP 2.1 / ADR-0010):** Reine Rust Stufe-1-Kryptografie (`no_std`/WASM-ready) hinter den entkoppelten Ports `AttestationPort` & `AttestationVerifier`:
  - `Ed25519` (`EdDSA`) Signierung & Verifikation (`ed25519-dalek` mit `zeroize`) + `did:key` / `did:web`.
  - **SD-JWT VC (RFC 9901, `dc+sd-jwt`)** inkl. schlüsselloser selektiver Offenlegung (`present_sd_jwt`) und `_sd`-Manipulationsprüfung.
  - Kanonische **SHA-256 Merkle-Commitments & Inclusion-Proofs** (`merkle.rs`) für SBOMs und Verpackungs-BOMs.
- **`crates/cradipa-edge`:** Neue Endpunkte `GET /api/v1/public/attestation/{gtin}` (inkl. `?disclose=...` Parameter) und `POST /api/v1/verify/attestation` strikt über `Arc<dyn AttestationPort>` / `Arc<dyn AttestationVerifier>`.

## [0.3.0] - 2026-12-08

### Hinzugefügt
- **`crates/cradipa-vault` (ADR-0009):** Unabhängige Speicher-Schnittstelle (`ComplianceVault`) mit drei austauschbaren Adaptern (`SqliteVault` mit WAL & Schema-Migration hinter Feature `sqlite`, `JsonFileVault`, `InMemoryVault`) und gemeinsamer Vertrags-Testsuite.
- **`crates/cradipa-connectors` (WP 1.3):** Austauschbare Katalog-Adapter (`CsvCatalogAdapter` mit automatischer Semikolon-/Komma-Erkennung für Excel/JTL-Ameise sowie `JsonCatalogAdapter`).
- **`crates/cradipa-edge` (WP 1.3):** Lokaler Axum HTTP/JSON API-Daemon mit strikter Port-Injection, Zero-Plaintext-Leakage `PublicPassportDto` (`/api/v1/public/passport/{gtin}`), PPWR-/EPR-Endpunkten, GS1-Digital-Link-Content-Negotiation-Resolver (`/01/{gtin14}`) und internem HTTP-MCP-Proxy (`/mcp`).
- **`web/passport-widget` (WP 1.4):** Barrierefreies (WCAG 2.1 AA / BFSG), Zero-Tracking Vanilla-JS Web Component `<cradipa-passport>` (Shadow DOM, Länderumschaltung DE/AT/FR/IT) inkl. interaktiver `demo.html`.
- **CI & Lizenz-Check:** `xtask license-check` prüft nun auch `.js`- und `.html`-Dateien; GitHub Actions CI testet zusätzlich `cargo test --workspace --all-features` inkl. `SqliteVault`.

## [0.2.0] - 2026-12-08

### Hinzugefügt
- **Hexagonale Austauschbarkeit (`crates/cradipa-ports`, ADR-0008):** Reine Port-Traits für Policy-Engine, SBOM/VEX, DPP/QR, PPWR/EPR, Vault, Shop-Konnektoren, Attestate und interne Proxy-Services.
- **`crates/cradipa-cra` (WP 1.1):** CycloneDX 1.6+ Parser & BSI TR-03183-2 Validator, OpenVEX 0.2 Evaluator, SHA-256 SBOM-Commitment (Privacy-by-Design) & CRA-Risikoklassifizierer.
- **`crates/cradipa-dpp` (WP 1.1):** EN 18219 Identifikator-Prüfung, reiner Rust QR-Code-SVG-Encoder (EN 18220 / GS1 Digital Link), BatterieVO-Art.-11- & 2-kWh-DPP-Grenzwertprüfung.
- **`crates/cradipa-policy` (WP 1.2):** Austauschbare `PolicyEvaluator`-Implementierung auf Basis von `regorus` (reines Rust OPA/Rego) inkl. versionierter Policy-Packs (`policies/eu-core.rego` für CRA, BatterieVO Feb 2027, PPWR, GPSR und Länderregeln `DE`, `AT`, `FR`, `IT`) – verifiziert gegen alle 20 Geizhals-Benchmark-SKUs.
- **`crates/cradipa-mcp`:** Reiner Rust Model Context Protocol (MCP, JSON-RPC 2.0 über stdio/API) Server auf Basis von `cradipa-ports` (`validate_gtin`, `evaluate_product`, `assess_ppwr_carton`, `generate_dpp_qr`).
- **`xtask license-check`:** Automatisierte Prüfung von `SPDX-License-Identifier: Apache-2.0` und Co-Autoren-Hinweis (`Wolfgang Preier & Antigravity`) in allen `.rs`-, `.md`- und `.rego`-Dateien.

## [0.1.0] - 2026-12-08

### Hinzugefügt
- Initiales Rust-Workspace-Fundament (Phase 0 / WP 0.1, Apache 2.0, ohne Scriptsprachen).
- `xtask`: Kompilierter Rust-Task-Runner (`cargo xtask check`) für Formatierung, Clippy und Tests.
- `crates/cradipa-schema`: Stark typisiertes Rust-Datenmodell für das *CRADiPa Compliance Envelope (CCE v0.1)*, GS1-GTIN-8/12/13/14-Prüfziffern-Validierung und GS1-Digital-Link-URI-Erzeugung.
- `crates/cradipa-ppwr`: PPWR Art. 24 Leervolumen-Berechnung (Füllmaterial zählt als Leervolumen), automatische Karton-/Versandtaschen-Empfehlung und EPR-Material-Aggregation pro Land.
- `schemas/cce-v0.1.schema.json`: Normatives JSON Schema (Draft 2020-12).
- `fixtures/cce-v0.1-vectors.json`: 5 kanonische Referenz-Testvektoren.
- `fixtures/benchmark-20-skus.json`: 20 reale Geizhals/Haym/Amazon-Benchmark-Produkte inkl. automatisierter GTIN- und PPWR-Integrationstests.
- `.github/workflows/ci.yml` und `deny.toml` für automatisierte Qualitäts- und Lizenzprüfung.

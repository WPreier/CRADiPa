<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# 03 – Komplette Software-, Modul- & API-Referenz (`CRADiPa v0.14.0`)

> 🌐 **Sprache / Language:** **Deutsch** · [English](../en/handbook/03-software-modules-and-api-reference.md)  
> **Co-Autoren:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant) · **Lizenz:** Apache License 2.0

Dieses Dokument beschreibt **jedes einzelne Software-Modul** im Repository `WPreier/CRADiPa` (16 Rust-Crates inkl. `cradipa-wasm`, `cradipa-verify` CLI, `cradipa-federation` Server & `cargo xtask sbom`, Docker/Compose-Deployment, Shopware-6-Manifest, eigene BSI-TR-03183-2 CycloneDX-1.6-SBOM mit 140 Komponenten, **26 EU-/Länder-Rego-Regeln**, vollständige **Zweisprachigkeit DE/EN** in API, CLI & UI sowie Storefront-Web-Component und KMU-Dashboard) – inklusive Zweck, Schnittstellen, Austauschbarkeit, konkreten API-Aufrufen und Startanleitung.

---

## 1. Gesamtüberblick über alle 16 Rust-Crates & Web-Module

| # | Modul / Pfad | Verantwortung (Single Responsibility) | Implementierter Port / Vertrag | Austauschbar durch |
| :-: | :--- | :--- | :--- | :--- |
| **1** | `xtask/` | Kompilierter Rust Build-, Lizenz- (`Apache-2.0` + Co-Autoren), Versions- (`CR-04` DE & EN), Format-, Clippy-, Test- & **CycloneDX-1.6-SBOM-Generator** (`cargo xtask check`, `cargo xtask --lang en check`, `cargo xtask sbom`). Ersetzt fragiles Shell-/Python-Scripting. | CLI (`check`, `license-check`, `version-check`, `sbom`, `fmt`, `test`; `--lang de\|en`) | Beliebige CI-/Build-Pipeline |
| **2** | `crates/cradipa-schema/` | Normatives Rust-Datenmodell für `CRADiPa Compliance Envelope (CCE v0.2, rückwärtskompatibel v0.1)`, GS1 GTIN-8/12/13/14 Prüfziffern-Validierung (`gtin::validate_gtin`), GS1 Digital Link URI-Generator (`build_gs1_digital_link`), `DimensionsMm` & 2027-Blöcke (`human_approval`, `empco_consumer_info`, `data_act_iot`, `machinery_reg_2023_1230`, `ai_act_scope`). | Normative Schemas `schemas/cce-v0.1.schema.json` & `cce-v0.2.schema.json` | Versionierte Schema-Migration (`v0.1` -> `v0.2` -> `v1.0`) |
| **3** | `crates/cradipa-ports/` | **Herz der Entkopplung (ADR-0008..0018):** Reine Trait-Verträge & DTOs ohne jede Fremd-Bibliothek (`ComplianceVault` inkl. `AuditLogEntry`, `PolicyEvaluator`, `SbomParser`, `VexEvaluator`, `DataCarrierEncoder`, `DppRegistryPort`, `PackagingCompliancePort`, `EprExporter`, `CatalogSource`, `AttestationPort`, `AttestationVerifier`, `TrustAnchorResolverPort`, `TransparencySealPort`, `FederationSyncPort`, `AdvisoryFeedSource`, `IncidentReportExporter`, `ZkProverPort`, `ZkVerifierPort`, `ExternalProxyPort`). | Alle Systemgrenzen | Stabile Vertrags-Schicht |
| **4** | `crates/cradipa-vault/` | Entkoppelte Datenbank-/Speicher-Adapter hinter `ComplianceVault` (ADR-0009): **`SqliteVault`** (Feature `sqlite`, WAL-Modus, Migrationen `v1`–`v3` inkl. `AuditLogEntry`), **`JsonFileVault`** (pure Rust, atomar), **`InMemoryVault`**. | `ComplianceVault` (Vertrags-Testsuite `run_vault_contract_suite`) | PostgreSQL, SQLCipher, S3, Remote-DB-Proxy |
| **5** | `crates/cradipa-connectors/` | Datenimport aus Webshops & Warenwirtschaften (100 % PHP-/Skript-frei): **`CsvCatalogAdapter`** (Excel / JTL-Ameise), **`JsonCatalogAdapter`**, **`PpcShopCatalogSource`** (`SD-04` inkl. `PPC-CRADIPA-v1` & `ETag`/`304`), **`Shopware6CatalogProxy`** (+ `integrations/shopware6-app/manifest.xml`), **`WooCommerceCatalogProxy`** & **`parse_shopify_product_webhook`** + HMAC-SHA256. | `CatalogSource`, `ExternalProxyPort` | JTL-Wawi REST/SQL, Magento, PrestaShop, ERP-Proxies |
| **6** | `crates/cradipa-cra/` | **CRA (EU 2024/2847):** `CycloneDxParser` (CycloneDX ≥ 1.6 & BSI TR-03183-2 Prüfung + lokales deterministisches SHA-256 SBOM-Commitment) & `OpenVexEvaluator` (OpenVEX 0.2). | `SbomParser`, `VexEvaluator` | SPDX-3.0.1-Parser, CSAF-2.0/2.1-Proxy, Trivy/Syft-Wrapper |
| **7** | `crates/cradipa-dpp/` | **ESPR/DPP & BatterieVO:** `QrDataCarrierAdapter` (EN 18220 QR SVG/UTF-8), `assess_battery_compliance` (Feb 2027), `StaticDppRegistryProxy` & **`En18222RegistryProxy`** (EU DPP Registry API über `ExternalProxyPort`). | `DataCarrierEncoder`, `DppRegistryPort` | ZPL-Etikettendrucker, RFID/NFC, EU DPP Registry Live-Gateway |
| **8** | `crates/cradipa-ppwr/` | **PPWR (EU 2025/40):** Exakte 3D-Orthogonal-Packprüfung (`items_fit_in_carton_3d`, 6 Rotationen, `ERR-0008`), Art.-24-Leervolumen-Rechner (≤ 50 %), Karton-Optimierer (`recommend_carton`), `EprLedger`, 5 nationale `EprExporter` (`DE` LUCID XML/CSV, `AT` ARA, `FR` CITEO, `IT` CONAI, `PL` BDO) & lokalisierte Art.-45-Warnung (DE/EN). | `PackagingCompliancePort`, `EprExporter` | Externe 3D-Bin-Packing-Engine oder WMS-Proxy |
| **9** | `crates/cradipa-policy/` | Deklarative EU-Gesetzes-Auswertung via **`regorus 0.15`** (reines Rust OPA/Rego mit minimalen `no_std`/WASM-Features). Lädt `policies/eu-core.rego` (`eu-core-2026.12.2`, 26 Regeln) + `CRADIPA_EXTRA_POLICY_DIR` und lokalisiert alle Befunde in DE & EN (`localize_policy_decision`). | `PolicyEvaluator` | Externer OPA-Server, andere Regel-Engine |
| **10** | `crates/cradipa-crypto/` | **Kryptografie, Key-Rotation, Widerruf, SD-01 HMAC, PQC-Seals & EUBW-Trust (ADR-0010/0014/0016/0018):** `Ed25519IssuerKey`, `Ed25519KeyRingVerifier`, `RevocationStatusList`, `SdJwtAttestationEngine` & `SdJwtVerifier` (RFC 9901), `Sd01HmacSigner`/`Sd01HmacVerifier` (`PPC-CRADIPA-v1` & `PPC-SIGNER-v1`, ±120 s, Replay-Cap 8192, `abs_diff`), `PpcSealServiceProxy` (`ppc-nachweis/1` Ed25519+ML-DSA-65), SHA-256 Merkle-Proofs sowie `StaticTrustAnchorRegistry` & `DidWebTrustAnchorProxy`. | `AttestationPort`, `AttestationVerifier`, `TrustAnchorResolverPort`, `TransparencySealPort` | `BBS+`, produktive EU-LOTL-/EUBW-API, HSM/KMS-Proxy |
| **11** | `crates/cradipa-federation/` | **Föderiertes GTIN Compliance Commons (ADR-0004/0011):** `InMemoryCommonsNode`, persistenter `JsonFileCommonsNode` & `SqliteCommonsNode` (Feature `sqlite`, WAL) + gemeinsame Vertrags-Testsuite (`run_federation_contract_suite`), Content-Addressing (`card_sha256`), Trust-Tier-Vorrang (`1 > 2 > 3 > 0`), Quorum, Dispute & Axum HTTP-Sync (`CRADIPA_LANG=de\|en`). | `FederationSyncPort` | PostgreSQL-Commons-Node, EDC/Tractus-X-Bridge |
| **12** | `crates/cradipa-monitor/` | **Aktives CRA & EU Safety Gate Monitoring (ADR-0012 / WP 2.4):** `CsafFeedAdapter` (OASIS CSAF 2.0/2.1), `SafetyGateFeedAdapter`, `StaticFeedAdapter`, `ProxyAdvisoryFeedAdapter` + `HttpJsonGetProxy` (`ExternalProxyPort`), `scan_vault_against_feeds` (OpenVEX Falschalarm-Filter) & `EnisaSrpExporter` (24h/72h/14d UTC). | `AdvisoryFeedSource`, `IncidentReportExporter`, `ExternalProxyPort` | Live-HTTP-CSAF-Aggregator, BSI/CERT.at-Proxy, ENISA-SRP-Live-API |
| **13** | `crates/cradipa-zk/` | **Phase-3 ZK-Guest-Circuits & Verifier (ADR-0013 / WP 3.1 & 3.2):** Deterministische Guest-Programme (`execute_sbom_vex_guest`, `execute_ppwr_batch_guest`), `CommitAndAttestZkBackend` / `CommitAndAttestZkVerifier` (< 1 ms) & zweisprachiges CLI **`cradipa-verify`** (`--lang de\|en`). | `ZkProverPort`, `ZkVerifierPort` | `SP1` Rust-zkVM (`Groth16`/`PLONK`), `Noir` UltraHonk |
| **14** | `crates/cradipa-wasm/` | **Echtes WebAssembly-Verifier-Modul (`wasm32-unknown-unknown`, ADR-0015 / WP 3.2):** `cdylib`+`rlib` für Offline-Ed25519/SD-JWT-, ZK- & GTIN-Verifikation direkt im Browser (CI-geprüft!). | JSON-WASM-API (`verify_sd_jwt_for_browser`, `verify_zk_proof_for_browser`, `verify_gtin_for_browser`) | Beliebige Web-/WASM-Runtimes |
| **15** | `crates/cradipa-mcp/` | Reiner Rust **Model Context Protocol (MCP, JSON-RPC 2.0)** Router + Stdio-Binary (`cradipa-mcp`, zweisprachig `params.lang: "de"\|"en"`). Exponiert `cradipa_validate_gtin`, `cradipa_evaluate_product`, `cradipa_assess_ppwr_carton`, `cradipa_generate_dpp_qr`. | JSON-RPC 2.0 über `cradipa-ports` | Beliebige KI-Clients, IDE-Agenten, Automations-Tools |
| **16** | `crates/cradipa-edge/` | Lokaler **Axum HTTP/JSON Edge-Agent** (`cradipa-edge`, `--lang de\|en`, `?lang=de\|en` + `Accept-Language`) inkl. Pure-Rust **`HttpExternalProxy`** (`CRADIPA_PROXY_ALLOWLIST`). Injiziert alle Ports, erzwingt `CR-01`/`CR-02` Fail-Closed-Start & `PPC-CRADIPA-v1` HMAC, und bietet private API, Approval & Audit-Log, DE/EN-Lieferantenanfrage, EPR-Exporte, Revocation, `/metrics`, 10-Jahres-`backup`/`restore`-CLI, Live-PPCShop-Sync, `ppc-sealservice`, Zero-Plaintext Public-Passport, SD-JWT, EUBW-Trust, ZK-Prove/-Verify, Shopify-Webhooks, Monitoring & ENISA-SRP, GS1 Digital Link & HTTP-MCP-Proxy. | REST/JSON + GS1 + Webhooks + HTTP-MCP + `ExternalProxyPort` | Reverse-Proxy (Nginx/Caddy/Traefik), Docker (`compose.yml`), Windows-Dienst |
| **Web** | `web/passport-widget/` & `web/edge-dashboard/` | `<cradipa-passport>` Web Component (strikte CSP `style-src 'self'`, DE/EN-Umschalter, 2027-Blöcke EmpCo/Data Act/AI Act/MaschinenVO, Offline-WASM, WCAG 2.1 AA) + lokales KMU-Admin-Dashboard `web/edge-dashboard/` (DE/EN-Umschalter, SKU-Ampel, Approval, Lieferantenanfrage, ENISA-SRP, EPR-Exporte, Audit-Log). | `GET /api/v1/public/passport/{gtin}`, `/approve`, `/supplier-request`, `/epr/export/{country}`, `/audit-log` | Beliebiges Shop-Theme & lokaler Browser |

---

## 2. Das aktive EU-Regelwerk (`policies/eu-core.rego`, Stand `eu-core-2026.12.2`)

Jedes Produkt wird stichtagsabhängig (`evaluation_date`) gegen aktuell **26 deklarative, einzeln getestete EU- & Länder-Regeln** geprüft (inkl. 2027-Gesetze `MACH-2027-01`, `BAT-2027-DD-01`, `AI-ACT-01`, `DATA-ACT-01`, `EMPCO-01/02`, `RED-DA-01` sowie dokumentierter menschlicher Freigabe `human_approval` für `TRUST-001`):

| Regel-ID | Rechtsrahmen | Ampel | Prüfkriterium |
| :--- | :--- | :---: | :--- |
| `GPSR-001` | GPSR Art. 19 / CRA Art. 19 | 🔴 Rot | Nicht-EU-/EWR-Hersteller ohne hinterlegte EU-verantwortliche Person. |
| `CRA-001` | CRA Art. 14 / ENISA SRP | 🔴 Rot | Aktiv ausgenutzte Sicherheitslücke (`active_exploited_cves > 0`) – sofortige Prüfung / 24h-Meldepflicht! |
| `CRA-002` | CRA Annex III/IV (Class I, II, Critical) | 🟡/🔴 | Wichtige/kritische Produkte -> verschärfte Konformität verifizieren (ab `2027-12-11` Rot). |
| `CRA-003` | CRA Art. 21 (Eigenmarke) | 🔴 Rot | Eigenmarken-/Quasi-Hersteller ohne SBOM-Commitment oder mit fehlendem/abgelaufenem `support_period_end`. |
| `CRA-004` | CRA Annex I / CE | 🔴 Rot | CRA-pflichtiges Produkt hat keine bestätigte CE-Kennzeichnung (`ce_marked != true`). |
| `MACH-2027-01` | MaschinenVO (EU 2023/1230, 20.01.2027) | 🟡/🔴 | Vernetzte Maschine ohne CE-Nachweis oder digitale Betriebsanleitung (ab `2027-01-20` Rot). |
| `BAT-2027-01` | BatterieVO Art. 11 (18.02.2027) | 🟡/🔴 | Tragbare Batterie ist als nicht leicht entnehmbar markiert -> Hersteller-Nachweis / Ausnahme prüfen (ab `2027-02-18` Rot). |
| `BAT-2027-02` | BatterieVO DPP (18.02.2027) | 🟡/🔴 | Batterie-DPP-Pflichtbereich erkannt, aber `battery_passport_uri` fehlt noch (ab `2027-02-18` Rot). |
| `BAT-2027-DD-01` | BatterieVO Art. 48 (18.08.2027) | 🟡/🔴 | Lieferketten-Due-Diligence fehlt bei relevantem Batterie-Scope (ab `2027-08-18` Rot). |
| `AI-ACT-01` | EU AI Act (EU 2024/1689) | 🟡/🔴 | KI-Transparenzpflicht (Art. 50) bzw. Hochrisiko-KI (Anhang III ab `2027-12-02` / Anhang I ab `2028-08-02` Rot). |
| `DATA-ACT-01` | EU Data Act Art. 3 (seit 12.09.2026) | 🟡 Gelb | Vernetztes IoT-Produkt ohne vorvertraglichen Datenzugangs-URI (`user_data_access_uri`). |
| `EMPCO-01` | EmpCo (EU 2024/825, seit 27.09.2026) | 🟡 Gelb | Ungeprüfte Nachhaltigkeits-/Umweltaussage (`sustainability_claim_verified == false`). |
| `EMPCO-02` | EmpCo / R2R (EU 2024/825 & 2024/1799) | 🟡 Gelb | CRA-pflichtiges Produkt ohne angegebene Software-Update-Dauer (`software_update_period_months`). |
| `RED-DA-01` | RED Delegated Act (EN 18031) | 🟡 Gelb | Funk-/Digitalprodukt ohne EN-18031-Übergangsnachweis vor `2027-12-11`. |
| `PPWR-001` | PPWR Art. 10 / EPR | 🟡 Gelb | Keine Verkaufsverpackungs-Materialien/-Gewichte gepflegt -> EPR-Meldung unvollständig. |
| `PPWR-FR-01` | Frankreich AGEC / PPWR | 🟡 Gelb | Zielland `FR` aktiv, aber französischer Sortierhinweis (`Triman` / `Info-tri`) fehlt. |
| `PPWR-IT-01` | Italien CONAI / PPWR | 🟡 Gelb | Zielland `IT` aktiv, aber italienische digitale Umweltkennzeichnung fehlt. |
| `PPWR-ES-01` | Spanien RD 1055 / Ecoembes | 🟡 Gelb | Zielland `ES` aktiv, aber spanischer Verpackungs-Sortierhinweis fehlt. |
| `PPWR-NL-01` | Niederlande Verpact | 🟡 Gelb | Zielland `NL` aktiv, aber niederländischer Entsorgungs-/Weggooiwijzer-Hinweis fehlt. |
| `PPWR-BE-01` | Belgien Fost Plus / Valipac | 🟡 Gelb | Zielland `BE` aktiv, aber mehrsprachiger belgischer Sortierhinweis (NL/FR) fehlt. |
| `PPWR-PL-01` | Polen BDO-Register | 🟡 Gelb | Zielland `PL` aktiv, aber polnischer BDO- & Verpackungshinweis fehlt (Marktplatz-Sperrrisiko). |
| `PPWR-SE-01` | Schweden NPA / Nordic | 🟡 Gelb | Zielland `SE` aktiv, aber schwedischer Sortierhinweis fehlt. |
| `PPWR-DK-01` | Dänemark DPA / Nordic | 🟡 Gelb | Zielland `DK` aktiv, aber dänischer Verpackungs-EPR-/Sortierhinweis fehlt. |
| `PPWR-GR-01` | Griechenland HERRCO | 🟡 Gelb | Zielland `GR` aktiv, aber griechischer Recycling-/HERRCO-Hinweis fehlt. |
| `WEEE-<LAND>-01` | EU WEEE / ElektroG / EAG | 🟡 Gelb | Elektronik-Produkt (`weee_applicable == true`), aber aktives EU-Zielland fehlt in `weee_registered_countries`. |
| `TRUST-001` | Datenqualität (Risiko R-07) | 🟡 Gelb | Ungeprüfter Entwurf (`tier_0_unverified_draft`) oder Community-Eintrag (`tier_3_community_verified`) ohne dokumentierte menschliche Freigabe (`human_approval`) darf niemals automatisch auf `Grün` schalten. |

---

## 3. Vollständige HTTP-API- & MCP-Referenz

### 3.1 Lokaler Edge-Agent (`cradipa-edge`, Standard-Port `127.0.0.1:8787`)

| Methode & Pfad | Zweck | Datenschutz-Ebene |
| :--- | :--- | :--- |
| `GET /health` | Zeigt Zustand, Version und alle aktiv injizierten Adapter (`vault`, `policy`, `attestation`, `zk_prover`, `zk_verifier`, `incident_exporter`, `monitoring_feeds_count`, `seal_anchor`, `ppcshop_catalog_configured`). | Öffentlich / Monitoring |
| `GET /api/v1/products` | Listet alle lokal im Vault gespeicherten GTINs auf. | Intern (`SD-01` HMAC) |
| `POST /api/v1/products` | Validiert & speichert ein vollständiges `ComplianceEnvelope` (JSON). | Intern (`SD-01` HMAC) |
| `POST /api/v1/import/csv` | Importiert eine CSV-Datei (Komma oder Semikolon wie JTL-Ameise/Excel). | Intern (`SD-01` HMAC) |
| `POST /api/v1/sync/ppcshop` | Zieht Produkt-Katalogdaten live per `PpcShopCatalogSource` + `HttpExternalProxy` (`PPC-CRADIPA-v1` + `ETag`/`304 Not Modified`) und aktualisiert den lokalen Vault. | Intern (`SD-01` HMAC) |
| `POST /api/v1/seals/anchor` & `GET /api/v1/seals/proof/{hash}` | Verankert Compliance-/SBOM-Hashes über `TransparencySealPort` (`ppc-sealservice`, `PPC-SIGNER-v1`) und ruft den PQC-Hybrid-Nachweis (`ppc-nachweis/1`, Ed25519+ML-DSA-65) ab. | Intern (`SD-01` HMAC) |
| `POST /api/v1/webhooks/shopify` | Empfängt Shopify `products/create`/`update` Webhooks inkl. optionaler HMAC-SHA256-Signaturprüfung (`CRADIPA_SHOPIFY_WEBHOOK_SECRET`) und speichert Produkt-Entwürfe lokal. | Intern / Shop-Webhook |
| `GET /api/v1/products/{gtin}?country=DE&lang=de\|en` | Liefert komplettes internes Envelope + lokalisierte Policy-Entscheidung (DE/EN, auch per `Accept-Language`) + Registry-Status. | Intern (Lokal) |
| `GET /api/v1/public/passport/{gtin}?country=DE&lang=de\|en` | Liefert die **Zero-Plaintext-Leakage-Projektion (`PublicPassportDto`)** für `<cradipa-passport>` inkl. QR-SVG und lokalisierten Policy-Hinweisen. | Öffentlich (Datensparsam) |
| `GET /api/v1/public/attestation/{gtin}?country=DE&disclose=ce_marked,manufacturer_name` | Erzeugt ein **Ed25519-signiertes SD-JWT (RFC 9901)** mit genau den gewünschten selektiven Offenlegungen. | Öffentlich / B2B (Privacy-Preserving) |
| `POST /api/v1/verify/attestation` | Verifiziert ein SD-JWT-Attestat kryptografisch (`{ "token": "..." }`) und nennt offene vs. verborgene Claims. | Öffentlich / Prüfer |
| `POST /api/v1/verify/attestation/trusted` | Löst die Aussteller-DID dynamisch über `TrustAnchorResolverPort` (EUBW/eIDAS-2.0/`did:web`) auf, prüft den Widerrufsstatus und verifiziert das SD-JWT. | Öffentlich / Prüfer |
| `GET /api/v1/trust/resolve/{did}` | Löst einen EUBW-/`did:web`-/`did:key`-Trust-Anchor über `TrustAnchorResolverPort` auf. | Öffentlich / Prüfer |
| `POST /api/v1/zk/prove/sbom-vex` | Erzeugt über `ZkProverPort` einen Zero-Plaintext CRA-SBOM-/VEX-Beweis (ohne Offenlegung interner Komponenten). | Intern (Lokal – Zero SBOM Leakage) |
| `POST /api/v1/zk/prove/ppwr-batch` | Erzeugt über `ZkProverPort` einen PPWR-Art.-24-Batch-Beweis über eine Versandperiode (ohne Einzelpakete/Umsatzmengen). | Intern (Lokal – Zero Shipment Leakage) |
| `POST /api/v1/zk/verify` | Verifiziert einen `ZkProofEnvelope` über `ZkVerifierPort` in < 1 ms (ohne Zugriff auf private Zeugen). | Öffentlich / Prüfer |
| `POST /api/v1/ppwr/assess` | Berechnet PPWR Art. 24 Leervolumen-Quote für Karton + Verkaufsverpackungen. | Intern / Packtisch |
| `POST /api/v1/epr/record` & `GET /api/v1/epr/summary?period=2027` | Verbucht Verpackungsmassen je Zielland × Materialcode und aggregiert sie für LUCID/ARA/CITEO/CONAI/BDO. | Intern (Lokal) |
| `GET /api/v1/epr/export/{country}?period=2027&format=csv\|xml` | Erzeugt fertige nationale EPR-Meldungen (`DE` LUCID CSV/XML, `AT` ARA, `FR` CITEO, `IT` CONAI, `PL` BDO) inkl. `X-PPWR-Art45-Warning` bei grenzüberschreitendem Versand. | Intern (`SD-01` HMAC) |
| `POST /api/v1/products/{gtin}/approve` | Dokumentiert eine menschliche Compliance-Freigabe (`HumanApprovalRecord`), entfernt `TRUST-001` und protokolliert im Audit-Log. | Intern (`SD-01` HMAC) |
| `POST /api/v1/products/{gtin}/supplier-request` | Generiert strukturierte DE/EN-Lieferantenanfragen aus allen offenen Policy-Befunden für das Produkt. | Intern (`SD-01` HMAC) |
| `GET /api/v1/audit-log` | Liefert das lokale Compliance-Audit-Log (filterbar nach `gtin` und `action`). | Intern (`SD-01` HMAC) |
| `POST /api/v1/attestations/revoke` & `GET /api/v1/status-list` | Widerruft SD-JWT-Attestate (inkl. abgeleiteter selektiver Präsentationen) und stellt die kompakte Widerrufs-Statusliste bereit. | Intern (`SD-01` HMAC) |
| `GET /metrics` | Liefert OpenMetrics-/Prometheus-Kennzahlen (Anfragen, Auth-Fehler, Freigaben, Widerrufe, EPR-Exporte, Vault-Zähler). | Intern (`SD-01` HMAC) |
| `GET /api/v1/monitoring/scan` | Vergleicht alle lokal im `ComplianceVault` gespeicherten Produkte lokal gegen alle injizierten `AdvisoryFeedSource`-Feeds (CSAF, KEV, EU Safety Gate) inkl. OpenVEX-Falschalarm-Unterdrückung. | Intern (Lokal – Zero Catalog Leakage) |
| `POST /api/v1/monitoring/enisa-draft` | Erzeugt über `IncidentReportExporter` einen strukturierten ENISA-SRP-Meldeentwurf (CRA Art. 14) mit exakten 24h-, 72h- und 14d-UTC-Fristen. | Intern (Lokal / Melde-Assistent) |
| `GET /01/{gtin14}` | **GS1 Digital Link Resolver** – liefert HTML für Browser oder JSON für Scanner (`Accept: application/json`). | Öffentlich |
| `POST /mcp` | Interner **HTTP-MCP-Proxy** (JSON-RPC 2.0) direkt auf `cradipa-mcp`. | Intern / KI-Agenten |

### 3.2 Föderations-Node (`cradipa-federation`)

| Methode & Pfad | Zweck |
| :--- | :--- |
| `GET /health` | Status & `node_id` der Föderations-Node. |
| `POST /federation/v1/cards` | Veröffentlicht eine inhaltsadressierte, signierte `SignedGtinCard` (SHA-256-Prüfung + optionale SD-JWT-Verifikation). |
| `GET /federation/v1/cards/{gtin}?quorum=2` | Liefert `CommonsResolution` (beste Card nach Trust-Tier `1 > 2 > 3 > 0`, Quorum-Status, alle Cards). |
| `POST /federation/v1/cards/{card_sha256}/dispute` | Meldet einen Widerspruch (`{ "reason": "..." }`) gegen eine fehlerhafte Card. |
| `GET / POST /federation/v1/sync/bundle` | Exportiert bzw. importiert deduplizierte `FederationSyncBundle`s zwischen unabhängigen EU-Nodes. |

---

## 4. Konkrete Praxis-Beispiele (Zum sofort Ausprobieren)

### Beispiel 1: `cradipa-edge` lokal starten (mit den 5 CCE-Referenzvektoren)
```powershell
$env:CARGO_TARGET_DIR = "$env:LOCALAPPDATA\cradipa-target"
$env:CRADIPA_VAULT_BACKEND = "json"
$env:CRADIPA_VAULT_PATH = "$env:LOCALAPPDATA\cradipa-demo-vault.json"
$env:CRADIPA_SEED_JSON = "fixtures\cce-v0.1-vectors.json"
cargo run --package cradipa-edge
```
*(Auf Linux oder Windows mit installierten Visual-Studio-C++-Headern kann direkt `--features sqlite` und `CRADIPA_VAULT_BACKEND=sqlite` genutzt werden.)*

### Beispiel 2: Selektives SD-JWT-Attestat abrufen (nur 2 Claims offenlegen!)
```powershell
curl.exe "http://127.0.0.1:8787/api/v1/public/attestation/4023125030574?country=DE&disclose=ce_marked,manufacturer_name"
```

### Beispiel 3: MCP-Anfrage an den internen `/mcp`-Proxy
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "cradipa_assess_ppwr_carton",
    "arguments": {
      "carton_id": "BOX-S",
      "carton_inner_mm": { "l": 250, "w": 175, "h": 100 },
      "sales_boxes": [{ "l": 145, "w": 98, "h": 22 }]
    }
  }
}
```
Antwort: `empty_space_pct: 92.85`, `compliant_art24: false` – sofortige Warnung für den Packtisch!

### Beispiel 4: Lokaler Monitoring-Scan & ENISA-SRP-Meldeentwurf (CRA Art. 14)
```powershell
# 1. Alle Produkte im lokalen Vault gegen CSAF-/Safety-Gate-Feeds prüfen
curl.exe "http://127.0.0.1:8787/api/v1/monitoring/scan"

# 2. Strukturierten ENISA-SRP-Entwurf (24h / 72h / 14d Fristen) für ein betroffenes Produkt erzeugen
curl.exe -X POST "http://127.0.0.1:8787/api/v1/monitoring/enisa-draft" `
  -H "Content-Type: application/json" `
  -d '{"gtin":"4023125030574","alert":{"alert_id":"CVE-2026-99999","source":"csaf-vendor","kind":"actively_exploited_vulnerability","published_at_utc":"2026-12-08T08:00:00Z","affected_gtins":["4023125030574"],"affected_mpns":[],"affected_manufacturer":null,"summary":"Aktiv ausgenutzte Schwachstelle im Web-Interface","remediation_url":"https://vendor.example/advisory"},"detected_at_utc":"2026-12-08T10:00:00Z","stage":"early_warning_24h","affected_member_states":["DE","AT"]}'
```

### Beispiel 5: Unabhängige Offline-Verifikation über das CLI `cradipa-verify`
```powershell
# ZK-Beweis-Umschlag (SBOM/VEX oder PPWR-Batch) gegen den 64-Zeichen-Hex-Public-Key prüfen
cargo run --package cradipa-zk --bin cradipa-verify -- zk proof.json <PUBLIC_KEY_HEX>

# SD-JWT-Attestat offline verifizieren
cargo run --package cradipa-zk --bin cradipa-verify -- sd-jwt attestation.jwt <PUBLIC_KEY_HEX>
```

---

## 5. Alle Konfigurations-Parameter von `cradipa-edge` (Umgebungsvariablen)

| Variable | Standardwert | Bedeutung |
| :--- | :--- | :--- |
| `CRADIPA_BIND` | `127.0.0.1:8787` | Netzwerk-Interface & Port des lokalen HTTP/JSON-Servers |
| `CRADIPA_LANG` | `de` | Standardsprache für CLI-Ausgaben (`cradipa-edge`, `cradipa-verify`, `cradipa-federation`, `xtask`): `de` oder `en` (alternativ CLI-Flag `--lang de\|en`) |
| `CRADIPA_VAULT_BACKEND` | `memory` | Auswahl des austauschbaren Speicher-Adapters (`memory`, `json`, `sqlite`) |
| `CRADIPA_VAULT_PATH` | `cradipa-vault.db` | Dateipfad für `JsonFileVault` oder `SqliteVault` |
| `CRADIPA_SEED_JSON` | *(optional)* | Pfad zu einem CCE-JSON-Array zum automatischen Erstbefüllen |
| `CRADIPA_RESOLVER_BASE_URL` | `http://<CRADIPA_BIND>` | Öffentliche Basis-URL für GS1 Digital Links & QR-Codes |
| `CRADIPA_ISSUER_DID` | `did:key:ed25519:<pubkey>` | Aussteller-DID für SD-JWT-Attestate (z. B. `did:web:mein-shop.at`) |
| `CRADIPA_ENV` | `development` | Laufzeitumgebung (`development` \| `production`); `production` erzwingt `CR-01` (`CRADIPA_HMAC_CLIENTS`) & `CR-02` (`CRADIPA_ISSUER_SEED_HEX`) |
| `CRADIPA_ISSUER_SEED_HEX` | *(Pflicht in `production`, `CR-02`)* | 64-Zeichen-Hex-Seed für den Ed25519-Aussteller-Schlüssel (in Produktion aus KMS/HSM!) |
| `CRADIPA_ISSUER_PREVIOUS_PUBLIC_KEYS_HEX` | *(optional, Key-Rotation)* | Kommagetrennte 64-Zeichen-Hex-Public-Keys (Grace-Period) für `Ed25519KeyRingVerifier` |
| `CRADIPA_PROXY_ALLOWLIST` | `127.0.0.1,::1` | Kommagetrennte erlaubte Hosts/IPs/CIDRs für `HttpExternalProxy` (SSRF-Schutz) |
| `CRADIPA_HMAC_CLIENTS` | *(Pflicht in `production` / Nicht-Loopback, `CR-01`)* | Kommagetrennte Client-Liste `client_id=<64+hex>,...` (≥ 32 Byte je Secret) für `PPC-CRADIPA-v1` HMAC |
| `CRADIPA_EXTRA_POLICY_DIR` | *(optional, `CR-07`)* | Zusätzliches Verzeichnis mit eigenen `.rego`-Regelpaketen (z. B. `ppc.rego`), das neben `eu-core.rego` geladen wird |
| `CRADIPA_SEAL_SERVICE_URL` | *(optional, `SD-08`/`CR-03`)* | Basis-URL für `ppc-sealservice` via `HttpExternalProxy` (z. B. `http://127.0.0.1:8090` oder lokaler TLS/mTLS-Sidecar) |
| `CRADIPA_SEAL_CLIENT_ID` & `CRADIPA_SEAL_SECRET_HEX` | *(optional)* | Client-ID (Standard: `cradipa`) und ≥ 32-Byte-Hex-Secret für `PPC-SIGNER-v1` gegenüber `ppc-sealservice` |
| `CRADIPA_PPCSHOP_URL` | *(optional, `SD-04`)* | Basis-URL für `PPCShop` Katalog-Pull via `HttpExternalProxy` (`POST /api/v1/sync/ppcshop`) |
| `CRADIPA_PPCSHOP_CLIENT_ID` & `CRADIPA_PPCSHOP_SECRET_HEX` | *(optional)* | Client-ID (Standard: `cradipa`) und ≥ 32-Byte-Hex-Secret für `PPC-CRADIPA-v1` gegenüber `PPCShop` |
| `CRADIPA_SHOPIFY_WEBHOOK_SECRET` | *(optional)* | Shopify-Webhook-Secret für verpflichtende `X-Shopify-Hmac-Sha256`-Signaturprüfung |

---

## 6. Austauschbarkeits-Nachweis: „Wie tausche ich ein Teilsystem aus?"

Gemäß **ADR-0008** ist kein einziges Teilsystem fest verdrahtet. Drei konkrete Beispiele:

1. **Datenbank austauschen (`SQLite` -> `PostgreSQL` oder interner DB-Proxy):**
   - Schritt 1: Neues Crate `cradipa-vault-postgres` anlegen und `impl ComplianceVault for PostgresVault` schreiben.
   - Schritt 2: Bestehende Vertrags-Testsuite `run_vault_contract_suite(&postgres_vault)` ausführen.
   - Schritt 3: In `cradipa-edge/src/main.rs` beim Start-Switch `CRADIPA_VAULT_BACKEND=postgres` injizieren. **Null Änderungen** an API-Handlern, Policy-Engine, MCP oder Widget!
2. **Policy-Engine austauschen (`regorus` lokal -> externer OPA-Server / juristischer Proxy):**
   - Schritt 1: `impl PolicyEvaluator for RemoteOpaProxy` schreiben (HTTP-Aufruf an externen OPA-Service).
   - Schritt 2: In `EdgeServices` als `Arc<dyn PolicyEvaluator>` übergeben. **Null Änderungen** an Endpunkten oder Datenmodell!
3. **Kryptografie upgraden (Stufe 1 `Ed25519 SD-JWT` -> Stufe 2 `SP1` Zero-Knowledge / `EUBW QESeal`):**
   - Schritt 1: `impl AttestationPort` & `impl AttestationVerifier` im Crate `cradipa-zk` implementieren.
   - Schritt 2: In `EdgeServices` injizieren – dieselben API-Pfade `/api/v1/public/attestation/{gtin}` und `/api/v1/verify/attestation` liefern und prüfen nahtlos ZK-Beweise!

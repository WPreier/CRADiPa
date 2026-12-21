<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# CRADiPa – Föderierte EU-Compliance-Infrastruktur (CRA + DPP + PPWR)

> 🌐 **Sprache / Language:** **Deutsch** · [English](README.en.md)

> **v0.14.0 · Vollständig zweisprachig (DE / EN) & Komplettprüfung:** Gesamte Software (`cradipa-edge` API `?lang=de|en` / `Accept-Language`, Policy-Befunde, PPWR Art. 45 Warnungen, MCP-Server, CLI-Tools & `xtask --lang en|de`, `<cradipa-passport>` & `web/edge-dashboard/` mit Live-`DE | EN`-Umschalter) sowie die komplette Dokumentation liegen parallel auf **Deutsch** und **Englisch** vor (semantisch gegengeprüft). Enthält alle `ADR-0018`-Pakete (P0 + P1 + P2): `CCE v0.2` (abwärtskompatibel zu `v0.1`), 26 EU- & 2027-Policy-Regeln (`eu-core-2026.12.2`), exakte 3D-PPWR-Packprüfung, nationale EPR-Exporter (`DE`/`AT`/`FR`/`IT`/`PL`), Human-Approval & Audit-Log, 1-Klick-Lieferantenanfrage, Ed25519-KeyRing-Rotation, `RevocationStatusList`, 10-Jahres-Backup/Restore-CLI (`SHA256SUMS.txt`), OpenMetrics `/metrics` & Graceful Shutdown.
> **Hinweis Proxy-Allowlist (seit `v0.12.0`):** Für PPCShop und Siegelservice erlaubt der HTTP-Proxy standardmäßig nur `127.0.0.1` und `::1`. `CRADIPA_PROXY_ALLOWLIST` ersetzt diese Liste (z. B. `127.0.0.1,::1,shop.internal,10.42.0.0/24`).

> **Lizenz:** Apache 2.0 · **Co-Autoren:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)  
> **Sprache:** Rust (Kern, Ports, Policy, MCP, Edge, Föderation, WASM) + Browser-JS/TS (nur Storefront-Widget & Web-UI)  
> **Planungs- & Architektur-Repository:** `WPreier/CRADiPa-Plan` (Privat – enthält Stufenplan, regulatorische Dossiers, ADRs, Gate-Reviews & Error-Log)

**CRADiPa** (**C**yber **R**esilience **A**ct + **Di**gitaler Produkt**pa**ss + **PPWR**) ist eine Open-Source-Compliance-Infrastruktur für kleine europäische Webshops (IT, Peripherie, Smart-Home, Konsumgüter mit Elektronik & Verpackung).

Das System verknüpft **Software-Sicherheit (SBOM/VEX/CRA)** und **physische Produkt- & Verpackungs-Compliance (DPP/ESPR/BatterieVO/PPWR/GPSR)** in einem einheitlichen, lokal-ersten (*Local-First*) Ansatz – ohne sensible ERP-/WaWi-, Lieferanten- oder SBOM-Daten im Klartext in die Cloud auszulagern.

---

## Architektur-Regeln (Kurzfassung)

1. **Keine Scriptsprachen außer JavaScript/TypeScript im Browser:** Der gesamte Kern, die Policy-Engine (`regorus`), Kryptografie/ZK, Konnektoren und Build-Tasks (`xtask`) sind in **Rust** geschrieben.
2. **Konsequente Trennung Plan vs. Code:** Planung, regulatorische Analysen und Gate-Entscheidungen liegen in `WPreier/CRADiPa-Plan`; dieses Repository enthält ausschließlich die technische Implementierung, formale Schemas, Test-Fixtures und Entwickler- & Benutzer-Dokumentation.
3. **Standardbasiert:** GS1 GTIN / Digital Link (ISO/IEC 15459), CEN-CENELEC JTC 24 (EN 18219–18222), CycloneDX ≥ 1.6, SPDX ≥ 3.0.1, OpenVEX, CSAF 2.0/2.1, W3C VC 2.0 / SD-JWT, PPWR-Materialcodes.

---

## Workspace-Struktur

```text
CRADiPa/
├── Cargo.toml                        # Rust Workspace Root (v0.14.0)
├── README.md & README.en.md          # Zweisprachige Projektübersicht (DE / EN)
├── CHANGELOG.md & CHANGELOG.en.md    # Zweisprachiges Änderungsprotokoll (DE / EN)
├── SECURITY.md & SECURITY.en.md      # CRA-Sicherheitsrichtlinie & Responsible Disclosure (DE / EN, ENISA SRP 24h/72h/14d)
├── deny.toml                         # WP 4.2 Supply-Chain-Policy (cargo-deny: Lizenzen, Advisories, Quellen)
├── Dockerfile & compose.yml          # Reproduzierbares Container-Deployment (Edge + Federation + Demo-Widget)
├── xtask/                            # Kompilierte Rust Build-, Lizenz-, SBOM- (`cargo xtask sbom`) & Prüf-Automation
├── crates/
│   ├── cradipa-schema/               # CRADiPa Compliance Envelope (CCE v0.2, rückwärtskompatibel v0.1), GS1 GTIN & Digital Link
│   ├── cradipa-ports/                # Reine Hexagonale Port-Traits & DTOs (100 % austauschbare Teilsysteme, ADR-0008..0018)
│   ├── cradipa-vault/                # Entkoppelte Speicher-Adapter (SQLite WAL, JSON-File, In-Memory) hinter ComplianceVault
│   ├── cradipa-connectors/           # Katalog-Adapter (CSV/JTL-Ameise, JSON, PPCShop SD-04, Shopware 6, WooCommerce, Shopify Webhooks)
│   ├── cradipa-crypto/               # Ed25519 + KeyRing-Rotation, RevocationStatusList, SD-JWT (RFC 9901), SD-01 HMAC-v1, Seals & EUBW/did:web
│   ├── cradipa-federation/           # Föderiertes GTIN Commons (Server-Binary + Library: In-Memory, JSON-File & SQLite WAL + HTTP-Sync)
│   ├── cradipa-monitor/              # Aktives CRA (CSAF 2.0/2.1, OpenVEX, KEV) & EU Safety Gate + HTTP-Proxy + ENISA-SRP (24h/72h/14d)
│   ├── cradipa-zk/                   # Phase-3 Privacy-/ZK-Guest-Circuits (SBOM/VEX & PPWR Art. 24) & CLI cradipa-verify
│   ├── cradipa-wasm/                 # Echtes WebAssembly (wasm32-unknown-unknown) Browser-Verifier-Modul (Ed25519/SD-JWT/ZK/GTIN)
│   ├── cradipa-ppwr/                 # PPWR Art. 10/24 3D-Pack- & Leervolumen-Rechner, Karton-Optimierer, EPR-Summen & Länder-Exporter (DE/AT/FR/IT/PL)
│   ├── cradipa-cra/                  # CycloneDX 1.6+ Parser (BSI TR-03183-2 + Dogfooding eigener SBOM), OpenVEX 0.2 & SHA-256 Commitments
│   ├── cradipa-dpp/                  # EN 18219/18220 QR-Code SVG Encoder, BatterieVO (Feb 2027) & EN 18222 EU-DPP-Registry-Proxy
│   ├── cradipa-policy/               # Austauschbare PolicyEvaluator-Engine auf Basis von regorus (eu-core + CRADIPA_EXTRA_POLICY_DIR)
│   ├── cradipa-mcp/                  # Reiner Rust Model Context Protocol (MCP, JSON-RPC 2.0) Server über cradipa-ports
│   └── cradipa-edge/                 # Lokaler Axum HTTP/JSON Edge-Agent (Approval, Audit-Log, Supplier-Request, EPR-Export, Revocation, /metrics, Backup/Restore CLI & MCP)
├── integrations/
│   └── shopware6-app/manifest.xml    # 100 % PHP-freies Shopware 6 App-System-Manifest (v0.14.0, EN + de-DE)
├── sbom/
│   └── cradipa-cyclonedx-1.6.json    # Reproduzierbare, selbstgeprüfte CycloneDX-1.6-SBOM (BSI TR-03183-2, 140 Komponenten)
├── docs/
│   ├── handbook/                     # Vollständiges, schulklassen-freundliches Software- & Technik-Handbuch + A–Z Glossar (DE)
│   ├── security/                     # Versionierte Sicherheits- & Prüfprotokolle (DE, sicherheitsprotokoll-v0.14.0.md)
│   └── en/                           # Vollständige englische Spiegelung von Handbuch & Sicherheitsprotokollen (EN)
├── web/
│   ├── passport-widget/              # <cradipa-passport> Web Component (strikte CSP style-src 'self', DE/EN, 2027-Blöcke, Offline-WASM, WCAG 2.1 AA)
│   └── edge-dashboard/               # Strikt CSP-konformes KMU Admin-Dashboard (DE/EN, Ampel, Approval, Lieferantenanfrage, ENISA-SRP, EPR, Audit-Log)
├── policies/
│   └── eu-core.rego                  # Versioniertes EU-Basis-Regelpaket eu-core-2026.12.2 (CRA, BatterieVO 2027, PPWR, GPSR, MaschinenVO, AI Act, Data Act, EmpCo, RED DA)
├── schemas/
│   ├── cce-v0.1.schema.json          # Normatives JSON Schema (Draft 2020-12) für CCE v0.1
│   └── cce-v0.2.schema.json          # Erweitertes JSON Schema (Draft 2020-12) für CCE v0.2 (inkl. 2027-Blöcke & human_approval)
├── fixtures/
│   ├── cce-v0.1-vectors.json         # 5 kanonische CCE v0.1 Referenz-Testvektoren
│   └── benchmark-20-skus.json        # 20 reale Geizhals/Haym/Amazon Marktprodukte (IT/Elektronik)
└── .github/workflows/                # Reines Rust CI (xtask check, SQLite, WASM, cargo-deny) & reproduzierbare Tag-Releases (SBOM + SHA256SUMS)
```

### Ausführliches Handbuch & Einstieg für Menschen (ohne Vorwissen)
- **[00 – Inhaltsverzeichnis & Lesepfade](docs/handbook/00-index.md)**
- **[01 – Einführung & EU-Gesetze einfach erklärt](docs/handbook/01-einfuehrung-und-gesetze-einfach-erklaert.md)** (mit Rechenbeispielen an realen Produkten)
- **[02 – Alle Technologien einfach erklärt](docs/handbook/02-technologien-einfach-erklaert.md)** (Schulklassen-Analogien zu Rust, Ports/MCP, Rego, SQLite, Ed25519, SD-JWT, Merkle, ZKP, Föderation & WCAG)
- **[03 – Komplette Software-, Modul- & API-Referenz](docs/handbook/03-software-module-und-api-referenz.md)** (alle 16 Crates, Endpunkte, Austauschbarkeits-Nachweis)
- **[04 – Durchsuchbares Glossar (A–Z)](docs/handbook/04-glossar-a-bis-z.md)**
- **[Sicherheitsrichtlinie (`SECURITY.md`)](SECURITY.md)** & **[Sicherheits- & Prüfprotokoll `v0.14.0`](docs/security/sicherheitsprotokoll-v0.14.0.md)**
- **English Documentation:** **[README (EN)](README.en.md)** · **[Handbook (EN)](docs/en/handbook/00-index.md)** · **[Security Policy (EN)](SECURITY.en.md)** · **[Security Protocol `v0.14.0` (EN)](docs/en/security/security-protocol-v0.14.0.md)**

### Geplante Erweiterung nach Stufenplan
- **Phase 1 Abschluss (Pilot-Shop):** Live-Abnahme mit **PPCShop (`PPC-CRADIPA-v1`)** & **`ppc-sealservice` (`PPC-SIGNER-v1`)** über `HttpExternalProxy` sowie optionale weitere Shop-/WaWi-Adapter.
- **Phase 3 Ausbau:** Stufe-2b `Sp1ZkVmBackend` / `NoirUltraHonkBackend` hinter `ZkProverPort`/`ZkVerifierPort`, `wasm-pack` Browser-Bundle, EU DPP Registry Live-API (EN 18222) & EUBW/eIDAS-2.0-Anbindung.
- **Phase 4 (`v1.0.0`):** `cargo-deny`, deterministisches Adversarial-Fuzzing, `SECURITY.md` & reproduzierbare Tag-Releases sind ab `v0.11.0` aktiv; offen für `v1.0.0` sind externe Audits und finale harmonisierte CRA-/PPWR-Policy-Packs.

---

## Entwicklung & Prüfung (Lokal)

Voraussetzung: Aktuelle Rust-Toolchain (`rustc` / `cargo`).

```powershell
# Hinweis bei Google-Drive-Sync unter Windows: Target-Ordner außerhalb von Google Drive legen
$env:CARGO_TARGET_DIR = "$env:LOCALAPPDATA\cradipa-target"

# Vollständiger Qualitäts-Check (license-check + version-check DE/EN + fmt + clippy -D warnings + 76 Tests inkl. 20-SKU & eigener SBOM)
cargo xtask check
cargo xtask --lang en check

# Eigene BSI-TR-03183-2 CycloneDX-1.6-SBOM reproduzierbar neu erzeugen
cargo xtask sbom

# Schnellstart der kompletten Demo-Umgebung (Edge + Federation + Widget) via Docker Compose
docker compose up --build

# Alternativ direkt mit Cargo
cargo test --workspace
```

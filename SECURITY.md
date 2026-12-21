<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# Sicherheitsrichtlinie (`SECURITY.md`)

> 🌐 **Sprache / Language:** **Deutsch** · [English](SECURITY.en.md)  
> **Projekt:** CRADiPa (`WPreier/CRADiPa`) · **Version:** `v0.14.0` · **Stand:** 2026-12-21  
> **Co-Autoren:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)

CRADiPa setzt die Anforderungen des **EU Cyber Resilience Act (EU 2024/2847)** nicht nur für Webshop-Produkte um, sondern wendet sie konsequent auf sich selbst an (*Dogfooding*).

---

## 1. Unterstützte Versionen

| Version | Sicherheits-Updates | Status |
| :--- | :---: | :--- |
| **`0.14.x`** | ✅ Aktiv unterstützt | Aktueller Stand: vollständig zweisprachig (DE/EN), alle `ADR-0018`-Pakete (P0+P1+P2), KeyRing-Rotation, `RevocationStatusList`, Audit-Log, 10-Jahres-Backup/Restore-CLI & `/metrics` |
| `0.13.x` | Upgrade auf `0.14.x` empfohlen | Vorgängerversion (vollständige `ADR-0018`-Umsetzung P0+P1+P2, deutschsprachig) |
| `0.12.x` | ⚠️ Sicherheitsfixes nur über Upgrade auf `0.14.x` | Enthält nur `ADR-0018` P0 (ohne Key-Rotation, Widerrufsliste, 3D-PPWR & Audit-Log) |
| `0.11.x` | ⚠️ Sicherheitsfixes nur über Upgrade auf `0.14.x` | Enthält noch offene `ADR-0018` P0-Befunde (`CRADIPA_PROXY_ALLOWLIST`, Nonce-Cap, Concurrency-Limit) |
| `< 0.11.0` | ❌ Nicht unterstützt | Vor-Härtungs-Stände (inkl. `ERR-0006` vor `0.11.0`) |

---

## 2. Schwachstellen melden (Responsible Disclosure & CRA Art. 14)

Bitte melden Sie potenzielle Sicherheitslücken **nicht** über öffentliche GitHub Issues, sondern vertraulich über **GitHub Private Vulnerability Reporting** (*Security → Advisories → Report a vulnerability*) im Repository `WPreier/CRADiPa`.

- **Erstbestätigung:** innerhalb von **24 Stunden** (ausgerichtet an CRA Art. 14 Frühwarnfrist)
- **Qualifizierte Bewertung & Schweregrad (CVSS/OpenVEX):** innerhalb von **72 Stunden**
- **Abhilfe / Patch & Offenlegung:** innerhalb von **14 Tagen** bzw. koordiniert nach Behebung; bei aktiv ausgenutzten Schwachstellen erfolgt eine Meldung gemäß ENISA SRP (`cradipa-monitor` unterstützt das ENISA-SRP-Entwurfsformat).

---

## 3. Eingebaute Sicherheits-Garantien

1. **Speichersicherheit ohne Ausnahme:** Workspace-weites `#![forbid(unsafe_code)]` und `clippy::pedantic -D warnings`.
2. **Fail-Closed-Standardverhalten (`CR-01` / `CR-02`):**
   - `cradipa-edge` verweigert den Start (`validate_startup_security`), sobald `CRADIPA_ENV=production` aktiv ist oder `CRADIPA_BIND` keine Loopback-Adresse ist, ohne dass `CRADIPA_HMAC_CLIENTS` konfiguriert wurde (`CR-01`).
   - Im Produktionsmodus (`CRADIPA_ENV=production`) ist zusätzlich ein expliziter `CRADIPA_ISSUER_SEED_HEX` (64 Hex-Zeichen) zwingend erforderlich — der Entwicklungs-Seed-Fallback ist dort gesperrt (`CR-02`).
3. **Kryptografische Authentifizierung, Schlüsselrotation & Widerruf (`SD-01` & `ADR-0018` P2):**
   - `PPC-CRADIPA-v1` & `PPC-SIGNER-v1` (HMAC-SHA256, zeitkonstanter Vergleich, ≥ 32 Byte Secret-Minimum, ±120 s Zeitfenster `PPC-Zeit`, 32-Hex-Einmal-Nonce `PPC-Nonce`, überlaufsichere Zeitdifferenz via `abs_diff`, Replay-Cache mit hartem Limit von 8192 Einträgen je Verifier).
   - Bei gesetztem `CRADIPA_HMAC_CLIENTS` schützt die Middleware alle privaten Routen außer `GET /health` und dem eigenständig per Shopify-HMAC geschützten `POST /api/v1/webhooks/shopify` (inkl. Body-Größenlimit `MAX_SIGNED_BODY_BYTES`).
   - Ed25519 SD-JWT (RFC 9901) mit `alg=none`-Schutz, **`Ed25519KeyRingVerifier`** (Grace-Period-Rotation über `CRADIPA_ISSUER_PREVIOUS_PUBLIC_KEYS_HEX`), **`RevocationStatusList`** (`/api/v1/attestations/revoke`, `/api/v1/status-list`; sperrt auch abgeleitete selektive Präsentationen), EUBW/`did:web`-Widerrufsprüfung und Offline-WASM-/CLI-Verifikation (`cradipa-wasm`, `cradipa-verify`).
4. **Sichere Netzwerk-, Last- & Parser-Grenzen (`HttpExternalProxy`, 3D-PPWR & Fuzzing):**
   - Strikte Host-/CIDR-Freigabeliste (`CRADIPA_PROXY_ALLOWLIST`, Standard ausschließlich Loopback `127.0.0.1,::1`), CRLF-Header-Prüfung, 5-Sekunden-Timeout, 4-MiB-Antwortlimit, kein automatisches Redirect-Folgen, Ablehnung ungeschützter Direkt-`https://`-Aufrufe ohne lokalen TLS/mTLS-Sidecar (`ADR-0008`), Concurrency-Semaphoren mit HTTP `429` bei Überlast (max. 2 parallele ZK-Proofs, 1 PPCShop-Sync).
   - 3 deterministische Adversarial-Fuzz-Suites (`crates/cradipa-edge/tests/adversarial_fuzz_test.rs`) garantieren panikfreies Parsing aller externen Eingaben (GTIN, CSV, CCE, HMAC, Proxy-URLs, SD-JWT, ZK, CycloneDX, OpenVEX, 3D-PPWR, EPR-Exporter, KeyRing & Revocation).
   - Revisionssicheres `AuditLogEntry` in allen Vault-Adaptern, 10-Jahres-Archiv-CLI (`cradipa-edge backup` / `restore` mit Fail-Closed-`SHA256SUMS.txt`), Vault-Dateirechte-Startprüfung, Graceful Shutdown und strikte CSP (`style-src 'self'; script-src 'self'`) in allen Web-UIs.
5. **Supply-Chain- & Release-Integrität (`WP 4.2`):**
   - `deny.toml` (`cargo-deny`) prüft in jedem CI-Lauf RustSec-Advisories, Lizenzen (kein GPL/AGPL) und Quellen (nur `crates.io`).
   - Deterministische, selbstgeprüfte CycloneDX-1.6-SBOM (`sbom/cradipa-cyclonedx-1.6.json`, BSI TR-03183-2, 140 Komponenten).
   - Reproduzierbare Tag-Releases (`.github/workflows/release.yml`) mit `cargo --locked` und `SHA256SUMS.txt`.

---

## 4. Aktuelles Sicherheitsprotokoll

Das vollständige, versionierte Audit- und Verifikationsprotokoll befindet sich unter:
- **[Sicherheits- & Prüfprotokoll `v0.14.0` (DE)](docs/security/sicherheitsprotokoll-v0.14.0.md)** · **[Security & Verification Protocol `v0.14.0` (EN)](docs/en/security/security-protocol-v0.14.0.md)**
- Vorversionen: [`v0.13.0`](docs/security/sicherheitsprotokoll-v0.13.0.md) · [`v0.11.0`](docs/security/sicherheitsprotokoll-v0.11.0.md)

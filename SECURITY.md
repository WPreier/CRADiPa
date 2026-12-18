<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# Sicherheitsrichtlinie (`SECURITY.md`)

> **Projekt:** CRADiPa (`WPreier/CRADiPa`) · **Version:** `v0.12.0` · **Stand:** 2026-12-18
> **Co-Autoren:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)

CRADiPa setzt die Anforderungen des **EU Cyber Resilience Act (EU 2024/2847)** nicht nur für Webshop-Produkte um, sondern wendet sie konsequent auf sich selbst an (*Dogfooding*).

---

## 1. Unterstützte Versionen

| Version | Sicherheits-Updates | Status |
| :--- | :---: | :--- |
| **`0.12.x`** | ✅ Aktiv unterstützt | Proxy-Freigabeliste und Lastgrenzen gemäß README und Changelog |
| `0.11.x` | Upgrade auf `0.12.x` empfohlen | Vorversion (mit `HttpExternalProxy`, `cargo-deny`, Adversarial Fuzzing & reproduzierbaren Releases) |
| `0.10.x` | ⚠️ Sicherheitsfixes nur über Upgrade auf `0.12.x` | Enthält `ERR-0006` (`i64`-Überlauf bei extremen Zeitstempeln in `Sd01HmacVerifier`, behoben ab `0.11.0`) |
| `< 0.10.0` | ❌ Nicht unterstützt | Vor-Härtungs-Stände |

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
3. **Kryptografische Authentifizierung (`SD-01`):**
   - `PPC-CRADIPA-v1` & `PPC-SIGNER-v1` (HMAC-SHA256, zeitkonstanter Vergleich, ≥ 32 Byte Secret-Minimum, ±120 s Zeitfenster `PPC-Zeit`, 32-Hex-Einmal-Nonce `PPC-Nonce`, überlaufsichere Zeitdifferenz via `abs_diff`, Replay-Cache je Client).
   - Bei gesetztem `CRADIPA_HMAC_CLIENTS` schützt die Middleware alle Routen außer `GET /health` und dem eigenständig per Shopify-HMAC geschützten `POST /api/v1/webhooks/shopify` (inkl. Body-Größenlimit `MAX_SIGNED_BODY_BYTES`).
   - Ed25519 SD-JWT (RFC 9901) mit `alg=none`-Schutz, EUBW/`did:web`-Widerrufsprüfung und Offline-WASM-/CLI-Verifikation (`cradipa-wasm`, `cradipa-verify`).
4. **Sichere Netzwerk- & Parser-Grenzen (`HttpExternalProxy` & Fuzzing):**
   - Strikte CRLF-Header-Prüfung, 5-Sekunden-Timeout, 4-MiB-Antwortlimit, kein automatisches Redirect-Folgen, Ablehnung ungeschützter Direkt-`https://`-Aufrufe ohne lokalen TLS/mTLS-Sidecar (`ADR-0008`).
   - Deterministische Adversarial-Fuzz-Suite (`crates/cradipa-edge/tests/adversarial_fuzz_test.rs`) garantiert panikfreies Parsing aller externen Eingaben.
5. **Supply-Chain- & Release-Integrität (`WP 4.2`):**
   - `deny.toml` (`cargo-deny`) prüft in jedem CI-Lauf RustSec-Advisories, Lizenzen (kein GPL/AGPL) und Quellen (nur `crates.io`).
   - Deterministische, selbstgeprüfte CycloneDX-1.6-SBOM (`sbom/cradipa-cyclonedx-1.6.json`, BSI TR-03183-2).
   - Reproduzierbare Tag-Releases (`.github/workflows/release.yml`) mit `cargo --locked` und `SHA256SUMS.txt`.

---

## 4. Aktuelles Sicherheitsprotokoll

Das vollständige, versionierte Audit- und Verifikationsprotokoll befindet sich unter:
- **[Sicherheits- & Prüfprotokoll `v0.11.0`](docs/security/sicherheitsprotokoll-v0.11.0.md)**

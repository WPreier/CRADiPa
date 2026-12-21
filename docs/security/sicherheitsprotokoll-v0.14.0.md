<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# CRADiPa Sicherheits- & Prüfprotokoll `v0.14.0`

> 🌐 **Sprache / Language:** **Deutsch** · [English](../en/security/security-protocol-v0.14.0.md)  
> **Release:** `WPreier/CRADiPa v0.14.0` · **Plan-Referenz:** `WPreier/CRADiPa-Plan v0.14.0` (`ADR-0018`)  
> **Datum:** 21. Dezember 2026 · **Prüfumfang:** 16 Rust-Crates, **76 lokale Tests (78 inkl. Linux-SQLite-CI)**, `wasm32-unknown-unknown`, CycloneDX-1.6-SBOM (140 Komponenten), vollständige DE/EN-Lokalisierung & DE↔EN-Inhaltsvergleich

---

## 1. Zusammenfassung der Sicherheits-, Funktions- & Sprach-Prüfung (`v0.13.0` -> `v0.14.0`)

Mit `v0.14.0` sind alle im Audit (`ADR-0018`) definierten Pakete **P0, P1 und P2** weiterhin vollständig aktiv und zusätzlich die **komplette Zweisprachigkeit (Deutsch & Englisch)** in Software, API, CLI, Web-UI und Dokumentation sowie die **vollständige Konsistenz- und Paritätsprüfung** umgesetzt:

| Bereich | Maßnahme (`ADR-0018` / `CR-01`..`CR-09` / `v0.14.0`) | Status | Nachweis |
| :--- | :--- | :---: | :--- |
| **Zweisprachige API, Policy & CLI (DE/EN)** | `?lang=de\|en` + `Accept-Language` in `cradipa-edge`, `localize_policy_decision` für alle 26 EU-Regeln, `ppwr_art45_ar_warning_localized`, MCP `params.lang`, `body_en`-Fix in `/supplier-request`, `--lang de\|en` / `CRADIPA_LANG` | ✅ Umgesetzt | `cradipa-policy`: `localizes_policy_findings_to_english_while_preserving_german`; `cradipa-edge`: `edge_supports_bilingual_de_and_en_responses` |
| **Zweisprachige Web-UIs unter strikter CSP** | Interaktiver `DE \| EN`-Umschalter in `<cradipa-passport>` & `web/edge-dashboard/` bei 0 Inline-`<style>` / 0 Inline-`<script>` (`style-src 'self'; script-src 'self'`, WCAG 2.1 AA) | ✅ Umgesetzt | `web/passport-widget/` & `web/edge-dashboard/` |
| **Kryptografie & Rotation** | `Ed25519KeyRingVerifier` (`kid`-Routing für aktiven + Grace-Period-Schlüssel via `CRADIPA_ISSUER_PREVIOUS_PUBLIC_KEYS_HEX`) | ✅ Umgesetzt | `cradipa-crypto`: `keyring_supports_grace_period_rotation_and_enforces_revocation_across_presentations` |
| **Widerruf (Revocation)** | `RevocationStatusList` (`POST /api/v1/attestations/revoke`, `GET /api/v1/status-list`), sperrt automatisch abgeleitete SD-JWT-Präsentationen | ✅ Umgesetzt | `cradipa-edge`: `revokes_attestation_blocks_reverification_and_exposes_openmetrics` |
| **Datenintegrität & 10-Jahres-Archiv** | `cradipa-edge backup` / `restore` mit Fail-Closed-Prüfung über `SHA256SUMS.txt` (CRA Art. 13 Abs. 13, PLD 2024/2853) | ✅ Umgesetzt | `cradipa-edge`: `backup_and_restore_roundtrip_verifies_sha256_and_detects_tampering` |
| **Revisionssicherheit** | `AuditLogEntry` in `InMemoryVault`, `JsonFileVault` & `SqliteVault` (Migration `v3`) + `GET /api/v1/audit-log` | ✅ Umgesetzt | `cradipa-vault` & `cradipa-edge`: `human_approval_clears_trust_001_writes_audit_log_and_generates_supplier_request` |
| **Proxy-SSRF & DoS-Limits** | `CRADIPA_PROXY_ALLOWLIST` (Default `127.0.0.1,::1`), Nonce-Cache-Cap `8192`, Concurrency-Semaphoren (HTTP 429) | ✅ Umgesetzt | `cradipa-edge`: `limits_destinations`, `rejects_overload_and_releases_capacity` |
| **Policy-Korrektheit (2027)** | `eu-core-2026.12.2` inkl. `evaluation_date`, `human_approval`-Override (`R-07`), `MACH-2027-01`, `BAT-2027-DD-01`, `AI-ACT-01`, `DATA-ACT-01`, `EMPCO-01/02`, `RED-DA-01` | ✅ Umgesetzt | `cradipa-policy`: 8/8 Tests grün |
| **3D-Geometrie & HTTP-Header** | Exakte 3D-Orthogonal-Packprüfung (`ERR-0008`), RFC-9110-ASCII-Bereinigung für `X-PPWR-Art45-Warning` | ✅ Umgesetzt | `cradipa-ppwr`: `rejects_3d_impossible_multi_item_packing_even_when_volume_fits` |
| **Betrieb & Beobachtbarkeit** | `GET /metrics` (OpenMetrics/Prometheus, SD-01-geschützt), Graceful Shutdown (`CTRL+C`/`SIGTERM`), Vault-Dateirechte-Startwarnung | ✅ Umgesetzt | `cradipa-edge/src/main.rs` & `lib.rs` |
| **Adversarial Fuzzing** | 3 deterministische Fuzz-Suites über GTIN, CSV, CCE, HMAC, Proxy-URLs, SD-JWT, ZK, SBOM, OpenVEX, 3D-PPWR, EPR-Exporter, KeyRing & Revocation | ✅ Umgesetzt | `tests/adversarial_fuzz_test.rs`: 3/3 Tests grün |
| **Versions- & Lizenz-Parität (DE/EN)** | `cargo xtask version-check` (`CR-04`) prüft `Cargo.toml`, `README.md`, `README.en.md`, `CHANGELOG.md` & `CHANGELOG.en.md`; `license-check` prüft alle DE- & EN-Dateien | ✅ Umgesetzt | `xtask/src/main.rs` |

---

## 2. Automatisierte Prüfnachweise (`2026-12-21`)

- `cargo xtask sbom`: `sbom/cradipa-cyclonedx-1.6.json` mit **140 Komponenten** deterministisch erzeugt und durch eigenen BSI-TR-03183-2 Dogfooding-Test bestätigt.
- `cargo xtask check` & `cargo xtask --lang en check`:
  - `license-check`: ✅ bestanden (Apache-2.0 & Co-Autoren in allen `.rs`, `.md`, `.rego`, `.js`, `.css`, `.html` Dateien inkl. aller englischen Spiegeldateien unter `docs/en/` und `*.en.md`)
  - `version-check` (`CR-04`): ✅ bestanden (einheitlich `v0.14.0` in `Cargo.toml`, `README.md`, `README.en.md`, `CHANGELOG.md` & `CHANGELOG.en.md`)
  - `cargo fmt --all -- --check`: ✅ bestanden
  - `cargo clippy --workspace --all-targets -- -D warnings` (`all` + `pedantic`, `unsafe_code = "forbid"`): ✅ 0 Warnungen
  - `cargo test --workspace`: ✅ **76/76 lokale Tests bestanden** (0 Fehler; 78 Tests inkl. Linux-SQLite-CI)
- `cargo check -p cradipa-wasm --target wasm32-unknown-unknown`: ✅ bestanden
- DE ↔ EN Dokumenten- & Paritätsprüfung: dokumentiert im Prüfbericht `CRADiPa-Plan/docs/logs/pruefbericht-v0.14.0-de-en.md` (`audit-report-v0.14.0-de-en.md`).

---

## 3. Ehrliche Abgrenzung: Externe Rest-Hürden vor produktivem `v1.0.0`

Folgende Punkte sind nicht lokal im Code lösbar und bleiben explizit für die nächste Phase (externe Integration & Audit) offen:
1. **Live-Pilotabnahme** gegen echte `PPCShop`- und `ppc-sealservice`-Instanzen (inkl. TLS/mTLS-Sidecar).
2. **Stufe-2b zkVM (`SP1` / `Noir`):** Echte kryptografische Groth16-/UltraHonk-Prover-Toolchain & Prover-Hardware hinter dem bereits fertigen `ZkProverPort`/`ZkVerifierPort`.
3. **Offizielle EU-Live-APIs (2026/2027):** Produktive Zugänge/Sandboxes für EU DPP Registry (EN 18222), EUBW/eIDAS-2.0-LOTL und ENISA SRP Live-Schnittstelle.
4. **Externe Begutachtung:** Unabhängiger Third-Party-Security-Audit, kontinuierliches Linux-`cargo-fuzz`/libFuzzer-Setup sowie juristische Fachprüfung der finalen 2027 harmonisierten Normen (Amtsblatt EU).
5. **Lokale Windows-C++-Toolchain (`ERR-0005`):** Lokale SQLite-Kompilierung (`--features sqlite`) erfordert Visual-Studio-C++-Header; auf Linux-CI läuft `--all-features` bereits bei jedem Push.

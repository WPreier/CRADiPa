# Changelog

Alle wesentlichen Änderungen an der Implementierung von **CRADiPa** werden in dieser Datei dokumentiert.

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

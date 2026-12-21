// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

/**
 * <cradipa-passport> – Zweisprachiges (DE / EN), barrierefreies (WCAG 2.1 AA / BFSG)
 * Storefront Web Component für CRA, Digitalen Produktpass (DPP/ESPR/BatterieVO),
 * PPWR, GPSR, EmpCo/R2R, EU Data Act, EU AI Act und Maschinenverordnung.
 *
 * Härtung (CR-06 & CR-07 / SD-07):
 * - 100 % CSP-konform zu `style-src 'self'`: null Inline-<style>, externes Stylesheet über
 *   `<link rel="stylesheet">` (Attribut `stylesheet-url`, Standard `/assets/cradipa-passport.css`)
 * - 100 % Same-Origin & statisch: lädt statisches JSON über `passport-url` (z. B. `/pass/{gtin}.json`),
 *   niemals direkte Laufzeit-Calls gegen ein internes `cradipa-edge`
 * - Zero-JS / SSR-Fallback: bewahrt statisch gerenderte Light-DOM-Pflichtblöcke über `<slot>`
 * - 100 % Offline-Verifikation im Browser über `cradipa-wasm` (Attribut `wasm-url` + `issuer-public-key-hex`
 *   oder `setWasmVerifier(mod)`), mit reinem JS-Struktur-Inspektor als Fallback – null Tracking, null Cookies
 */

const WIDGET_I18N = {
  de: {
    loading: "Lade EU-Produktpass & Compliance-Nachweis…",
    cross_origin_err: "Cross-Origin-Passabruf ist im statischen CSP-Modus gesperrt (CR-07)",
    load_err: (msg) => `Statischer Produktpass konnte nicht geladen werden (${msg}).`,
    no_data:
      "Keine Compliance-Daten geladen (statisches <code>passport-url</code>-Attribut oder <code>setPassportData(dto)</code> setzen).",
    card_aria: "EU Produkt-Compliance (CRADiPa)",
    tabs_aria: "Compliance-Bereiche",
    badge_green: "EU-Compliance geprüft",
    badge_yellow: "Hinweise / Prüfung offen",
    badge_red: "Achtung: Kritischer Befund",
    tab_dpp: "Produktpass (DPP)",
    tab_cra: "Cybersicherheit (CRA)",
    tab_ppwr: "Verpackung (PPWR)",
    tab_gpsr: "Sicherheit (GPSR)",
    tab_verify: "Krypto & ZK (Offline)",
    footer_prefix: "Bereitgestellt über CRADiPa (Apache 2.0 · Zero-Tracking · Offline-Verifikation) · Zielland:",
    verify_empty: "Bitte zuerst ein SD-JWT-Attestat oder ein ZkProofEnvelope-JSON einfügen.",
    verify_wasm_err: (msg) => `WASM-Prüfung fehlgeschlagen (${msg}).`,
    verify_unknown: "unbekannt",
    verify_zk_note:
      "Für kryptografische Ed25519/ZK-Prüfung im Browser `wasm-url` + `issuer-public-key-hex` setzen oder CLI `cradipa-verify` nutzen.",
    verify_sd_err: "Kein gültiges RFC-9901-SD-JWT-Format",
    verify_sd_note:
      "Für kryptografische Ed25519-Signaturprüfung `wasm-url` + `issuer-public-key-hex` setzen oder CLI `cradipa-verify` nutzen.",
    verify_invalid: (msg) => `Ungültige Eingabe (${msg}).`,
    dpp_bat_yes: (type, repl) => `${type || "Ja"} (Art. 11 entnehmbar: ${repl})`,
    dpp_bat_no: "Keine Batterie enthalten",
    dpp_gs1: "GS1 Digital Link",
    dpp_espr: "ESPR / DPP Status",
    dpp_registry: "EU DPP Registry",
    dpp_not_registered: "Noch nicht registriert",
    dpp_battery: "BatterieVO",
    dpp_eprel: "EPREL-ID",
    dpp_spare_parts: "Ersatzteile",
    dpp_years: "Jahre",
    dpp_warranty: "Haltbarkeitsgarantie (EmpCo)",
    dpp_updates: "Software-Updates (EmpCo)",
    dpp_months: "Monate",
    dpp_repair: "Reparaturinfos (R2R)",
    dpp_data_act: "EU Data Act (IoT)",
    dpp_open_data: "Datenzugang öffnen",
    dpp_connected: "Vernetztes Produkt",
    dpp_qr_aria: "EN 18220 QR-Code für Digitalen Produktpass",
    cra_applicable: "CRA anwendbar",
    cra_yes: "Ja",
    cra_no: "Nein (passives Produkt)",
    cra_class: "Risikoklasse",
    cra_ce: "CE-Kennzeichnung",
    cra_support: "Support-Zeitraum",
    cra_not_set: "Nicht hinterlegt",
    cra_kevs: "Aktive KEVs",
    cra_sbom: "SBOM-Commitment",
    cra_no_hash: "Kein Hash hinterlegt",
    cra_ai_act: "EU AI Act (2024/1689)",
    ppwr_codes: "Materialcodes",
    ppwr_not_recorded: "Noch nicht erfasst",
    ppwr_disposal: "Entsorgung",
    ppwr_fallback_label:
      "Kein spezifischer Länder-Sortierhinweis hinterlegt – kommunale Trennvorgaben beachten.",
    ppwr_country_aria: "Zielland für Entsorgungshinweise wählen",
    ppwr_ship_to: "Lieferland:",
    verify_engine: "Policy-Engine",
    verify_sbom: "SBOM-Commitment",
    verify_no_sbom: "Kein SBOM-Hash hinterlegt",
    verify_mode: "Prüf-Modus",
    verify_mode_wasm: "Offline-Kryptoprüfung im Browser (cradipa-wasm · zero network)",
    verify_mode_js: "Offline-Struktur-Inspektor im Browser (kein Backend-Zugriff)",
    verify_label: "SD-JWT-Attestat oder ZkProofEnvelope (JSON) offline prüfen:",
    verify_placeholder: "SD-JWT (eyJ...~...) oder ZkProofEnvelope JSON hier einfügen...",
    verify_btn: "Offline prüfen",
    gpsr_mfr: "Hersteller",
    gpsr_addr: "Anschrift",
    gpsr_contact: "Kontakt",
    gpsr_eu_rp: "EU-Verantwortlicher",
    gpsr_machinery: "MaschinenVO (2023/1230)",
    gpsr_ce_evidence: "CE-Nachweis:",
    gpsr_digital_manual: "Digitale Anleitung",
    gpsr_no_warnings: "Keine zusätzlichen Warnhinweise hinterlegt.",
    bool_yes: "Ja",
    bool_no: "Nein",
    bool_unknown: "Unbekannt",
  },
  en: {
    loading: "Loading EU Digital Product Passport & compliance evidence…",
    cross_origin_err: "Cross-origin passport fetch is blocked in static CSP mode (CR-07)",
    load_err: (msg) => `Failed to load static product passport (${msg}).`,
    no_data:
      "No compliance data loaded (set static <code>passport-url</code> attribute or call <code>setPassportData(dto)</code>).",
    card_aria: "EU Product Compliance (CRADiPa)",
    tabs_aria: "Compliance Sections",
    badge_green: "EU Compliance Verified",
    badge_yellow: "Notices / Review Open",
    badge_red: "Warning: Critical Finding",
    tab_dpp: "Product Passport (DPP)",
    tab_cra: "Cybersecurity (CRA)",
    tab_ppwr: "Packaging (PPWR)",
    tab_gpsr: "Safety (GPSR)",
    tab_verify: "Crypto & ZK (Offline)",
    footer_prefix: "Powered by CRADiPa (Apache 2.0 · Zero-Tracking · Offline Verification) · Country:",
    verify_empty: "Please paste an SD-JWT attestation or ZkProofEnvelope JSON first.",
    verify_wasm_err: (msg) => `WASM verification failed (${msg}).`,
    verify_unknown: "unknown",
    verify_zk_note:
      "For cryptographic Ed25519/ZK browser verification, set `wasm-url` + `issuer-public-key-hex` or use the `cradipa-verify` CLI.",
    verify_sd_err: "Not a valid RFC 9901 SD-JWT format",
    verify_sd_note:
      "For cryptographic Ed25519 signature verification, set `wasm-url` + `issuer-public-key-hex` or use the `cradipa-verify` CLI.",
    verify_invalid: (msg) => `Invalid input (${msg}).`,
    dpp_bat_yes: (type, repl) => `${type || "Yes"} (Art. 11 removable: ${repl})`,
    dpp_bat_no: "No battery contained",
    dpp_gs1: "GS1 Digital Link",
    dpp_espr: "ESPR / DPP Status",
    dpp_registry: "EU DPP Registry",
    dpp_not_registered: "Not registered yet",
    dpp_battery: "Battery Reg",
    dpp_eprel: "EPREL ID",
    dpp_spare_parts: "Spare Parts",
    dpp_years: "years",
    dpp_warranty: "Durability Warranty (EmpCo)",
    dpp_updates: "Software Updates (EmpCo)",
    dpp_months: "months",
    dpp_repair: "Repair Info (R2R)",
    dpp_data_act: "EU Data Act (IoT)",
    dpp_open_data: "Open data access",
    dpp_connected: "Connected product",
    dpp_qr_aria: "EN 18220 QR Code for Digital Product Passport",
    cra_applicable: "CRA Applicable",
    cra_yes: "Yes",
    cra_no: "No (passive product)",
    cra_class: "Risk Category",
    cra_ce: "CE Marking",
    cra_support: "Support Period",
    cra_not_set: "Not specified",
    cra_kevs: "Active KEVs",
    cra_sbom: "SBOM Commitment",
    cra_no_hash: "No hash recorded",
    cra_ai_act: "EU AI Act (2024/1689)",
    ppwr_codes: "Material Codes",
    ppwr_not_recorded: "Not recorded yet",
    ppwr_disposal: "Disposal",
    ppwr_fallback_label:
      "No country-specific sorting label provided – follow local municipal recycling rules.",
    ppwr_country_aria: "Choose destination country for disposal instructions",
    ppwr_ship_to: "Destination:",
    verify_engine: "Policy Engine",
    verify_sbom: "SBOM Commitment",
    verify_no_sbom: "No SBOM hash recorded",
    verify_mode: "Verification Mode",
    verify_mode_wasm: "Offline browser crypto verification (cradipa-wasm · zero network)",
    verify_mode_js: "Offline browser structure inspector (no backend calls)",
    verify_label: "Verify SD-JWT attestation or ZkProofEnvelope (JSON) offline:",
    verify_placeholder: "Paste SD-JWT (eyJ...~...) or ZkProofEnvelope JSON here...",
    verify_btn: "Verify Offline",
    gpsr_mfr: "Manufacturer",
    gpsr_addr: "Address",
    gpsr_contact: "Contact",
    gpsr_eu_rp: "EU Responsible Person",
    gpsr_machinery: "Machinery Reg (2023/1230)",
    gpsr_ce_evidence: "CE Evidence:",
    gpsr_digital_manual: "Digital Manual",
    gpsr_no_warnings: "No additional safety warnings recorded.",
    bool_yes: "Yes",
    bool_no: "No",
    bool_unknown: "Unknown",
  },
};

export class CradipaPassportElement extends HTMLElement {
  static get observedAttributes() {
    return [
      "gtin",
      "passport-url",
      "stylesheet-url",
      "wasm-url",
      "issuer-public-key-hex",
      "country",
      "lang",
    ];
  }

  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._activeTab = "dpp";
    this._data = null;
    this._error = null;
    this._loading = false;
    this._verifyInput = "";
    this._verifyOutput = null;
    this._wasmVerifier = null;
  }

  _lang() {
    const raw = (
      this.getAttribute("lang") ||
      this._data?.lang ||
      globalThis.document?.documentElement?.lang ||
      "de"
    )
      .trim()
      .toLowerCase();
    return raw.startsWith("en") ? "en" : "de";
  }

  _t() {
    return WIDGET_I18N[this._lang()] || WIDGET_I18N.de;
  }

  connectedCallback() {
    if (this._data) {
      this._render();
    } else if (this._resolvePassportUrl()) {
      void this.refresh();
    } else {
      this._render();
    }
  }

  attributeChangedCallback(name, oldVal, newVal) {
    if (oldVal === newVal || !this.isConnected) return;
    if (name === "country" && this._data) {
      this._applyLocalCountry((newVal || "DE").toUpperCase());
      return;
    }
    if (name === "stylesheet-url" || name === "issuer-public-key-hex" || name === "lang") {
      this._render();
      return;
    }
    if ((name === "passport-url" || name === "gtin") && this._resolvePassportUrl()) {
      void this.refresh();
    }
  }

  /** Setzt ein PublicPassportDto direkt (z. B. für SSR, Tests oder Offline-Demo). */
  setPassportData(dto) {
    this._data = dto;
    this._error = null;
    this._loading = false;
    this._render();
  }

  /** Injiziert ein bereits geladenes `cradipa-wasm`-Verifier-Modul für 100 % Offline-Kryptoprüfung. */
  setWasmVerifier(wasmModule) {
    this._wasmVerifier = wasmModule;
    if (this.isConnected && this._data) {
      this._render();
    }
  }

  _stylesheetUrl() {
    return (this.getAttribute("stylesheet-url") || "/assets/cradipa-passport.css").trim();
  }

  _resolvePassportUrl() {
    const explicit = (this.getAttribute("passport-url") || "").trim();
    if (explicit) return explicit;
    const gtin = (this.getAttribute("gtin") || "").trim();
    if (gtin) return `/pass/${encodeURIComponent(gtin)}.json`;
    return "";
  }

  /** Lädt das statische, datensparsame Pass-JSON ausschließlich von derselben Herkunft (Same-Origin). */
  async refresh() {
    const url = this._resolvePassportUrl();
    if (!url) return;

    const L = this._t();
    this._loading = true;
    this._error = null;
    this._render();

    try {
      const resolved = new URL(url, globalThis.location?.href || "https://localhost/");
      if (globalThis.location?.origin && resolved.origin !== globalThis.location.origin) {
        throw new Error(L.cross_origin_err);
      }
      const res = await fetch(resolved.href, {
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      this._data = await res.json();
      const requestedCountry = (this.getAttribute("country") || "").trim().toUpperCase();
      if (requestedCountry && this._data) {
        this._applyLocalCountry(requestedCountry, false);
      }
    } catch (err) {
      this._error = L.load_err(err.message);
    } finally {
      this._loading = false;
      this._render();
    }
  }

  _applyLocalCountry(nextCountry, shouldRender = true) {
    if (!this._data) return;
    this._data.country_iso2 = nextCountry;
    if (this._data.ppwr) {
      this._data.ppwr.country_sorting_label =
        (this._data.ppwr.all_sorting_labels || {})[nextCountry] || null;
    }
    if (shouldRender) {
      this._render();
    }
  }

  _selectTab(tabId) {
    this._activeTab = tabId;
    this._render();
    const btn = this.shadowRoot.querySelector(`button[data-tab="${tabId}"]`);
    if (btn) btn.focus();
  }

  _stylesheetLinkHtml() {
    return `<link rel="stylesheet" href="${esc(this._stylesheetUrl())}" />`;
  }

  _render() {
    const cssLink = this._stylesheetLinkHtml();
    const L = this._t();
    const lang = this._lang();

    if (this._loading) {
      this.shadowRoot.innerHTML = `${cssLink}<section class="card" aria-busy="true"><p>${esc(L.loading)}</p></section>`;
      return;
    }

    if (this._error) {
      this.shadowRoot.innerHTML = `${cssLink}<section class="card" role="alert"><p>${esc(this._error)}</p><slot></slot></section>`;
      return;
    }

    // Zero-JS / SSR-Fallback: Zeigt statisch gerenderte Pflichtblöcke im Light DOM unverändert an
    if (!this._data) {
      this.shadowRoot.innerHTML = `${cssLink}<slot><section class="card"><p>${L.no_data}</p></section></slot>`;
      return;
    }

    const d = this._data;
    const overall = d.policy_decision?.overall || "yellow";
    const badgeMap = {
      green: ["badge-green", L.badge_green],
      yellow: ["badge-yellow", L.badge_yellow],
      red: ["badge-red", L.badge_red],
    };
    const [badgeCls, badgeTxt] = badgeMap[overall] || badgeMap.yellow;

    const tabs = [
      { id: "dpp", label: L.tab_dpp },
      { id: "cra", label: L.tab_cra },
      { id: "ppwr", label: L.tab_ppwr },
      { id: "gpsr", label: L.tab_gpsr },
      { id: "verify", label: L.tab_verify },
    ];

    const panelHtml = this._renderPanel(d, L);

    this.shadowRoot.innerHTML = `
      ${cssLink}
      <section class="card" aria-label="${esc(L.card_aria)}">
        <header class="header">
          <div>
            <h2 class="title">${esc(d.product_name)}</h2>
            <p class="meta">GTIN: ${esc(d.gtin)}${d.mpn ? ` · MPN: ${esc(d.mpn)}` : ""}</p>
          </div>
          <div class="header-right">
            <div class="lang-toggle" role="group" aria-label="Language / Sprache">
              <button type="button" class="lang-btn" data-lang="de" aria-pressed="${lang === "de"}">DE</button>
              <button type="button" class="lang-btn" data-lang="en" aria-pressed="${lang === "en"}">EN</button>
            </div>
            <span class="badge ${badgeCls}" role="status">${esc(badgeTxt)}</span>
          </div>
        </header>
        <div class="tabs" role="tablist" aria-label="${esc(L.tabs_aria)}">
          ${tabs
            .map(
              (t) => `<button type="button" class="tab" role="tab" data-tab="${t.id}"
                aria-selected="${this._activeTab === t.id}"
                tabindex="${this._activeTab === t.id ? "0" : "-1"}">${esc(t.label)}</button>`
            )
            .join("")}
        </div>
        <div class="panel" role="tabpanel">${panelHtml}</div>
        <footer class="footer">
          ${esc(L.footer_prefix)} <strong>${esc(d.country_iso2)}</strong>
        </footer>
      </section>
    `;

    this.shadowRoot.querySelectorAll("button[data-lang]").forEach((btn) => {
      btn.addEventListener("click", () => {
        this.setAttribute("lang", btn.dataset.lang);
        this._render();
      });
    });

    this.shadowRoot.querySelectorAll("button[data-tab]").forEach((btn) => {
      btn.addEventListener("click", () => this._selectTab(btn.dataset.tab));
      btn.addEventListener("keydown", (ev) => {
        const idx = tabs.findIndex((t) => t.id === this._activeTab);
        if (ev.key === "ArrowRight") {
          ev.preventDefault();
          this._selectTab(tabs[(idx + 1) % tabs.length].id);
        } else if (ev.key === "ArrowLeft") {
          ev.preventDefault();
          this._selectTab(tabs[(idx - 1 + tabs.length) % tabs.length].id);
        }
      });
    });

    this.shadowRoot.querySelectorAll("button[data-country]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const nextCountry = btn.dataset.country;
        this.setAttribute("country", nextCountry);
        this._applyLocalCountry(nextCountry);
      });
    });

    const verifyBtn = this.shadowRoot.querySelector("#cradipa-verify-btn");
    const verifyArea = this.shadowRoot.querySelector("#cradipa-verify-input");
    if (verifyArea) {
      verifyArea.addEventListener("input", () => {
        this._verifyInput = verifyArea.value;
      });
    }
    if (verifyBtn) {
      verifyBtn.addEventListener("click", () => void this._runOfflineBrowserVerify());
    }
  }

  async _ensureWasmVerifier() {
    if (this._wasmVerifier) return this._wasmVerifier;
    const wasmUrl = (this.getAttribute("wasm-url") || "").trim();
    if (!wasmUrl) return null;
    try {
      const resolved = new URL(wasmUrl, globalThis.location?.href || "https://localhost/");
      if (globalThis.location?.origin && resolved.origin !== globalThis.location.origin) {
        return null;
      }
      const mod = await import(resolved.href);
      if (typeof mod.default === "function") {
        await mod.default();
      }
      this._wasmVerifier = mod;
      return mod;
    } catch {
      return null;
    }
  }

  async _runOfflineBrowserVerify() {
    const L = this._t();
    const raw = (this._verifyInput || "").trim();
    if (!raw) {
      this._verifyOutput = L.verify_empty;
      this._render();
      return;
    }

    const isJsonProof = raw.startsWith("{");
    const pubKeyHex = (this.getAttribute("issuer-public-key-hex") || "").trim();
    const wasm = await this._ensureWasmVerifier();

    // 1. Echte kryptografische 100-%-Offline-Prüfung über cradipa-wasm (Ed25519 / SD-JWT / ZK)
    if (wasm && pubKeyHex) {
      try {
        const rawResult = isJsonProof
          ? wasm.verify_zk_proof_for_browser?.(raw, pubKeyHex)
          : wasm.verify_sd_jwt_for_browser?.(raw, pubKeyHex);
        if (typeof rawResult === "string") {
          this._verifyOutput = JSON.stringify(
            {
              mode: "cradipa-wasm-offline",
              ...JSON.parse(rawResult),
            },
            null,
            2
          );
          this._render();
          return;
        }
      } catch (err) {
        this._verifyOutput = L.verify_wasm_err(err.message);
        this._render();
        return;
      }
    }

    // 2. Fallback: Reiner Browser-Struktur-Inspektor (ohne Netzwerkaufruf, Zero-Tracking)
    try {
      if (isJsonProof) {
        const env = JSON.parse(raw);
        this._verifyOutput = JSON.stringify(
          {
            mode: "offline-browser-inspector",
            proof_system: env.proof_system || L.verify_unknown,
            circuit: env.circuit || L.verify_unknown,
            issuer_did: env.issuer_did || L.verify_unknown,
            program_vkey_sha256: env.program_vkey_sha256 || null,
            public_outputs: env.public_outputs || null,
            note: L.verify_zk_note,
          },
          null,
          2
        );
      } else {
        const parts = raw.split("~").filter(Boolean);
        const jwtSegs = (parts[0] || "").split(".");
        if (jwtSegs.length !== 3) {
          throw new Error(L.verify_sd_err);
        }
        const payload = JSON.parse(decodeBase64Url(jwtSegs[1]));
        const disclosures = parts.slice(1).map((d) => JSON.parse(decodeBase64Url(d)));
        this._verifyOutput = JSON.stringify(
          {
            mode: "offline-sd-jwt-inspector",
            issuer_did: payload.iss,
            gtin: payload.gtin,
            overall: payload.overall,
            policy_pack_version: payload.policy_pack_version,
            disclosed_claims: Object.fromEntries(disclosures.map(([, k, v]) => [k, v])),
            total_sd_hashes: (payload._sd || []).length,
            note: L.verify_sd_note,
          },
          null,
          2
        );
      }
    } catch (err) {
      this._verifyOutput = L.verify_invalid(err.message);
    }
    this._render();
  }

  _renderPanel(d, L) {
    if (this._activeTab === "dpp") {
      const bat = d.dpp.contains_battery
        ? L.dpp_bat_yes(d.dpp.battery_type, fmtBool(d.dpp.user_replaceable_art11, L))
        : L.dpp_bat_no;
      const empco = d.empco;
      const dataAct = d.data_act;
      return `
        <div class="grid">
          <dl>
            <dt>${esc(L.dpp_gs1)}</dt><dd><a href="${esc(d.gs1_digital_link)}" rel="noopener noreferrer">${esc(d.gs1_digital_link)}</a></dd>
            <dt>${esc(L.dpp_espr)}</dt><dd>${esc(d.dpp.espr_scope)}</dd>
            <dt>${esc(L.dpp_registry)}</dt><dd>${esc(d.dpp.eu_dpp_registry_uid || L.dpp_not_registered)}</dd>
            <dt>${esc(L.dpp_battery)}</dt><dd>${esc(bat)}</dd>
            ${d.dpp.eprel_id ? `<dt>${esc(L.dpp_eprel)}</dt><dd>${esc(d.dpp.eprel_id)}</dd>` : ""}
            ${d.dpp.spare_parts_years ? `<dt>${esc(L.dpp_spare_parts)}</dt><dd>${esc(String(d.dpp.spare_parts_years))} ${esc(L.dpp_years)}</dd>` : ""}
            ${empco?.warranty_label_months ? `<dt>${esc(L.dpp_warranty)}</dt><dd>${esc(String(empco.warranty_label_months))} ${esc(L.dpp_months)}</dd>` : ""}
            ${empco?.software_update_period_months ? `<dt>${esc(L.dpp_updates)}</dt><dd>${esc(String(empco.software_update_period_months))} ${esc(L.dpp_months)}</dd>` : ""}
            ${empco?.repair_info_uri ? `<dt>${esc(L.dpp_repair)}</dt><dd><a href="${esc(empco.repair_info_uri)}" rel="noopener noreferrer">${esc(empco.repair_info_uri)}</a></dd>` : ""}
            ${dataAct?.connected_product ? `<dt>${esc(L.dpp_data_act)}</dt><dd>${dataAct.user_data_access_uri ? `<a href="${esc(dataAct.user_data_access_uri)}" rel="noopener noreferrer">${esc(L.dpp_open_data)}</a>` : esc(L.dpp_connected)}${dataAct.data_storage_location ? ` (${esc(dataAct.data_storage_location)})` : ""}</dd>` : ""}
          </dl>
          <div class="qr" aria-label="${esc(L.dpp_qr_aria)}">${d.qr_svg || ""}</div>
        </div>
      `;
    }

    if (this._activeTab === "cra") {
      const findings = (d.policy_decision?.findings || [])
        .filter((f) => f.regulation.includes("CRA") || f.regulation.includes("AI_ACT") || f.regulation.includes("AI-ACT") || f.regulation.includes("RED"))
        .map((f) => `<li><strong>${esc(f.rule_id)}:</strong> ${esc(f.message)}</li>`)
        .join("");
      return `
        <dl>
          <dt>${esc(L.cra_applicable)}</dt><dd>${d.cra.applicable ? esc(L.cra_yes) : esc(L.cra_no)}</dd>
          <dt>${esc(L.cra_class)}</dt><dd>${esc(d.cra.category)}</dd>
          <dt>${esc(L.cra_ce)}</dt><dd>${fmtBool(d.cra.ce_marked, L)}</dd>
          <dt>${esc(L.cra_support)}</dt><dd>${esc(d.cra.support_period_end || L.cra_not_set)}</dd>
          <dt>${esc(L.cra_kevs)}</dt><dd>${esc(String(d.cra.active_exploited_cves))}</dd>
          <dt>${esc(L.cra_sbom)}</dt><dd><code>${esc(d.cra.sbom_commitment_sha256 ? `${d.cra.sbom_commitment_sha256.slice(0, 16)}…` : L.cra_no_hash)}</code></dd>
          ${d.ai_act_scope && d.ai_act_scope !== "none" ? `<dt>${esc(L.cra_ai_act)}</dt><dd>${esc(d.ai_act_scope)}</dd>` : ""}
        </dl>
        ${findings ? `<ul>${findings}</ul>` : ""}
      `;
    }

    if (this._activeTab === "ppwr") {
      const codes = (d.ppwr.material_codes || []).join(", ") || L.ppwr_not_recorded;
      const label = d.ppwr.country_sorting_label || L.ppwr_fallback_label;
      const countries = ["DE", "AT", "FR", "IT", "ES", "NL", "BE", "PL", "SE", "DK", "GR"];
      return `
        <dl>
          <dt>${esc(L.ppwr_codes)}</dt><dd>${esc(codes)}</dd>
          <dt>${esc(L.ppwr_disposal)} (${esc(d.country_iso2)})</dt><dd>${esc(label)}</dd>
        </dl>
        <div class="country-bar" aria-label="${esc(L.ppwr_country_aria)}">
          <span>${esc(L.ppwr_ship_to)}</span>
          ${countries
            .map(
              (c) => `<button type="button" class="country-btn" data-country="${c}"
                aria-pressed="${d.country_iso2 === c}">${c}</button>`
            )
            .join("")}
        </div>
      `;
    }

    if (this._activeTab === "verify") {
      const hasWasm = Boolean(this._wasmVerifier || this.getAttribute("wasm-url"));
      const modeText = hasWasm ? L.verify_mode_wasm : L.verify_mode_js;
      return `
        <dl>
          <dt>${esc(L.verify_engine)}</dt><dd><code>${esc(d.policy_decision?.engine_id || "regorus")}</code> (${esc(d.policy_decision?.policy_pack_version || "eu-core")})</dd>
          <dt>${esc(L.verify_sbom)}</dt><dd><code>${esc(d.cra.sbom_commitment_sha256 || L.verify_no_sbom)}</code></dd>
          <dt>${esc(L.verify_mode)}</dt><dd>${esc(modeText)}</dd>
        </dl>
        <div class="verify-box">
          <label for="cradipa-verify-input"><strong>${esc(L.verify_label)}</strong></label>
          <textarea id="cradipa-verify-input" class="verify-textarea" placeholder="${esc(L.verify_placeholder)}">${esc(this._verifyInput)}</textarea>
          <button id="cradipa-verify-btn" class="verify-btn" type="button">${esc(L.verify_btn)}</button>
          ${this._verifyOutput ? `<pre class="verify-result" role="status">${esc(this._verifyOutput)}</pre>` : ""}
        </div>
      `;
    }

    const warnings = (d.gpsr.warnings || []).map((w) => `<li>${esc(w)}</li>`).join("");
    const mach = d.machinery;
    return `
      <dl>
        <dt>${esc(L.gpsr_mfr)}</dt><dd>${esc(d.gpsr.manufacturer_name)} (${esc(d.gpsr.manufacturer_country)})</dd>
        ${d.gpsr.manufacturer_address ? `<dt>${esc(L.gpsr_addr)}</dt><dd>${esc(d.gpsr.manufacturer_address)}</dd>` : ""}
        ${d.gpsr.manufacturer_contact ? `<dt>${esc(L.gpsr_contact)}</dt><dd>${esc(d.gpsr.manufacturer_contact)}</dd>` : ""}
        ${
          d.gpsr.eu_responsible_name
            ? `<dt>${esc(L.gpsr_eu_rp)}</dt><dd>${esc(d.gpsr.eu_responsible_name)}${d.gpsr.eu_responsible_contact ? ` (${esc(d.gpsr.eu_responsible_contact)})` : ""}</dd>`
            : ""
        }
        ${
          mach?.applicable
            ? `<dt>${esc(L.gpsr_machinery)}</dt><dd>${esc(L.gpsr_ce_evidence)} ${fmtBool(mach.ce_evidence_available, L)}${mach.digital_manual_uri ? ` · <a href="${esc(mach.digital_manual_uri)}" rel="noopener noreferrer">${esc(L.gpsr_digital_manual)}</a>` : ""}</dd>`
            : ""
        }
      </dl>
      ${warnings ? `<ul>${warnings}</ul>` : `<p>${esc(L.gpsr_no_warnings)}</p>`}
    `;
  }
}

function fmtBool(v, L) {
  if (v === true) return L.bool_yes;
  if (v === false) return L.bool_no;
  return L.bool_unknown;
}

function esc(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function decodeBase64Url(input) {
  const padded = input.replaceAll("-", "+").replaceAll("_", "/");
  const mod = padded.length % 4;
  const normalized = mod ? padded + "=".repeat(4 - mod) : padded;
  return atob(normalized);
}

if (!customElements.get("cradipa-passport")) {
  customElements.define("cradipa-passport", CradipaPassportElement);
}

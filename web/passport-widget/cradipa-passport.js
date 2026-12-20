// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

/**
 * <cradipa-passport> – Barrierefreies (WCAG 2.1 AA / BFSG) Storefront Web Component
 * für CRA, Digitalen Produktpass (DPP/ESPR/BatterieVO), PPWR und GPSR.
 *
 * Härtung (CR-06 & CR-07 / SD-07):
 * - 100 % CSP-konform zu `style-src 'self'`: null Inline-<style>, externes Stylesheet über
 *   `<link rel="stylesheet">` (Attribut `stylesheet-url`, Standard `/assets/cradipa-passport.css`)
 * - 100 % Same-Origin & statisch: lädt statisches JSON über `passport-url` (z. B. `/pass/{gtin}.json`,
 *   zur Build-Zeit erzeugt von `ppc-sitegen`), niemals direkte Laufzeit-Calls gegen ein internes `cradipa-edge`
 * - Zero-JS / SSR-Fallback: bewahrt statisch gerenderte Light-DOM-Pflichtblöcke über `<slot>`
 * - 100 % Offline-Verifikation im Browser über `cradipa-wasm` (Attribut `wasm-url` + `issuer-public-key-hex`
 *   oder `setWasmVerifier(mod)`), mit reinem JS-Struktur-Inspektor als Fallback – null Tracking, null Cookies
 */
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
    if (name === "stylesheet-url" || name === "issuer-public-key-hex") {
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

    this._loading = true;
    this._error = null;
    this._render();

    try {
      const resolved = new URL(url, globalThis.location?.href || "https://localhost/");
      if (globalThis.location?.origin && resolved.origin !== globalThis.location.origin) {
        throw new Error("Cross-Origin-Passabruf ist im statischen CSP-Modus gesperrt (CR-07)");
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
      this._error = `Statischer Produktpass konnte nicht geladen werden (${err.message}).`;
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

    if (this._loading) {
      this.shadowRoot.innerHTML = `${cssLink}<section class="card" aria-busy="true"><p>Lade EU-Produktpass &amp; Compliance-Nachweis…</p></section>`;
      return;
    }

    if (this._error) {
      this.shadowRoot.innerHTML = `${cssLink}<section class="card" role="alert"><p>${esc(this._error)}</p><slot></slot></section>`;
      return;
    }

    // Zero-JS / SSR-Fallback: Zeigt statisch gerenderte Pflichtblöcke im Light DOM unverändert an
    if (!this._data) {
      this.shadowRoot.innerHTML = `${cssLink}<slot><section class="card"><p>Keine Compliance-Daten geladen (statisches <code>passport-url</code>-Attribut oder <code>setPassportData(dto)</code> setzen).</p></section></slot>`;
      return;
    }

    const d = this._data;
    const overall = d.policy_decision?.overall || "yellow";
    const badgeMap = {
      green: ["badge-green", "EU-Compliance geprüft"],
      yellow: ["badge-yellow", "Hinweise / Prüfung offen"],
      red: ["badge-red", "Achtung: Kritischer Befund"],
    };
    const [badgeCls, badgeTxt] = badgeMap[overall] || badgeMap.yellow;

    const tabs = [
      { id: "dpp", label: "Produktpass (DPP)" },
      { id: "cra", label: "Cybersicherheit (CRA)" },
      { id: "ppwr", label: "Verpackung (PPWR)" },
      { id: "gpsr", label: "Sicherheit (GPSR)" },
      { id: "verify", label: "Krypto & ZK (Offline)" },
    ];

    const panelHtml = this._renderPanel(d);

    this.shadowRoot.innerHTML = `
      ${cssLink}
      <section class="card" aria-label="EU Produkt-Compliance (CRADiPa)">
        <header class="header">
          <div>
            <h2 class="title">${esc(d.product_name)}</h2>
            <p class="meta">GTIN: ${esc(d.gtin)}${d.mpn ? ` · MPN: ${esc(d.mpn)}` : ""}</p>
          </div>
          <span class="badge ${badgeCls}" role="status">${esc(badgeTxt)}</span>
        </header>
        <div class="tabs" role="tablist" aria-label="Compliance-Bereiche">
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
          Bereitgestellt über CRADiPa (Apache 2.0 · Zero-Tracking · Offline-Verifikation) · Zielland: <strong>${esc(d.country_iso2)}</strong>
        </footer>
      </section>
    `;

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
    const raw = (this._verifyInput || "").trim();
    if (!raw) {
      this._verifyOutput = "Bitte zuerst ein SD-JWT-Attestat oder ein ZkProofEnvelope-JSON einfügen.";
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
        this._verifyOutput = `WASM-Prüfung fehlgeschlagen (${err.message}).`;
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
            proof_system: env.proof_system || "unbekannt",
            circuit: env.circuit || "unbekannt",
            issuer_did: env.issuer_did || "unbekannt",
            program_vkey_sha256: env.program_vkey_sha256 || null,
            public_outputs: env.public_outputs || null,
            note: "Für kryptografische Ed25519/ZK-Prüfung im Browser `wasm-url` + `issuer-public-key-hex` setzen oder CLI `cradipa-verify` nutzen.",
          },
          null,
          2
        );
      } else {
        const parts = raw.split("~").filter(Boolean);
        const jwtSegs = (parts[0] || "").split(".");
        if (jwtSegs.length !== 3) {
          throw new Error("Kein gültiges RFC-9901-SD-JWT-Format");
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
            note: "Für kryptografische Ed25519-Signaturprüfung `wasm-url` + `issuer-public-key-hex` setzen oder CLI `cradipa-verify` nutzen.",
          },
          null,
          2
        );
      }
    } catch (err) {
      this._verifyOutput = `Ungültige Eingabe (${err.message}).`;
    }
    this._render();
  }

  _renderPanel(d) {
    if (this._activeTab === "dpp") {
      const bat = d.dpp.contains_battery
        ? `${d.dpp.battery_type || "Ja"} (Art. 11 entnehmbar: ${fmtBool(d.dpp.user_replaceable_art11)})`
        : "Keine Batterie enthalten";
      const empco = d.empco;
      const dataAct = d.data_act;
      return `
        <div class="grid">
          <dl>
            <dt>GS1 Digital Link</dt><dd><a href="${esc(d.gs1_digital_link)}" rel="noopener noreferrer">${esc(d.gs1_digital_link)}</a></dd>
            <dt>ESPR / DPP Status</dt><dd>${esc(d.dpp.espr_scope)}</dd>
            <dt>EU DPP Registry</dt><dd>${esc(d.dpp.eu_dpp_registry_uid || "Noch nicht registriert")}</dd>
            <dt>BatterieVO</dt><dd>${esc(bat)}</dd>
            ${d.dpp.eprel_id ? `<dt>EPREL-ID</dt><dd>${esc(d.dpp.eprel_id)}</dd>` : ""}
            ${d.dpp.spare_parts_years ? `<dt>Ersatzteile</dt><dd>${esc(String(d.dpp.spare_parts_years))} Jahre</dd>` : ""}
            ${empco?.warranty_label_months ? `<dt>Haltbarkeitsgarantie (EmpCo)</dt><dd>${esc(String(empco.warranty_label_months))} Monate</dd>` : ""}
            ${empco?.software_update_period_months ? `<dt>Software-Updates (EmpCo)</dt><dd>${esc(String(empco.software_update_period_months))} Monate</dd>` : ""}
            ${empco?.repair_info_uri ? `<dt>Reparaturinfos (R2R)</dt><dd><a href="${esc(empco.repair_info_uri)}" rel="noopener noreferrer">${esc(empco.repair_info_uri)}</a></dd>` : ""}
            ${dataAct?.connected_product ? `<dt>EU Data Act (IoT)</dt><dd>${dataAct.user_data_access_uri ? `<a href="${esc(dataAct.user_data_access_uri)}" rel="noopener noreferrer">Datenzugang öffnen</a>` : "Vernetztes Produkt"}${dataAct.data_storage_location ? ` (${esc(dataAct.data_storage_location)})` : ""}</dd>` : ""}
          </dl>
          <div class="qr" aria-label="EN 18220 QR-Code für Digitalen Produktpass">${d.qr_svg || ""}</div>
        </div>
      `;
    }

    if (this._activeTab === "cra") {
      const findings = (d.policy_decision?.findings || [])
        .filter((f) => f.regulation.includes("CRA") || f.regulation.includes("AI_ACT") || f.regulation.includes("RED"))
        .map((f) => `<li><strong>${esc(f.rule_id)}:</strong> ${esc(f.message)}</li>`)
        .join("");
      return `
        <dl>
          <dt>CRA anwendbar</dt><dd>${d.cra.applicable ? "Ja" : "Nein (passives Produkt)"}</dd>
          <dt>Risikoklasse</dt><dd>${esc(d.cra.category)}</dd>
          <dt>CE-Kennzeichnung</dt><dd>${fmtBool(d.cra.ce_marked)}</dd>
          <dt>Support-Zeitraum</dt><dd>${esc(d.cra.support_period_end || "Nicht hinterlegt")}</dd>
          <dt>Aktive KEVs</dt><dd>${esc(String(d.cra.active_exploited_cves))}</dd>
          <dt>SBOM-Commitment</dt><dd><code>${esc(d.cra.sbom_commitment_sha256 ? `${d.cra.sbom_commitment_sha256.slice(0, 16)}…` : "Kein Hash hinterlegt")}</code></dd>
          ${d.ai_act_scope && d.ai_act_scope !== "none" ? `<dt>EU AI Act (2024/1689)</dt><dd>${esc(d.ai_act_scope)}</dd>` : ""}
        </dl>
        ${findings ? `<ul>${findings}</ul>` : ""}
      `;
    }

    if (this._activeTab === "ppwr") {
      const codes = (d.ppwr.material_codes || []).join(", ") || "Noch nicht erfasst";
      const label =
        d.ppwr.country_sorting_label ||
        "Kein spezifischer Länder-Sortierhinweis hinterlegt – kommunale Trennvorgaben beachten.";
      const countries = ["DE", "AT", "FR", "IT", "ES", "NL", "BE", "PL", "SE", "DK", "GR"];
      return `
        <dl>
          <dt>Materialcodes</dt><dd>${esc(codes)}</dd>
          <dt>Entsorgung (${esc(d.country_iso2)})</dt><dd>${esc(label)}</dd>
        </dl>
        <div class="country-bar" aria-label="Zielland für Entsorgungshinweise wählen">
          <span>Lieferland:</span>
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
      const modeText = hasWasm
        ? "Offline-Kryptoprüfung im Browser (cradipa-wasm · zero network)"
        : "Offline-Struktur-Inspektor im Browser (kein Backend-Zugriff)";
      return `
        <dl>
          <dt>Policy-Engine</dt><dd><code>${esc(d.policy_decision?.engine_id || "regorus")}</code> (${esc(d.policy_decision?.policy_pack_version || "eu-core")})</dd>
          <dt>SBOM-Commitment</dt><dd><code>${esc(d.cra.sbom_commitment_sha256 || "Kein SBOM-Hash hinterlegt")}</code></dd>
          <dt>Prüf-Modus</dt><dd>${esc(modeText)}</dd>
        </dl>
        <div class="verify-box">
          <label for="cradipa-verify-input"><strong>SD-JWT-Attestat oder ZkProofEnvelope (JSON) offline prüfen:</strong></label>
          <textarea id="cradipa-verify-input" class="verify-textarea" placeholder="SD-JWT (eyJ...~...) oder ZkProofEnvelope JSON hier einfügen...">${esc(this._verifyInput)}</textarea>
          <button id="cradipa-verify-btn" class="verify-btn" type="button">Offline prüfen</button>
          ${this._verifyOutput ? `<pre class="verify-result" role="status">${esc(this._verifyOutput)}</pre>` : ""}
        </div>
      `;
    }

    const warnings = (d.gpsr.warnings || []).map((w) => `<li>${esc(w)}</li>`).join("");
    const mach = d.machinery;
    return `
      <dl>
        <dt>Hersteller</dt><dd>${esc(d.gpsr.manufacturer_name)} (${esc(d.gpsr.manufacturer_country)})</dd>
        ${d.gpsr.manufacturer_address ? `<dt>Anschrift</dt><dd>${esc(d.gpsr.manufacturer_address)}</dd>` : ""}
        ${d.gpsr.manufacturer_contact ? `<dt>Kontakt</dt><dd>${esc(d.gpsr.manufacturer_contact)}</dd>` : ""}
        ${
          d.gpsr.eu_responsible_name
            ? `<dt>EU-Verantwortlicher</dt><dd>${esc(d.gpsr.eu_responsible_name)}${d.gpsr.eu_responsible_contact ? ` (${esc(d.gpsr.eu_responsible_contact)})` : ""}</dd>`
            : ""
        }
        ${
          mach?.applicable
            ? `<dt>MaschinenVO (2023/1230)</dt><dd>CE-Nachweis: ${fmtBool(mach.ce_evidence_available)}${mach.digital_manual_uri ? ` · <a href="${esc(mach.digital_manual_uri)}" rel="noopener noreferrer">Digitale Anleitung</a>` : ""}</dd>`
            : ""
        }
      </dl>
      ${warnings ? `<ul>${warnings}</ul>` : "<p>Keine zusätzlichen Warnhinweise hinterlegt.</p>"}
    `;
  }
}

function fmtBool(v) {
  if (v === true) return "Ja";
  if (v === false) return "Nein";
  return "Unbekannt";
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

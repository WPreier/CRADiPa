// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

/**
 * <cradipa-passport> – Barrierefreies (WCAG 2.1 AA / BFSG) Storefront Web Component
 * für CRA, Digitalen Produktpass (DPP/ESPR/BatterieVO), PPWR und GPSR.
 *
 * - Zero Dependencies, Shadow DOM isoliert, keine Cookies, kein Tracking
 * - Austauschbare Datenquelle über Attribut `api-base` (cradipa-edge oder Federation Node)
 *   oder direktes Inline-JSON über `setPassportData(dto)` (Offline/SSR)
 */
export class CradipaPassportElement extends HTMLElement {
  static get observedAttributes() {
    return ["gtin", "api-base", "country", "lang"];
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
  }

  connectedCallback() {
    if (this._data) {
      this._render();
    } else if (this.getAttribute("gtin") && this.getAttribute("api-base")) {
      void this.refresh();
    } else {
      this._render();
    }
  }

  attributeChangedCallback(name, oldVal, newVal) {
    if (oldVal === newVal) return;
    if (this.isConnected && this.getAttribute("gtin") && this.getAttribute("api-base")) {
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

  /** Lädt das öffentliche, datensparsame Attestat vom konfigurierten CRADiPa-API-Endpunkt. */
  async refresh() {
    const gtin = (this.getAttribute("gtin") || "").trim();
    const apiBase = (this.getAttribute("api-base") || "").replace(/\/+$/, "");
    const country = (this.getAttribute("country") || "DE").toUpperCase();
    const lang = (this.getAttribute("lang") || "de").toLowerCase();
    if (!gtin || !apiBase) return;

    this._loading = true;
    this._error = null;
    this._render();

    try {
      const url = `${apiBase}/api/v1/public/passport/${encodeURIComponent(gtin)}?country=${encodeURIComponent(country)}&lang=${encodeURIComponent(lang)}`;
      const res = await fetch(url, { headers: { Accept: "application/json" } });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      this._data = await res.json();
    } catch (err) {
      this._error = `Compliance-Daten konnten nicht geladen werden (${err.message}).`;
    } finally {
      this._loading = false;
      this._render();
    }
  }

  _selectTab(tabId) {
    this._activeTab = tabId;
    this._render();
    const btn = this.shadowRoot.querySelector(`button[data-tab="${tabId}"]`);
    if (btn) btn.focus();
  }

  _render() {
    const style = `
      :host {
        display: block;
        font-family: var(--cradipa-font, system-ui, -apple-system, Segoe UI, Roboto, sans-serif);
        color: #14181f;
        --accent: var(--cradipa-accent, #0b5cab);
        --border: #d5dce4;
        --bg: #ffffff;
        --muted: #4b5563;
      }
      .card {
        border: 1px solid var(--border);
        border-radius: var(--cradipa-radius, 10px);
        background: var(--bg);
        padding: 1rem 1.15rem;
        max-width: 680px;
      }
      .header {
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 0.5rem;
        border-bottom: 1px solid var(--border);
        padding-bottom: 0.75rem;
        margin-bottom: 0.75rem;
      }
      .title { font-size: 1rem; font-weight: 700; margin: 0; }
      .meta { font-size: 0.82rem; color: var(--muted); margin: 0.15rem 0 0; }
      .badge {
        display: inline-flex;
        align-items: center;
        gap: 0.35rem;
        font-size: 0.8rem;
        font-weight: 600;
        padding: 0.25rem 0.65rem;
        border-radius: 999px;
      }
      .badge-green { background: #e6f4ea; color: #137333; }
      .badge-yellow { background: #fef7e0; color: #8a5300; }
      .badge-red { background: #fce8e6; color: #a50e0e; }
      .tabs {
        display: flex;
        flex-wrap: wrap;
        gap: 0.35rem;
        margin-bottom: 0.85rem;
      }
      .tab {
        appearance: none;
        border: 1px solid var(--border);
        background: #f6f8fa;
        color: #14181f;
        padding: 0.42rem 0.72rem;
        border-radius: 6px;
        font-size: 0.84rem;
        font-weight: 600;
        cursor: pointer;
      }
      .tab[aria-selected="true"] {
        background: var(--accent);
        color: #ffffff;
        border-color: var(--accent);
      }
      .tab:focus-visible { outline: 3px solid #1d4ed8; outline-offset: 2px; }
      .panel { font-size: 0.88rem; line-height: 1.48; }
      .grid { display: grid; grid-template-columns: 1fr auto; gap: 1rem; align-items: start; }
      .qr { width: 132px; height: 132px; }
      .qr svg { width: 100%; height: 100%; display: block; }
      dl { margin: 0; display: grid; grid-template-columns: minmax(135px, auto) 1fr; gap: 0.3rem 0.75rem; }
      dt { font-weight: 600; color: var(--muted); }
      dd { margin: 0; }
      ul { margin: 0.4rem 0 0; padding-left: 1.15rem; }
      .country-bar { display: flex; flex-wrap: wrap; gap: 0.35rem; align-items: center; margin-top: 0.6rem; font-size: 0.8rem; }
      .country-btn {
        border: 1px solid var(--border);
        background: #fff;
        padding: 0.18rem 0.5rem;
        border-radius: 4px;
        cursor: pointer;
        font-size: 0.78rem;
      }
      .country-btn[aria-pressed="true"] { background: #14181f; color: #fff; border-color: #14181f; }
      .verify-box { margin-top: 0.75rem; display: grid; gap: 0.5rem; }
      .verify-textarea {
        width: 100%;
        min-height: 78px;
        box-sizing: border-box;
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.78rem;
        padding: 0.45rem;
        border: 1px solid var(--border);
        border-radius: 6px;
      }
      .verify-btn {
        justify-self: start;
        border: 1px solid var(--accent);
        background: var(--accent);
        color: #fff;
        padding: 0.38rem 0.75rem;
        border-radius: 6px;
        font-size: 0.82rem;
        font-weight: 600;
        cursor: pointer;
      }
      .verify-result {
        background: #f6f8fa;
        border: 1px solid var(--border);
        border-radius: 6px;
        padding: 0.55rem 0.7rem;
        font-size: 0.8rem;
        white-space: pre-wrap;
        word-break: break-word;
      }
      .footer { margin-top: 0.8rem; padding-top: 0.55rem; border-top: 1px solid var(--border); font-size: 0.75rem; color: var(--muted); }
      @media (max-width: 520px) { .grid { grid-template-columns: 1fr; } }
    `;

    if (this._loading) {
      this.shadowRoot.innerHTML = `<style>${style}</style><section class="card" aria-busy="true"><p>Lade EU-Produktpass &amp; Compliance-Nachweis…</p></section>`;
      return;
    }

    if (this._error) {
      this.shadowRoot.innerHTML = `<style>${style}</style><section class="card" role="alert"><p>${esc(this._error)}</p></section>`;
      return;
    }

    if (!this._data) {
      this.shadowRoot.innerHTML = `<style>${style}</style><section class="card"><p>Keine Compliance-Daten geladen (Attribut <code>gtin</code> &amp; <code>api-base</code> setzen).</p></section>`;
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
      { id: "verify", label: "Krypto & ZK" },
    ];

    const panelHtml = this._renderPanel(d);

    this.shadowRoot.innerHTML = `
      <style>${style}</style>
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
          Bereitgestellt über CRADiPa (Apache 2.0 · Zero-Tracking) · Zielland: <strong>${esc(d.country_iso2)}</strong>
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
        if (!this.getAttribute("api-base") && this._data) {
          this._data.country_iso2 = nextCountry;
          this._data.ppwr.country_sorting_label =
            (this._data.ppwr.all_sorting_labels || {})[nextCountry] || null;
          this._render();
        }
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
      verifyBtn.addEventListener("click", () => void this._runBrowserVerify());
    }
  }

  async _runBrowserVerify() {
    const raw = (this._verifyInput || "").trim();
    if (!raw) {
      this._verifyOutput = "Bitte zuerst ein SD-JWT-Attestat oder ein ZkProofEnvelope-JSON einfügen.";
      this._render();
      return;
    }

    const apiBase = (this.getAttribute("api-base") || "").replace(/\/+$/, "");
    const isJsonProof = raw.startsWith("{");

    if (apiBase) {
      try {
        const endpoint = isJsonProof
          ? `${apiBase}/api/v1/zk/verify`
          : `${apiBase}/api/v1/verify/attestation/trusted`;
        const body = isJsonProof ? raw : JSON.stringify({ token: raw });
        const res = await fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body,
        });
        const parsed = await res.json();
        this._verifyOutput = JSON.stringify(parsed, null, 2);
      } catch (err) {
        this._verifyOutput = `Live-Prüfung fehlgeschlagen (${err.message}).`;
      }
      this._render();
      return;
    }

    // Offline-Strukturprüfung direkt im Browser (ohne Server, Zero-Tracking)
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
            note: "Für kryptografische Ed25519/ZK-Signaturprüfung api-base auf cradipa-edge setzen oder CLI cradipa-verify nutzen.",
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
            note: "Für Signatur- & EUBW-Trust-Anchor-Prüfung api-base setzen oder CLI cradipa-verify nutzen.",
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
      return `
        <div class="grid">
          <dl>
            <dt>GS1 Digital Link</dt><dd><a href="${esc(d.gs1_digital_link)}" rel="noopener noreferrer">${esc(d.gs1_digital_link)}</a></dd>
            <dt>ESPR / DPP Status</dt><dd>${esc(d.dpp.espr_scope)}</dd>
            <dt>EU DPP Registry</dt><dd>${esc(d.dpp.eu_dpp_registry_uid || "Noch nicht registriert")}</dd>
            <dt>BatterieVO</dt><dd>${esc(bat)}</dd>
            ${d.dpp.eprel_id ? `<dt>EPREL-ID</dt><dd>${esc(d.dpp.eprel_id)}</dd>` : ""}
            ${d.dpp.spare_parts_years ? `<dt>Ersatzteile</dt><dd>${esc(String(d.dpp.spare_parts_years))} Jahre</dd>` : ""}
          </dl>
          <div class="qr" aria-label="EN 18220 QR-Code für Digitalen Produktpass">${d.qr_svg || ""}</div>
        </div>
      `;
    }

    if (this._activeTab === "cra") {
      const findings = (d.policy_decision?.findings || [])
        .filter((f) => f.regulation.includes("CRA"))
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
      return `
        <dl>
          <dt>Policy-Engine</dt><dd><code>${esc(d.policy_decision?.engine_id || "regorus")}</code> (${esc(d.policy_decision?.policy_pack_version || "eu-core")})</dd>
          <dt>SBOM-Commitment</dt><dd><code>${esc(d.cra.sbom_commitment_sha256 || "Kein SBOM-Hash hinterlegt")}</code></dd>
          <dt>Prüf-Modus</dt><dd>${this.getAttribute("api-base") ? "Live-Verifikation über Edge-API & EUBW-Trust-Anchor" : "Offline-Inspektor (Browser)"}</dd>
        </dl>
        <div class="verify-box">
          <label for="cradipa-verify-input"><strong>SD-JWT-Attestat oder ZkProofEnvelope (JSON) prüfen:</strong></label>
          <textarea id="cradipa-verify-input" class="verify-textarea" placeholder="SD-JWT (eyJ...~...) oder ZkProofEnvelope JSON hier einfügen...">${esc(this._verifyInput)}</textarea>
          <button id="cradipa-verify-btn" class="verify-btn" type="button">Attestat / ZK-Beweis prüfen</button>
          ${this._verifyOutput ? `<pre class="verify-result" role="status">${esc(this._verifyOutput)}</pre>` : ""}
        </div>
      `;
    }

    const warnings = (d.gpsr.warnings || []).map((w) => `<li>${esc(w)}</li>`).join("");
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

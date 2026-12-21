// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

/**
 * Zweisprachiges (DE / EN) lokales KMU-Admin-Dashboard für `cradipa-edge`
 * (strikt CSP-konform, null Inline-Skripte).
 */

const I18N = {
  de: {
    page_title: "CRADiPa Edge – KMU Compliance-Dashboard",
    header_title: "CRADiPa Edge – KMU Compliance-Dashboard",
    header_subtitle:
      "CRA · DPP/ESPR · BatterieVO · PPWR/EPR · GPSR · EmpCo · EU Data Act · AI Act",
    edge_url_label: "Edge-Agent URL",
    btn_connect: "Verbinden & Laden",
    status_disconnected: "Nicht verbunden",
    status_connected: (v, vault) => `Verbunden: v${v} (${vault})`,
    status_offline: (msg) => `Offline (${msg})`,
    sec_skus: "1. Produkt-Compliance-Ampel (SKU-Übersicht)",
    target_country: "Zielland",
    th_product: "Produkt",
    th_status: "Ampel",
    th_findings: "Offene Befunde",
    th_approval: "Freigabe",
    th_actions: "Aktionen",
    sku_empty_hint:
      "Auf „Verbinden & Laden“ klicken, um Produkte vom lokalen Edge-Agent abzurufen.",
    sku_none: "Noch keine Produkte im lokalen Vault gespeichert.",
    sku_load_err: (msg) => `Fehler beim Laden der Produkte: ${msg}`,
    findings_none: "Keine",
    approval_pending: "Ausstehend",
    btn_approve_row: "Freigeben",
    btn_request_row: "Anfrage",
    sec_approve: "2. Dokumentierte Human-Approval-Freigabe (R-07)",
    lbl_approved_by: "Freigegeben durch",
    ph_approved_by: "Name / Rolle",
    lbl_evidence_sha: "Nachweis SHA-256 (optional, z. B. EU-DoC)",
    ph_evidence_sha: "64 Hex-Zeichen",
    lbl_notes: "Notiz",
    ph_notes: "EU-DoC & Support-Frist geprüft",
    btn_save_approval: "Freigabe speichern & im Audit-Log protokollieren",
    approve_failed: (msg) => `Freigabe fehlgeschlagen: ${msg}`,
    sec_supplier: "3. 1-Klick-Lieferantenanfrage (DE / EN)",
    btn_generate_request: "Anfrage generieren",
    supplier_failed: (msg) => `Fehler: ${msg}`,
    sec_enisa: "4. CRA Art. 14 – ENISA-SRP 24h / 72h / 14d Assistent",
    lbl_affected_gtin: "Betroffene GTIN",
    lbl_cve: "CVE / Vorfallskennung",
    lbl_detected: "Kenntniserlangung (UTC RFC 3339)",
    lbl_summary: "Kurzbeschreibung",
    ph_summary: "Aktiv ausgenutzte Schwachstelle in Firmware",
    btn_enisa_draft: "ENISA-SRP-Entwurf & Fristen berechnen",
    enisa_failed: (msg) => `ENISA-Entwurf fehlgeschlagen: ${msg}`,
    sec_epr: "5. Nationale EPR-Meldungen (DE / AT / FR / IT / PL)",
    lbl_epr_period: "Periode (z. B. 2027 oder 2027-02)",
    lbl_epr_home: "Händler-Sitzland (PPWR Art. 45 Check)",
    lbl_epr_lucid: "LUCID-Reg.-Nr. (nur DE XML)",
    epr_notice_prefix: "HINWEIS",
    epr_failed: (msg) => `EPR-Export fehlgeschlagen: ${msg}`,
    sec_audit: "6. Compliance-Audit-Log",
    btn_reload_audit: "Audit-Log aktualisieren",
    th_timestamp: "Zeitstempel (UTC)",
    th_actor: "Akteur",
    th_action: "Aktion",
    th_detail: "Detail",
    audit_empty_hint: "Noch keine Audit-Einträge geladen.",
    audit_none: "Keine Audit-Einträge vorhanden.",
    audit_load_err: (msg) => `Audit-Log konnte nicht geladen werden: ${msg}`,
    footer_text:
      "CRADiPa Edge Dashboard (Apache-2.0) · 100 % lokal · Zero-Tracking · Striktes CSP (style-src 'self', script-src 'self')",
  },
  en: {
    page_title: "CRADiPa Edge – SME Compliance Dashboard",
    header_title: "CRADiPa Edge – SME Compliance Dashboard",
    header_subtitle:
      "CRA · DPP/ESPR · Battery Reg · PPWR/EPR · GPSR · EmpCo · EU Data Act · AI Act",
    edge_url_label: "Edge Agent URL",
    btn_connect: "Connect & Load",
    status_disconnected: "Disconnected",
    status_connected: (v, vault) => `Connected: v${v} (${vault})`,
    status_offline: (msg) => `Offline (${msg})`,
    sec_skus: "1. Product Compliance Traffic Light (SKU Overview)",
    target_country: "Target Country",
    th_product: "Product",
    th_status: "Status",
    th_findings: "Open Findings",
    th_approval: "Approval",
    th_actions: "Actions",
    sku_empty_hint:
      'Click "Connect & Load" to fetch products from your local Edge Agent.',
    sku_none: "No products stored in the local vault yet.",
    sku_load_err: (msg) => `Failed to load products: ${msg}`,
    findings_none: "None",
    approval_pending: "Pending",
    btn_approve_row: "Approve",
    btn_request_row: "Request",
    sec_approve: "2. Documented Human Approval (R-07)",
    lbl_approved_by: "Approved by",
    ph_approved_by: "Name / Role",
    lbl_evidence_sha: "Evidence SHA-256 (optional, e.g. EU DoC)",
    ph_evidence_sha: "64 hex characters",
    lbl_notes: "Notes",
    ph_notes: "EU DoC & support period verified",
    btn_save_approval: "Save Approval & Record in Audit Log",
    approve_failed: (msg) => `Approval failed: ${msg}`,
    sec_supplier: "3. 1-Click Supplier Evidence Request (DE / EN)",
    btn_generate_request: "Generate Request",
    supplier_failed: (msg) => `Error: ${msg}`,
    sec_enisa: "4. CRA Art. 14 – ENISA SRP 24h / 72h / 14d Assistant",
    lbl_affected_gtin: "Affected GTIN",
    lbl_cve: "CVE / Incident ID",
    lbl_detected: "Time of Awareness (UTC RFC 3339)",
    lbl_summary: "Short Summary",
    ph_summary: "Actively exploited vulnerability in firmware",
    btn_enisa_draft: "Build ENISA SRP Draft & Deadlines",
    enisa_failed: (msg) => `ENISA draft failed: ${msg}`,
    sec_epr: "5. National EPR Declarations (DE / AT / FR / IT / PL)",
    lbl_epr_period: "Period (e.g. 2027 or 2027-02)",
    lbl_epr_home: "Seller Home Country (PPWR Art. 45 Check)",
    lbl_epr_lucid: "LUCID Reg. ID (DE XML only)",
    epr_notice_prefix: "NOTICE",
    epr_failed: (msg) => `EPR export failed: ${msg}`,
    sec_audit: "6. Compliance Audit Log",
    btn_reload_audit: "Refresh Audit Log",
    th_timestamp: "Timestamp (UTC)",
    th_actor: "Actor",
    th_action: "Action",
    th_detail: "Detail",
    audit_empty_hint: "No audit entries loaded yet.",
    audit_none: "No audit log entries available.",
    audit_load_err: (msg) => `Failed to load audit log: ${msg}`,
    footer_text:
      "CRADiPa Edge Dashboard (Apache-2.0) · 100% local · Zero-Tracking · Strict CSP (style-src 'self', script-src 'self')",
  },
};

function detectInitialLang() {
  const param = new URLSearchParams(window.location.search).get("lang");
  if (param && param.toLowerCase().startsWith("en")) return "en";
  if (param && param.toLowerCase().startsWith("de")) return "de";
  const stored = window.localStorage?.getItem("cradipa_lang");
  if (stored === "en" || stored === "de") return stored;
  return "de";
}

let currentLang = detectInitialLang();
let lastHealth = null;

function t(key) {
  return (I18N[currentLang] || I18N.de)[key];
}

const edgeUrlInput = document.getElementById("edge-url");
const healthBadge = document.getElementById("health-badge");
const evalCountry = document.getElementById("eval-country");
const skuTbody = document.getElementById("sku-tbody");
const auditTbody = document.getElementById("audit-tbody");

const approveForm = document.getElementById("approve-form");
const approveGtin = document.getElementById("approve-gtin");
const approveActor = document.getElementById("approve-actor");
const approveSha = document.getElementById("approve-sha");
const approveNotes = document.getElementById("approve-notes");
const approveOutput = document.getElementById("approve-output");

const supplierGtin = document.getElementById("supplier-gtin");
const supplierOutput = document.getElementById("supplier-output");

const enisaForm = document.getElementById("enisa-form");
const enisaGtin = document.getElementById("enisa-gtin");
const enisaCve = document.getElementById("enisa-cve");
const enisaDetected = document.getElementById("enisa-detected");
const enisaSummary = document.getElementById("enisa-summary");
const enisaOutput = document.getElementById("enisa-output");

const eprPeriod = document.getElementById("epr-period");
const eprHome = document.getElementById("epr-home");
const eprLucid = document.getElementById("epr-lucid");
const eprOutput = document.getElementById("epr-output");

if (enisaDetected) {
  enisaDetected.value = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function applyLanguage(lang, reloadData = false) {
  currentLang = lang === "en" ? "en" : "de";
  document.documentElement.lang = currentLang;
  try {
    window.localStorage?.setItem("cradipa_lang", currentLang);
  } catch {
    // ignore storage errors in private mode
  }
  document.title = t("page_title");
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.dataset.i18n;
    const val = t(key);
    if (typeof val === "string") {
      el.textContent = val;
    }
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    const key = el.dataset.i18nPlaceholder;
    const val = t(key);
    if (typeof val === "string") {
      el.setAttribute("placeholder", val);
    }
  });
  document.querySelectorAll("button[data-lang]").forEach((btn) => {
    btn.setAttribute("aria-pressed", String(btn.dataset.lang === currentLang));
  });
  if (lastHealth) {
    healthBadge.className = "badge badge-green";
    healthBadge.textContent = t("status_connected")(
      lastHealth.version,
      lastHealth.adapters?.vault || "vault"
    );
  }
  if (reloadData && lastHealth) {
    void loadSkus();
  }
}

function baseUrl() {
  return (edgeUrlInput.value || "http://127.0.0.1:8787").trim().replace(/\/+$/, "");
}

async function apiJson(path, options = {}) {
  const res = await fetch(`${baseUrl()}${path}`, {
    headers: {
      Accept: "application/json",
      "Accept-Language": currentLang,
      ...(options.headers || {}),
    },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

function badgeClass(overall) {
  if (overall === "green") return "badge-green";
  if (overall === "red") return "badge-red";
  return "badge-yellow";
}

async function refreshAll() {
  try {
    const health = await apiJson("/health");
    lastHealth = health;
    healthBadge.className = "badge badge-green";
    healthBadge.textContent = t("status_connected")(
      health.version,
      health.adapters?.vault || "vault"
    );
  } catch (err) {
    lastHealth = null;
    healthBadge.className = "badge badge-red";
    healthBadge.textContent = t("status_offline")(err.message);
    return;
  }

  await Promise.all([loadSkus(), loadAuditLog()]);
}

async function loadSkus() {
  skuTbody.textContent = "";
  try {
    const list = await apiJson("/api/v1/products");
    const gtins = list.gtins || [];
    if (gtins.length === 0) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 6;
      cell.className = "muted";
      cell.textContent = t("sku_none");
      row.appendChild(cell);
      skuTbody.appendChild(row);
      return;
    }
    const country = encodeURIComponent(evalCountry.value || "DE");
    for (const gtin of gtins) {
      const detail = await apiJson(
        `/api/v1/products/${encodeURIComponent(gtin)}?country=${country}&lang=${currentLang}`
      );
      const env = detail.envelope;
      const dec = detail.policy_decision;
      const openRules = (dec.findings || [])
        .filter((f) => f.severity !== "green")
        .map((f) => f.rule_id)
        .join(", ");

      const row = document.createElement("tr");
      const tdGtin = document.createElement("td");
      tdGtin.textContent = gtin;

      const tdName = document.createElement("td");
      tdName.textContent = env?.product_identity?.name || "—";

      const tdLight = document.createElement("td");
      const span = document.createElement("span");
      span.className = `badge ${badgeClass(dec.overall)}`;
      span.textContent = (dec.overall || "yellow").toUpperCase();
      tdLight.appendChild(span);

      const tdFindings = document.createElement("td");
      tdFindings.textContent = openRules || t("findings_none");

      const tdApproval = document.createElement("td");
      tdApproval.textContent = env?.human_approval
        ? `${env.human_approval.approved_by} (${env.human_approval.approved_at_utc.slice(0, 10)})`
        : t("approval_pending");

      const tdActions = document.createElement("td");
      const btnApp = document.createElement("button");
      btnApp.type = "button";
      btnApp.className = "btn btn-secondary";
      btnApp.textContent = t("btn_approve_row");
      btnApp.addEventListener("click", () => {
        approveGtin.value = gtin;
        approveActor.focus();
      });

      const btnSup = document.createElement("button");
      btnSup.type = "button";
      btnSup.className = "btn btn-secondary";
      btnSup.textContent = t("btn_request_row");
      btnSup.addEventListener("click", () => {
        supplierGtin.value = gtin;
        void runSupplierRequest(gtin);
      });

      tdActions.append(btnApp, " ", btnSup);
      row.append(tdGtin, tdName, tdLight, tdFindings, tdApproval, tdActions);
      skuTbody.appendChild(row);
    }
  } catch (err) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 6;
    cell.textContent = t("sku_load_err")(err.message);
    row.appendChild(cell);
    skuTbody.appendChild(row);
  }
}

async function loadAuditLog() {
  auditTbody.textContent = "";
  try {
    const data = await apiJson("/api/v1/audit-log");
    const entries = data.entries || [];
    if (entries.length === 0) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 5;
      cell.className = "muted";
      cell.textContent = t("audit_none");
      row.appendChild(cell);
      auditTbody.appendChild(row);
      return;
    }
    for (const entry of entries.slice().reverse()) {
      const row = document.createElement("tr");
      for (const val of [
        entry.timestamp_utc,
        entry.actor,
        entry.action,
        entry.gtin || "—",
        entry.detail,
      ]) {
        const td = document.createElement("td");
        td.textContent = val;
        row.appendChild(td);
      }
      auditTbody.appendChild(row);
    }
  } catch (err) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 5;
    cell.textContent = t("audit_load_err")(err.message);
    row.appendChild(cell);
    auditTbody.appendChild(row);
  }
}

async function runSupplierRequest(gtin) {
  const clean = (gtin || "").trim();
  if (!clean) return;
  try {
    const country = encodeURIComponent(evalCountry.value || "DE");
    const res = await apiJson(
      `/api/v1/products/${encodeURIComponent(clean)}/supplier-request?country=${country}&lang=${currentLang}`,
      { method: "POST" }
    );
    supplierOutput.textContent =
      currentLang === "en"
        ? `Subject (EN): ${res.subject_en}\n\n${res.body_en}\n\n---\nBetreff (DE): ${res.subject_de}\n\n${res.body_de}`
        : `Betreff (DE): ${res.subject_de}\n\n${res.body_de}\n\n---\nSubject (EN): ${res.subject_en}\n\n${res.body_en}`;
    await loadAuditLog();
  } catch (err) {
    supplierOutput.textContent = t("supplier_failed")(err.message);
  }
}

document.querySelectorAll("button[data-lang]").forEach((btn) => {
  btn.addEventListener("click", () => applyLanguage(btn.dataset.lang, true));
});
document.getElementById("btn-refresh").addEventListener("click", () => void refreshAll());
document.getElementById("btn-reload-audit").addEventListener("click", () => void loadAuditLog());
evalCountry.addEventListener("change", () => void loadSkus());

approveForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  try {
    const gtin = approveGtin.value.trim();
    const payload = {
      approved_by: approveActor.value.trim(),
      evidence_sha256: approveSha.value.trim() || null,
      notes: approveNotes.value.trim() || null,
      country: evalCountry.value || "DE",
      lang: currentLang,
    };
    const res = await apiJson(`/api/v1/products/${encodeURIComponent(gtin)}/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    approveOutput.textContent = JSON.stringify(res, null, 2);
    await refreshAll();
  } catch (err) {
    approveOutput.textContent = t("approve_failed")(err.message);
  }
});

document.getElementById("btn-supplier").addEventListener("click", () => {
  void runSupplierRequest(supplierGtin.value);
});

enisaForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  try {
    const payload = {
      gtin: enisaGtin.value.trim(),
      vulnerability_id: enisaCve.value.trim(),
      detected_at_utc: enisaDetected.value.trim(),
      actively_exploited: true,
      affected_member_states: [evalCountry.value || "DE"],
      summary: enisaSummary.value.trim(),
    };
    const res = await apiJson("/api/v1/monitoring/enisa-draft", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    enisaOutput.textContent = JSON.stringify(res, null, 2);
  } catch (err) {
    enisaOutput.textContent = t("enisa_failed")(err.message);
  }
});

document.querySelectorAll("button[data-epr]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const [country, format] = btn.dataset.epr.split(":");
    const params = new URLSearchParams({
      period: (eprPeriod.value || "2027").trim(),
      format,
      home_country: (eprHome.value || "AT").trim().toUpperCase(),
      lucid_reg_id: (eprLucid.value || "DE0000000000000").trim(),
      lang: currentLang,
    });
    try {
      const res = await fetch(`${baseUrl()}/api/v1/epr/export/${country}?${params.toString()}`, {
        headers: { "Accept-Language": currentLang },
      });
      const text = await res.text();
      if (!res.ok) {
        throw new Error(text || `HTTP ${res.status}`);
      }
      const warning = res.headers.get("X-PPWR-Art45-Warning");
      eprOutput.textContent = `${warning ? `${t("epr_notice_prefix")}: ${warning}\n\n` : ""}${text}`;
      await loadAuditLog();
    } catch (err) {
      eprOutput.textContent = t("epr_failed")(err.message);
    }
  });
});

applyLanguage(currentLang, false);

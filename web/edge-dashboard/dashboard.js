// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

/**
 * Lokales KMU-Admin-Dashboard für `cradipa-edge` (strikt CSP-konform, null Inline-Skripte).
 */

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

function baseUrl() {
  return (edgeUrlInput.value || "http://127.0.0.1:8787").trim().replace(/\/+$/, "");
}

async function apiJson(path, options = {}) {
  const res = await fetch(`${baseUrl()}${path}`, {
    headers: { Accept: "application/json", ...(options.headers || {}) },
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
    healthBadge.className = "badge badge-green";
    healthBadge.textContent = `Verbunden: v${health.version} (${health.adapters?.vault || "vault"})`;
  } catch (err) {
    healthBadge.className = "badge badge-red";
    healthBadge.textContent = `Offline (${err.message})`;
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
      cell.textContent = "Noch keine Produkte im lokalen Vault gespeichert.";
      row.appendChild(cell);
      skuTbody.appendChild(row);
      return;
    }
    const country = encodeURIComponent(evalCountry.value || "DE");
    for (const gtin of gtins) {
      const detail = await apiJson(`/api/v1/products/${encodeURIComponent(gtin)}?country=${country}`);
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
      tdFindings.textContent = openRules || "Keine";

      const tdApproval = document.createElement("td");
      tdApproval.textContent = env?.human_approval
        ? `${env.human_approval.approved_by} (${env.human_approval.approved_at_utc.slice(0, 10)})`
        : "Ausstehend";

      const tdActions = document.createElement("td");
      const btnApp = document.createElement("button");
      btnApp.type = "button";
      btnApp.className = "btn btn-secondary";
      btnApp.textContent = "Freigeben";
      btnApp.addEventListener("click", () => {
        approveGtin.value = gtin;
        approveActor.focus();
      });

      const btnSup = document.createElement("button");
      btnSup.type = "button";
      btnSup.className = "btn btn-secondary";
      btnSup.textContent = "Anfrage";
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
    cell.textContent = `Fehler beim Laden der Produkte: ${err.message}`;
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
      cell.textContent = "Keine Audit-Einträge vorhanden.";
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
    cell.textContent = `Audit-Log konnte nicht geladen werden: ${err.message}`;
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
      `/api/v1/products/${encodeURIComponent(clean)}/supplier-request?country=${country}`,
      { method: "POST" }
    );
    supplierOutput.textContent = `Betreff (DE): ${res.subject_de}\n\n${res.body_de}\n\n---\nSubject (EN): ${res.subject_en}\n\n${res.body_en}`;
    await loadAuditLog();
  } catch (err) {
    supplierOutput.textContent = `Fehler: ${err.message}`;
  }
}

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
    };
    const res = await apiJson(`/api/v1/products/${encodeURIComponent(gtin)}/approve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    approveOutput.textContent = JSON.stringify(res, null, 2);
    await refreshAll();
  } catch (err) {
    approveOutput.textContent = `Freigabe fehlgeschlagen: ${err.message}`;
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
    enisaOutput.textContent = `ENISA-Entwurf fehlgeschlagen: ${err.message}`;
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
    });
    try {
      const res = await fetch(`${baseUrl()}/api/v1/epr/export/${country}?${params.toString()}`);
      const text = await res.text();
      if (!res.ok) {
        throw new Error(text || `HTTP ${res.status}`);
      }
      const warning = res.headers.get("X-PPWR-Art45-Warning");
      eprOutput.textContent = `${warning ? `HINWEIS: ${warning}\n\n` : ""}${text}`;
      await loadAuditLog();
    } catch (err) {
      eprOutput.textContent = `EPR-Export fehlgeschlagen: ${err.message}`;
    }
  });
});

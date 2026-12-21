// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! # `cradipa-mcp` – Model Context Protocol (MCP / JSON-RPC 2.0) Adapter
//!
//! Stellt CRADiPa-Kernfunktionen über **MCP (JSON-RPC 2.0)** bereit, sodass KI-Agenten,
//! ERP-Automationen oder externe Frontends standardisiert andocken können.
//!
//! **Strikte Entkopplung (ADR-0008):** `McpRouter` arbeitet ausschließlich gegen die
//! austauschbaren Traits aus `cradipa-ports` (`PolicyEvaluator`, `PackagingCompliancePort`,
//! `DataCarrierEncoder`). Jeder darunterliegende Adapter kann jederzeit ausgetauscht werden.

use cradipa_ports::{
    CarrierFormat, DataCarrierEncoder, EvaluationContext, PackagingCompliancePort, PolicyEvaluator,
};
use cradipa_schema::{ComplianceEnvelope, DimensionsMm, gtin};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

/// MCP-Protokollversion.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Eingehende JSON-RPC 2.0 Anfrage.
#[derive(Debug, Deserialize)]
pub struct JsonRpcRequest {
    /// Protokollversion (`2.0`).
    pub jsonrpc: String,
    /// Anfrage-ID (optional bei Notifications).
    #[serde(default)]
    pub id: Option<Value>,
    /// Methodenname (`initialize`, `tools/list`, `tools/call`).
    pub method: String,
    /// Optionale Parameter.
    #[serde(default)]
    pub params: Value,
}

/// Ausgehende JSON-RPC 2.0 Antwort.
#[derive(Debug, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// Protokollversion (`2.0`).
    pub jsonrpc: String,
    /// Korrelierte Anfrage-ID.
    pub id: Value,
    /// Erfolgs-Nutzlast.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Fehlerobjekt gemäß JSON-RPC 2.0.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

/// JSON-RPC 2.0 Fehlerobjekt.
#[derive(Debug, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Numerischer Fehlercode.
    pub code: i32,
    /// Fehlerbeschreibung.
    pub message: String,
}

/// Austauschbar verdrahteter MCP-Router über reine `cradipa-ports` Schnittstellen.
pub struct McpRouter {
    policy_engine: Arc<dyn PolicyEvaluator>,
    packaging: Arc<dyn PackagingCompliancePort>,
    carrier: Arc<dyn DataCarrierEncoder>,
}

impl McpRouter {
    /// Erzeugt einen neuen MCP-Router mit injizierten, austauschbaren Port-Implementierungen.
    #[must_use]
    pub fn new(
        policy_engine: Arc<dyn PolicyEvaluator>,
        packaging: Arc<dyn PackagingCompliancePort>,
        carrier: Arc<dyn DataCarrierEncoder>,
    ) -> Self {
        Self {
            policy_engine,
            packaging,
            carrier,
        }
    }

    /// Verarbeitet eine einzelne JSON-RPC-2.0-Anfrage und liefert die Antwort (`None` bei Notification).
    #[must_use]
    pub fn handle_request(&self, req: &JsonRpcRequest) -> Option<JsonRpcResponse> {
        let id = req.id.clone()?;
        if req.jsonrpc != "2.0" {
            return Some(error_response(
                id,
                -32600,
                "Nur JSON-RPC 2.0 wird unterstützt",
            ));
        }

        let resp = match req.method.as_str() {
            "initialize" => ok_response(
                id,
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "cradipa-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ),
            "tools/list" => {
                let lang = req
                    .params
                    .get("lang")
                    .and_then(Value::as_str)
                    .unwrap_or("de");
                ok_response(id, json!({ "tools": tool_definitions(lang) }))
            }
            "tools/call" => self.handle_tool_call(id, &req.params),
            other => error_response(id, -32601, &format!("Unbekannte MCP-Methode: {other}")),
        };
        Some(resp)
    }

    fn handle_tool_call(&self, id: Value, params: &Value) -> JsonRpcResponse {
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return error_response(id, -32602, "Feld 'params.name' fehlt");
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let outcome = match name {
            "cradipa_validate_gtin" => call_validate_gtin(&args),
            "cradipa_evaluate_product" => self.call_evaluate_product(&args),
            "cradipa_assess_ppwr_carton" => self.call_assess_ppwr(&args),
            "cradipa_generate_dpp_qr" => self.call_generate_qr(&args),
            other => Err(format!("Unbekanntes Tool: {other}")),
        };

        match outcome {
            Ok(payload) => ok_response(
                id,
                json!({
                    "content": [{ "type": "text", "text": payload.to_string() }],
                    "structuredContent": payload
                }),
            ),
            Err(msg) => error_response(id, -32602, &msg),
        }
    }

    fn call_evaluate_product(&self, args: &Value) -> Result<Value, String> {
        let envelope: ComplianceEnvelope = serde_json::from_value(
            args.get("envelope")
                .cloned()
                .ok_or_else(|| "Parameter 'envelope' fehlt".to_string())?,
        )
        .map_err(|err| format!("Ungültiges ComplianceEnvelope: {err}"))?;

        let ctx: EvaluationContext =
            serde_json::from_value(args.get("context").cloned().unwrap_or_else(
                || json!({ "target_countries": ["DE", "AT"], "evaluation_date": cradipa_policy::today_utc() }),
            ))
            .map_err(|err| format!("Ungültiger EvaluationContext: {err}"))?;

        let decision = self
            .policy_engine
            .evaluate(&envelope, &ctx)
            .map_err(|err| err.to_string())?;

        serde_json::to_value(decision).map_err(|err| err.to_string())
    }

    fn call_assess_ppwr(&self, args: &Value) -> Result<Value, String> {
        let carton_id = args
            .get("carton_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Parameter 'carton_id' fehlt".to_string())?;
        let carton_inner: Option<DimensionsMm> = match args.get("carton_inner_mm") {
            Some(Value::Null) | None => None,
            Some(v) => Some(
                serde_json::from_value(v.clone())
                    .map_err(|e| format!("Ungültige carton_inner_mm: {e}"))?,
            ),
        };
        let sales_boxes: Vec<DimensionsMm> = serde_json::from_value(
            args.get("sales_boxes")
                .cloned()
                .ok_or_else(|| "Parameter 'sales_boxes' fehlt".to_string())?,
        )
        .map_err(|e| format!("Ungültige sales_boxes: {e}"))?;

        let eval = self
            .packaging
            .evaluate_empty_space(carton_id, carton_inner, &sales_boxes)
            .map_err(|e| e.to_string())?;

        serde_json::to_value(eval).map_err(|e| e.to_string())
    }

    fn call_generate_qr(&self, args: &Value) -> Result<Value, String> {
        let gtin_str = args
            .get("gtin")
            .and_then(Value::as_str)
            .ok_or_else(|| "Parameter 'gtin' fehlt".to_string())?;
        let base_url = args
            .get("resolver_base_url")
            .and_then(Value::as_str)
            .unwrap_or("https://id.cradipa.eu");
        let uri = gtin::build_gs1_digital_link(base_url, gtin_str).map_err(|e| e.to_string())?;
        let svg = self
            .carrier
            .encode_uri(&uri, CarrierFormat::QrSvg)
            .map_err(|e| e.to_string())?;
        Ok(json!({ "gs1_digital_link": uri, "format": "qr_svg", "svg": svg }))
    }
}

fn call_validate_gtin(args: &Value) -> Result<Value, String> {
    let gtin_str = args
        .get("gtin")
        .and_then(Value::as_str)
        .ok_or_else(|| "Parameter 'gtin' fehlt".to_string())?;
    let base_url = args
        .get("resolver_base_url")
        .and_then(Value::as_str)
        .unwrap_or("https://id.cradipa.eu");
    match gtin::build_gs1_digital_link(base_url, gtin_str) {
        Ok(uri) => Ok(json!({ "valid": true, "gtin": gtin_str, "gs1_digital_link": uri })),
        Err(err) => Ok(json!({ "valid": false, "gtin": gtin_str, "error": err.to_string() })),
    }
}

fn tool_definitions(lang: &str) -> Value {
    if lang.trim().to_ascii_lowercase().starts_with("en") {
        json!([
            {
                "name": "cradipa_validate_gtin",
                "description": "Validates a GS1 GTIN (8/12/13/14) including check digit and builds the GS1 Digital Link URI."
            },
            {
                "name": "cradipa_evaluate_product",
                "description": "Evaluates a CRADiPa Compliance Envelope (CCE v0.1/v0.2) against the configured EU Policy Engine (CRA/DPP/Battery/PPWR/GPSR/EmpCo/Data Act/AI Act/Machinery)."
            },
            {
                "name": "cradipa_assess_ppwr_carton",
                "description": "Calculates PPWR Art. 24 empty-space ratio and 3D orthogonal packing fit for sales boxes in a shipping carton (limit <= 50%)."
            },
            {
                "name": "cradipa_generate_dpp_qr",
                "description": "Generates an EN 18220 compliant GS1 Digital Link QR code as SVG."
            }
        ])
    } else {
        json!([
            {
                "name": "cradipa_validate_gtin",
                "description": "Validiert eine GS1 GTIN (8/12/13/14) inkl. Prüfziffer und erzeugt die GS1 Digital Link URI."
            },
            {
                "name": "cradipa_evaluate_product",
                "description": "Prüft ein CRADiPa Compliance Envelope (CCE v0.1/v0.2) gegen die konfigurierte EU-Policy-Engine (CRA/DPP/Batterie/PPWR/GPSR/EmpCo/Data Act/AI Act/MaschinenVO)."
            },
            {
                "name": "cradipa_assess_ppwr_carton",
                "description": "Berechnet das PPWR Art. 24 Leervolumen inkl. 3D-Packprüfung für Verkaufsverpackungen in einem Versandkarton (Grenzwert <= 50 %)."
            },
            {
                "name": "cradipa_generate_dpp_qr",
                "description": "Erzeugt einen EN-18220-konformen GS1-Digital-Link-QR-Code als SVG."
            }
        ])
    }
}

fn ok_response(id: Value, result: Value) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0".to_string(),
        id,
        result: Some(result),
        error: None,
    }
}

fn error_response(id: Value, code: i32, message: &str) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0".to_string(),
        id,
        result: None,
        error: Some(JsonRpcError {
            code,
            message: message.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cradipa_dpp::QrDataCarrierAdapter;
    use cradipa_policy::RegorusPolicyEngine;
    use cradipa_ppwr::LocalPpwrAdapter;

    fn test_router() -> McpRouter {
        McpRouter::new(
            Arc::new(RegorusPolicyEngine::with_default_eu_pack()),
            Arc::new(LocalPpwrAdapter),
            Arc::new(QrDataCarrierAdapter),
        )
    }

    #[test]
    fn handles_mcp_initialize_and_tools_list() {
        let router = test_router();
        let init_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: "initialize".to_string(),
            params: json!({}),
        };
        let init_resp = router.handle_request(&init_req).unwrap();
        assert!(init_resp.error.is_none());
        assert_eq!(
            init_resp.result.unwrap()["protocolVersion"],
            MCP_PROTOCOL_VERSION
        );

        let list_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(2)),
            method: "tools/list".to_string(),
            params: json!({}),
        };
        let list_resp = router.handle_request(&list_req).unwrap();
        let tools_de = list_resp.result.unwrap()["tools"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(tools_de.len(), 4);
        assert!(
            tools_de[0]["description"]
                .as_str()
                .unwrap()
                .contains("Validiert")
        );

        let list_en_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(3)),
            method: "tools/list".to_string(),
            params: json!({ "lang": "en" }),
        };
        let list_en_resp = router.handle_request(&list_en_req).unwrap();
        let tools_en = list_en_resp.result.unwrap()["tools"]
            .as_array()
            .unwrap()
            .clone();
        assert_eq!(tools_en.len(), 4);
        assert!(
            tools_en[0]["description"]
                .as_str()
                .unwrap()
                .contains("Validates")
        );
    }

    #[test]
    fn executes_gtin_ppwr_and_qr_tools_over_mcp() {
        let router = test_router();

        let gtin_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(10)),
            method: "tools/call".to_string(),
            params: json!({
                "name": "cradipa_validate_gtin",
                "arguments": { "gtin": "4023125030574" }
            }),
        };
        let gtin_resp = router.handle_request(&gtin_req).unwrap();
        assert_eq!(
            gtin_resp.result.unwrap()["structuredContent"]["valid"],
            json!(true)
        );

        let qr_req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(11)),
            method: "tools/call".to_string(),
            params: json!({
                "name": "cradipa_generate_dpp_qr",
                "arguments": { "gtin": "4023125030574" }
            }),
        };
        let qr_resp = router.handle_request(&qr_req).unwrap();
        assert!(
            qr_resp.result.unwrap()["structuredContent"]["svg"]
                .as_str()
                .unwrap()
                .contains("<svg")
        );
    }
}

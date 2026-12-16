/* ==========================================================================
   SecureAI — Separate Backend API Integration Layer
   Keeps Mock Mode independent while remaining ready for live FastAPI/REST APIs
   ========================================================================== */

(function () {
  "use strict";

  const config = {
    mode: "mock", // "mock" | "live"
    baseUrl: "http://127.0.0.1:8000",
    healthEndpoint: "/api/health",
    scanEndpoint: "/api/scan",
    timeoutMs: 6000,
  };

  function getConfig() {
    return { ...config };
  }

  function setConfig(partial = {}) {
    if (partial.mode === "mock" || partial.mode === "live") {
      config.mode = partial.mode;
    }
    if (typeof partial.baseUrl === "string" && partial.baseUrl.trim()) {
      config.baseUrl = partial.baseUrl.trim().replace(/\/+$/, "");
    }
    if (typeof partial.scanEndpoint === "string" && partial.scanEndpoint.trim()) {
      config.scanEndpoint = partial.scanEndpoint.trim().startsWith("/")
        ? partial.scanEndpoint.trim()
        : `/${partial.scanEndpoint.trim()}`;
    }
    return getConfig();
  }

  async function checkHealth() {
    if (config.mode === "mock") {
      return {
        ok: true,
        mode: "mock",
        message: "Mock mode active — running independently without a backend.",
      };
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), config.timeoutMs);

    try {
      const response = await fetch(`${config.baseUrl}${config.healthEndpoint}`, {
        method: "GET",
        signal: controller.signal,
      });
      clearTimeout(timer);

      if (!response.ok) {
        return {
          ok: false,
          mode: "live",
          message: `Backend returned HTTP ${response.status}. Falling back to Mock Mode is available.`,
        };
      }

      return {
        ok: true,
        mode: "live",
        message: `Connected to ${config.baseUrl}${config.healthEndpoint}`,
      };
    } catch (err) {
      clearTimeout(timer);
      return {
        ok: false,
        mode: "live",
        message: `Backend unreachable at ${config.baseUrl}. Switch to Mock Mode or start the API server.`,
      };
    }
  }

  function normalizeBackendResponse(rawPrompt, data, latencyMs) {
    const decision = String(data.decision || data.verdict || "ALLOWED").toUpperCase();
    let verdict = "Allowed";
    if (decision === "BLOCKED") verdict = "Blocked";
    else if (decision === "FLAGGED") verdict = "Flagged";
    else if (data.pii_detected) verdict = "Redacted";

    const riskScore = Math.max(0, Math.min(100, Number(data.risk_score ?? data.riskScore ?? 0)));

    return {
      scanId: data.scan_id || `API-${Math.floor(1000 + Math.random() * 9000)}`,
      timestamp: new Date().toISOString(),
      source: "Live Backend API",
      prompt: rawPrompt,
      sanitizedPrompt: data.sanitized_prompt || rawPrompt,
      verdict,
      riskScore,
      threatCategory: data.threat_category || "API Inspection Result",
      piiDetected: Boolean(data.pii_detected),
      piiEntities: Array.isArray(data.pii_entities)
        ? data.pii_entities
        : data.pii_detected
        ? ["Detected PII"]
        : [],
      matchedSignals: Array.isArray(data.matched_signals)
        ? data.matched_signals
        : [data.threat_category || verdict],
      policyRule: data.policy_rule || "API-GUARD-01 · Backend Policy",
      latencyMs: Number(data.latency_ms || latencyMs || 14),
      explanation: data.explanation || "Inspected by SecureAI backend API.",
    };
  }

  async function scanPrompt(promptText, mockAnalyzerFn) {
    if (config.mode === "mock" || typeof window.fetch !== "function") {
      return typeof mockAnalyzerFn === "function" ? mockAnalyzerFn(promptText) : null;
    }

    const started = performance.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), config.timeoutMs);

    try {
      const response = await fetch(`${config.baseUrl}${config.scanEndpoint}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ prompt: promptText }),
        signal: controller.signal,
      });
      clearTimeout(timer);

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const payload = await response.json();
      const latencyMs = Math.max(1, Math.round(performance.now() - started));
      return normalizeBackendResponse(promptText, payload, latencyMs);
    } catch (_err) {
      clearTimeout(timer);
      if (typeof mockAnalyzerFn === "function") {
        const fallback = mockAnalyzerFn(promptText);
        return {
          ...fallback,
          source: "Mock Fallback (Backend Offline)",
        };
      }
      return null;
    }
  }

  window.SecureAIAPI = {
    getConfig,
    setConfig,
    checkHealth,
    scanPrompt,
  };
})();

/* ==========================================================================
   SecureAI — Module 6: Firewall Settings & Operation Mode Controller
   ========================================================================== */

(function () {
  "use strict";

  const STORAGE_KEY = "secureai_settings_v1";

  const DEFAULT_SETTINGS = {
    mode: "mock",
    baseUrl: "http://127.0.0.1:8000",
    scanEndpoint: "/api/scan",
    injectionGuard: true,
    jailbreakGuard: true,
    piiRedaction: true,
    blockThreshold: 80,
  };

  let settings = { ...DEFAULT_SETTINGS };

  function loadStoredSettings() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return { ...DEFAULT_SETTINGS };
      return { ...DEFAULT_SETTINGS, ...JSON.parse(raw) };
    } catch (_err) {
      return { ...DEFAULT_SETTINGS };
    }
  }

  function persistSettings() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(settings));
    } catch (_err) {
      // Ignore storage quota / private mode errors
    }
  }

  function syncApiAndBadges() {
    if (window.SecureAIAPI) {
      window.SecureAIAPI.setConfig({
        mode: settings.mode,
        baseUrl: settings.baseUrl,
        scanEndpoint: settings.scanEndpoint,
      });
    }

    const modeBadge = document.getElementById("settingsModeBadge");
    if (modeBadge) {
      modeBadge.textContent = settings.mode === "live" ? "Live API Mode" : "Mock Mode Active";
      modeBadge.className = settings.mode === "live" ? "badge badge--info" : "badge badge--safe";
    }

    const scannerNote = document.getElementById("scannerModeNote");
    if (scannerNote) {
      scannerNote.textContent =
        settings.mode === "live"
          ? `Live API (${settings.baseUrl}${settings.scanEndpoint}) with mock fallback`
          : "Mock inspection mode active";
    }

    const topbarBadgeText = document.querySelector(".live-badge__text");
    if (topbarBadgeText) {
      topbarBadgeText.textContent =
        settings.mode === "live" ? "Firewall: Live API" : "Firewall Active";
    }
  }

  function applySettingsToForm() {
    const injToggle = document.getElementById("settingInjectionGuard");
    const jbToggle = document.getElementById("settingJailbreakGuard");
    const piiToggle = document.getElementById("settingPiiRedaction");
    const thresholdSlider = document.getElementById("settingBlockThreshold");
    const thresholdValue = document.getElementById("settingThresholdValue");
    const baseUrlInput = document.getElementById("settingApiBaseUrl");
    const endpointInput = document.getElementById("settingApiEndpoint");

    if (injToggle) injToggle.checked = Boolean(settings.injectionGuard);
    if (jbToggle) jbToggle.checked = Boolean(settings.jailbreakGuard);
    if (piiToggle) piiToggle.checked = Boolean(settings.piiRedaction);
    if (thresholdSlider) thresholdSlider.value = String(settings.blockThreshold);
    if (thresholdValue) thresholdValue.textContent = `${settings.blockThreshold} / 100`;
    if (baseUrlInput) baseUrlInput.value = settings.baseUrl;
    if (endpointInput) endpointInput.value = settings.scanEndpoint;

    document.querySelectorAll(".mode-btn[data-api-mode]").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.apiMode === settings.mode);
    });

    syncApiAndBadges();
  }

  function setFeedback(message) {
    const el = document.getElementById("settingsSaveFeedback");
    if (!el) return;
    el.textContent = message;
    if (message) {
      setTimeout(() => {
        if (el.textContent === message) el.textContent = "";
      }, 2800);
    }
  }

  function bindEvents() {
    const thresholdSlider = document.getElementById("settingBlockThreshold");
    const thresholdValue = document.getElementById("settingThresholdValue");
    if (thresholdSlider && thresholdValue) {
      thresholdSlider.addEventListener("input", () => {
        thresholdValue.textContent = `${thresholdSlider.value} / 100`;
      });
    }

    document.querySelectorAll(".mode-btn[data-api-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        settings.mode = btn.dataset.apiMode === "live" ? "live" : "mock";
        document.querySelectorAll(".mode-btn[data-api-mode]").forEach((b) => {
          b.classList.toggle("is-active", b === btn);
        });
        syncApiAndBadges();
      });
    });

    const testBtn = document.getElementById("testApiConnectionBtn");
    const testStatus = document.getElementById("apiTestStatus");
    if (testBtn && testStatus) {
      testBtn.addEventListener("click", async () => {
        const baseUrlInput = document.getElementById("settingApiBaseUrl");
        const endpointInput = document.getElementById("settingApiEndpoint");
        if (baseUrlInput) settings.baseUrl = baseUrlInput.value.trim() || DEFAULT_SETTINGS.baseUrl;
        if (endpointInput) settings.scanEndpoint = endpointInput.value.trim() || DEFAULT_SETTINGS.scanEndpoint;
        syncApiAndBadges();

        testStatus.textContent = "Checking endpoint...";
        if (window.SecureAIAPI) {
          const result = await window.SecureAIAPI.checkHealth();
          testStatus.textContent = result.message;
        } else {
          testStatus.textContent = "API adapter not loaded.";
        }
      });
    }

    const saveBtn = document.getElementById("saveSettingsBtn");
    if (saveBtn) {
      saveBtn.addEventListener("click", () => {
        const injToggle = document.getElementById("settingInjectionGuard");
        const jbToggle = document.getElementById("settingJailbreakGuard");
        const piiToggle = document.getElementById("settingPiiRedaction");
        const baseUrlInput = document.getElementById("settingApiBaseUrl");
        const endpointInput = document.getElementById("settingApiEndpoint");

        settings.injectionGuard = injToggle ? injToggle.checked : true;
        settings.jailbreakGuard = jbToggle ? jbToggle.checked : true;
        settings.piiRedaction = piiToggle ? piiToggle.checked : true;
        settings.blockThreshold = thresholdSlider ? Number(thresholdSlider.value) : 80;
        settings.baseUrl = (baseUrlInput?.value || DEFAULT_SETTINGS.baseUrl).trim();
        settings.scanEndpoint = (endpointInput?.value || DEFAULT_SETTINGS.scanEndpoint).trim();

        persistSettings();
        syncApiAndBadges();
        setFeedback("Settings saved.");
      });
    }

    const resetBtn = document.getElementById("resetSettingsBtn");
    if (resetBtn) {
      resetBtn.addEventListener("click", () => {
        settings = { ...DEFAULT_SETTINGS };
        persistSettings();
        applySettingsToForm();
        if (testStatus) testStatus.textContent = "Reset to independent Mock Mode.";
        setFeedback("Defaults restored.");
      });
    }
  }

  function init() {
    settings = loadStoredSettings();
    applySettingsToForm();
    bindEvents();
  }

  window.SecureAISettings = {
    init,
    getSettings() {
      return { ...settings };
    },
  };
})();

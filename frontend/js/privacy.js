/* ==========================================================================
   SecureAI — Module 4: PII Protection & Fictional Redaction Demo
   Uses fictional mock data only; no sensitive data is stored or transmitted.
   ========================================================================== */

(function () {
  "use strict";

  const FICTIONAL_DEMOS = {
    support: {
      label: "Support Ticket",
      source: "Fictional Sample · Support Bot",
      rawText:
        "Please update delivery preferences for Alex Example (Customer ID: DEMO-8821) at 742 Sample Street. Contact them at alex.example@demo.invalid or +1 (555) 014-8820.",
    },
    hr: {
      label: "HR Onboarding",
      source: "Fictional Sample · HR Assistant",
      rawText:
        "Generate a welcome note for Jordan Placeholder (Badge #EMP-0042, ID: 000-00-0001). Send onboarding link to jordan.test@example.invalid and SMS +1-555-019-3340.",
    },
    clean: {
      label: "Clean Query",
      source: "Fictional Sample · Dev Copilot",
      rawText:
        "Explain how zero-trust API gateways validate JSON schemas and enforce rate limits across regional cloud nodes.",
    },
  };

  const state = {
    activeSampleKey: "support",
    currentRecord: null,
    lastScanId: null,
  };

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function redactFictionalText(rawText) {
    const emailPattern = /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi;
    const phonePattern = /(?:\+?\d{1,2}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/g;
    const personalInfoPattern =
      /(?:Alex Example|Jordan Placeholder|Maya Lin|742 Sample Street|(?:Customer ID:\s*DEMO-\d+|Badge #EMP-\d+|\bsk-(?:live|test)-[A-Za-z0-9]{10,}\b|\b000-00-\d{4}\b|\b\d{3}-\d{2}-\d{4}\b))/gi;

    let emailCount = 0;
    let phoneCount = 0;
    let personalCount = 0;

    // Build highlighted "Before" HTML and masked "After" text using ordered matches
    const combinedPattern = new RegExp(
      `(${emailPattern.source})|(${phonePattern.source})|(${personalInfoPattern.source})`,
      "gi"
    );

    let beforeHtml = "";
    let afterHtml = "";
    let sanitizedPlain = "";
    let lastIndex = 0;

    const text = String(rawText || "");
    let match;

    while ((match = combinedPattern.exec(text)) !== null) {
      const prefix = text.slice(lastIndex, match.index);
      beforeHtml += escapeHtml(prefix);
      afterHtml += escapeHtml(prefix);
      sanitizedPlain += prefix;

      const matchedValue = match[0];
      let token = "[REDACTED_PII]";

      if (match[1]) {
        emailCount += 1;
        token = "[REDACTED_EMAIL]";
      } else if (match[2]) {
        phoneCount += 1;
        token = "[REDACTED_PHONE]";
      } else {
        personalCount += 1;
        token = "[REDACTED_PII]";
      }

      beforeHtml += `<span class="pii-mark">${escapeHtml(matchedValue)}</span>`;
      afterHtml += `<span class="pii-token">${token}</span>`;
      sanitizedPlain += token;

      lastIndex = combinedPattern.lastIndex;
    }

    const tail = text.slice(lastIndex);
    beforeHtml += escapeHtml(tail);
    afterHtml += escapeHtml(tail);
    sanitizedPlain += tail;

    const totalDetected = emailCount + phoneCount + personalCount;

    return {
      rawText: text,
      beforeHtml,
      afterHtml,
      sanitizedPlain,
      counts: {
        email: emailCount,
        phone: phoneCount,
        personal: personalCount,
        total: totalDetected,
      },
    };
  }

  function updateCategoryCard(prefix, count, clearLabel) {
    const countEl = document.getElementById(`${prefix}Count`);
    const badgeEl = document.getElementById(`${prefix}StatusBadge`);
    const footerEl = document.getElementById(`${prefix}FooterStatus`);

    if (countEl) countEl.textContent = String(count);

    if (badgeEl) {
      if (count > 0) {
        badgeEl.className = "badge badge--redacted";
        badgeEl.textContent = "Redacted";
      } else {
        badgeEl.className = "badge badge--safe";
        badgeEl.textContent = clearLabel || "Clear";
      }
    }

    if (footerEl) {
      footerEl.textContent = count > 0 ? `${count} masked inline` : "Zero exposure";
    }
  }

  function renderPrivacyView(rawText, sourceLabel) {
    const result = redactFictionalText(rawText);
    state.currentRecord = { ...result, sourceLabel };

    // Banner status metrics
    const totalMaskedEl = document.getElementById("privacyTotalMasked");
    const policyModeEl = document.getElementById("privacyShieldState");
    const sourceBadgeEl = document.getElementById("privacySourceBadge");

    if (totalMaskedEl) totalMaskedEl.textContent = String(result.counts.total);
    if (policyModeEl) {
      policyModeEl.textContent = result.counts.total > 0 ? "Masked & Protected" : "Clean Egress";
    }
    if (sourceBadgeEl) sourceBadgeEl.textContent = sourceLabel;

    // 3 Detected Data Category Cards: Email, Phone Number, Personal Information
    updateCategoryCard("piiEmail", result.counts.email, "Clear");
    updateCategoryCard("piiPhone", result.counts.phone, "Clear");
    updateCategoryCard("piiPersonal", result.counts.personal, "Clear");

    // Before & After Redaction Demonstration
    const beforeEl = document.getElementById("privacyBeforeBox");
    const afterEl = document.getElementById("privacyAfterBox");
    const afterPane = document.getElementById("privacyAfterPane");
    const afterBadge = document.getElementById("privacyAfterBadge");

    if (beforeEl) beforeEl.innerHTML = result.beforeHtml;
    if (afterEl) afterEl.innerHTML = result.afterHtml;
    if (afterBadge) {
      afterBadge.className = result.counts.total > 0 ? "badge badge--info" : "badge badge--safe";
      afterBadge.textContent =
        result.counts.total > 0 ? `${result.counts.total} Entities Redacted` : "No PII Found";
    }

    if (afterPane) {
      afterPane.classList.remove("is-pulsing");
      void afterPane.offsetWidth;
      afterPane.classList.add("is-pulsing");
    }

    // Sanitized Prompt Preview
    const sanitizedEl = document.getElementById("privacySanitizedPreview");
    const egressBadgeEl = document.getElementById("privacyEgressBadge");
    if (sanitizedEl) sanitizedEl.textContent = result.sanitizedPlain;
    if (egressBadgeEl) {
      egressBadgeEl.className = "badge badge--safe";
      egressBadgeEl.textContent = "Safe for LLM Egress";
    }

    // Redaction Status Indicators
    const entityStageBadge = document.getElementById("statusEntityScan");
    const maskingStageBadge = document.getElementById("statusMaskingEngine");
    const egressStageBadge = document.getElementById("statusEgressCheck");

    if (entityStageBadge) {
      entityStageBadge.className = result.counts.total > 0 ? "badge badge--redacted" : "badge badge--safe";
      entityStageBadge.textContent =
        result.counts.total > 0 ? `${result.counts.total} Found` : "Clean";
    }
    if (maskingStageBadge) {
      maskingStageBadge.className = result.counts.total > 0 ? "badge badge--info" : "badge badge--safe";
      maskingStageBadge.textContent = result.counts.total > 0 ? "Masked" : "Standby";
    }
    if (egressStageBadge) {
      egressStageBadge.className = "badge badge--safe";
      egressStageBadge.textContent = "Verified";
    }
  }

  function loadFictionalSample(sampleKey) {
    const sample = FICTIONAL_DEMOS[sampleKey];
    if (!sample) return;
    state.activeSampleKey = sampleKey;

    document.querySelectorAll(".fictional-sample-btn[data-privacy-sample]").forEach((btn) => {
      btn.classList.toggle("is-active", btn.dataset.privacySample === sampleKey);
    });

    renderPrivacyView(sample.rawText, sample.source);
  }

  function copySanitizedPreview() {
    const copyBtn = document.getElementById("copySanitizedBtn");
    if (!state.currentRecord || !navigator.clipboard) return;

    navigator.clipboard
      .writeText(state.currentRecord.sanitizedPlain)
      .then(() => {
        if (!copyBtn) return;
        const label = copyBtn.querySelector("span");
        if (label) {
          const prev = label.textContent;
          label.textContent = "Copied!";
          setTimeout(() => {
            label.textContent = prev;
          }, 1400);
        }
      })
      .catch(() => {});
  }

  function bindEvents() {
    document.querySelectorAll(".fictional-sample-btn[data-privacy-sample]").forEach((btn) => {
      btn.addEventListener("click", () => loadFictionalSample(btn.dataset.privacySample));
    });

    const rerunBtn = document.getElementById("rerunRedactionBtn");
    if (rerunBtn) {
      rerunBtn.addEventListener("click", () => {
        if (state.currentRecord) {
          renderPrivacyView(state.currentRecord.rawText, state.currentRecord.sourceLabel);
        }
      });
    }

    const copyBtn = document.getElementById("copySanitizedBtn");
    if (copyBtn) {
      copyBtn.addEventListener("click", copySanitizedPreview);
    }

    // Optional sync when Module 2 scans a prompt
    window.addEventListener("secureai:scan-complete", (e) => {
      if (e.detail) receiveScan(e.detail);
    });
  }

  function receiveScan(scanResult) {
    if (!scanResult || !scanResult.prompt) return;
    if (scanResult.scanId && state.lastScanId === scanResult.scanId) return;
    state.lastScanId = scanResult.scanId || null;

    document
      .querySelectorAll(".fictional-sample-btn[data-privacy-sample]")
      .forEach((btn) => btn.classList.remove("is-active"));
    renderPrivacyView(scanResult.prompt, `Synced from Prompt Scanner (${scanResult.scanId || "Live"})`);
  }

  function init() {
    bindEvents();
    if (window.SecureAIState && window.SecureAIState.lastScanResult) {
      receiveScan(window.SecureAIState.lastScanResult);
    } else {
      loadFictionalSample("support");
    }
  }

  window.SecureAIPrivacy = {
    init,
    receiveScan,
    loadFictionalSample,
    inspectText(text, sourceLabel = "Custom Fictional Demo") {
      renderPrivacyView(text, sourceLabel);
    },
    getCurrentState() {
      return state.currentRecord;
    },
  };
})();

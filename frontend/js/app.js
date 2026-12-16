/* ==========================================================================
   SecureAI — App Shell, Navigation & Placeholder Module Router
   ========================================================================== */

(function () {
  "use strict";

  const MODULE_META = {
    dashboard: {
      breadcrumb: "Dashboard",
      title: "Security Overview",
    },
    "prompt-scanner": {
      breadcrumb: "Prompt Scanner",
      title: "Prompt Scanner",
      badge: "Module 02 · Scheduled",
      description:
        "Interactive real-time prompt inspection workbench to test payloads against injection, jailbreak, and policy filters before sending them to an LLM.",
      features: [
        "Real-time prompt risk scoring (0–100) and verdict classification",
        "Side-by-side raw vs. sanitized prompt inspection",
        "Quick-load adversarial attack test presets",
        "Detailed rule attribution and explanation panel",
      ],
      iconSvg: `
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
          <path stroke-linecap="round" stroke-linejoin="round" d="M4 7V5a1 1 0 0 1 1-1h2M17 4h2a1 1 0 0 1 1 1v2M20 17v2a1 1 0 0 1-1 1h-2M7 20H5a1 1 0 0 1-1-1v-2" />
          <path stroke-linecap="round" d="M7 12h10M9 8h6M9 16h4" />
        </svg>
      `,
    },
    "threat-analysis": {
      breadcrumb: "Threat Analysis",
      title: "Threat Analysis",
      badge: "Module 03 · Scheduled",
      description:
        "Deep-dive threat intelligence console tracking prompt injection vectors, jailbreak signatures, and anomalous gateway activity.",
      features: [
        "Attack taxonomy breakdown across connected AI models",
        "Payload signature inspection and rule severity mapping",
        "Threat actor session correlation and quarantine actions",
        "Automated mitigation policy recommendations",
      ],
      iconSvg: `
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
          <path stroke-linecap="round" stroke-linejoin="round" d="M12 3l8 3.5v5.5c0 5.2-3.4 9.6-8 11-4.6-1.4-8-5.8-8-11V6.5L12 3z" />
          <path stroke-linecap="round" stroke-linejoin="round" d="M12 8.5v4.5M12 16h.01" />
        </svg>
      `,
    },
    "pii-protection": {
      breadcrumb: "PII Protection",
      title: "PII Protection",
      badge: "Module 04 · Scheduled",
      description:
        "Data loss prevention and entity-masking engine protecting emails, SSNs, API credentials, and financial identifiers in real time.",
      features: [
        "Configurable PII entity detectors (SSN, API keys, PCI, HIPAA)",
        "Masking, hashing, and strict-block policy modes",
        "Compliance audit trail for redacted prompt payloads",
        "Custom regex & secret pattern rule builder",
      ],
      iconSvg: `
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
          <rect x="4" y="10" width="16" height="10" rx="2" />
          <path stroke-linecap="round" stroke-linejoin="round" d="M8 10V7a4 4 0 1 1 8 0v3" />
          <circle cx="12" cy="15" r="1.2" fill="currentColor" />
        </svg>
      `,
    },
    analytics: {
      breadcrumb: "Analytics",
      title: "Security Analytics",
      badge: "Module 05 · Scheduled",
      description:
        "Executive security telemetry, latency distributions, and historical threat trends across enterprise LLM gateways.",
      features: [
        "Time-series scan volume and threat interception charts",
        "Gateway-by-gateway risk posture comparison",
        "P95/P99 inspection latency and SLA monitoring",
        "Exportable SOC-2 & executive security reports",
      ],
      iconSvg: `
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
          <path stroke-linecap="round" stroke-linejoin="round" d="M4 19h16M7 16V11M12 16V7M17 16V13" />
        </svg>
      `,
    },
    settings: {
      breadcrumb: "Settings",
      title: "Firewall Settings",
      badge: "Module 06 · Scheduled",
      description:
        "Centralized control plane for firewall thresholds, connected AI endpoints, alerting webhooks, and team access policies.",
      features: [
        "Risk threshold sliders for Allow / Flag / Block verdicts",
        "LLM gateway API key & endpoint routing profiles",
        "SIEM, Slack, and PagerDuty alert integrations",
        "Role-based access control and audit preferences",
      ],
      iconSvg: `
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
          <circle cx="12" cy="12" r="3" />
          <path stroke-linecap="round" stroke-linejoin="round" d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9c.26.6.79 1 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
        </svg>
      `,
    },
  };

  const MOCK_NOTIFICATIONS = [
    {
      title: "Prompt Injection Blocked (EVT-9048)",
      meta: "Customer Copilot · 12s ago",
    },
    {
      title: "API Key Stripped on Finance RAG",
      meta: "PII Protection · 4m ago",
    },
    {
      title: "Zero-Trust Policy v4.2 Synced",
      meta: "12 gateways healthy · 19m ago",
    },
  ];

  function closeSidebar() {
    const sidebar = document.getElementById("sidebar");
    const overlay = document.getElementById("sidebarOverlay");
    const toggleBtn = document.getElementById("sidebarToggleBtn");
    if (sidebar) sidebar.classList.remove("is-open");
    if (overlay) overlay.classList.remove("is-visible");
    if (toggleBtn) toggleBtn.setAttribute("aria-expanded", "false");
  }

  function openSidebar() {
    const sidebar = document.getElementById("sidebar");
    const overlay = document.getElementById("sidebarOverlay");
    const toggleBtn = document.getElementById("sidebarToggleBtn");
    if (sidebar) sidebar.classList.add("is-open");
    if (overlay) overlay.classList.add("is-visible");
    if (toggleBtn) toggleBtn.setAttribute("aria-expanded", "true");
  }

  function navigateTo(sectionKey) {
    const meta = MODULE_META[sectionKey] || MODULE_META.dashboard;
    const activeKey = MODULE_META[sectionKey] ? sectionKey : "dashboard";

    // Update active sidebar link
    document.querySelectorAll(".nav-item").forEach((item) => {
      item.classList.toggle("is-active", item.dataset.section === activeKey);
    });

    // Update topbar breadcrumb & title
    const breadcrumbEl = document.getElementById("topbarBreadcrumb");
    const titleEl = document.getElementById("topbarTitle");
    if (breadcrumbEl) breadcrumbEl.textContent = meta.breadcrumb;
    if (titleEl) titleEl.textContent = meta.title;

    // Toggle active module view
    const dashboardView = document.getElementById("view-dashboard");
    const scannerView = document.getElementById("view-prompt-scanner");
    const threatAnalysisView = document.getElementById("view-threat-analysis");
    const privacyView = document.getElementById("view-pii-protection");
    const analyticsView = document.getElementById("view-analytics");
    const settingsView = document.getElementById("view-settings");
    const placeholderView = document.getElementById("view-placeholder");

    if (dashboardView) dashboardView.hidden = activeKey !== "dashboard";
    if (scannerView) scannerView.hidden = activeKey !== "prompt-scanner";
    if (threatAnalysisView) threatAnalysisView.hidden = activeKey !== "threat-analysis";
    if (privacyView) privacyView.hidden = activeKey !== "pii-protection";
    if (analyticsView) analyticsView.hidden = activeKey !== "analytics";
    if (settingsView) settingsView.hidden = activeKey !== "settings";

    const builtViews = [
      "dashboard",
      "prompt-scanner",
      "threat-analysis",
      "pii-protection",
      "analytics",
      "settings",
    ];
    if (!builtViews.includes(activeKey)) {
      if (placeholderView) {
        placeholderView.hidden = false;
        const badgeEl = document.getElementById("placeholderBadge");
        const iconEl = document.getElementById("placeholderIcon");
        const pTitleEl = document.getElementById("placeholderTitle");
        const pDescEl = document.getElementById("placeholderDesc");
        const pFeaturesEl = document.getElementById("placeholderFeatures");

        if (badgeEl) badgeEl.textContent = meta.badge;
        if (iconEl) iconEl.innerHTML = meta.iconSvg;
        if (pTitleEl) pTitleEl.textContent = `${meta.title} — Module Placeholder`;
        if (pDescEl) pDescEl.textContent = meta.description;
        if (pFeaturesEl) {
          pFeaturesEl.innerHTML = meta.features.map((f) => `<li>${f}</li>`).join("");
        }
      }
    } else if (placeholderView) {
      placeholderView.hidden = true;
    }

    closeSidebar();
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function initNotifications() {
    const notifBtn = document.getElementById("notifBtn");
    const notifPopover = document.getElementById("notifPopover");
    const notifList = document.getElementById("notifList");
    const notifDot = document.getElementById("notifDot");
    const markAllReadBtn = document.getElementById("markAllReadBtn");

    if (notifList) {
      notifList.innerHTML = MOCK_NOTIFICATIONS.map(
        (n) => `
          <li class="notif-item">
            <div class="notif-item__title">${n.title}</div>
            <div class="notif-item__meta">${n.meta}</div>
          </li>
        `
      ).join("");
    }

    if (notifBtn && notifPopover) {
      notifBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        const isHidden = notifPopover.hidden;
        notifPopover.hidden = !isHidden;
        notifBtn.setAttribute("aria-expanded", String(isHidden));
      });

      document.addEventListener("click", (e) => {
        if (!notifPopover.hidden && !notifPopover.contains(e.target) && e.target !== notifBtn) {
          notifPopover.hidden = true;
          notifBtn.setAttribute("aria-expanded", "false");
        }
      });
    }

    if (markAllReadBtn && notifDot) {
      markAllReadBtn.addEventListener("click", () => {
        notifDot.classList.add("is-read");
      });
    }
  }

  function initNavigation() {
    document.querySelectorAll(".nav-item[data-section]").forEach((btn) => {
      btn.addEventListener("click", () => {
        navigateTo(btn.dataset.section);
      });
    });

    document.querySelectorAll("[data-goto]").forEach((btn) => {
      btn.addEventListener("click", () => {
        navigateTo(btn.dataset.goto);
      });
    });

    const brandLink = document.querySelector(".brand[data-nav]");
    if (brandLink) {
      brandLink.addEventListener("click", (e) => {
        e.preventDefault();
        navigateTo(brandLink.dataset.nav);
      });
    }

    const toggleBtn = document.getElementById("sidebarToggleBtn");
    const closeBtn = document.getElementById("sidebarCloseBtn");
    const overlay = document.getElementById("sidebarOverlay");

    if (toggleBtn) toggleBtn.addEventListener("click", openSidebar);
    if (closeBtn) closeBtn.addEventListener("click", closeSidebar);
    if (overlay) overlay.addEventListener("click", closeSidebar);
  }

  function initSearch() {
    const searchInput = document.getElementById("globalSearchInput");
    if (!searchInput) return;

    searchInput.addEventListener("input", (e) => {
      if (window.SecureAIDashboard) {
        window.SecureAIDashboard.setSearchQuery(e.target.value);
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    if (window.SecureAIDashboard) {
      window.SecureAIDashboard.init();
    }

    if (window.SecureAIThreatAnalysis) {
      window.SecureAIThreatAnalysis.init();
    }

    if (window.SecureAIPrivacy) {
      window.SecureAIPrivacy.init();
    }

    if (window.SecureAIAnalytics) {
      window.SecureAIAnalytics.init();
    }

    if (window.SecureAISettings) {
      window.SecureAISettings.init();
    }

    if (window.SecureAIScanner) {
      window.SecureAIScanner.init({
        onScanComplete(scanResult) {
          if (window.SecureAIDashboard && typeof window.SecureAIDashboard.recordScan === "function") {
            window.SecureAIDashboard.recordScan(scanResult);
          }
          if (window.SecureAIThreatAnalysis && typeof window.SecureAIThreatAnalysis.receiveScan === "function") {
            window.SecureAIThreatAnalysis.receiveScan(scanResult);
          }
          if (window.SecureAIPrivacy && typeof window.SecureAIPrivacy.receiveScan === "function") {
            window.SecureAIPrivacy.receiveScan(scanResult);
          }
        },
        onInspectThreat(scanResult) {
          if (window.SecureAIThreatAnalysis && typeof window.SecureAIThreatAnalysis.receiveScan === "function") {
            window.SecureAIThreatAnalysis.receiveScan(scanResult);
          }
          navigateTo("threat-analysis");
        },
      });
    }

    initNavigation();
    initNotifications();
    initSearch();
  });
})();

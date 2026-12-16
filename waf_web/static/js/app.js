/* RIK0SEC ML-WAF — shared frontend utilities */
(function () {
  "use strict";

  const WAF = (window.WAF = window.WAF || {});

  WAF.classLabels = {
    valid: "Valid Request",
    sqli: "SQL Injection",
    xss: "Cross-Site Scripting",
    cmdi: "Command Injection",
    "path-traversal": "Path Traversal",
  };

  WAF.classShort = {
    valid: "valid",
    sqli: "sqli",
    xss: "xss",
    cmdi: "cmdi",
    "path-traversal": "path-traversal",
  };

  const numberFormatter = new Intl.NumberFormat("en-US");
  WAF.formatNumber = function (value) {
    return numberFormatter.format(Number(value) || 0);
  };

  WAF.escapeHtml = function (value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  };

  WAF.formatDate = function (isoString, options) {
    if (!isoString) return "—";
    const date = new Date(isoString);
    if (Number.isNaN(date.getTime())) return String(isoString);
    return new Intl.DateTimeFormat(undefined, options || {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    }).format(date);
  };

  WAF.formatShortDate = function (isoString) {
    return WAF.formatDate(isoString, {
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  };

  WAF.truncate = function (value, length) {
    const text = String(value == null ? "" : value).replace(/\s+/g, " ").trim();
    if (text.length <= length) return text;
    return text.slice(0, Math.max(0, length - 1)) + "…";
  };

  WAF.api = async function (path, options) {
    const response = await fetch(path, {
      headers: {
        Accept: "application/json",
        ...(options && options.body ? { "Content-Type": "application/json" } : {}),
        ...((options && options.headers) || {}),
      },
      ...options,
    });

    let payload = null;
    try {
      payload = await response.json();
    } catch (error) {
      payload = null;
    }

    if (!response.ok || !payload || payload.ok === false) {
      const requestError = new Error(
        (payload && payload.error && payload.error.message) ||
          "Request failed with status " + response.status
      );
      requestError.code = payload && payload.error && payload.error.code;
      requestError.status = response.status;
      throw requestError;
    }

    return payload.data;
  };

  WAF.toast = function (message) {
    const region = document.getElementById("toastRegion");
    if (!region) return;
    const toast = document.createElement("div");
    toast.className = "toast";
    toast.textContent = message;
    region.appendChild(toast);
    window.setTimeout(function () {
      toast.remove();
    }, 4800);
  };

  WAF.statusBadge = function (status) {
    const normalized = String(status || "").toUpperCase();
    const valid = normalized === "VALID";
    return (
      '<span class="status-badge ' +
      (valid ? "is-valid" : "is-malicious") +
      '">' +
      (valid ? "VALID" : "MALICIOUS") +
      "</span>"
    );
  };

  WAF.className = function (predictedClass) {
    return WAF.classLabels[predictedClass] || predictedClass || "Unknown";
  };

  WAF.chartDefaults = function () {
    if (!window.Chart) return;
    Chart.defaults.color = "#A1A1AA";
    Chart.defaults.borderColor = "#242427";
    Chart.defaults.font.family =
      'Inter, "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, sans-serif';
    Chart.defaults.font.size = 10;
    Chart.defaults.plugins.tooltip.backgroundColor = "#0E0E10";
    Chart.defaults.plugins.tooltip.borderColor = "#303034";
    Chart.defaults.plugins.tooltip.borderWidth = 1;
    Chart.defaults.plugins.tooltip.titleColor = "#F5F5F5";
    Chart.defaults.plugins.tooltip.bodyColor = "#A1A1AA";
    Chart.defaults.plugins.tooltip.padding = 10;
    Chart.defaults.plugins.tooltip.cornerRadius = 6;
    Chart.defaults.plugins.tooltip.displayColors = false;
  };

  function setupSidebar() {
    const toggle = document.getElementById("menuToggle");
    const scrim = document.getElementById("sidebarScrim");
    if (!toggle) return;

    function closeMenu() {
      document.body.classList.remove("menu-open");
      toggle.setAttribute("aria-expanded", "false");
    }

    toggle.addEventListener("click", function () {
      const open = document.body.classList.toggle("menu-open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });

    if (scrim) scrim.addEventListener("click", closeMenu);

    document.querySelectorAll(".nav-link").forEach(function (link) {
      link.addEventListener("click", closeMenu);
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") closeMenu();
    });

    window.addEventListener("resize", function () {
      if (window.innerWidth > 820) closeMenu();
    });
  }

  async function checkHealth() {
    const status = document.getElementById("systemStatus");
    const text = document.getElementById("systemStatusText");
    if (!status || !text) return;

    try {
      const data = await WAF.api("/api/health");
      const healthy = data.status === "ok" && data.model_loaded;
      status.dataset.state = healthy ? "ok" : "degraded";
      text.textContent = healthy ? "Model online" : "System degraded";
      status.title = healthy
        ? "Trained model loaded; local database reachable."
        : "One or more runtime components are unavailable.";
    } catch (error) {
      status.dataset.state = "degraded";
      text.textContent = "Model offline";
      status.title = "Could not reach the local API.";
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    setupSidebar();
    checkHealth();
  });

  WAF.ready = function (callback) {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", callback);
    } else {
      callback();
    }
  };
})();

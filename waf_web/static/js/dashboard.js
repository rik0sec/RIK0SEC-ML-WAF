/* RIK0SEC ML-WAF — dashboard */
(function () {
  "use strict";

  const ATTACKS = [
    { key: "sqli", label: "SQL Injection", color: "#FFFFFF" },
    { key: "xss", label: "Cross-Site Scripting", color: "#D4D4D8" },
    { key: "cmdi", label: "Command Injection", color: "#A1A1AA" },
    { key: "path-traversal", label: "Path Traversal", color: "#71717A" },
  ];

  let attackChart = null;
  let activityChart = null;

  function setText(id, value) {
    const element = document.getElementById(id);
    if (element) element.textContent = value;
  }

  function share(part, total) {
    return total > 0 ? ((part / total) * 100).toFixed(1) + "%" : "0%";
  }

  function renderStats(stats) {
    const total = Number(stats.total) || 0;
    const valid = Number(stats.valid) || 0;
    const malicious = Number(stats.malicious) || 0;

    setText("statTotal", WAF.formatNumber(total));
    setText("statValid", WAF.formatNumber(valid));
    setText("statMalicious", WAF.formatNumber(malicious));
    setText("statRate", (Number(stats.detection_rate) || 0).toFixed(1));
    const rate = document.getElementById("statRate");
    if (rate) {
      const unit = document.createElement("span");
      unit.className = "stat-unit";
      unit.textContent = "%";
      rate.appendChild(unit);
    }
    setText("validShare", share(valid, total));
    setText("maliciousShare", share(malicious, total));

    const counts = stats.class_counts || {};
    setText("countSqli", WAF.formatNumber(counts.sqli));
    setText("countXss", WAF.formatNumber(counts.xss));
    setText("countCmdi", WAF.formatNumber(counts.cmdi));
    setText("countPath", WAF.formatNumber(counts["path-traversal"]));

    const updated = document.getElementById("lastUpdated");
    if (updated) {
      updated.textContent = "Updated " + WAF.formatDate(stats.generated_at, {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
    }

    renderAttackChart(stats);
    renderActivityChart(stats);
  }

  function renderAttackChart(stats) {
    const canvas = document.getElementById("attackChart");
    const empty = document.getElementById("attackEmpty");
    const legend = document.getElementById("attackLegend");
    if (!canvas || !empty) return;

    const counts = stats.attack_counts || {};
    const values = ATTACKS.map(function (item) {
      return Number(counts[item.key]) || 0;
    });
    const total = values.reduce(function (sum, value) {
      return sum + value;
    }, 0);

    if (total === 0) {
      canvas.hidden = true;
      empty.hidden = false;
      if (legend) legend.hidden = true;
      return;
    }

    canvas.hidden = false;
    empty.hidden = true;

    if (legend) {
      legend.hidden = false;
      legend.innerHTML = ATTACKS.map(function (item) {
        return (
          '<span><i class="legend-swatch" style="background:' +
          item.color +
          '"></i>' +
          WAF.escapeHtml(item.label) +
          " · " +
          WAF.formatNumber(counts[item.key] || 0) +
          "</span>"
        );
      }).join("");
    }

    if (!window.Chart) return;
    WAF.chartDefaults();

    if (attackChart) attackChart.destroy();
    attackChart = new Chart(canvas.getContext("2d"), {
      type: "doughnut",
      data: {
        labels: ATTACKS.map(function (item) {
          return item.label;
        }),
        datasets: [
          {
            data: values,
            backgroundColor: ATTACKS.map(function (item) {
              return item.color;
            }),
            borderColor: "#18181B",
            borderWidth: 3,
            hoverBorderColor: "#18181B",
            hoverOffset: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "64%",
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              label: function (context) {
                return " " + context.label + ": " + WAF.formatNumber(context.raw);
              },
            },
          },
        },
      },
    });
  }

  function renderActivityChart(stats) {
    const canvas = document.getElementById("activityChart");
    const empty = document.getElementById("activityEmpty");
    const legend = document.getElementById("activityLegend");
    if (!canvas || !empty) return;

    const daily = stats.daily_activity || [];
    const total = Number(stats.total) || 0;

    if (total === 0 || daily.length === 0) {
      canvas.hidden = true;
      empty.hidden = false;
      if (legend) legend.hidden = true;
      return;
    }

    canvas.hidden = false;
    empty.hidden = true;
    if (legend) legend.hidden = false;

    if (!window.Chart) return;
    WAF.chartDefaults();

    const labels = daily.map(function (day) {
      return day.label;
    });
    const totals = daily.map(function (day) {
      return Number(day.total) || 0;
    });
    const malicious = daily.map(function (day) {
      return Number(day.malicious) || 0;
    });

    if (activityChart) activityChart.destroy();
    activityChart = new Chart(canvas.getContext("2d"), {
      type: "line",
      data: {
        labels: labels,
        datasets: [
          {
            label: "Total",
            data: totals,
            borderColor: "#F5F5F5",
            backgroundColor: "rgba(255, 255, 255, 0.06)",
            borderWidth: 1.5,
            pointRadius: 2.5,
            pointHoverRadius: 4,
            pointBackgroundColor: "#F5F5F5",
            pointBorderColor: "#18181B",
            pointBorderWidth: 1,
            tension: 0.28,
            fill: true,
          },
          {
            label: "Malicious",
            data: malicious,
            borderColor: "#71717A",
            backgroundColor: "transparent",
            borderWidth: 1.5,
            borderDash: [4, 4],
            pointRadius: 1.5,
            pointHoverRadius: 4,
            pointBackgroundColor: "#A1A1AA",
            pointBorderColor: "#18181B",
            pointBorderWidth: 1,
            tension: 0.28,
            fill: false,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: {
          mode: "index",
          intersect: false,
        },
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              label: function (context) {
                return " " + context.dataset.label + ": " + WAF.formatNumber(context.raw);
              },
            },
          },
        },
        scales: {
          x: {
            grid: { display: false },
            border: { color: "#242427" },
            ticks: {
              color: "#71717A",
              maxRotation: 0,
              autoSkip: true,
              maxTicksLimit: 7,
              font: { size: 9 },
            },
          },
          y: {
            beginAtZero: true,
            border: { display: false },
            grid: { color: "rgba(255, 255, 255, 0.045)" },
            ticks: {
              color: "#71717A",
              precision: 0,
              font: { size: 9 },
            },
          },
        },
      },
    });
  }

  function renderRecent(items) {
    const body = document.getElementById("recentBody");
    const empty = document.getElementById("recentEmpty");
    const loading = document.getElementById("recentLoading");
    const tableWrap = body ? body.closest(".table-wrap") : null;
    if (!body || !empty) return;

    if (loading) loading.hidden = true;

    if (!items.length) {
      body.innerHTML = "";
      if (tableWrap) tableWrap.hidden = true;
      empty.hidden = false;
      return;
    }

    empty.hidden = true;
    if (tableWrap) tableWrap.hidden = false;

    body.innerHTML = items
      .map(function (item) {
        const valid = item.status === "VALID";
        return (
          "<tr>" +
          '<td class="cell-mono" data-label="Time" title="' +
          WAF.escapeHtml(item.analysis_timestamp) +
          '">' +
          WAF.escapeHtml(WAF.formatShortDate(item.analysis_timestamp)) +
          "</td>" +
          '<td class="cell-input" data-label="Input"><a class="input-preview" title="' +
          WAF.escapeHtml(item.original_input) +
          '" href="/history?record=' +
          encodeURIComponent(item.id) +
          '">' +
          WAF.escapeHtml(WAF.truncate(item.original_input, 76)) +
          "</a></td>" +
          '<td data-label="Source"><span class="source-tag">' +
          (item.input_type === "raw" ? "RAW HTTP" : "PAYLOAD") +
          "</span></td>" +
          '<td data-label="Class"><span class="class-tag">' +
          WAF.escapeHtml(item.predicted_class) +
          "</span></td>" +
          '<td data-label="Status">' +
          WAF.statusBadge(valid ? "VALID" : "MALICIOUS") +
          "</td>" +
          '<td class="cell-right cell-mono" data-label="Latency">' +
          Number(item.processing_time_ms || 0).toFixed(2) +
          " ms</td>" +
          "</tr>"
        );
      })
      .join("");
  }

  async function init() {
    try {
      const results = await Promise.all([
        WAF.api("/api/stats"),
        WAF.api("/api/history?per_page=8"),
      ]);
      renderStats(results[0]);
      renderRecent(results[1].items || []);
    } catch (error) {
      const loading = document.getElementById("recentLoading");
      if (loading) loading.textContent = "Could not load analysis history.";
      const updated = document.getElementById("lastUpdated");
      if (updated) updated.textContent = "Data unavailable";
      WAF.toast(error.message);
    }
  }

  WAF.ready(init);
})();

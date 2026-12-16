/* RIK0SEC ML-WAF — model performance */
(function () {
  "use strict";

  let metricsChart = null;

  function setText(id, value) {
    const element = document.getElementById(id);
    if (element) element.textContent = value;
  }

  function percent(value) {
    if (value === null || value === undefined || Number.isNaN(Number(value))) return "—";
    return (Number(value) * 100).toFixed(2);
  }

  function metricNumber(id, value) {
    const element = document.getElementById(id);
    if (!element) return;
    element.textContent = percent(value);
    const unit = document.createElement("span");
    unit.className = "stat-unit";
    unit.textContent = "%";
    element.appendChild(unit);
  }

  function setBar(id, value) {
    const bar = document.getElementById(id);
    if (!bar) return;
    const width = Math.max(0, Math.min(100, Number(value) * 100));
    bar.style.width = width.toFixed(2) + "%";
  }

  function renderClasses(details) {
    const list = document.getElementById("classList");
    if (!list) return;
    const count = document.getElementById("classesCount");
    if (count) count.textContent = String(details.length);

    list.innerHTML = details
      .map(function (item, index) {
        return (
          '<div class="class-row">' +
          '<div class="class-row-main">' +
          '<span class="class-row-code">' +
          WAF.escapeHtml(item.id) +
          "</span>" +
          '<span class="class-row-name">' +
          WAF.escapeHtml(item.label) +
          "</span>" +
          "</div>" +
          '<span class="class-row-index">' +
          String(index + 1).padStart(2, "0") +
          "</span>" +
          "</div>"
        );
      })
      .join("");
  }

  function renderSpec(data) {
    const info = data.model_info || {};
    const tfidf = info.tfidf || {};

    setText("specClassifier", info.classifier || data.model || "LinearSVC");
    setText("specFeatures", data.feature_extraction || "Character-level TF-IDF");
    setText("specAnalyzer", tfidf.analyzer || "char");
    setText(
      "specNgram",
      Array.isArray(tfidf.ngram_range) ? "(" + tfidf.ngram_range.join(", ") + ")" : "—"
    );
    setText(
      "specMaxFeatures",
      tfidf.max_features == null ? "—" : WAF.formatNumber(tfidf.max_features)
    );
    setText("specMinDf", tfidf.min_df == null ? "—" : String(tfidf.min_df));
    setText("specClassWeight", info.class_weight == null ? "—" : String(info.class_weight));
    setText("specRandomState", info.random_state == null ? "—" : String(info.random_state));
  }

  function renderChart(data) {
    const canvas = document.getElementById("metricsChart");
    if (!canvas || !window.Chart) return;

    WAF.chartDefaults();

    const labels = ["Accuracy", "Macro precision", "Macro recall", "Macro F1-score"];
    const values = [
      Number(data.accuracy) * 100,
      Number(data.precision_macro) * 100,
      Number(data.recall_macro) * 100,
      Number(data.f1_macro) * 100,
    ].map(function (value) {
      return Number.isFinite(value) ? Number(value.toFixed(2)) : 0;
    });

    if (metricsChart) metricsChart.destroy();
    metricsChart = new Chart(canvas.getContext("2d"), {
      type: "bar",
      data: {
        labels: labels,
        datasets: [
          {
            label: "Score",
            data: values,
            backgroundColor: ["#FFFFFF", "#D4D4D8", "#A1A1AA", "#71717A"],
            borderWidth: 0,
            borderRadius: 2,
            barThickness: 24,
          },
        ],
      },
      options: {
        indexAxis: "y",
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { display: false },
          tooltip: {
            callbacks: {
              label: function (context) {
                return " " + context.raw.toFixed(2) + "%";
              },
            },
          },
        },
        scales: {
          x: {
            min: 0,
            max: 100,
            border: { display: false },
            grid: { color: "rgba(255, 255, 255, 0.045)" },
            ticks: {
              color: "#71717A",
              callback: function (value) {
                return value + "%";
              },
              font: { size: 9 },
            },
          },
          y: {
            border: { display: false },
            grid: { display: false },
            ticks: {
              color: "#A1A1AA",
              font: { size: 10 },
            },
          },
        },
      },
    });
  }

  async function init() {
    try {
      const data = await WAF.api("/api/metrics");

      metricNumber("metAccuracy", data.accuracy);
      metricNumber("metPrecision", data.precision_macro);
      metricNumber("metRecall", data.recall_macro);
      metricNumber("metF1", data.f1_macro);

      setBar("barAccuracy", data.accuracy);
      setBar("barPrecision", data.precision_macro);
      setBar("barRecall", data.recall_macro);
      setBar("barF1", data.f1_macro);

      setText(
        "metTraining",
        data.training_time_seconds == null
          ? "—"
          : Number(data.training_time_seconds).toFixed(2) + " s"
      );

      renderSpec(data);
      renderClasses(data.class_details || []);
      renderChart(data);

      const updated = document.getElementById("metricsUpdated");
      if (updated) {
        updated.textContent =
          "Source synced " +
          WAF.formatDate(new Date().toISOString(), {
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
          });
      }
    } catch (error) {
      const updated = document.getElementById("metricsUpdated");
      if (updated) updated.textContent = "Metrics unavailable";
      WAF.toast(error.message);
    }
  }

  WAF.ready(init);
})();

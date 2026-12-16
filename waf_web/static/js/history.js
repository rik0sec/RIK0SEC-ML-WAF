/* RIK0SEC ML-WAF — detection history */
(function () {
  "use strict";

  const state = {
    page: 1,
    perPage: 12,
    q: "",
    status: "",
    class: "",
    pages: 0,
    total: 0,
  };

  let currentRecord = null;
  let loading = false;

  const body = document.getElementById("historyBody");
  const loadingElement = document.getElementById("historyLoading");
  const emptyElement = document.getElementById("historyEmpty");
  const emptyTitle = document.getElementById("historyEmptyTitle");
  const emptyText = document.getElementById("historyEmptyText");
  const tableWrap = body ? body.closest(".table-wrap") : null;
  const pagination = document.getElementById("pagination");
  const paginationInfo = document.getElementById("paginationInfo");
  const prevPage = document.getElementById("prevPage");
  const nextPage = document.getElementById("nextPage");
  const recordCount = document.getElementById("recordCount");
  const summary = document.getElementById("historySummary");
  const summaryRange = document.getElementById("historyRange");
  const summaryFilters = document.getElementById("historyFiltersLabel");
  const form = document.getElementById("historyFilters");
  const searchInput = document.getElementById("filterSearch");
  const statusSelect = document.getElementById("filterStatus");
  const classSelect = document.getElementById("filterClass");
  const dialog = document.getElementById("detailDialog");
  const detailBody = document.getElementById("detailBody");
  const closeDetail = document.getElementById("closeDetail");

  function syncUrl() {
    const params = new URLSearchParams();
    if (state.q) params.set("q", state.q);
    if (state.status) params.set("status", state.status);
    if (state.class) params.set("class", state.class);
    if (state.page > 1) params.set("page", String(state.page));
    if (currentRecord) params.set("record", String(currentRecord));
    const query = params.toString();
    window.history.replaceState(null, "", query ? "/history?" + query : "/history");
  }

  function filterSummary() {
    const parts = [];
    if (state.q) parts.push('search "' + WAF.truncate(state.q, 40) + '"');
    if (state.status) parts.push(state.status.toLowerCase());
    if (state.class) parts.push(WAF.className(state.class));
    return parts.length ? parts.join(" · ") : "No filters applied";
  }

  function readStateFromUrl() {
    const params = new URLSearchParams(window.location.search);
    state.q = params.get("q") || "";
    state.status = (params.get("status") || "").toUpperCase();
    state.class = (params.get("class") || "").toLowerCase();
    state.page = Math.max(1, Number(params.get("page")) || 1);

    if (searchInput) searchInput.value = state.q;
    if (statusSelect) statusSelect.value = state.status;
    if (classSelect) classSelect.value = state.class;
  }

  function renderRows(items) {
    if (!body) return;
    body.innerHTML = items
      .map(function (item) {
        return (
          "<tr>" +
          '<td class="cell-mono" data-label="Time" title="' +
          WAF.escapeHtml(item.analysis_timestamp) +
          '">' +
          WAF.escapeHtml(WAF.formatShortDate(item.analysis_timestamp)) +
          "</td>" +
          '<td class="cell-input" data-label="Input"><span class="input-preview" title="' +
          WAF.escapeHtml(item.original_input) +
          '">' +
          WAF.escapeHtml(WAF.truncate(item.original_input, 82)) +
          "</span></td>" +
          '<td data-label="Source"><span class="source-tag">' +
          (item.input_type === "raw" ? "RAW HTTP" : "PAYLOAD") +
          "</span></td>" +
          '<td data-label="Class"><span class="class-tag" title="' +
          WAF.escapeHtml(WAF.className(item.predicted_class)) +
          '">' +
          WAF.escapeHtml(item.predicted_class) +
          "</span></td>" +
          '<td data-label="Status">' +
          WAF.statusBadge(item.status) +
          "</td>" +
          '<td class="cell-right cell-mono" data-label="Latency">' +
          Number(item.processing_time_ms || 0).toFixed(2) +
          " ms</td>" +
          '<td class="cell-right" data-label="Action"><button type="button" class="row-action" data-record="' +
          encodeURIComponent(item.id) +
          '">Inspect</button></td>' +
          "</tr>"
        );
      })
      .join("");
  }

  function renderEmpty(hasFilters) {
    if (!emptyElement) return;
    if (tableWrap) tableWrap.hidden = true;
    if (summary) summary.hidden = true;
    if (pagination) pagination.hidden = true;
    emptyElement.hidden = false;

    if (hasFilters) {
      if (emptyTitle) emptyTitle.textContent = "No matching records";
      if (emptyText) {
        emptyText.textContent = "No analysis matches the current search and filters. Adjust the filters to broaden the results.";
      }
    } else {
      if (emptyTitle) emptyTitle.textContent = "No analyses yet";
      if (emptyText) {
        emptyText.textContent = "Submit a request or payload in the analyzer to create the first history record.";
      }
    }
  }

  function updateSummary(payload) {
    const info = payload.pagination;
    const items = payload.items || [];
    if (recordCount) {
      recordCount.textContent =
        WAF.formatNumber(info.total) + (info.total === 1 ? " record" : " records");
    }

    if (info.total === 0) return;

    const start = (info.page - 1) * info.per_page + 1;
    const end = start + items.length - 1;
    if (summaryRange) {
      summaryRange.textContent =
        "Showing " + WAF.formatNumber(start) + "–" + WAF.formatNumber(end) +
        " of " + WAF.formatNumber(info.total);
    }
    if (summaryFilters) summaryFilters.textContent = filterSummary();
    if (summary) summary.hidden = false;

    if (pagination) pagination.hidden = false;
    if (paginationInfo) {
      paginationInfo.textContent =
        "Page " + info.page + " of " + Math.max(1, info.pages);
    }
    if (prevPage) prevPage.disabled = !info.has_prev;
    if (nextPage) nextPage.disabled = !info.has_next;
  }

  async function loadHistory(page) {
    if (loading) return;
    loading = true;
    state.page = Math.max(1, Number(page) || 1);

    if (loadingElement) {
      loadingElement.hidden = false;
      loadingElement.textContent = "Loading records…";
    }
    if (emptyElement) emptyElement.hidden = true;

    const params = new URLSearchParams({
      page: String(state.page),
      per_page: String(state.perPage),
    });
    if (state.q) params.set("q", state.q);
    if (state.status) params.set("status", state.status);
    if (state.class) params.set("class", state.class);

    let succeeded = false;
    try {
      const payload = await WAF.api("/api/history?" + params.toString());
      succeeded = true;
      state.page = payload.pagination.page;
      state.pages = payload.pagination.pages;
      state.total = payload.pagination.total;

      if (payload.items.length) {
        if (tableWrap) tableWrap.hidden = false;
        renderRows(payload.items);
        updateSummary(payload);
      } else {
        renderEmpty(Boolean(state.q || state.status || state.class));
        if (recordCount) recordCount.textContent = "0 records";
      }
      syncUrl();
    } catch (error) {
      if (loadingElement) {
        loadingElement.hidden = false;
        loadingElement.textContent = "Could not load analysis history.";
      }
      WAF.toast(error.message);
    } finally {
      loading = false;
      if (loadingElement && succeeded) loadingElement.hidden = true;
    }
  }

  function detailRows(record) {
    const meta = record.metadata || {};
    const decisive = (record.candidates || []).find(function (candidate) {
      return candidate.input === record.model_input;
    });
    const rows = [
      ["Record", "#" + record.id],
      ["Status", record.status],
      ["Class", WAF.className(record.predicted_class)],
      ["Input type", record.input_type === "raw" ? "Raw HTTP request" : "Standalone payload"],
      ["Analyzed at", WAF.formatDate(record.analysis_timestamp)],
      ["Processing time", Number(record.processing_time_ms || 0).toFixed(2) + " ms"],
      ["Decisive source", decisive ? decisive.source : "—"],
    ];

    if (record.input_type === "raw") {
      rows.push(["Method", meta.method || "—"]);
      rows.push(["Path", meta.path || "—"]);
      rows.push(["Body type", meta.body_kind || "—"]);
      rows.push(["Query parameters", String(meta.query_parameter_count == null ? "—" : meta.query_parameter_count)]);
      rows.push(["Headers as features", meta.headers_used_as_features ? "Yes" : "No"]);
    }

    return rows
      .map(function (row) {
        return (
          '<div class="detail-cell"><span>' +
          WAF.escapeHtml(row[0]) +
          "</span><strong>" +
          WAF.escapeHtml(row[1]) +
          "</strong></div>"
        );
      })
      .join("");
  }

  function candidateRows(candidates) {
    if (!Array.isArray(candidates) || candidates.length === 0) return "";
    return candidates
      .map(function (candidate) {
        return (
          '<div class="detail-candidate"><div><small>' +
          WAF.escapeHtml(candidate.source) +
          "</small><code>" +
          WAF.escapeHtml(candidate.input) +
          '</code></div><span class="class-tag">' +
          WAF.escapeHtml(candidate.predicted_class) +
          "</span></div>"
        );
      })
      .join("");
  }

  function renderDetail(record) {
    if (!detailBody) return;

    detailBody.innerHTML =
      '<div class="detail-grid">' +
      detailRows(record) +
      "</div>" +
      '<div class="detail-section"><h3>Original input</h3>' +
      '<pre class="code-block">' +
      WAF.escapeHtml(record.original_input) +
      "</pre></div>" +
      '<div class="detail-section"><h3>Actual model input</h3>' +
      '<pre class="code-block">' +
      WAF.escapeHtml(record.model_input) +
      "</pre></div>" +
      '<div class="detail-section"><h3>Extraction trace</h3>' +
      '<div class="detail-candidates">' +
      candidateRows(record.candidates) +
      "</div></div>";

    if (dialog && typeof dialog.showModal === "function") {
      dialog.showModal();
    } else if (dialog) {
      dialog.setAttribute("open", "");
    }
  }

  async function openDetail(id) {
    try {
      const record = await WAF.api("/api/history/" + encodeURIComponent(id));
      currentRecord = Number(record.id);
      syncUrl();
      renderDetail(record);
    } catch (error) {
      currentRecord = null;
      syncUrl();
      WAF.toast(error.message);
    }
  }

  function closeDialog() {
    if (!dialog) return;
    if (typeof dialog.close === "function") dialog.close();
    else dialog.removeAttribute("open");
    currentRecord = null;
    syncUrl();
  }

  function init() {
    readStateFromUrl();

    if (form) {
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        state.q = searchInput ? searchInput.value.trim() : "";
        state.status = statusSelect ? statusSelect.value : "";
        state.class = classSelect ? classSelect.value : "";
        currentRecord = null;
        loadHistory(1);
      });
    }

    const reset = document.getElementById("resetFilters");
    if (reset) {
      reset.addEventListener("click", function () {
        if (searchInput) searchInput.value = "";
        if (statusSelect) statusSelect.value = "";
        if (classSelect) classSelect.value = "";
        state.q = "";
        state.status = "";
        state.class = "";
        currentRecord = null;
        loadHistory(1);
      });
    }

    if (body) {
      body.addEventListener("click", function (event) {
        const button = event.target.closest("[data-record]");
        if (!button) return;
        openDetail(button.dataset.record);
      });
    }

    if (prevPage) {
      prevPage.addEventListener("click", function () {
        if (state.page > 1) loadHistory(state.page - 1);
      });
    }

    if (nextPage) {
      nextPage.addEventListener("click", function () {
        if (state.page < state.pages) loadHistory(state.page + 1);
      });
    }

    if (closeDetail) closeDetail.addEventListener("click", closeDialog);

    if (dialog) {
      dialog.addEventListener("click", function (event) {
        if (event.target === dialog) closeDialog();
      });
    }

    const recordParam = new URLSearchParams(window.location.search).get("record");
    loadHistory(state.page).then(function () {
      if (recordParam) openDetail(recordParam);
    });
  }

  WAF.ready(function () {
    if (!body) return;
    init();
  });
})();

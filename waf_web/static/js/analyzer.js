/* RIK0SEC ML-WAF — HTTP analyzer */
(function () {
  "use strict";

  const EXAMPLES = {
    valid: {
      mode: "payload",
      text: "id=10",
    },
    sqli: {
      mode: "payload",
      text: "id=1 OR 1=1",
    },
    xss: {
      mode: "payload",
      text: "<script>alert('XSS')</script>",
    },
    cmdi: {
      mode: "payload",
      text: "; cat /etc/passwd",
    },
    path: {
      mode: "payload",
      text: "../../etc/passwd",
    },
    "raw-sqli": {
      mode: "raw",
      text:
        "POST /login HTTP/1.1\n" +
        "Host: vulnerable.local\n" +
        "Content-Type: application/x-www-form-urlencoded\n" +
        "\n" +
        "username=admin&password=%27+OR+%271%27%3D%271",
    },
    "raw-json": {
      mode: "raw",
      text:
        "POST /api/comments HTTP/1.1\n" +
        "Host: vulnerable.local\n" +
        "Content-Type: application/json\n" +
        "\n" +
        '{"author":"guest","comment":"<img src=x onerror=alert(1)>"}',
    },
  };

  const MODE_TEXT = {
    payload: {
      label: "Payload",
      hint: "Paste one parameter value, query string or payload.",
      placeholder: "id=1 OR 1=1",
    },
    raw: {
      label: "Raw HTTP request",
      hint: "Paste request line, headers and body. Headers are parsed but not used as features.",
      placeholder:
        "POST /login HTTP/1.1\nHost: example.local\nContent-Type: application/x-www-form-urlencoded\n\nusername=admin&password=secret",
    },
  };

  let mode = "payload";
  let submitting = false;

  const input = document.getElementById("analyzerInput");
  const form = document.getElementById("analyzerForm");
  const submitButton = document.getElementById("analyzeButton");
  const clearButton = document.getElementById("clearButton");
  const charCount = document.getElementById("charCount");
  const errorBox = document.getElementById("analyzerError");
  const inputLabel = document.getElementById("inputLabel");
  const inputHint = document.getElementById("inputHint");
  const resultPanel = document.getElementById("resultPanel");
  const resultEmpty = document.getElementById("resultEmpty");
  const resultContent = document.getElementById("resultContent");

  function setError(message) {
    if (!errorBox) return;
    if (!message) {
      errorBox.hidden = true;
      errorBox.textContent = "";
      return;
    }
    errorBox.hidden = false;
    errorBox.textContent = message;
  }

  function setMode(nextMode) {
    if (!MODE_TEXT[nextMode]) return;
    mode = nextMode;

    document.querySelectorAll(".mode-tab").forEach(function (tab) {
      const active = tab.dataset.mode === mode;
      tab.classList.toggle("is-active", active);
      tab.setAttribute("aria-selected", active ? "true" : "false");
    });

    if (inputLabel) inputLabel.textContent = MODE_TEXT[mode].label;
    if (inputHint) inputHint.textContent = MODE_TEXT[mode].hint;
    if (input) input.placeholder = MODE_TEXT[mode].placeholder;
  }

  function updateCounter() {
    if (charCount && input) charCount.textContent = WAF.formatNumber(input.value.length);
  }

  function resetResult() {
    if (resultPanel) {
      resultPanel.classList.remove("is-valid", "is-malicious");
    }
    if (resultContent) resultContent.hidden = true;
    if (resultEmpty) resultEmpty.hidden = false;
  }

  function clearAll() {
    if (input) {
      input.value = "";
      input.focus();
    }
    setError("");
    updateCounter();
    resetResult();
  }

  function renderTrace(candidates) {
    const block = document.getElementById("traceBlock");
    const list = document.getElementById("traceList");
    const count = document.getElementById("traceCount");
    if (!block || !list || !count) return;

    list.innerHTML = "";

    if (!Array.isArray(candidates) || candidates.length <= 1) {
      block.hidden = true;
      return;
    }

    block.hidden = false;
    count.textContent = candidates.length + " candidates";

    candidates.forEach(function (candidate) {
      const item = document.createElement("div");
      item.className = "trace-item";

      const main = document.createElement("div");
      main.style.minWidth = "0";

      const source = document.createElement("div");
      source.className = "trace-source";
      source.textContent = candidate.source;

      const value = document.createElement("div");
      value.className = "trace-value";
      value.textContent = WAF.truncate(candidate.input, 100);
      value.title = candidate.input;

      const classification = document.createElement("span");
      classification.className =
        "trace-class" + (candidate.status === "MALICIOUS" ? " is-malicious" : "");
      classification.textContent = candidate.predicted_class;

      main.appendChild(source);
      main.appendChild(value);
      item.appendChild(main);
      item.appendChild(classification);
      list.appendChild(item);
    });
  }

  function renderResult(data) {
    const malicious = data.status === "MALICIOUS";

    if (resultPanel) {
      resultPanel.classList.remove("is-valid", "is-malicious");
      resultPanel.classList.add(malicious ? "is-malicious" : "is-valid");
    }
    if (resultEmpty) resultEmpty.hidden = true;
    if (resultContent) resultContent.hidden = false;

    const badge = document.getElementById("resultStatusBadge");
    if (badge) badge.textContent = data.status;

    const classElement = document.getElementById("resultClass");
    if (classElement) classElement.textContent = data.predicted_class;

    const label = document.getElementById("resultLabel");
    if (label) label.textContent = data.predicted_label;

    const id = document.getElementById("resultId");
    if (id) id.textContent = "#" + data.id;

    const timestamp = document.getElementById("resultTimestamp");
    if (timestamp) timestamp.textContent = WAF.formatDate(data.analysis_timestamp);

    const latency = document.getElementById("resultLatency");
    if (latency) latency.textContent = Number(data.processing_time_ms || 0).toFixed(2) + " ms";

    const inputType = document.getElementById("resultInputType");
    if (inputType) {
      inputType.textContent = data.input_type === "raw" ? "Raw HTTP request" : "Standalone payload";
    }

    const modelInput = document.getElementById("resultModelInput");
    if (modelInput) modelInput.textContent = data.model_input;

    const original = document.getElementById("resultOriginal");
    if (original) original.textContent = data.original_input;

    renderTrace(data.candidates);
  }

  async function submitAnalysis() {
    if (submitting) return;
    const value = input ? input.value : "";

    if (!value.trim()) {
      setError("Enter a payload or raw HTTP request before analyzing.");
      if (input) input.focus();
      return;
    }

    setError("");
    submitting = true;
    if (submitButton) {
      submitButton.disabled = true;
      submitButton.dataset.original = submitButton.innerHTML;
      submitButton.innerHTML = "<span>Analyzing input…</span>";
    }

    try {
      const data = await WAF.api("/api/analyze", {
        method: "POST",
        body: JSON.stringify({ mode: mode, input: value }),
      });
      renderResult(data);

      if (window.innerWidth < 1120 && resultPanel) {
        resultPanel.scrollIntoView({ block: "start", behavior: "auto" });
      }
    } catch (error) {
      setError(error.message || "Analysis failed.");
    } finally {
      submitting = false;
      if (submitButton) {
        submitButton.disabled = false;
        if (submitButton.dataset.original) {
          submitButton.innerHTML = submitButton.dataset.original;
        }
      }
    }
  }

  function init() {
    setMode("payload");
    setMode(mode);
    updateCounter();

    document.querySelectorAll(".mode-tab").forEach(function (tab) {
      tab.addEventListener("click", function () {
        setMode(tab.dataset.mode);
        if (input) input.focus();
      });
    });

    document.querySelectorAll("[data-example]").forEach(function (button) {
      button.addEventListener("click", function () {
        const example = EXAMPLES[button.dataset.example];
        if (!example) return;
        setMode(example.mode);
        if (input) {
          input.value = example.text;
          input.focus();
          input.setSelectionRange(input.value.length, input.value.length);
        }
        updateCounter();
        setError("");
      });
    });

    if (form) {
      form.addEventListener("submit", function (event) {
        event.preventDefault();
        submitAnalysis();
      });
    }

    if (clearButton) clearButton.addEventListener("click", clearAll);

    if (input) {
      input.addEventListener("input", function () {
        updateCounter();
        if (errorBox && !errorBox.hidden) setError("");
      });
      input.addEventListener("keydown", function (event) {
        if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
          event.preventDefault();
          submitAnalysis();
        }
      });
    }
  }

  WAF.ready(function () {
    if (!form || !input) return;
    init();
  });
})();

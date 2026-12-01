// ===================================================================
// Dashboard controls (v2)
// script.js ke END mein paste karo, purana "dashboard controls" block hata kar.
// Ye IIFE mein hai, isliye upar ke variables se naam nahi takrayenge.
// ===================================================================
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const SEVERITIES = ["critical", "high", "medium", "low"];
  const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
  const ALLOWED_EXT = [".pcap", ".pcapng", ".cap"];

  // Upar wale code ke variables, agar defined hain to use karo, warna id se dhundo.
  const alertsBody =
    $("recent-alerts-body") || (typeof recentAlertsBody !== "undefined" ? recentAlertsBody : null);
  const talkersBody =
    $("top-talkers-body") || (typeof topTalkersBody !== "undefined" ? topTalkersBody : null);
  const fileInput =
    $("pcap-input") || (typeof pcapInput !== "undefined" ? pcapInput : null);
  const uploadBtn =
    $("upload-button") || (typeof uploadButton !== "undefined" ? uploadButton : null);
  const isBusy = () => (typeof busy !== "undefined" ? Boolean(busy) : false);

  // ---------------------------------------------------------- small styles
  const style = document.createElement("style");
  style.textContent = `
    [hidden]{display:none !important}
    tr[tabindex="0"]{cursor:pointer}
    tr[tabindex="0"]:hover{background:rgba(120,140,255,.10)}
    tr[tabindex="0"]:focus-visible, th[tabindex="0"]:focus-visible,
    button:focus-visible, a:focus-visible, input:focus-visible, select:focus-visible{
      outline:3px solid #ffbf47; outline-offset:2px}
    th[aria-sort]{cursor:pointer;user-select:none}
    th[aria-sort="ascending"]::after{content:" \\25B2"}
    th[aria-sort="descending"]::after{content:" \\25BC"}
    .sev{display:inline-block;padding:.15em .6em;border-radius:999px;font-weight:700;font-size:.85em}
    .sev-critical{background:#b3261e;color:#fff}
    .sev-high{background:#e8590c;color:#fff}
    .sev-medium{background:#f2c94c;color:#1a1a1a}
    .sev-low{background:#2f9e44;color:#fff}
    .detail-dialog{max-width:min(92vw,520px);width:100%;border:1px solid #556;border-radius:12px;
      padding:1.25rem;background:#161b2e;color:#f1f3ff;font-size:1rem}
    .detail-dialog::backdrop{background:rgba(0,0,0,.6)}
    .detail-dialog dl{display:grid;grid-template-columns:max-content 1fr;gap:.5rem 1rem;margin:1rem 0}
    .detail-dialog dt{font-weight:700;color:#aab4ff}
    .detail-dialog dd{margin:0;word-break:break-word}
    .detail-dialog button{padding:.6rem 1.2rem;border-radius:8px;border:0;font-weight:700;
      background:#5b6cff;color:#fff;cursor:pointer}
    .sr-live{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
    .drop-active{outline:3px dashed #5b6cff !important;outline-offset:4px}
  `;
  document.head.appendChild(style);

  // ---------------------------------------------------------- live announcer
  let live = $("status-live");
  if (!live) {
    live = document.createElement("div");
    live.id = "status-live";
    live.className = "sr-live";
    live.setAttribute("role", "status");
    live.setAttribute("aria-live", "polite");
    document.body.appendChild(live);
  }
  const announce = (msg) => {
    live.textContent = "";
    setTimeout(() => (live.textContent = msg), 50);
  };

  // ---------------------------------------------------------- helpers
  const getSeverity = (row) => {
    const fromData = row.dataset.severity?.toLowerCase();
    if (SEVERITIES.includes(fromData)) return fromData;
    const m = row.textContent.toLowerCase().match(/\b(critical|high|medium|low)\b/);
    return m ? m[1] : "";
  };

  const dataRows = (body) =>
    body ? [...body.querySelectorAll("tr:not(.empty-row):not(.filter-empty)")] : [];

  const headerLabels = (body) => {
    const table = body?.closest("table");
    const cells = table?.tHead?.rows[0]?.cells;
    return cells ? [...cells].map((c) => c.textContent.replace(/[\u25B2\u25BC]/g, "").trim()) : [];
  };

  const UNITS = { b: 1, kb: 1e3, mb: 1e6, gb: 1e9, tb: 1e12 };
  const parseValue = (raw) => {
    const t = (raw || "").trim();
    const sev = SEV_RANK[t.toLowerCase()];
    if (sev) return sev;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(t)) {
      return t.split(".").reduce((acc, o) => acc * 256 + Number(o), 0);
    }
    const num = t.match(/^(-?[\d,]*\.?\d+)\s*(b|kb|mb|gb|tb)?$/i);
    if (num) return parseFloat(num[1].replace(/,/g, "")) * (UNITS[(num[2] || "b").toLowerCase()] || 1);
    if (/\d{4}-\d{2}-\d{2}|\d{1,2}:\d{2}/.test(t)) {
      const d = Date.parse(t);
      if (!Number.isNaN(d)) return d;
    }
    return t.toLowerCase();
  };

  const compare = (a, b) => {
    const x = parseValue(a);
    const y = parseValue(b);
    if (typeof x === "number" && typeof y === "number") return x - y;
    return String(x).localeCompare(String(y));
  };

  const sortBody = (body, colIndex, direction) => {
    const rows = dataRows(body);
    rows.sort((r1, r2) => {
      const diff = compare(r1.cells[colIndex]?.textContent, r2.cells[colIndex]?.textContent);
      return direction === "ascending" ? diff : -diff;
    });
    rows.forEach((r) => body.appendChild(r));
  };

  // ---------------------------------------------------------- latest results (chart range)
  let latestResults = null;
  window.NIDSDashboard = window.NIDSDashboard || {};
  window.NIDSDashboard.setResults = (data) => {
    latestResults = data;
  };

  if (typeof renderResults === "function") {
    const originalRenderResults = renderResults;
    try {
      renderResults = (data) => {
        latestResults = data;
        originalRenderResults(data);
        refreshAfterRender();
      };
    } catch (err) {
      // renderResults const hai: apne code mein render ke baad
      // window.NIDSDashboard.setResults(data) call kar do.
      console.warn("renderResults wrap nahi ho paya:", err);
    }
  }

  function refreshAfterRender() {
    applyAlertFilters();
    enhanceRows(alertsBody);
    enhanceRows(talkersBody);
    applyTalkerSearch();
    const total = dataRows(alertsBody).length;
    announce(`Analysis complete. ${total} alerts loaded.`);
  }

  // ---------------------------------------------------------- alert filtering
  let activeSeverity = "";

  function applyAlertFilters() {
    if (!alertsBody) return;
    const query = ($("alerts-search")?.value || "").trim().toLowerCase();
    const rows = dataRows(alertsBody);
    let visible = 0;

    rows.forEach((row) => {
      const textOk = row.textContent.toLowerCase().includes(query);
      const sevOk = !activeSeverity || getSeverity(row) === activeSeverity;
      row.hidden = !(textOk && sevOk);
      if (!row.hidden) visible += 1;
    });

    // "No matching alerts" row
    let emptyRow = alertsBody.querySelector(".filter-empty");
    if (rows.length && !visible) {
      if (!emptyRow) {
        emptyRow = document.createElement("tr");
        emptyRow.className = "filter-empty";
        const cols = alertsBody.closest("table")?.tHead?.rows[0]?.cells.length || 5;
        emptyRow.innerHTML = `<td colspan="${cols}">No alerts match your filters. <button type="button" class="link-btn" data-clear-filters>Clear filters</button></td>`;
        alertsBody.appendChild(emptyRow);
      }
      emptyRow.hidden = false;
    } else if (emptyRow) {
      emptyRow.hidden = true;
    }

    const filterLabel = $("active-alert-filter");
    if (filterLabel) {
      filterLabel.textContent = activeSeverity ? `Severity: ${activeSeverity}` : "";
    }
    const count = $("alerts-count");
    if (count) count.textContent = `Showing ${visible} of ${rows.length}`;
  }

  function setSeverity(value) {
    activeSeverity = value;
    document.querySelectorAll("[data-severity-filter]").forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.severityFilter === activeSeverity));
    });
    applyAlertFilters();
  }

  function clearAlertFilters() {
    const search = $("alerts-search");
    if (search) search.value = "";
    setSeverity("");
  }

  $("alerts-search")?.addEventListener("input", applyAlertFilters);

  document.querySelectorAll("[data-severity-filter]").forEach((button) => {
    button.setAttribute("aria-pressed", "false");
    button.addEventListener("click", () => {
      const requested = button.dataset.severityFilter.toLowerCase();
      setSeverity(activeSeverity === requested ? "" : requested);
      $("alerts-panel")?.scrollIntoView({ behavior: "smooth", block: "start" });
      announce(activeSeverity ? `Showing ${activeSeverity} alerts` : "Showing all alerts");
    });
  });

  $("clear-alert-filters")?.addEventListener("click", clearAlertFilters);
  document.addEventListener("click", (e) => {
    if (e.target.closest("[data-clear-filters]")) clearAlertFilters();
  });

  // Threat total shortcut: click + Enter/Space
  const threatTotal = $("threats-detected");
  if (threatTotal) {
    if (!threatTotal.matches("button, a")) {
      threatTotal.tabIndex = 0;
      threatTotal.setAttribute("role", "button");
    }
    const goToAlerts = () => $("alerts-panel")?.scrollIntoView({ behavior: "smooth", block: "start" });
    threatTotal.addEventListener("click", goToAlerts);
    threatTotal.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        goToAlerts();
      }
    });
  }

  // ---------------------------------------------------------- talkers search
  function applyTalkerSearch() {
    const query = ($("talkers-search")?.value || "").trim().toLowerCase();
    dataRows(talkersBody).forEach((row) => {
      row.hidden = !row.textContent.toLowerCase().includes(query);
    });
  }
  $("talkers-search")?.addEventListener("input", applyTalkerSearch);

  // ---------------------------------------------------------- sorting
  // 1) Column headers: click ya Enter/Space
  function makeSortable(body) {
    const table = body?.closest("table");
    const headRow = table?.tHead?.rows[0];
    if (!headRow) return;
    [...headRow.cells].forEach((th, index) => {
      th.tabIndex = 0;
      th.setAttribute("aria-sort", "none");
      const trigger = () => {
        const next = th.getAttribute("aria-sort") === "ascending" ? "descending" : "ascending";
        [...headRow.cells].forEach((c) => c.setAttribute("aria-sort", "none"));
        th.setAttribute("aria-sort", next);
        sortBody(body, index, next);
        announce(`Sorted by ${th.textContent.trim()}, ${next}`);
      };
      th.addEventListener("click", trigger);
      th.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          trigger();
        }
      });
    });
  }
  makeSortable(alertsBody);
  makeSortable(talkersBody);

  // 2) Dropdown (#alerts-sort): severity / time-asc / time-desc
  $("alerts-sort")?.addEventListener("change", (event) => {
    if (!alertsBody) return;
    const mode = event.target.value;
    const labels = headerLabels(alertsBody).map((l) => l.toLowerCase());
    const findCol = (word, fallback) => {
      const i = labels.findIndex((l) => l.includes(word));
      return i >= 0 ? i : fallback;
    };
    if (mode === "severity") sortBody(alertsBody, findCol("severity", 1), "descending");
    else sortBody(alertsBody, findCol("time", 0), mode === "time-asc" ? "ascending" : "descending");
    applyAlertFilters();
  });

  // ---------------------------------------------------------- row details dialog
  const dialog = document.createElement("dialog");
  dialog.className = "detail-dialog";
  dialog.setAttribute("aria-labelledby", "detail-title");
  dialog.innerHTML = `
    <h2 id="detail-title"></h2>
    <dl id="detail-list"></dl>
    <button type="button" id="detail-close">Close</button>`;
  document.body.appendChild(dialog);

  let lastFocused = null;
  const closeDialog = () => {
    if (dialog.open) dialog.close();
    lastFocused?.focus();
  };
  dialog.querySelector("#detail-close").addEventListener("click", closeDialog);
  dialog.addEventListener("click", (e) => {
    if (e.target === dialog) closeDialog(); // backdrop click
  });

  function openDetails(row, title, labels) {
    lastFocused = row;
    dialog.querySelector("#detail-title").textContent = title;
    const list = dialog.querySelector("#detail-list");
    list.textContent = "";
    [...row.cells].forEach((cell, i) => {
      const dt = document.createElement("dt");
      const dd = document.createElement("dd");
      dt.textContent = labels[i] || `Field ${i + 1}`;
      dd.textContent = cell.textContent.trim() || "\u2014";
      list.append(dt, dd);
    });
    if (typeof dialog.showModal === "function") dialog.showModal();
    else dialog.setAttribute("open", "");
    dialog.querySelector("#detail-close").focus();
  }

  function enhanceRows(body) {
    dataRows(body).forEach((row) => {
      row.tabIndex = 0;
      row.setAttribute("role", "button");
      row.dataset.sev = getSeverity(row);
    });
  }

  function wireRowDetails(body, title) {
    if (!body) return;
    const open = (row) => openDetails(row, title, headerLabels(body));
    body.addEventListener("click", (e) => {
      if (e.target.closest("button, a")) return;
      const row = e.target.closest("tr");
      if (row && body.contains(row) && !row.matches(".empty-row, .filter-empty")) open(row);
    });
    body.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      const row = e.target.closest("tr");
      if (row && row === e.target && !row.matches(".empty-row, .filter-empty")) {
        e.preventDefault();
        open(row);
      }
    });
    // Naye rows aate hi (render ke baad) unko bhi keyboard-friendly banao
    new MutationObserver(() => enhanceRows(body)).observe(body, { childList: true });
    enhanceRows(body);
  }
  wireRowDetails(alertsBody, "Alert details");
  wireRowDetails(talkersBody, "Top talker details");

  // ---------------------------------------------------------- traffic time range
  const RANGES = { "5m": 300, "15m": 900, "1h": 3600, "24h": 86400, all: 0 };

  $("traffic-time-range")?.addEventListener("change", (event) => {
    const timeline = latestResults?.timeline;
    if (!timeline?.length) {
      announce("No traffic data yet. Upload a PCAP first.");
      return;
    }
    const range = RANGES[event.target.value] || 0;
    const lastT = Number(timeline[timeline.length - 1].t);
    const visible = range ? timeline.filter((p) => Number(p.t) >= Math.max(0, lastT - range)) : timeline;

    if (typeof renderTraffic === "function") renderTraffic(visible);

    const label = $("traffic-range-label");
    const text = range ? `Showing last ${event.target.selectedOptions[0]?.text || event.target.value}` : "Showing full capture";
    if (label) label.textContent = text;
    announce(text);
  });

  // ---------------------------------------------------------- upload: validate + drag & drop
  const maxMb = Number(fileInput?.dataset.maxMb || $("upload-card")?.dataset.maxMb || 25);

  function validateFile(file) {
    const name = file.name.toLowerCase();
    if (!ALLOWED_EXT.some((ext) => name.endsWith(ext))) {
      return `Unsupported file type. Use ${ALLOWED_EXT.join(", ")}.`;
    }
    if (file.size > maxMb * 1024 * 1024) {
      return `File is too large (${(file.size / 1048576).toFixed(1)} MB). Limit is ${maxMb} MB.`;
    }
    if (file.size === 0) return "File is empty.";
    return "";
  }

  function showUploadError(message) {
    const box = $("upload-error") || $("upload-status");
    if (box) {
      box.textContent = message;
      box.hidden = false;
      box.setAttribute("role", "alert");
    }
    announce(message);
  }

  // Capture phase: galat file par purana upload handler chalne se pehle roko.
  fileInput?.addEventListener(
    "change",
    (e) => {
      const file = fileInput.files?.[0];
      if (!file) return;
      const problem = validateFile(file);
      if (problem) {
        e.stopImmediatePropagation();
        fileInput.value = "";
        showUploadError(problem);
      }
    },
    true
  );

  if (uploadBtn && !uploadBtn.dataset.wired) {
    uploadBtn.dataset.wired = "1";
    uploadBtn.addEventListener("click", () => {
      if (!isBusy()) fileInput?.click();
    });
  }
  // Empty-state buttons jinpe data-action="upload" hai
  document.querySelectorAll('[data-action="upload"]').forEach((btn) => {
    btn.addEventListener("click", () => {
      if (!isBusy()) fileInput?.click();
    });
  });

  const dropZone = $("upload-card") || $("dropzone");
  if (dropZone && fileInput) {
    ["dragenter", "dragover"].forEach((evt) =>
      dropZone.addEventListener(evt, (e) => {
        e.preventDefault();
        if (!isBusy()) dropZone.classList.add("drop-active");
      })
    );
    ["dragleave", "drop"].forEach((evt) =>
      dropZone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropZone.classList.remove("drop-active");
      })
    );
    dropZone.addEventListener("drop", (e) => {
      if (isBusy()) return;
      const file = e.dataTransfer?.files?.[0];
      if (!file) return;
      const transfer = new DataTransfer();
      transfer.items.add(file);
      fileInput.files = transfer.files;
      fileInput.dispatchEvent(new Event("change", { bubbles: true }));
    });
  }

  // ---------------------------------------------------------- sidebar (mobile)
  const sidebarToggle = $("sidebar-toggle");
  const sidebarNav = $("sidebar-navigation");
  const mobileQuery = window.matchMedia("(max-width: 900px)");

  function setSidebar(open) {
    if (!sidebarToggle || !sidebarNav) return;
    sidebarToggle.setAttribute("aria-expanded", String(open));
    sidebarNav.hidden = mobileQuery.matches ? !open : false; // desktop par hamesha visible
  }

  if (sidebarToggle && sidebarNav) {
    setSidebar(false);
    sidebarToggle.addEventListener("click", () => {
      setSidebar(sidebarToggle.getAttribute("aria-expanded") !== "true");
    });
    sidebarNav.addEventListener("click", (e) => {
      if (e.target.closest("a") && mobileQuery.matches) setSidebar(false);
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && mobileQuery.matches && sidebarToggle.getAttribute("aria-expanded") === "true") {
        setSidebar(false);
        sidebarToggle.focus();
      }
    });
    mobileQuery.addEventListener("change", () => setSidebar(false));
  }

  // ---------------------------------------------------------- initial pass
  applyAlertFilters();
  applyTalkerSearch();
})();
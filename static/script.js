document.addEventListener("DOMContentLoaded", () => {
  const navLinks = document.querySelectorAll(".sidebar__nav .nav-link");
  const analysisStatus = document.getElementById("analysis-status");

  const trafficChart = document.getElementById("traffic-chart");
  const attackTypesChart = document.getElementById("attack-types-chart");
  const recentAlertsBody = document.getElementById("recent-alerts-body");
  const topTalkersBody = document.getElementById("top-talkers-body");

  const verdictBanner = document.getElementById("verdict-banner");
  const uploadButton = document.getElementById("upload-pcap-button");

  // Use an existing file input if the page has one, otherwise create a hidden one.
  let pcapInput = document.querySelector('input[type="file"]');
  if (!pcapInput) {
    pcapInput = document.createElement("input");
    pcapInput.type = "file";
    pcapInput.id = "pcap-file-input";
    pcapInput.accept = ".pcap,.pcapng,.cap";
    pcapInput.hidden = true;
    document.body.appendChild(pcapInput);
  }

  // ---------------------------------------------------------------- helpers
  const SEV_COLORS = {
    critical: "#ef4444",
    high: "#f97316",
    medium: "#eab308",
    low: "#3b82f6",
    info: "#94a3b8",
  };

  const fmtBytes = (bytes) => {
    const units = ["B", "KB", "MB", "GB"];
    let i = 0;
    let n = bytes;
    while (n >= 1024 && i < units.length - 1) {
      n /= 1024;
      i++;
    }
    return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
  };

  const setStatus = (text) => {
    if (analysisStatus) analysisStatus.textContent = text;
  };

  // Find a leaf element whose text exactly matches (case-insensitive).
  const findAllByText = (text) => {
    const found = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_ELEMENT);
    let node;
    while ((node = walker.nextNode())) {
      if (
        node.children.length === 0 &&
        node.textContent.trim().toLowerCase() === text.toLowerCase()
      ) {
        found.push(node);
      }
    }
    return found;
  };
  const findByText = (text) => findAllByText(text)[0] || null;

  const makeCell = (text, color) => {
    const td = document.createElement("td");
    td.textContent = text;
    if (color) {
      td.style.color = color;
      td.style.fontWeight = "600";
    }
    return td;
  };

  // ------------------------------------------------------------- navigation
  // Keep navigation links connected to their configured destinations.
  // Mark the clicked item active without creating or simulating another page.
  navLinks.forEach((link) => {
    link.addEventListener("click", () => {
      navLinks.forEach((item) => {
        item.classList.remove("nav-link--active");
        item.removeAttribute("aria-current");
      });

      link.classList.add("nav-link--active");
      link.setAttribute("aria-current", "page");
    });
  });

  // ------------------------------------------------------- empty-state setup
  // Empty dashboard values are intentional until a PCAP analysis is available.
  const showNoDataMessage = (element, message) => {
    if (!element) return;

    element.setAttribute("aria-label", message);

    const emptyState = element.querySelector(".empty-state");
    if (emptyState) {
      emptyState.textContent = message;
    }
  };

  showNoDataMessage(
    trafficChart,
    "No PCAP traffic data is available. Analyze a PCAP file to view traffic."
  );

  showNoDataMessage(
    attackTypesChart,
    "No PCAP attack data is available. Analyze a PCAP file to view detections."
  );

  const ensureTableEmptyState = (tableBody, message, columnCount) => {
    if (!tableBody || tableBody.children.length > 0) return;

    const row = document.createElement("tr");
    row.className = "empty-row";

    const cell = document.createElement("td");
    cell.colSpan = columnCount;
    cell.textContent = message;

    row.appendChild(cell);
    tableBody.appendChild(row);
  };

  ensureTableEmptyState(
    recentAlertsBody,
    "No alerts to display. Analyze a PCAP file to see detections.",
    5
  );

  ensureTableEmptyState(
    topTalkersBody,
    "No traffic data. Analyze a PCAP file to see top talkers.",
    2
  );

  // ------------------------------------------------------------ stat cards
  const setStat = (label, value) => {
    let target = document.querySelector(`[data-nids-stat="${label}"]`);

    if (!target) {
      const labelEl = findByText(label);
      if (!labelEl) return;

      let card = labelEl.parentElement;
      for (let i = 0; i < 4 && card; i++, card = card.parentElement) {
        const leaves = [...card.querySelectorAll("*")].filter(
          (e) => e.children.length === 0 && e !== labelEl
        );
        target =
          leaves.find((e) => /^[—–-]$/.test(e.textContent.trim())) ||
          card.querySelector('[class*="value"]');
        if (target) break;
      }
      if (!target) return;
      target.dataset.nidsStat = label;
    }

    target.textContent = value;
  };

  // ------------------------------------------------------------- renderers
  const hideEmptyState = (container) => {
    const emptyState = container.querySelector(".empty-state");
    if (emptyState) emptyState.style.display = "none";
  };

  const renderTraffic = (timeline) => {
    if (!trafficChart) return;
    hideEmptyState(trafficChart);

    let holder = trafficChart.querySelector(".nids-traffic");
    if (!holder) {
      holder = document.createElement("div");
      holder.className = "nids-traffic";
      holder.style.cssText = "width:100%;height:100%;";
      trafficChart.appendChild(holder);
    }

    if (!timeline || timeline.length === 0) {
      holder.textContent = "No traffic data in this capture.";
      return;
    }

    const W = 600;
    const H = 200;
    const padL = 36;
    const padB = 22;
    const padT = 8;
    const max = Math.max(1, ...timeline.map((p) => p.packets));
    const bw = (W - padL) / timeline.length;

    const bars = timeline
      .map((p, i) => {
        const h = Math.round((p.packets / max) * (H - padB - padT));
        const x = padL + i * bw + 1;
        const y = H - padB - h;
        return `<rect x="${x.toFixed(1)}" y="${y}" width="${Math.max(1, bw - 2).toFixed(1)}" height="${h}" rx="1" fill="#3b82f6"><title>t = ${p.t}s : ${p.packets} packets</title></rect>`;
      })
      .join("");

    const lastT = timeline[timeline.length - 1].t;
    holder.innerHTML = `
      <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" style="width:100%;height:100%;min-height:180px" role="img" aria-label="Packets over time">
        <text x="2" y="${padT + 8}" font-size="10" fill="#94a3b8">${max}</text>
        <text x="2" y="${H - padB}" font-size="10" fill="#94a3b8">0</text>
        ${bars}
        <text x="${padL}" y="${H - 6}" font-size="10" fill="#94a3b8">0s</text>
        <text x="${W - 4}" y="${H - 6}" font-size="10" fill="#94a3b8" text-anchor="end">${lastT}s</text>
      </svg>`;
  };

  // ---- Attack types chart: groups come from the alerts themselves ----
  const PALETTE = ["#3b82f6", "#14b8a6", "#f59e0b", "#ef4444", "#a855f7", "#ec4899"];
  const OTHER_COLOR = "#94a3b8";
  const MAX_NAMED = 6; // show the 6 biggest types, group the rest as "Other"

  // "Brute Force (SSH)" -> "Brute Force", so related alerts count together.
  const baseType = (type) =>
    String(type || "Unknown").replace(/\s*\(.*?\)\s*/g, " ").trim();

  const groupAlerts = (alerts) => {
    const counts = new Map();
    alerts.forEach((a) => {
      const name = baseType(a.type);
      counts.set(name, (counts.get(name) || 0) + 1);
    });

    const sorted = [...counts.entries()].sort((x, y) => y[1] - x[1]);
    const groups = sorted
      .slice(0, MAX_NAMED)
      .map(([name, n], i) => ({ name, n, color: PALETTE[i] }));

    const rest = sorted.slice(MAX_NAMED).reduce((sum, [, n]) => sum + n, 0);
    if (rest > 0) groups.push({ name: "Other", n: rest, color: OTHER_COLOR });
    return groups;
  };

  const renderAttackLegend = (groups) => {
    const list = document.querySelector(".attack-legend");
    if (!list) return;
    list.innerHTML = "";

    if (groups.length === 0) {
      const li = document.createElement("li");
      li.textContent = "No threats detected";
      list.appendChild(li);
      return;
    }

    groups.forEach((g) => {
      const li = document.createElement("li");

      const dot = document.createElement("span");
      dot.className = "legend-dot";
      dot.style.background = g.color;

      const label = document.createElement("span");
      label.textContent = g.name;

      const count = document.createElement("strong");
      count.textContent = String(g.n);

      li.append(dot, label, count);
      list.appendChild(li);
    });
  };

  const renderAttackTypes = (alerts) => {
    const groups = groupAlerts(alerts);
    renderAttackLegend(groups);

    if (!attackTypesChart) return;

    const total = alerts.length; // always equals the sum of all slices
    const R = 40;
    const C = 2 * Math.PI * R;
    let offset = 0;

    const segments = total
      ? groups
          .map((g) => {
            const len = (g.n / total) * C;
            const seg = `<circle cx="60" cy="60" r="${R}" fill="none" stroke="${g.color}" stroke-width="16" stroke-dasharray="${len.toFixed(2)} ${(C - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 60 60)"><title>${g.name}: ${g.n}</title></circle>`;
            offset += len;
            return seg;
          })
          .join("")
      : `<circle cx="60" cy="60" r="${R}" fill="none" stroke="#22c55e" stroke-width="16"/>`;

    // Replace the empty donut with a live one.
    attackTypesChart.style.background = "none";
    attackTypesChart.style.border = "none";
    attackTypesChart.innerHTML = `
      <svg viewBox="0 0 120 120" style="width:100%;height:100%;max-width:170px" role="img" aria-label="Detections by category">
        <circle cx="60" cy="60" r="${R}" fill="none" stroke="rgba(148,163,184,.15)" stroke-width="16"/>
        ${segments}
        <text x="60" y="60" text-anchor="middle" font-size="20" font-weight="700" fill="currentColor">${total}</text>
        <text x="60" y="76" text-anchor="middle" font-size="9" fill="#94a3b8">${total ? "threats" : "clean"}</text>
      </svg>`;
  };

  const renderAlerts = (alerts) => {
    if (!recentAlertsBody) return;
    recentAlertsBody.innerHTML = "";

    if (alerts.length === 0) {
      ensureTableEmptyState(recentAlertsBody, "No threats detected in this capture.", 5);
      return;
    }

    alerts.slice(0, 15).forEach((a) => {
      const row = document.createElement("tr");
      row.append(
        makeCell("—"),
        makeCell(`${a.type} (${a.severity})`, SEV_COLORS[a.severity]),
        makeCell(a.src),
        makeCell(a.dst),
        makeCell(a.description)
      );
      recentAlertsBody.appendChild(row);
    });
  };

  const renderTopTalkers = (talkers) => {
    if (!topTalkersBody) return;
    topTalkersBody.innerHTML = "";

    if (talkers.length === 0) {
      ensureTableEmptyState(topTalkersBody, "No traffic data in this capture.", 2);
      return;
    }

    talkers.forEach((t) => {
      const row = document.createElement("tr");
      row.append(makeCell(t.ip), makeCell(fmtBytes(t.bytes)));
      topTalkersBody.appendChild(row);
    });
  };

  // Big banner: overall verdict + how many alerts of each severity.
  const renderVerdict = (data) => {
    if (!verdictBanner) return;

    const s = data.summary;
    const sev = s.severity || {};
    const serious = (sev.critical || 0) + (sev.high || 0);
    const level = serious > 0 ? "bad" : s.total_alerts > 0 ? "warn" : "ok";

    verdictBanner.className = `verdict verdict--${level}`;
    verdictBanner.hidden = false;

    document.getElementById("verdict-text").textContent = s.verdict;
    document.getElementById("verdict-sub").textContent = s.total_alerts
      ? `${s.total_alerts} alert(s) found in ${data.filename}`
      : `No alerts found in ${data.filename}`;

    ["critical", "high", "medium", "low"].forEach((key) => {
      const count = document.getElementById(`sev-${key}`);
      if (!count) return;
      count.textContent = String(sev[key] || 0);
      count.parentElement.classList.toggle("is-zero", !sev[key]);
    });
  };

  const renderResults = (data) => {
    const s = data.summary;

    setStat("Total Traffic", fmtBytes(s.total_bytes));
    setStat("Total Packets", s.total_packets.toLocaleString());
    setStat("Threats Detected", String(s.total_alerts));
    setStat("Active Connections", String(s.unique_sources));

    renderVerdict(data);
    renderTraffic(data.timeline);
    renderAttackTypes(data.alerts);
    renderAlerts(data.alerts);
    renderTopTalkers(data.top_talkers);

    findAllByText("Demo data").forEach((el) => {
      el.textContent = "PCAP data";
    });
    const footer = findByText("No PCAP analysis selected");
    if (footer) footer.textContent = `Analyzed: ${data.filename}`;

    setStatus(`Analysis complete — ${s.verdict}`);
  };

  // ------------------------------------------------------- loading and errors
  const errorBanner = document.getElementById("error-banner");
  const errorMessage = document.getElementById("error-message");
  const errorClose = document.getElementById("error-close");
  const statusDot = analysisStatus ? analysisStatus.previousElementSibling : null;
  const uploadLabel = uploadButton ? uploadButton.textContent.trim() : "Upload PCAP";
  let busy = false;

  // Status dot next to the status text: idle | busy | ready | error
  const setDot = (state) => {
    if (!statusDot || !statusDot.classList.contains("status-indicator")) return;
    ["idle", "busy", "ready", "error"].forEach((name) =>
      statusDot.classList.remove(`status-indicator--${name}`)
    );
    statusDot.classList.add(`status-indicator--${state}`);
  };

  const showError = (message) => {
    if (!errorBanner || !errorMessage) return;
    errorMessage.textContent = message;
    errorBanner.hidden = false;
  };

  const hideError = () => {
    if (errorBanner) errorBanner.hidden = true;
  };

  if (errorClose) errorClose.addEventListener("click", hideError);

  // While busy: button shows a spinner and cannot be used again, the picker is locked.
  const setBusy = (on) => {
    busy = on;
    pcapInput.disabled = on;

    if (uploadButton) {
      uploadButton.classList.toggle("button--loading", on);
      uploadButton.setAttribute("aria-disabled", String(on));
      if (on) uploadButton.setAttribute("aria-busy", "true");
      else uploadButton.removeAttribute("aria-busy");
      uploadButton.textContent = on ? "Analyzing…" : uploadLabel;
    }
  };

  // A network failure is not the user's fault: say what to check.
  const friendlyError = (error) =>
    error && error.name === "TypeError"
      ? "Could not reach the server. Check that the Flask app is running and try again."
      : (error && error.message) || "Something went wrong.";

  // ------------------------------------------------------------ file upload
  const analyzeFile = async (file) => {
    if (busy) return;

    hideError();
    setBusy(true);
    setDot("busy");
    setStatus(`Analyzing ${file.name} (${fmtBytes(file.size)})...`);

    const formData = new FormData();
    formData.append("pcap", file);

    try {
      const response = await fetch("/analyze", { method: "POST", body: formData });
      const type = response.headers.get("content-type") || "";
      if (!type.includes("application/json")) {
        throw new Error(
          `Server did not return JSON (status ${response.status}). Check the Flask terminal for errors.`
        );
      }

      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "Analysis failed");

      renderResults(data);
      setDot("ready");
    } catch (error) {
      // Keep the previous results on screen; only the status and banner change.
      setStatus("Analysis failed");
      setDot("error");
      showError(friendlyError(error));
    } finally {
      setBusy(false);
    }
  };

  pcapInput.addEventListener("change", () => {
    const file = pcapInput.files && pcapInput.files[0];
    if (!file) return;

    const isSupported = /\.(pcap|pcapng|cap)$/i.test(file.name);
    if (!isSupported) {
      showError("Unsupported file type. Select a .pcap, .pcapng or .cap file.");
      pcapInput.value = "";
      return;
    }

    analyzeFile(file);
    pcapInput.value = ""; // allow re-selecting the same file later
  });

  // The Upload PCAP control is a link: stop navigation and open the file picker.
  if (uploadButton) {
    uploadButton.addEventListener("click", (event) => {
      event.preventDefault();
      if (busy) return;
      pcapInput.click();
    });
  }
});

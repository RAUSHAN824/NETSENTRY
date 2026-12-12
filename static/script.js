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
    low: "#22c55e",
    info: "#94a3b8",
  };
  const SEV_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };
  const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

  const esc = (value) =>
    String(value).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  // Lighten a hex colour (0 = same, 1 = white). Used to tell apart types of equal severity.
  const lighten = (hex, amount) => {
    const n = parseInt(hex.slice(1), 16);
    const mix = (c) => Math.round(c + (255 - c) * amount).toString(16).padStart(2, "0");
    return `#${mix((n >> 16) & 255)}${mix((n >> 8) & 255)}${mix(n & 255)}`;
  };

  // Plain-language help for each kind of alert. Matched by keywords in the alert type.
  const ALERT_HELP = [
    { match: ["syn flood"], what: "Many connection requests arrived, but almost none were completed.",
      why: "The server keeps waiting for handshakes that never finish, so real users can no longer connect.",
      action: "Rate-limit or block the source, turn on SYN cookies, and check that the target service is healthy." },
    { match: ["port scan", "null scan", "fin scan", "xmas scan"], what: "One device knocked on many ports of another device in a short time.",
      why: "Attackers do this first, to find out which services are open before they attack one.",
      action: "Check whether the source is an authorised scanner. If not, block it at the firewall and close ports you do not need." },
    { match: ["brute force"], what: "Many login attempts were made to the same service in a short time.",
      why: "Someone may be guessing passwords. If one guess works, they get into the system.",
      action: "Check the service logs for a successful login, block the source, and use strong passwords or key-based login with lockout." },
    { match: ["sweep"], what: "One device probed many hosts to see which ones are alive.",
      why: "Mapping the network is usually the first step before a targeted attack.",
      action: "Check whether it is an admin or monitoring tool. If not, block that source and review the device." },
    { match: ["arp spoof"], what: "One IP address was claimed by two different MAC addresses.",
      why: "An attacker can sit between two devices and read or change their traffic (man-in-the-middle).",
      action: "Find which MAC address is the real one, isolate the other device, and use static ARP entries or ARP inspection on the switch." },
    { match: ["dns tunnel"], what: "One device sent unusually long or very many DNS requests.",
      why: "Data can be hidden inside DNS names to sneak it out of the network or to control malware.",
      action: "Inspect the device, review its DNS logs, and block the domain being used." },
    { match: ["dga", "random dns"], what: "A device asked for many random-looking domain names.",
      why: "Some malware generates random domains to find its controller.",
      action: "Isolate the device, scan it for malware, and block those domains." },
    { match: ["dns volume"], what: "One device sent a very large number of DNS requests.",
      why: "It can be a misbehaving application, or a sign of DNS tunnelling.",
      action: "Check what is running on the device and review the domains it asked for." },
    { match: ["cleartext", "credentials"], what: "A username or password was sent without encryption.",
      why: "Anyone on the network path can read it.",
      action: "Change that password and move to an encrypted service such as SFTP, SSH or HTTPS." },
    { match: ["icmp flood", "udp flood"], what: "A very large number of packets was sent to one target in a short time.",
      why: "It can overload the target and make it unavailable (denial of service).",
      action: "Rate-limit or block the source and check the health of the target." },
    { match: ["suspicious port"], what: "Traffic used a port that is often linked to backdoors or hacking tools.",
      why: "Legitimate software rarely uses these ports.",
      action: "Find the program using that port. If it is not needed, block the port." },
  ];
  const FALLBACK_HELP = {
    what: "This traffic matched one of the detection rules.",
    why: "It is a pattern that is often seen during attacks, but it is not proof of one.",
    action: "Check the source device and the evidence above, then decide whether to block it.",
  };
  const helpFor = (type) => {
    const t = String(type || "").toLowerCase();
    return ALERT_HELP.find((h) => h.match.some((m) => t.includes(m))) || FALLBACK_HELP;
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
  const OTHER_COLOR = "#94a3b8";
  const MAX_NAMED = 6; // show the 6 most serious types, group the rest as "Other"

  // "Brute Force (SSH)" -> "Brute Force", so related alerts count together.
  const baseType = (type) =>
    String(type || "Unknown").replace(/\s*\(.*?\)\s*/g, " ").trim();

  const groupAlerts = (alerts) => {
    const byName = new Map();
    alerts.forEach((a) => {
      const name = baseType(a.type);
      const sev = SEV_ORDER[a.severity] ? a.severity : "low";
      const g = byName.get(name) || { name, n: 0, sev };
      g.n += 1;
      if (SEV_ORDER[sev] > SEV_ORDER[g.sev]) g.sev = sev;
      byName.set(name, g);
    });

    // Most serious first, then biggest. Colour = severity; equal severities get lighter shades.
    const sorted = [...byName.values()].sort((x, y) => SEV_ORDER[y.sev] - SEV_ORDER[x.sev] || y.n - x.n);
    const seen = {};
    const groups = sorted.slice(0, MAX_NAMED).map((g) => {
      const k = seen[g.sev] || 0;
      seen[g.sev] = k + 1;
      return { ...g, color: lighten(SEV_COLORS[g.sev], Math.min(0.55, k * 0.22)) };
    });

    const rest = sorted.slice(MAX_NAMED).reduce((sum, g) => sum + g.n, 0);
    if (rest > 0) groups.push({ name: "Other", n: rest, sev: "low", color: OTHER_COLOR });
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
      li.title = g.name === "Other" ? `${g.n} other alert(s)` : `${g.n} alert(s), highest severity: ${SEV_LABEL[g.sev]}`;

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
            const seg = `<circle cx="60" cy="60" r="${R}" fill="none" stroke="${g.color}" stroke-width="16" stroke-dasharray="${len.toFixed(2)} ${(C - len).toFixed(2)}" stroke-dashoffset="${(-offset).toFixed(2)}" transform="rotate(-90 60 60)"><title>${esc(g.name)}: ${g.n}</title></circle>`;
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

  const makeBadge = (severity) => {
    const badge = document.createElement("span");
    const sev = SEV_ORDER[severity] ? severity : "low";
    badge.className = `sev-badge sev-badge--${sev}`;
    badge.textContent = SEV_LABEL[sev];
    return badge;
  };

  const detailBlock = (title, text) => {
    const box = document.createElement("div");
    const h = document.createElement("h4");
    h.textContent = title;
    const p = document.createElement("p");
    p.textContent = text;
    box.append(h, p);
    return box;
  };

  // The expandable row under each alert: what happened, why it matters, what to do.
  const buildDetailRow = (a, columns) => {
    const row = document.createElement("tr");
    row.className = "alert-detail";
    row.hidden = true;

    const cell = document.createElement("td");
    cell.colSpan = columns;

    const help = helpFor(a.type);
    const grid = document.createElement("div");
    grid.className = "alert-detail__grid";
    grid.append(
      detailBlock("What happened", a.description || help.what),
      detailBlock("Why it matters", help.why),
      detailBlock("What to do", help.action)
    );

    const meta = document.createElement("div");
    meta.className = "alert-detail__meta";
    const chip = (text) => {
      const s = document.createElement("span");
      s.className = "meta-chip";
      s.textContent = text;
      return s;
    };
    meta.append(makeBadge(a.severity));
    if (a.count) meta.append(chip(`${a.count} event${a.count === 1 ? "" : "s"}`));
    if (a.src || a.dst) meta.append(chip(`${a.src || "?"} \u2192 ${a.dst || "?"}`));
    if (a.mitre) meta.append(chip(`MITRE ${a.mitre}`));

    cell.append(grid, meta);
    row.appendChild(cell);
    return row;
  };

  const renderAlerts = (alerts) => {
    if (!recentAlertsBody) return;
    recentAlertsBody.innerHTML = "";

    if (alerts.length === 0) {
      ensureTableEmptyState(recentAlertsBody, "No threats detected in this capture.", 5);
      return;
    }

    alerts.slice(0, 15).forEach((a, index) => {
      const row = document.createElement("tr");
      row.dataset.severity = String(a.severity || "").toLowerCase();
      row.dataset.order = String(index);

      const typeCell = document.createElement("td");
      typeCell.append(document.createTextNode(`${a.type} `), makeBadge(a.severity));

      row.append(makeCell("\u2014"), typeCell, makeCell(a.src), makeCell(a.dst), makeCell(a.description));
      row._detail = buildDetailRow(a, 5);
      recentAlertsBody.append(row, row._detail);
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

  // Filled in by the dashboard-controls section at the bottom of this file.
  let onResultsRendered = () => {};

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
    onResultsRendered(data);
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

    if (file.size === 0) {
      showError("The selected file is empty.");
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

  // ================================================================
  // Dashboard controls: alert search + severity filter + sorting,
  // talkers search, row details dialog, traffic range, drag & drop.
  // Lives INSIDE DOMContentLoaded so it can see renderTraffic, busy,
  // pcapInput, recentAlertsBody and the other variables above.
  // ================================================================
  (() => {
    const $ = (id) => document.getElementById(id);
    const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
    const alertsBody = recentAlertsBody;
    const talkersBody = topTalkersBody;
    let latestResults = null;
    let activeSeverity = "";

    // ---------------------------------------------------- styles
    const style = document.createElement("style");
    style.textContent = `
      [hidden]{display:none !important}
      .controls{display:flex;flex-wrap:wrap;gap:.6rem .8rem;align-items:center;margin:0 0 .9rem}
      .controls input[type="search"],.controls select{font:inherit;color:inherit;background:transparent;
        border:1px solid rgba(148,163,184,.45);border-radius:8px;padding:.45rem .7rem;min-width:0}
      .controls input[type="search"]{flex:1 1 180px}
      .controls select option{color:#111;background:#fff}
      .chip{font:inherit;font-size:.85rem;color:inherit;background:transparent;cursor:pointer;
        border:1px solid rgba(148,163,184,.45);border-radius:999px;padding:.3rem .8rem}
      .chip[aria-pressed="true"]{background:#5b6cff;border-color:#5b6cff;color:#fff}
      .controls__meta{font-size:.85rem;opacity:.8}
      .link-btn{font:inherit;background:none;border:0;padding:0;color:#7c8cff;text-decoration:underline;cursor:pointer}
      tr[tabindex="0"]{cursor:pointer}
      tr[tabindex="0"]:hover{background:rgba(120,140,255,.10)}
      tr[tabindex="0"]:focus-visible,th[tabindex="0"]:focus-visible,.chip:focus-visible,
      select:focus-visible,input:focus-visible,.link-btn:focus-visible{outline:3px solid #ffbf47;outline-offset:2px}
      th[aria-sort]{cursor:pointer;user-select:none}
      th[aria-sort="ascending"]::after{content:" \\25B2"}
      th[aria-sort="descending"]::after{content:" \\25BC"}
      .detail-dialog{max-width:min(92vw,520px);width:100%;border:1px solid #556;border-radius:12px;
        padding:1.25rem;background:#161b2e;color:#f1f3ff;font-size:1rem}
      .detail-dialog::backdrop{background:rgba(0,0,0,.6)}
      .detail-dialog dl{display:grid;grid-template-columns:max-content 1fr;gap:.5rem 1rem;margin:1rem 0}
      .detail-dialog dt{font-weight:700;color:#aab4ff}
      .detail-dialog dd{margin:0;word-break:break-word}
      .detail-dialog button{padding:.6rem 1.2rem;border-radius:8px;border:0;font-weight:700;
        background:#5b6cff;color:#fff;cursor:pointer}
      .sr-live{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
      .sev-badge{display:inline-block;margin-left:.35rem;padding:.1rem .55rem;border-radius:999px;
        font-size:.72rem;font-weight:700;letter-spacing:.02em;vertical-align:middle;color:#fff}
      .sev-badge--critical{background:#dc2626}
      .sev-badge--high{background:#ea580c}
      .sev-badge--medium{background:#ca8a04}
      .sev-badge--low{background:#16a34a}
      #recent-alerts-body tr[aria-expanded] td:first-child::before{content:"\\25B8";display:inline-block;
        margin-right:.45rem;opacity:.7;transition:transform .15s ease}
      #recent-alerts-body tr[aria-expanded="true"] td:first-child::before{transform:rotate(90deg)}
      #recent-alerts-body tr[aria-expanded="true"]{background:rgba(120,140,255,.10)}
      .alert-detail td{background:rgba(91,108,255,.07);padding:1rem 1.25rem !important}
      .alert-detail:not([hidden]) td{animation:detailIn .18s ease}
      .alert-detail__grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:1rem 1.5rem}
      .alert-detail h4{margin:0 0 .3rem;font-size:.7rem;letter-spacing:.08em;text-transform:uppercase;opacity:.7}
      .alert-detail p{margin:0;line-height:1.5}
      .alert-detail__meta{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;margin-top:.9rem}
      .alert-detail__meta .sev-badge{margin-left:0}
      .meta-chip{font-size:.78rem;padding:.15rem .6rem;border-radius:999px;border:1px solid rgba(148,163,184,.4)}
      .verdict__counts .sev-pill{padding:.3rem .9rem;white-space:nowrap}
      @keyframes detailIn{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}
      @media (prefers-reduced-motion:reduce){.alert-detail:not([hidden]) td{animation:none}}
      .drop-active{outline:3px dashed #5b6cff !important;outline-offset:4px}
    `;
    document.head.appendChild(style);

    // ---------------------------------------------------- screen-reader announcer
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

    // ---------------------------------------------------- helpers
    const dataRows = (body) =>
      body ? [...body.querySelectorAll("tr:not(.empty-row):not(.filter-empty):not(.alert-detail)")] : [];

    const headerLabels = (body) => {
      const cells = body?.closest("table")?.tHead?.rows[0]?.cells;
      return cells ? [...cells].map((c) => c.textContent.replace(/[▲▼]/g, "").trim()) : [];
    };

    const UNITS = { b: 1, kb: 1024, mb: 1024 ** 2, gb: 1024 ** 3 };
    const parseValue = (raw) => {
      const t = (raw || "").trim();
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(t)) {
        return t.split(".").reduce((acc, o) => acc * 256 + Number(o), 0);
      }
      const num = t.match(/^(-?[\d,]*\.?\d+)\s*(b|kb|mb|gb)?$/i);
      if (num) return parseFloat(num[1].replace(/,/g, "")) * (UNITS[(num[2] || "b").toLowerCase()] || 1);
      return t.toLowerCase();
    };

    const compare = (a, b) => {
      const x = parseValue(a);
      const y = parseValue(b);
      if (typeof x === "number" && typeof y === "number") return x - y;
      return String(x).localeCompare(String(y));
    };

    const reorder = (body, sorter) => {
      const rows = dataRows(body).sort(sorter);
      const emptyRow = body.querySelector(".filter-empty");
      rows.forEach((r) => {
        body.appendChild(r);
        if (r._detail) body.appendChild(r._detail); // keep the detail row under its alert
      });
      if (emptyRow) body.appendChild(emptyRow);
    };

    const sortByColumn = (body, col, direction) =>
      reorder(body, (r1, r2) => {
        const diff = compare(r1.cells[col]?.textContent, r2.cells[col]?.textContent);
        return direction === "ascending" ? diff : -diff;
      });

    // ---------------------------------------------------- alert filters
    function applyAlertFilters() {
      if (!alertsBody) return;
      const query = ($("alerts-search")?.value || "").trim().toLowerCase();
      const rows = dataRows(alertsBody);
      let visible = 0;

      rows.forEach((row) => {
        const textOk = row.textContent.toLowerCase().includes(query);
        const sevOk = !activeSeverity || row.dataset.severity === activeSeverity;
        row.hidden = !(textOk && sevOk);
        if (row._detail) row._detail.hidden = row.hidden || row.getAttribute("aria-expanded") !== "true";
        if (!row.hidden) visible += 1;
      });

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

      const count = $("alerts-count");
      if (count) count.textContent = rows.length ? `Showing ${visible} of ${rows.length}` : "";
      const clear = $("clear-alert-filters");
      if (clear) clear.hidden = !(query || activeSeverity);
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
      button.setAttribute("aria-pressed", String(button.dataset.severityFilter === ""));
      button.addEventListener("click", () => {
        const requested = button.dataset.severityFilter.toLowerCase();
        setSeverity(activeSeverity === requested ? "" : requested);
        announce(activeSeverity ? `Showing ${activeSeverity} alerts` : "Showing all alerts");
      });
    });

    $("clear-alert-filters")?.addEventListener("click", clearAlertFilters);
    document.addEventListener("click", (e) => {
      if (e.target.closest("[data-clear-filters]")) clearAlertFilters();
    });

    // "Threats Detected" card: jump to the alerts table
    const threatTotal = $("threats-detected");
    if (threatTotal) {
      threatTotal.tabIndex = 0;
      threatTotal.setAttribute("role", "button");
      const goToAlerts = () => $("alerts-panel")?.scrollIntoView({ behavior: "smooth", block: "start" });
      threatTotal.addEventListener("click", goToAlerts);
      threatTotal.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          goToAlerts();
        }
      });
    }

    // ---------------------------------------------------- talkers search
    function applyTalkerSearch() {
      const query = ($("talkers-search")?.value || "").trim().toLowerCase();
      dataRows(talkersBody).forEach((row) => {
        row.hidden = !row.textContent.toLowerCase().includes(query);
      });
    }
    $("talkers-search")?.addEventListener("input", applyTalkerSearch);

    // ---------------------------------------------------- sorting
    function makeSortable(body) {
      const headRow = body?.closest("table")?.tHead?.rows[0];
      if (!headRow) return;
      [...headRow.cells].forEach((th, index) => {
        th.tabIndex = 0;
        th.setAttribute("aria-sort", "none");
        const trigger = () => {
          const next = th.getAttribute("aria-sort") === "ascending" ? "descending" : "ascending";
          [...headRow.cells].forEach((c) => c.setAttribute("aria-sort", "none"));
          th.setAttribute("aria-sort", next);
          sortByColumn(body, index, next);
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

    // Dropdown: default order / severity / attack type
    $("alerts-sort")?.addEventListener("change", (event) => {
      if (!alertsBody) return;
      const mode = event.target.value;
      const headRow = alertsBody.closest("table")?.tHead?.rows[0];
      if (headRow) [...headRow.cells].forEach((c) => c.setAttribute("aria-sort", "none"));

      if (mode === "severity") {
        reorder(alertsBody, (a, b) => (SEV_RANK[b.dataset.severity] || 0) - (SEV_RANK[a.dataset.severity] || 0));
      } else if (mode === "type") {
        reorder(alertsBody, (a, b) => compare(a.cells[1]?.textContent, b.cells[1]?.textContent));
      } else {
        reorder(alertsBody, (a, b) => Number(a.dataset.order) - Number(b.dataset.order));
      }
      announce(`Alerts sorted: ${event.target.selectedOptions[0]?.text}`);
    });

    // ---------------------------------------------------- row details dialog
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
      if (e.target === dialog) closeDialog();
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
        dd.textContent = cell.textContent.trim() || "—";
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
        if (row._detail && !row.hasAttribute("aria-expanded")) row.setAttribute("aria-expanded", "false");
      });
    }

    // Alerts open in place; clicking again closes them.
    function toggleAlert(row) {
      if (!row._detail) return;
      const open = row.getAttribute("aria-expanded") !== "true";
      row.setAttribute("aria-expanded", String(open));
      row._detail.hidden = !open;
    }

    function wireRowDetails(body, title) {
      if (!body) return;
      const open = (row) => (row._detail ? toggleAlert(row) : openDetails(row, title, headerLabels(body)));
      body.addEventListener("click", (e) => {
        if (e.target.closest("button, a")) return;
        const row = e.target.closest("tr");
        if (row && body.contains(row) && !row.matches(".empty-row, .filter-empty, .alert-detail")) open(row);
      });
      body.addEventListener("keydown", (e) => {
        if (e.key !== "Enter" && e.key !== " ") return;
        const row = e.target.closest("tr");
        if (row && row === e.target && !row.matches(".empty-row, .filter-empty, .alert-detail")) {
          e.preventDefault();
          open(row);
        }
      });
      enhanceRows(body);
    }
    wireRowDetails(alertsBody, "Alert details");
    wireRowDetails(talkersBody, "Top talker details");

    // ---------------------------------------------------- traffic time range
    const RANGES = { "5m": 300, "15m": 900, "1h": 3600, all: 0 };

    $("traffic-time-range")?.addEventListener("change", (event) => {
      const timeline = latestResults?.timeline;
      if (!timeline?.length) {
        announce("No traffic data yet. Upload a PCAP first.");
        return;
      }
      const range = RANGES[event.target.value] || 0;
      const lastT = Number(timeline[timeline.length - 1].t);
      const visible = range ? timeline.filter((p) => Number(p.t) >= Math.max(0, lastT - range)) : timeline;
      renderTraffic(visible);

      const text = range
        ? `Showing last ${event.target.selectedOptions[0]?.text.replace(/^Last\s*/i, "")}`
        : "Showing full capture";
      const label = $("traffic-range-label");
      if (label) label.textContent = text;
      announce(text);
    });

    // ---------------------------------------------------- drag & drop upload
    const dropZone = $("upload-card");
    if (dropZone) {
      ["dragenter", "dragover"].forEach((evt) =>
        dropZone.addEventListener(evt, (e) => {
          e.preventDefault();
          if (!busy) dropZone.classList.add("drop-active");
        })
      );
      ["dragleave", "drop"].forEach((evt) =>
        dropZone.addEventListener(evt, (e) => {
          e.preventDefault();
          dropZone.classList.remove("drop-active");
        })
      );
      dropZone.addEventListener("drop", (e) => {
        if (busy) return;
        const file = e.dataTransfer?.files?.[0];
        if (!file) return;
        const transfer = new DataTransfer();
        transfer.items.add(file);
        pcapInput.files = transfer.files;
        // The existing change handler validates the file type and starts the analysis.
        pcapInput.dispatchEvent(new Event("change", { bubbles: true }));
      });
    }

    // ---------------------------------------------------- after every analysis
    onResultsRendered = (data) => {
      latestResults = data;
      clearAlertFilters();                       // fresh results: show everything
      const sort = $("alerts-sort");
      if (sort) sort.value = "default";
      const range = $("traffic-time-range");
      if (range) range.value = "all";
      const label = $("traffic-range-label");
      if (label) label.textContent = "";
      enhanceRows(alertsBody);
      enhanceRows(talkersBody);
      applyTalkerSearch();
      announce(`Analysis complete. ${dataRows(alertsBody).length} alerts loaded.`);
    };

    applyAlertFilters();
  })();
});
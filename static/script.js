  // --------------------------------------------------------- dashboard controls

  // Keep the most recent result so the chart range control can redraw it.
  let latestResults = null;

  const originalRenderResults = renderResults;
  renderResults = (data) => {
    latestResults = data;
    originalRenderResults(data);
  };

  // Filter visible alert rows by text and selected severity.
  let activeSeverity = "";

  const filterAlertRows = () => {
    if (!recentAlertsBody) return;

    const query = (
      document.getElementById("alerts-search")?.value || ""
    ).trim().toLowerCase();

    [...recentAlertsBody.querySelectorAll("tr:not(.empty-row)")].forEach((row) => {
      const textMatches = row.textContent.toLowerCase().includes(query);
      const severityMatches =
        !activeSeverity ||
        row.textContent.toLowerCase().includes(activeSeverity);

      row.hidden = !(textMatches && severityMatches);
    });

    const filterLabel = document.getElementById("active-alert-filter");
    if (filterLabel) {
      filterLabel.textContent = activeSeverity
        ? `Severity: ${activeSeverity}`
        : "";
    }
  };

  document
    .getElementById("alerts-search")
    ?.addEventListener("input", filterAlertRows);

  document.querySelectorAll("[data-severity-filter]").forEach((button) => {
    button.setAttribute("aria-pressed", "false");

    button.addEventListener("click", () => {
      const requested = button.dataset.severityFilter;
      activeSeverity = activeSeverity === requested ? "" : requested;

      document.querySelectorAll("[data-severity-filter]").forEach((item) => {
        item.setAttribute(
          "aria-pressed",
          String(item.dataset.severityFilter === activeSeverity)
        );
      });

      filterAlertRows();
      document.getElementById("alerts-panel")?.scrollIntoView({
        behavior: "smooth",
        block: "start",
      });
    });
  });

  document.getElementById("clear-alert-filters")?.addEventListener("click", () => {
    activeSeverity = "";

    const search = document.getElementById("alerts-search");
    if (search) search.value = "";

    document.querySelectorAll("[data-severity-filter]").forEach((button) => {
      button.setAttribute("aria-pressed", "false");
    });

    filterAlertRows();
  });

  // Search Top Talkers.
  document.getElementById("talkers-search")?.addEventListener("input", (event) => {
    const query = event.target.value.trim().toLowerCase();

    topTalkersBody
      ?.querySelectorAll("tr:not(.empty-row)")
      .forEach((row) => {
        row.hidden = !row.textContent.toLowerCase().includes(query);
      });
  });

  // Sort alert rows by time or severity. The current rendered rows use a
  // placeholder time ("—"), so time sorting takes effect when real times exist.
  document.getElementById("alerts-sort")?.addEventListener("change", (event) => {
    if (!recentAlertsBody) return;

    const rows = [...recentAlertsBody.querySelectorAll("tr:not(.empty-row)")];
    const mode = event.target.value;
    const severityRank = { critical: 4, high: 3, medium: 2, low: 1 };

    rows.sort((a, b) => {
      if (mode === "severity") {
        const getRank = (row) => {
          const text = row.cells[1]?.textContent.toLowerCase() || "";
          return Object.entries(severityRank).find(([name]) => text.includes(name))?.[1] || 0;
        };
        return getRank(b) - getRank(a);
      }

      const timeA = Date.parse(a.cells[0]?.textContent || "") || 0;
      const timeB = Date.parse(b.cells[0]?.textContent || "") || 0;
      return mode === "time-asc" ? timeA - timeB : timeB - timeA;
    });

    rows.forEach((row) => recentAlertsBody.appendChild(row));
    filterAlertRows();
  });

  // Show only part of the capture timeline when a time range is selected.
  document.getElementById("traffic-time-range")?.addEventListener("change", (event) => {
    if (!latestResults?.timeline?.length) return;

    const rangesInSeconds = {
      "1h": 60 * 60,
      "24h": 24 * 60 * 60,
    };

    const range = rangesInSeconds[event.target.value];
    const timeline = latestResults.timeline;

    const visibleTimeline = range
      ? timeline.filter((point) => Number(point.t) >= Math.max(0, Number(timeline.at(-1).t) - range))
      : timeline;

    renderTraffic(visibleTimeline);
  });

  // Make the threat total a shortcut to the alert list.
  document.getElementById("threats-detected")?.addEventListener("click", () => {
    document.getElementById("alerts-panel")?.scrollIntoView({
      behavior: "smooth",
      block: "start",
    });
  });

  // Keep the upload control and file input in sync with the updated HTML.
  uploadButton?.addEventListener("click", () => {
    if (!busy) pcapInput.click();
  });

  // Mobile navigation toggle.
  const sidebarToggle = document.getElementById("sidebar-toggle");
  const sidebarNavigation = document.getElementById("sidebar-navigation");

  sidebarToggle?.addEventListener("click", () => {
    const isExpanded = sidebarToggle.getAttribute("aria-expanded") === "true";
    sidebarToggle.setAttribute("aria-expanded", String(!isExpanded));

    if (sidebarNavigation) {
      sidebarNavigation.hidden = isExpanded;
    }
  });
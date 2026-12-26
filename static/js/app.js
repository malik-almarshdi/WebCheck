/* WebCheck dashboard — vanilla JS, talks to the Flask JSON API. */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const SEVERITIES = ["critical", "high", "medium", "low", "info"];
  const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Informational" };
  const SEV_COLOR = { critical: "#ef4444", high: "#f97316", medium: "#f59e0b", low: "#3b82f6", info: "#94a3b8" };
  const STAGES = ["availability", "crawling", "links", "images", "analysis"];
  const STATE_STYLE = {
    available: { cls: "ok", icon: "bi-check-circle" },
    waking_up: { cls: "warn", icon: "bi-hourglass-split" },
    temporary_error: { cls: "warn", icon: "bi-arrow-repeat" },
    rate_limited: { cls: "warn", icon: "bi-speedometer" },
    bot_protection: { cls: "warn", icon: "bi-shield-lock" },
    access_restricted: { cls: "warn", icon: "bi-lock" },
    persistent_error: { cls: "bad", icon: "bi-x-octagon" },
    suspended: { cls: "bad", icon: "bi-pause-circle" },
    not_found: { cls: "bad", icon: "bi-question-circle" },
    dns_failure: { cls: "bad", icon: "bi-signpost-split" },
    connection_failure: { cls: "bad", icon: "bi-plug" },
    timeout: { cls: "bad", icon: "bi-stopwatch" },
    tls_error: { cls: "bad", icon: "bi-shield-exclamation" },
    blocked: { cls: "bad", icon: "bi-slash-circle" },
    redirect_loop: { cls: "bad", icon: "bi-arrow-repeat" },
  };
  const POLL_MS = 900;

  const state = {
    currentId: null,
    pollTimer: null,
    result: null,
    filters: { severity: "", category: "", q: "" },
    charts: {},
  };

  // ---------------------------------------------------------------- helpers
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const fmtNum = (n) => (n ?? 0).toLocaleString();
  const fmtDate = (iso) => { try { return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }); } catch { return iso; } };
  const timeAgo = (ts) => {
    const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
    if (s < 60) return "just now";
    if (s < 3600) return `${Math.floor(s / 60)} min ago`;
    return `${Math.floor(s / 3600)} h ago`;
  };
  const shortUrl = (u) => String(u || "").replace(/^https?:\/\//, "");
  const safeHref = (u) => (/^https?:\/\//i.test(u || "") ? u : "#");

  async function api(path, opts = {}) {
    let res;
    try {
      res = await fetch(path, { headers: { "Content-Type": "application/json" }, credentials: "same-origin", ...opts });
    } catch {
      throw new Error("Cannot reach the WebCheck server. Check your connection and try again.");
    }
    let data = {};
    try { data = await res.json(); } catch { /* non-JSON */ }
    if (!res.ok || data.ok === false) throw new Error(data.error || `Request failed (HTTP ${res.status}).`);
    return data;
  }

  function showError(msg, title = "Something went wrong", kind = "danger") {
    $("errorTitle").textContent = title;
    $("errorMsg").textContent = msg;
    const box = $("errorBox");
    box.classList.toggle("alert-danger", kind === "danger");
    box.classList.toggle("alert-info", kind === "info");
    box.querySelector("i").className = kind === "info" ? "bi bi-info-circle-fill fs-5" : "bi bi-exclamation-octagon-fill fs-5";
    box.classList.remove("d-none");
  }
  const hideError = () => $("errorBox").classList.add("d-none");

  function setFieldError(msg) {
    const fb = $("urlFeedback");
    const wrap = document.querySelector(".scan-input-wrap");
    if (msg) {
      fb.innerHTML = `<i class="bi bi-exclamation-circle"></i> ${esc(msg)}`;
      fb.classList.remove("d-none");
      wrap.classList.add("is-invalid");
    } else {
      fb.classList.add("d-none");
      wrap.classList.remove("is-invalid");
    }
  }

  function setBusy(busy) {
    const btn = $("startBtn");
    btn.disabled = busy;
    btn.querySelector(".btn-label").classList.toggle("d-none", busy);
    btn.querySelector(".btn-loading").classList.toggle("d-none", !busy);
    $("urlInput").readOnly = busy;
  }

  // Client-side pre-validation (the server re-validates everything).
  function precheckUrl(raw) {
    const v = raw.trim();
    if (!v) return "Please enter a website URL.";
    if (/\s/.test(v)) return "URLs cannot contain spaces.";
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : `https://${v}`;
    let u;
    try { u = new URL(withScheme); } catch { return "That doesn't look like a valid URL."; }
    if (!["http:", "https:"].includes(u.protocol)) return "Only http:// and https:// URLs can be scanned.";
    if (!u.hostname.includes(".") && !/^\[/.test(u.hostname)) return "Please enter a full domain name, e.g. example.com.";
    return null;
  }

  // ---------------------------------------------------------------- scanning
  async function startScan(urlOverride) {
    hideError();
    const url = urlOverride ?? $("urlInput").value;
    const err = precheckUrl(url);
    if (err) { setFieldError(err); $("urlInput").focus(); return; }
    setFieldError(null);

    setBusy(true);
    try {
      const data = await api("/api/scan", {
        method: "POST",
        body: JSON.stringify({
          url,
          options: {
            max_pages: Number($("optPages").value),
            max_depth: Number($("optDepth").value),
            check_external_images: $("optExternalImages").checked,
          },
        }),
      });
      state.currentId = data.scan.id;
      showProgress(data.scan);
      poll();
      loadRecent();
    } catch (e) {
      setBusy(false);
      setFieldError(e.message);
    }
  }

  function showProgress(scan) {
    $("progressPanel").classList.remove("d-none");
    $("emptyState").classList.add("d-none");
    $("progressUrl").textContent = scan.url;
    updateProgress(scan.progress || {});
    $("progressPanel").scrollIntoView({ behavior: "smooth", block: "center" });
  }

  function updateProgress(p) {
    const pct = Math.max(0, Math.min(100, p.percent || 0));
    $("progressBar").style.width = `${pct}%`;
    document.querySelector("#progressPanel .progress").setAttribute("aria-valuenow", String(Math.round(pct)));
    $("pcPct").textContent = Math.round(pct);
    $("progressMsg").textContent = p.message || "Working…";
    $("progressMsg").title = p.message || "";
    $("pcPages").textContent = fmtNum(p.pages_scanned);
    $("pcLinks").textContent = fmtNum(p.links_checked);
    $("pcImages").textContent = fmtNum(p.images_checked);
    const idx = STAGES.indexOf(p.stage);
    document.querySelectorAll("#stageList li").forEach((li, i) => {
      li.classList.toggle("done", p.stage === "done" || (idx > -1 && i < idx));
      li.classList.toggle("active", i === idx);
    });
  }

  function stopPolling() { if (state.pollTimer) clearTimeout(state.pollTimer); state.pollTimer = null; }

  async function poll() {
    stopPolling();
    const id = state.currentId;
    if (!id) return;
    try {
      const { scan } = await api(`/api/scan/${id}`);
      if (id !== state.currentId) return;
      state.pollErrors = 0;
      updateProgress(scan.progress || {});
      if (scan.status === "queued" || scan.status === "running") {
        state.pollTimer = setTimeout(poll, POLL_MS);
        return;
      }
      setBusy(false);
      $("progressPanel").classList.add("d-none");
      loadRecent();
      if (scan.status === "failed") { showError(scan.error || "The scan failed.", "Scan failed"); restoreEmpty(); return; }
      if (scan.result) renderResults(scan.id, scan.result);
      else { showError("The scan was cancelled before it started.", "Scan cancelled", "info"); restoreEmpty(); }
    } catch (e) {
      // transient network error: retry a few times by continuing to poll
      state.pollErrors = (state.pollErrors || 0) + 1;
      if (state.pollErrors < 5) { state.pollTimer = setTimeout(poll, POLL_MS * 2); return; }
      state.pollErrors = 0;
      setBusy(false);
      $("progressPanel").classList.add("d-none");
      showError(e.message, "Lost contact with the scan");
      restoreEmpty();
    }
  }

  function restoreEmpty() { if (!state.result) $("emptyState").classList.remove("d-none"); }

  async function cancelScan() {
    if (!state.currentId) return;
    $("cancelBtn").disabled = true;
    try { await api(`/api/scan/${state.currentId}/cancel`, { method: "POST" }); }
    catch (e) { /* scan may have just finished */ }
    finally { setTimeout(() => ($("cancelBtn").disabled = false), 800); }
  }

  async function openScan(id) {
    hideError();
    try {
      const { scan } = await api(`/api/scan/${id}`);
      state.currentId = id;
      if (scan.status === "queued" || scan.status === "running") { setBusy(true); showProgress(scan); poll(); return; }
      if (scan.status === "failed") { showError(scan.error || "The scan failed.", "Scan failed"); return; }
      if (scan.result) renderResults(id, scan.result);
      else showError("This scan was cancelled before it started, so there are no results.", "No results", "info");
      markCurrentRecent();
    } catch (e) { showError(e.message); }
  }

  // ---------------------------------------------------------------- rendering
  function renderResults(id, r) {
    state.result = r;
    state.filters = { severity: "", category: "", q: "" };
    $("searchInput").value = "";
    $("emptyState").classList.add("d-none");
    const sec = $("results");
    sec.classList.remove("d-none");
    sec.classList.remove("fade-in"); void sec.offsetWidth; sec.classList.add("fade-in");

    const s = r.summary;
    const a = r.availability;
    // header
    const badge = $("resStatusBadge");
    const st = STATE_STYLE[a.state] || STATE_STYLE.connection_failure;
    badge.className = `status-badge ${st.cls}`;
    badge.innerHTML = `<i class="bi ${st.icon}"></i> ${esc(a.state === "available" ? "Online" : a.state_label)}`;
    renderAvailBanner(r);
    $("resCancelled").classList.toggle("d-none", !r.cancelled);
    $("resTimedOut").classList.toggle("d-none", !r.timed_out);
    $("resUrl").textContent = r.target_url;
    $("resUrl").href = safeHref(r.target_url);
    $("resDate").textContent = fmtDate(r.started_at);
    $("resDuration").textContent = `${r.duration_s}s`;
    $("resRequests").textContent = fmtNum(s.requests_made);
    $("pdfBtn").href = `/api/scan/${id}/report.pdf`;
    $("rescanBtn").onclick = () => { $("urlInput").value = r.target_url; window.scrollTo({ top: 0, behavior: "smooth" }); startScan(r.target_url); };

    // stats
    $("sPages").textContent = fmtNum(s.pages_scanned);
    $("sLinks").textContent = fmtNum(s.links_checked);
    $("sImages").textContent = fmtNum(s.images_checked);
    $("sIssues").textContent = fmtNum(s.total_issues);
    $("sPassed").textContent = fmtNum(s.passed_checks);
    $("sFailed").textContent = fmtNum(s.failed_checks);
    $("sWarnings").textContent = fmtNum(s.warning_checks);

    // availability strip
    const code = a.status_code;
    const codeCls = !code ? "code-bad" : code < 300 ? "code-ok" : code < 400 ? "code-redir" : "code-bad";
    const https = (r.final_url || "").startsWith("https://");
    $("availStrip").innerHTML = `
      <div><div class="k">HTTP status</div><div class="v">${code ? `<span class="code-pill ${codeCls}">${esc(code)}</span>` : '<span class="code-pill code-bad">No response</span>'}</div></div>
      <div><div class="k">Response time</div><div class="v">${a.response_time_ms != null ? `${Math.round(a.response_time_ms)} ms` : "—"}</div></div>
      <div><div class="k">Protocol</div><div class="v">${https ? '<i class="bi bi-lock-fill text-success"></i> HTTPS' : '<i class="bi bi-unlock text-warning"></i> HTTP'}</div></div>
      <div><div class="k">${a.error ? "Error" : "Server"}</div><div class="v" title="${esc(a.error || a.server || "")}">${esc(a.error || a.server || "Not disclosed")}</div></div>`;
    $("availStrip").querySelector("div:nth-child(2) .v").innerHTML +=
      a.wake_wait_s && a.state === "available" ? ` <span class="text-secondary small">(after ${Math.round(a.wake_wait_s)}s wake-up)</span>` : "";

    renderCharts(r);
    renderChecks(r.checks);
    buildFilters(r.findings);
    renderFindings();
    renderPages(r.pages);
    markCurrentRecent();
    document.getElementById("results").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function chartDefaults() {
    Chart.defaults.color = "#8b9ab8";
    Chart.defaults.font.family = "Inter, system-ui, sans-serif";
    Chart.defaults.borderColor = "rgba(148,163,184,.12)";
  }

  function renderCharts(r) {
    if (typeof Chart === "undefined") return; // CDN unavailable: charts are optional
    chartDefaults();
    Object.values(state.charts).forEach((c) => c.destroy());
    state.charts = {};
    const sc = r.summary.severity_counts;
    const total = SEVERITIES.reduce((n, k) => n + (sc[k] || 0), 0);
    $("sevEmpty").classList.toggle("d-none", total > 0);
    $("sevChart").parentElement.classList.toggle("d-none", total === 0);

    const legend = { position: "bottom", labels: { boxWidth: 10, boxHeight: 10, usePointStyle: true, padding: 14 } };
    if (total > 0) {
      state.charts.sev = new Chart($("sevChart"), {
        type: "doughnut",
        data: { labels: SEVERITIES.map((k) => SEV_LABEL[k]), datasets: [{ data: SEVERITIES.map((k) => sc[k] || 0), backgroundColor: SEVERITIES.map((k) => SEV_COLOR[k]), borderColor: "#0f1830", borderWidth: 3, hoverOffset: 4 }] },
        options: { maintainAspectRatio: false, cutout: "68%", plugins: { legend } },
      });
    }
    const s = r.summary;
    state.charts.check = new Chart($("checkChart"), {
      type: "doughnut",
      data: {
        labels: ["Passed", "Failed", "Warnings", "Skipped"],
        datasets: [{ data: [s.passed_checks, s.failed_checks, s.warning_checks, s.skipped_checks], backgroundColor: ["#22c55e", "#ef4444", "#f59e0b", "#475569"], borderColor: "#0f1830", borderWidth: 3 }],
      },
      options: { maintainAspectRatio: false, cutout: "68%", plugins: { legend } },
    });

    const cats = {};
    r.findings.filter((f) => f.severity !== "info").forEach((f) => { cats[f.category] = (cats[f.category] || 0) + 1; });
    const catNames = ["Availability", "Links", "Images", "SEO", "Accessibility", "Security"];
    state.charts.cat = new Chart($("catChart"), {
      type: "bar",
      data: { labels: catNames, datasets: [{ data: catNames.map((c) => cats[c] || 0), backgroundColor: "rgba(59,130,246,.75)", hoverBackgroundColor: "#60a5fa", borderRadius: 6, maxBarThickness: 28 }] },
      options: {
        maintainAspectRatio: false, indexAxis: "y",
        plugins: { legend: { display: false } },
        scales: { x: { beginAtZero: true, ticks: { precision: 0 }, grid: { color: "rgba(148,163,184,.08)" } }, y: { grid: { display: false } } },
      },
    });
  }

  function renderChecks(checks) {
    const icon = { passed: "bi-check-circle-fill", failed: "bi-x-circle-fill", warning: "bi-exclamation-triangle-fill", skipped: "bi-dash-circle" };
    $("checksGrid").innerHTML = checks.map((c) => `
      <div class="check-item ${esc(c.status)}" title="${esc(c.status)}">
        <i class="bi ${icon[c.status] || "bi-circle"} ci-icon" aria-hidden="true"></i>
        <div class="min-w-0">
          <div class="ci-name">${esc(c.name)}</div>
          <div class="ci-sum">${esc(c.status.charAt(0).toUpperCase() + c.status.slice(1))} · ${esc(c.summary)}</div>
        </div>
      </div>`).join("");
  }

  function buildFilters(findings) {
    const counts = { "": findings.length };
    SEVERITIES.forEach((k) => (counts[k] = findings.filter((f) => f.severity === k).length));
    const btns = [["", "All"], ...SEVERITIES.map((k) => [k, SEV_LABEL[k]])];
    $("sevFilters").innerHTML = btns.map(([k, label]) =>
      `<button type="button" class="sev-filter ${k === state.filters.severity ? "active" : ""}" data-sev="${k}">${label}<span class="cnt">${counts[k]}</span></button>`).join("");
    const cats = [...new Set(findings.map((f) => f.category))].sort();
    $("categoryFilter").innerHTML = `<option value="">All categories</option>` + cats.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
  }

  function filteredFindings() {
    const { severity, category, q } = state.filters;
    const needle = q.trim().toLowerCase();
    return (state.result?.findings || []).filter((f) =>
      (!severity || f.severity === severity) &&
      (!category || f.category === category) &&
      (!needle || [f.issue_type, f.url, f.description, f.category, f.solution, f.source_page, f.evidence, f.impact,
        ...(f.locations || []).map((l) => `${l.page || ""} ${l.snippet || ""} ${l.where || ""}`)]
        .some((v) => String(v || "").toLowerCase().includes(needle))));
  }

  function renderFindings() {
    const all = state.result?.findings || [];
    const list = filteredFindings();
    $("findingsTotal").textContent = all.length;
    $("findingsShown").textContent = list.length;
    $("findingsEmpty").classList.toggle("d-none", list.length > 0);
    if (!all.length) $("findingsEmpty").innerHTML = '<i class="bi bi-patch-check"></i> No issues found — nice work!';
    else $("findingsEmpty").innerHTML = '<i class="bi bi-funnel"></i> No findings match your filters.';

    $("findingsBody").innerHTML = list.map((f, i) => `
      <tr class="finding-row" data-i="${i}" tabindex="0" aria-expanded="false">
        <td><span class="sev sev-${esc(f.severity)}">${esc(SEV_LABEL[f.severity] || f.severity)}</span></td>
        <td class="issue">${esc(f.issue_type)}</td>
        <td><div class="url-cell" title="${esc(f.url)}">${esc(shortUrl(f.url))}</div></td>
        <td class="d-none d-md-table-cell text-secondary">${esc(f.category)}</td>
        <td><i class="bi bi-chevron-down chev"></i></td>
      </tr>
      <tr class="detail-row d-none" data-detail="${i}">
        <td colspan="5">
          <div class="detail-grid">
            <div><div class="dk"><i class="bi bi-info-circle"></i> What was found</div><div class="dv">${esc(f.description)}</div></div>
            <div><div class="dk"><i class="bi bi-exclamation-diamond"></i> Why it matters</div><div class="dv impact-box">${esc(f.impact || "")}</div></div>
            <div><div class="dk"><i class="bi bi-wrench-adjustable"></i> How to fix it</div><div class="dv solution-box">${esc(f.solution)}</div></div>
            <div><div class="dk"><i class="bi bi-link-45deg"></i> Affected URL</div><div class="dv mono"><a href="${esc(safeHref(f.url))}" target="_blank" rel="noopener noreferrer nofollow">${esc(f.url)}</a></div>
              ${f.evidence ? `<div class="dk mt-2">Evidence</div><div class="dv mono" dir="auto">${esc(f.evidence)}</div>` : ""}</div>
            ${renderLocations(f.locations)}
          </div>
        </td>
      </tr>`).join("");
  }

  function renderLocations(locs) {
    if (!locs || !locs.length) return "";
    const items = locs.map((l) => `
      <li>
        <div class="loc-head">
          ${l.page ? `<a class="mono" href="${esc(safeHref(l.page))}" target="_blank" rel="noopener noreferrer nofollow" title="${esc(l.page)}">${esc(shortUrl(l.page))}</a>` : ""}
          ${l.line ? `<span class="loc-line">line ${esc(l.line)}</span>` : ""}
          ${l.where ? `<span class="loc-where">${esc(l.where)}</span>` : ""}
        </div>
        ${l.snippet ? `<code class="loc-snippet" dir="auto">${esc(l.snippet)}</code>` : ""}
      </li>`).join("");
    return `<div class="loc-col"><div class="dk"><i class="bi bi-geo-alt"></i> Exact location${locs.length > 1 ? `s (${locs.length})` : ""}
      <span class="loc-hint">line numbers refer to the page source (Ctrl+U)</span></div><ul class="loc-list">${items}</ul></div>`;
  }

  function renderAvailBanner(r) {
    const a = r.availability;
    const box = $("availBanner");
    const f = r.findings.find((x) => x.check_id === "availability" && x.severity !== "info" && x.issue_type !== "Slow cold start (hosting sleep)");
    const wake = r.findings.find((x) => x.issue_type === "Slow cold start (hosting sleep)");
    if (a.state === "available" && !wake) { box.classList.add("d-none"); return; }
    const st = STATE_STYLE[a.state] || STATE_STYLE.connection_failure;
    const main = a.state === "available" ? wake : f;
    const attempts = (a.attempts || []).map((t) => {
      const ok = t.status && t.status < 400;
      const label = t.status ? `HTTP ${t.status}` : (t.error_kind || "error");
      return `<li class="${ok ? "ok" : "bad"}"><span>#${t.attempt}</span> ${esc(label)}${t.evidence ? ` <em>${esc(t.evidence)}</em>` : ""} <small>@ ${esc(t.at_s)}s</small></li>`;
    }).join("");
    box.className = `avail-banner mb-4 ${st.cls}`;
    box.innerHTML = `
      <div class="ab-icon"><i class="bi ${st.icon}"></i></div>
      <div class="ab-body">
        <div class="ab-title">${esc(a.state === "available" ? "Website available – it was asleep and woke up" : a.state_label)}</div>
        ${main ? `<p class="mb-2">${esc(main.description)}</p>
        <div class="ab-grid">
          <div><div class="dk">Why it matters</div><div>${esc(main.impact || "")}</div></div>
          <div><div class="dk">What to do</div><div>${esc(main.solution)}</div></div>
        </div>` : ""}
        ${attempts ? `<div class="dk mt-2">Request timeline</div><ol class="ab-attempts">${attempts}</ol>` : ""}
      </div>`;
  }

  function renderPages(pages) {
    $("pagesEmpty").classList.toggle("d-none", pages.length > 0);
    $("pagesBody").innerHTML = pages.map((p) => {
      const c = p.status_code;
      const cls = c < 300 ? "code-ok" : c < 400 ? "code-redir" : "code-bad";
      const title = p.title === null ? '<span class="text-danger">Missing</span>' : p.title === "" ? '<span class="text-warning">Empty</span>' : esc(p.title);
      return `<tr>
        <td><div class="url-cell" title="${esc(p.final_url)}">${esc(shortUrl(p.final_url))}${p.redirected ? ' <i class="bi bi-arrow-return-right text-secondary" title="Reached via redirect"></i>' : ""}</div></td>
        <td><span class="code-pill ${cls}">${esc(c)}</span></td>
        <td class="text-secondary">${p.elapsed_ms != null ? Math.round(p.elapsed_ms) + " ms" : "—"}</td>
        <td class="d-none d-lg-table-cell text-truncate" style="max-width:260px" dir="auto">${title}</td>
        <td class="d-none d-md-table-cell text-end">${fmtNum(p.internal_links + p.external_links)}</td>
        <td class="d-none d-md-table-cell text-end">${fmtNum(p.images)}</td>
      </tr>`;
    }).join("");
  }

  // ---------------------------------------------------------------- recent
  async function loadRecent() {
    try {
      const { scans } = await api("/api/scans");
      $("recentEmpty").classList.toggle("d-none", scans.length > 0);
      const statusIcon = { completed: "bi-check-circle text-success", failed: "bi-x-circle text-danger", cancelled: "bi-pause-circle text-warning", running: "bi-arrow-repeat text-primary", queued: "bi-hourglass text-secondary" };
      $("recentList").innerHTML = scans.map((s) => `
        <button type="button" class="recent-item" data-id="${esc(s.id)}">
          <div class="ri-url" title="${esc(s.url)}">${esc(shortUrl(s.url))}</div>
          <div class="ri-meta">
            <span><i class="bi ${statusIcon[s.status] || "bi-circle"}"></i> ${esc(s.status)}${s.summary ? ` · ${s.summary.total_issues} issues` : ""}</span>
            <span>${timeAgo(s.created)}</span>
          </div>
        </button>`).join("");
      markCurrentRecent();
    } catch { /* sidebar is non-critical */ }
  }
  function markCurrentRecent() {
    document.querySelectorAll(".recent-item").forEach((el) => el.classList.toggle("current", el.dataset.id === state.currentId));
  }

  // ---------------------------------------------------------------- events
  $("scanForm").addEventListener("submit", (e) => { e.preventDefault(); startScan(); });
  $("urlInput").addEventListener("input", () => setFieldError(null));
  $("cancelBtn").addEventListener("click", cancelScan);
  $("errorClose").addEventListener("click", hideError);
  $("recentList").addEventListener("click", (e) => { const b = e.target.closest(".recent-item"); if (b) openScan(b.dataset.id); });
  $("sevFilters").addEventListener("click", (e) => {
    const b = e.target.closest(".sev-filter"); if (!b) return;
    state.filters.severity = b.dataset.sev;
    document.querySelectorAll(".sev-filter").forEach((x) => x.classList.toggle("active", x === b));
    renderFindings();
  });
  $("categoryFilter").addEventListener("change", (e) => { state.filters.category = e.target.value; renderFindings(); });
  let searchT;
  $("searchInput").addEventListener("input", (e) => { clearTimeout(searchT); searchT = setTimeout(() => { state.filters.q = e.target.value; renderFindings(); }, 120); });

  function toggleRow(row) {
    const d = document.querySelector(`[data-detail="${row.dataset.i}"]`);
    const open = d.classList.toggle("d-none") === false;
    row.classList.toggle("open", open);
    row.setAttribute("aria-expanded", String(open));
  }
  $("findingsBody").addEventListener("click", (e) => {
    if (e.target.closest("a")) return;
    const row = e.target.closest(".finding-row"); if (row) toggleRow(row);
  });
  $("findingsBody").addEventListener("keydown", (e) => {
    const row = e.target.closest(".finding-row");
    if (row && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); toggleRow(row); }
  });

  // nav highlight; "Results" falls back to the empty state before the first scan
  document.querySelectorAll(".app-nav .nav-link[href^='#']").forEach((a) => a.addEventListener("click", (e) => {
    document.querySelectorAll(".app-nav .nav-link").forEach((x) => x.classList.remove("active"));
    a.classList.add("active");
    if (a.getAttribute("href") === "#results" && $("results").classList.contains("d-none")) {
      e.preventDefault();
      const target = $("progressPanel").classList.contains("d-none") ? $("emptyState") : $("progressPanel");
      target.scrollIntoView({ behavior: "smooth", block: "start" });
    }
    const nav = document.getElementById("nav");
    if (nav.classList.contains("show") && window.bootstrap) bootstrap.Collapse.getOrCreateInstance(nav).hide();
  }));

  loadRecent();
  // M1: open a stored scan from a link, e.g. /?scan=<id> from a website's history
  const linked = new URLSearchParams(window.location.search).get("scan");
  if (linked && /^[0-9a-f]{32}$/.test(linked)) openScan(linked);
})();

/* Website page and dashboard: quality trend charts.
   Data comes from a JSON <script> block, so no inline script is needed (CSP: script-src 'self'). */
(() => {
  "use strict";
  const el = document.getElementById("trendData");
  const canvas = document.getElementById("trendChart");
  if (!el || !canvas || !window.Chart) return;
  let points;
  try { points = JSON.parse(el.textContent); } catch (e) { return; }
  const labels = points.map((p) => p.at.slice(0, 10) + " " + p.at.slice(11, 16));
  const grid = "rgba(148,163,184,.12)", text = "#94a3b8";
  new Chart(canvas, {
    type: "line",
    data: {
      labels,
      datasets: [
        { label: "Health score", data: points.map((p) => p.score), yAxisID: "y", borderColor: "#3b82f6",
          backgroundColor: "rgba(59,130,246,.15)", tension: 0.25, fill: true, spanGaps: true, pointRadius: 3 },
        { label: "Open issues", data: points.map((p) => p.issues), yAxisID: "y1", borderColor: "#f59e0b",
          backgroundColor: "#f59e0b", tension: 0.25, pointRadius: 3, borderDash: [4, 3] },
      ],
    },
    options: {
      responsive: true, maintainAspectRatio: false, interaction: { mode: "index", intersect: false },
      plugins: { legend: { labels: { color: text, boxWidth: 12 } } },
      scales: {
        x: { ticks: { color: text, maxRotation: 0, autoSkip: true }, grid: { color: grid } },
        y: { min: 0, max: 100, title: { display: true, text: "Score", color: text }, ticks: { color: text }, grid: { color: grid } },
        y1: { min: 0, position: "right", title: { display: true, text: "Issues", color: text },
              ticks: { color: text, precision: 0 }, grid: { drawOnChartArea: false } },
      },
    },
  });
})();

/* Dashboard: average health score per day. */
(() => {
  "use strict";
  const el = document.getElementById("overviewTrendData");
  const canvas = document.getElementById("overviewChart");
  if (!el || !canvas || !window.Chart) return;
  let points;
  try { points = JSON.parse(el.textContent); } catch (e) { return; }
  const grid = "rgba(148,163,184,.12)", text = "#94a3b8";
  new Chart(canvas, {
    type: "line",
    data: { labels: points.map((p) => p.day), datasets: [{ label: "Average health score",
      data: points.map((p) => p.score), borderColor: "#3b82f6", backgroundColor: "rgba(59,130,246,.15)",
      fill: true, tension: 0.25, pointRadius: 3 }] },
    options: { responsive: true, maintainAspectRatio: false,
      plugins: { legend: { display: false },
                 tooltip: { callbacks: { afterLabel: (c) => `${points[c.dataIndex].scans} scan(s)` } } },
      scales: { x: { ticks: { color: text }, grid: { color: grid } },
                y: { min: 0, max: 100, ticks: { color: text }, grid: { color: grid } } } },
  });
})();

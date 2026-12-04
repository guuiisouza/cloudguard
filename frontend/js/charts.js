// Hand-written SVG charts. No chart library: the data is small, the shapes are
// simple, and every element can be labelled for assistive technology.

import { clear, formatCount, h, s } from "./dom.js";
import { SEVERITIES } from "./state.js";

const LABELS = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
  INFO: "Info",
};

function percent(part, total) {
  return total ? `${((part / total) * 100).toFixed(1)}%` : "0%";
}

/**
 * Donut chart of failed findings per severity, drawn with stroke-dasharray.
 *
 * Each severity is a <circle> with the same radius. Its stroke is a dash as
 * long as that severity's share of the circumference, followed by a gap for
 * the rest of the circle; stroke-dashoffset shifts the dash so segments start
 * where the previous one ended. The ring is rotated -90deg to start at 12 o'clock.
 */
export function renderSeverityDonut(chartContainer, legendList, counts) {
  const size = 168;
  const center = size / 2;
  const radius = 62;
  const strokeWidth = 22;
  const circumference = 2 * Math.PI * radius;

  const shown = SEVERITIES.filter((sev) => sev !== "INFO" || counts.INFO > 0);
  const total = shown.reduce((sum, sev) => sum + counts[sev], 0);
  const nonEmpty = shown.filter((sev) => counts[sev] > 0);
  const gap = nonEmpty.length > 1 ? 2 : 0;

  const description = total
    ? `Failed findings by severity: ${shown
        .map((sev) => `${LABELS[sev]} ${counts[sev]}`)
        .join(", ")}. Total ${total}.`
    : "No failed findings.";

  const svg = s("svg", {
    class: "chart-svg",
    viewBox: `0 0 ${size} ${size}`,
    width: size,
    height: size,
    role: "img",
    "aria-label": description,
  });
  svg.append(
    s("circle", {
      class: "donut-track",
      cx: center,
      cy: center,
      r: radius,
      fill: "none",
      "stroke-width": strokeWidth,
    })
  );

  let offset = 0;
  for (const sev of nonEmpty) {
    const length = (counts[sev] / total) * circumference;
    const dash = Math.max(length - gap, 0.5);
    svg.append(
      s(
        "circle",
        {
          class: `donut-seg seg-${sev}`,
          cx: center,
          cy: center,
          r: radius,
          "stroke-width": strokeWidth,
          "stroke-dasharray": `${dash} ${circumference - dash}`,
          "stroke-dashoffset": -offset,
          transform: `rotate(-90 ${center} ${center})`,
        },
        s("title", {}, `${LABELS[sev]}: ${counts[sev]} (${percent(counts[sev], total)})`)
      )
    );
    offset += length;
  }

  svg.append(
    s("text", { class: "chart-center-value", x: center, y: center + 4, "text-anchor": "middle" },
      formatCount(total)),
    s("text", { class: "chart-center-label", x: center, y: center + 22, "text-anchor": "middle" },
      total ? "failed" : "no failures")
  );
  clear(chartContainer).append(svg);

  // The legend is the textual, always-readable version of the same data.
  clear(legendList);
  for (const sev of shown) {
    legendList.append(
      h("li", {},
        h("span", {}, h("span", { class: `swatch seg-${sev}`, "aria-hidden": "true" }), LABELS[sev]),
        h("span", { class: "num" }, formatCount(counts[sev])),
        h("span", { class: "num legend-pct" }, percent(counts[sev], total)))
    );
  }
}

/**
 * Horizontal stacked bars per AWS service: failed findings by severity,
 * then passed findings, then the rest (not applicable / error).
 */
export function renderServiceBars(container, breakdown) {
  const width = 560;
  const labelWidth = 56;
  const barX = labelWidth + 8;
  const barWidth = 300;
  const rowHeight = 30;
  const barHeight = 14;
  const height = Math.max(breakdown.length * rowHeight, rowHeight);

  const totals = breakdown.map((b) => sumFailed(b) + b.passed + b.other);
  const max = Math.max(...totals, 1);

  const summary = breakdown
    .map((b) => `${b.service}: ${sumFailed(b)} failed, ${b.passed} passed`)
    .join("; ");

  const svg = s("svg", {
    class: "chart-svg chart-wide",
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
    "aria-label": `Findings by AWS service. ${summary || "No data."}`,
  });

  breakdown.forEach((entry, index) => {
    const y = index * rowHeight + (rowHeight - barHeight) / 2;
    svg.append(
      s("text", { class: "chart-bar-label", x: 0, y: y + barHeight - 2 }, entry.service),
      s("rect", { class: "chart-track", x: barX, y, width: barWidth, height: barHeight, rx: 2 })
    );

    const parts = [
      ...SEVERITIES.map((sev) => [sev, entry.failed[sev], `${LABELS[sev]} failed`]),
      ["PASS", entry.passed, "Passed"],
      ["INFO", entry.other, "Not applicable or error"],
    ];
    let x = barX;
    for (const [cls, count, label] of parts) {
      if (!count) continue;
      const w = (count / max) * barWidth;
      svg.append(
        s("rect", { class: `seg-${cls}`, x, y, width: Math.max(w - 1, 1), height: barHeight },
          s("title", {}, `${entry.service} - ${label}: ${count}`))
      );
      x += w;
    }

    const summaryParts = [`${sumFailed(entry)} failed`, `${entry.passed} passed`];
    if (entry.other) summaryParts.push(`${entry.other} n/a`);
    svg.append(
      s("text", { class: "chart-bar-value", x: barX + barWidth + 10, y: y + barHeight - 2 },
        summaryParts.join(" · "))
    );
  });

  clear(container).append(svg);
}

function sumFailed(entry) {
  return Object.values(entry.failed).reduce((a, b) => a + b, 0);
}

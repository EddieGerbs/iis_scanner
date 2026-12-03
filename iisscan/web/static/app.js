// Shared helpers. All URLs are built from the prefix the server reports, so
// the UI works under a reverse-proxy sub-path.
"use strict";

const BASE = document.body.dataset.base || "";
const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "PASS"];

function url(path) { return BASE + path; }

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {} };
  if (opts.body !== undefined || ["POST", "DELETE", "PUT"].includes(init.method)) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body || {});
  }
  const r = await fetch(url(path), init);
  let data = null;
  try { data = await r.json(); } catch (e) { /* empty body */ }
  if (!r.ok) throw new Error((data && data.error) || `HTTP ${r.status}`);
  return data;
}

// Tiny element builder. Text always goes through textContent (no HTML injection).
function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

function fmtTime(iso) {
  if (!iso) return "-";
  const d = new Date(iso);
  return isNaN(d) ? iso : d.toLocaleString();
}

function sevBadge(sev) { return el("span", { class: `sev sev-${sev}`, text: sev }); }

function statusBadge(status) { return el("span", { class: `badge st-${status}`, text: status }); }

function countChips(counts, onlyIssues) {
  const wrap = el("span", { class: "chips" });
  for (const s of SEVERITIES) {
    if (onlyIssues && (s === "INFO" || s === "PASS")) continue;
    const n = counts[s] || 0;
    if (onlyIssues && !n) continue;
    wrap.append(el("span", { class: `chip sev-${s}`, title: s }, `${s[0]}${s.slice(1).toLowerCase()} ${n}`));
  }
  if (!wrap.childNodes.length) wrap.append(el("span", { class: "muted", text: "none" }));
  return wrap;
}

// Show tool availability in the top bar.
api("/api/info").then((info) => {
  const s = document.getElementById("tool-status");
  if (!s) return;
  s.append(
    el("span", { class: info.shortscan.path ? "ok" : "warn", title: info.shortscan.version || "not installed" },
      info.shortscan.path ? "shortscan ready" : "shortscan missing"),
    el("span", { class: info.badsecrets ? "ok" : "warn" }, info.badsecrets ? "badsecrets ready" : "badsecrets missing"),
  );
  window.IISINFO = info;
  document.dispatchEvent(new CustomEvent("iisinfo", { detail: info }));
}).catch(() => {});

"use strict";

const SID = document.getElementById("scan").dataset.sid;
const $ = (id) => document.getElementById(id);
let logOffset = 0;
let lastFindings = -1;
let manualRendered = false;
let doc = null;

for (const fmt of ["html", "md", "json"]) $(`exp-${fmt}`).href = url(`/api/scans/${SID}/report.${fmt}`);

// Tabs
document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach((x) => x.classList.toggle("active", x === t));
  document.querySelectorAll(".tab-panel").forEach((p) => { p.hidden = p.id !== `tab-${t.dataset.tab}`; });
}));
$("show-pass").addEventListener("change", () => renderFindings(true));
$("show-info").addEventListener("change", () => renderFindings(true));

$("cancel-btn").addEventListener("click", async () => {
  $("cancel-btn").disabled = true;
  try { await api(`/api/scans/${SID}/cancel`, { method: "POST" }); } catch (e) { alert(e.message); }
});

const RUNNING = new Set(["queued", "running"]);

async function poll() {
  try {
    const d = await api(`/api/scans/${SID}?log_since=${logOffset}`);
    doc = d;
    render(d);
    if (RUNNING.has(d.status)) setTimeout(poll, 1500);
  } catch (e) {
    $("current").textContent = `Could not load scan: ${e.message}`;
    setTimeout(poll, 5000);
  }
}

function render(d) {
  $("target").textContent = d.target;
  document.title = `${d.target} | IIS Scanner`;
  const bits = [`Scan ${d.id}`, `started ${fmtTime(d.started || d.created)}`];
  if (d.finished) bits.push(`finished ${fmtTime(d.finished)}`);
  if (d.requests) bits.push(`${d.requests} requests`);
  if (d.duration) bits.push(`${d.duration}s`);
  $("meta").textContent = bits.join(" | ");
  const st = $("status");
  st.className = `badge st-${d.status}`;
  st.textContent = d.status;
  $("cancel-btn").hidden = !RUNNING.has(d.status);

  const checks = d.checks || [];
  let pct = 0;
  if (d.status === "running" && checks.length) pct = Math.round((Math.max(0, checks.indexOf(d.current)) / checks.length) * 100);
  if (!RUNNING.has(d.status)) pct = 100;
  $("progress").style.width = `${pct}%`;
  $("progress-wrap").classList.toggle("done", !RUNNING.has(d.status));
  let cur = "";
  if (d.status === "running" && d.current) cur = `Running: ${d.current} (${checks.indexOf(d.current) + 1}/${checks.length})`;
  else if (d.status === "queued") cur = "Waiting for a free scan slot...";
  else if (d.error) cur = `Note: ${d.error}`;
  $("current").textContent = cur;

  const c = $("counts");
  c.textContent = "";
  for (const s of SEVERITIES) {
    c.append(el("div", { class: `count sev-border-${s}` }, sevBadge(s), el("b", { text: String(d.counts[s] || 0) })));
  }

  if (d.log && d.log.length) {
    const box = $("log");
    const atBottom = box.scrollTop + box.clientHeight >= box.scrollHeight - 20;
    for (const l of d.log) box.append(`${new Date(l.t).toLocaleTimeString()}  ${l.msg}\n`);
    logOffset = (d.log_offset || 0) + d.log.length;
    if (atBottom) box.scrollTop = box.scrollHeight;
  }

  renderFindings(false);
  if (d.manual && d.manual.length && !manualRendered) renderManual(d.manual);
}

const ORDER = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));

function renderFindings(force) {
  if (!doc) return;
  const fs = doc.findings;
  if (!force && fs.length === lastFindings) return;
  lastFindings = fs.length;
  const showPass = $("show-pass").checked;
  const showInfo = $("show-info").checked;
  const box = $("findings");
  box.textContent = "";
  const issues = fs.filter((f) => f.status === "VULNERABLE").sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);
  const infos = fs.filter((f) => f.status === "INFO" || f.status === "ERROR");
  const passes = fs.filter((f) => f.status === "PASS");
  box.append(el("h2", { text: `Issues (${issues.length})` }));
  if (!issues.length) box.append(el("p", { class: "muted", text: RUNNING.has(doc.status) ? "None yet." : "No issues found." }));
  issues.forEach((f) => box.append(findingCard(f, true)));
  if (showInfo && infos.length) {
    box.append(el("h2", { text: `Informational (${infos.length})` }));
    infos.forEach((f) => box.append(findingCard(f, false)));
  }
  if (showPass && passes.length) {
    box.append(el("h2", { text: `Passed (${passes.length})` }));
    passes.forEach((f) => box.append(findingCard(f, false)));
  }
}

function findingCard(f, open) {
  const sev = f.status === "PASS" ? "PASS" : f.status === "VULNERABLE" ? f.severity : "INFO";
  const label = f.status === "ERROR" ? "ERROR" : sev;
  const body = el("div", { class: "fbody" });
  if (f.evidence && f.evidence.length) body.append(el("pre", { class: "evidence", text: f.evidence.join("\n") }));
  if (f.recommendation && f.status === "VULNERABLE") body.append(el("p", { class: "rec" }, el("b", { text: "Fix: " }), f.recommendation));
  if (f.references && f.references.length) {
    body.append(el("div", { class: "refs" }, f.references.map((r) =>
      el("a", { href: r, target: "_blank", rel: "noopener noreferrer", text: r }))));
  }
  const hasBody = body.childNodes.length > 0;
  const card = el(hasBody ? "details" : "div", { class: `finding sev-border-${sev}`, open: open && hasBody },
    el(hasBody ? "summary" : "div", { class: "fhead" },
      el("span", { class: `sev sev-${label === "ERROR" ? "ERROR" : sev}`, text: label }),
      el("span", { class: "fname", text: f.name }),
      el("span", { class: "fdetail", text: f.detail }),
      el("span", { class: "fcheck", text: f.check })),
    hasBody ? body : null);
  return card;
}

function renderManual(items) {
  manualRendered = true;
  const box = $("manual");
  box.textContent = "";
  const prio = items.filter((m) => m.priority).length;
  $("manual-count").textContent = prio ? `${prio} priority` : String(items.length);
  const states = (window.IISINFO && window.IISINFO.manual_states) || ["pending", "done", "vulnerable", "n/a"];
  for (const m of items) {
    const select = el("select", { "aria-label": "Status" }, states.map((s) => el("option", { value: s, text: s, selected: s === m.status })));
    const notes = el("textarea", { rows: 2, placeholder: "Notes (saved automatically)" });
    notes.value = m.notes || "";
    const saved = el("span", { class: "saved muted small" });
    const save = async (patch) => {
      saved.textContent = "saving...";
      try { await api(`/api/scans/${SID}/manual/${m.id}`, { method: "POST", body: patch }); saved.textContent = "saved"; }
      catch (e) { saved.textContent = `not saved: ${e.message}`; }
    };
    select.addEventListener("change", () => { card.dataset.status = select.value; save({ status: select.value }); });
    let t = null;
    notes.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => save({ notes: notes.value }), 700); });

    const body = el("div", { class: "fbody" },
      el("p", { text: m.why }),
      m.context && m.context.length ? el("div", {}, el("div", { class: "label", text: "From this scan" }),
        el("pre", { class: "evidence ctx", text: m.context.join("\n") })) : null,
      el("div", { class: "label", text: "Steps" }),
      el("ul", {}, m.steps.map((s) => el("li", { text: s }))),
      m.commands && m.commands.length ? el("div", {}, el("div", { class: "label", text: "Commands" }),
        el("pre", { class: "evidence cmd", text: m.commands.join("\n") })) : null,
      m.references && m.references.length ? el("div", { class: "refs" }, m.references.map((r) =>
        el("a", { href: r, target: "_blank", rel: "noopener noreferrer", text: r }))) : null,
      el("div", { class: "manual-edit" }, el("label", { class: "field" }, el("span", { text: "Status" }), select),
        el("label", { class: "field grow" }, el("span", { text: "Notes" }), notes), saved));
    const card = el("details", { class: `finding manual-item ${m.priority ? "prio" : ""}`, open: m.priority },
      el("summary", { class: "fhead" },
        m.priority ? el("span", { class: "sev sev-HIGH", text: "PRIORITY" }) : el("span", { class: "sev sev-INFO", text: "MANUAL" }),
        el("span", { class: "fname", text: m.title }),
        el("span", { class: "fcheck", text: m.id })),
      body);
    card.dataset.status = m.status;
    box.append(card);
  }
}

poll();

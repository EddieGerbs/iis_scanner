"use strict";

const form = document.getElementById("scan-form");
const errBox = document.getElementById("form-error");
const checkList = document.getElementById("check-list");

document.addEventListener("iisinfo", (e) => {
  const info = e.detail;
  const wl = document.getElementById("wordlist");
  wl.textContent = "";
  for (const w of info.wordlists) wl.append(el("option", { value: w, text: w }));
  checkList.textContent = "";
  for (const c of info.checks) {
    checkList.append(el("label", { class: "check", title: c.id },
      el("input", { type: "checkbox", name: "check", value: c.id, checked: true }),
      ` ${c.title}`));
  }
});

document.getElementById("toggle-checks").addEventListener("click", (e) => {
  const boxes = [...checkList.querySelectorAll("input")];
  const anyOn = boxes.some((b) => b.checked);
  boxes.forEach((b) => { b.checked = !anyOn; });
  e.target.textContent = anyOn ? "select all" : "select none";
});

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  errBox.textContent = "";
  const fd = new FormData(form);
  const checks = [...checkList.querySelectorAll("input:checked")].map((b) => b.value);
  const all = checkList.querySelectorAll("input").length;
  if (all && !checks.length) { errBox.textContent = "Select at least one check."; return; }
  const body = {
    url: fd.get("url").trim(),
    timeout: Number(fd.get("timeout")), threads: Number(fd.get("threads")), delay: Number(fd.get("delay")),
    shortscan_timeout: Number(fd.get("shortscan_timeout")), max_pages: Number(fd.get("max_pages")),
    proxy: fd.get("proxy"), user_agent: fd.get("user_agent"), headers: fd.get("headers"),
    wordlist: fd.get("wordlist"),
    shortscan: fd.get("shortscan") === "on", discovery: fd.get("discovery") === "on",
    verify_ssl: fd.get("verify_ssl") === "on", intrusive: fd.get("intrusive") === "on",
    checks: checks.length === all ? null : checks,
  };
  const btn = document.getElementById("start-btn");
  btn.disabled = true;
  try {
    const r = await api("/api/scans", { method: "POST", body });
    location.href = url(`/scans/${r.id}`);
  } catch (err) {
    errBox.textContent = err.message;
    btn.disabled = false;
  }
});

async function loadHistory() {
  const tbody = document.getElementById("history");
  let rows;
  try { rows = await api("/api/scans"); } catch (e) { return; }
  tbody.textContent = "";
  if (!rows.length) {
    tbody.append(el("tr", {}, el("td", { colspan: 5, class: "muted", text: "No scans yet." })));
    return;
  }
  for (const s of rows) {
    const del = el("button", { class: "link danger-link", title: "Delete scan", text: "Delete",
      onclick: async () => {
        if (!confirm(`Delete the scan of ${s.target}?`)) return;
        await api(`/api/scans/${s.id}`, { method: "DELETE" });
        loadHistory();
      } });
    tbody.append(el("tr", {},
      el("td", { class: "target-cell" }, el("a", { href: url(`/scans/${s.id}`), text: s.target })),
      el("td", { text: fmtTime(s.created) }),
      el("td", {}, statusBadge(s.status)),
      el("td", {}, countChips(s.counts, true)),
      el("td", { class: "right" }, del)));
  }
  if (rows.some((s) => s.status === "running" || s.status === "queued")) setTimeout(loadHistory, 3000);
}
loadHistory();

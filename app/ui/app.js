// Warden UI. Talks to the Rust side through Tauri commands and events.
"use strict";

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const $ = (id) => document.getElementById(id);

// Everything shown from scan results (file names, rule names) is attacker
// controlled, so it is always escaped before going into HTML.
const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

const fmtNum = (n) => Number(n || 0).toLocaleString();
function fmtBytes(b) {
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(0)} KB`;
  if (b < 1024 ** 3) return `${(b / 1024 ** 2).toFixed(1)} MB`;
  return `${(b / 1024 ** 3).toFixed(2)} GB`;
}
function ago(iso) {
  if (!iso) return "never";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  const d = Math.floor(s / 86400);
  return d === 1 ? "yesterday" : `${d} days ago`;
}
const fmtTime = (ms) => {
  const s = Math.floor(ms / 1000);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
};

let toastTimer;
function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add("hidden"), 4500);
}

function confirmBox(title, text, okLabel = "OK") {
  return new Promise((resolve) => {
    const d = $("confirm");
    $("confirm-title").textContent = title;
    $("confirm-text").textContent = text;
    $("confirm-yes").textContent = okLabel;
    const done = (v) => () => { d.close(); resolve(v); };
    $("confirm-yes").onclick = done(true);
    $("confirm-no").onclick = done(false);
    d.oncancel = () => resolve(false);
    d.showModal();
  });
}

const CATEGORY = { file: "File", process: "Running program", memory: "Memory", startup: "Startup entry", hosts: "Hosts file" };
const SEV_LABEL = { malware: "Malware", pup: "PUP", suspicious: "Suspicious" };
const PHASES = {
  quick: [["memory", "Memory"], ["processes", "Programs"], ["startup", "Startup"], ["hosts", "Hosts"], ["files", "Files"]],
  full: [["memory", "Memory"], ["processes", "Programs"], ["startup", "Startup"], ["hosts", "Hosts"], ["files", "All drives"]],
  custom: [["files", "Files"]],
};
const ICON_OK = '<path d="M12 2l8 3v6c0 5-3.5 9.5-8 11-4.5-1.5-8-6-8-11V5z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>';
const ICON_BAD = '<path d="M12 2l8 3v6c0 5-3.5 9.5-8 11-4.5-1.5-8-6-8-11V5z"/><path d="M12 8v4M12 16h.01"/>';
const ICON_WARN = '<path d="M12 2l8 3v6c0 5-3.5 9.5-8 11-4.5-1.5-8-6-8-11V5z"/><path d="M12 7v5l3 2"/>';
const CHEV = '<svg viewBox="0 0 24 24"><path d="M9 6l6 6-6 6"/></svg>';

// ---------- Navigation ----------
function showPage(name) {
  document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.page === name));
  document.querySelectorAll(".page").forEach((p) => p.classList.toggle("active", p.id === `page-${name}`));
  if (name === "quarantine") loadQuarantine();
  if (name === "settings") loadSettings();
  if (name === "dashboard") refreshStatus();
}
document.querySelectorAll(".nav-item").forEach((b) => b.addEventListener("click", () => showPage(b.dataset.page)));

// ---------- Status / dashboard ----------
let status = null;

async function refreshStatus() {
  status = await invoke("get_status");
  $("version").textContent = `Version ${status.version}`;
  $("admin-banner").classList.toggle("hidden", status.elevated);
  $("foot-update").textContent = status.updating ? "Updating…" : `Updated ${ago(status.last_update)}`;

  const qn = status.quarantine_count;
  $("nav-q-count").textContent = qn ? qn : "";
  $("tile-q").textContent = `${qn} item${qn === 1 ? "" : "s"}`;
  $("tile-db").textContent = `${fmtNum(status.hash_count)} hashes`;
  $("tile-db-sub").textContent = `${fmtNum(status.rule_count)} YARA rules · updated ${ago(status.last_update)}`;

  const last = status.last_scan;
  if (last) {
    $("tile-scan").textContent = ago(last.finished);
    $("tile-scan-sub").textContent = `${last.kind} · ${fmtNum(last.files_scanned)} files · ${last.threats} threat${last.threats === 1 ? "" : "s"}${last.cancelled ? " (cancelled)" : ""}`;
  }

  const threats = currentReport ? currentReport.findings.length : last ? last.threats : 0;
  const badge = $("nav-scan-badge");
  badge.className = "nav-badge";
  if (scanning) { badge.textContent = "…"; badge.classList.add("scanning"); }
  else if (threats) { badge.textContent = threats; }
  else badge.classList.add("hidden");

  const hero = $("hero");
  hero.className = "hero";
  let title, sub, icon = ICON_OK;
  if (scanning) {
    hero.classList.add("state-busy");
    title = "Scan in progress";
    sub = "Warden is checking your PC. You can keep working.";
  } else if (threats) {
    hero.classList.add("state-bad");
    icon = ICON_BAD;
    title = `${threats} threat${threats === 1 ? "" : "s"} need${threats === 1 ? "s" : ""} attention`;
    sub = "Review what Warden found and quarantine anything dangerous.";
  } else if (!last) {
    hero.classList.add("state-warn");
    icon = ICON_WARN;
    title = "Run your first scan";
    sub = "Warden hasn't checked this PC yet. A quick scan takes a couple of minutes.";
  } else if (status.stale && !status.updating) {
    hero.classList.add("state-warn");
    icon = ICON_WARN;
    title = "Threat data is out of date";
    sub = "Update so Warden can recognise the newest malware.";
  } else {
    title = "Your PC looks clean";
    sub = `No threats found in the last ${last.kind.toLowerCase()} (${ago(last.finished)}).`;
  }
  $("hero-icon").innerHTML = icon;
  $("hero-title").textContent = title;
  $("hero-sub").textContent = sub;
  $("btn-review").classList.toggle("hidden", !threats || scanning);
  $("btn-quick").disabled = scanning;
}

$("btn-quick").addEventListener("click", () => startScan("quick"));
$("btn-review").addEventListener("click", () => showPage("scan"));
$("btn-admin").addEventListener("click", async () => {
  try { await invoke("restart_as_admin"); } catch (e) { toast(e); }
});

// ---------- Scanning ----------
let scanning = false;
let scanKind = "quick";
let scanStart = 0;
let timer = null;
let currentReport = null;
let liveCount = 0;
let customPaths = [];

function showScanView(view) {
  for (const v of ["choose", "custom", "running", "results"]) $(`scan-${v}`).classList.toggle("hidden", v !== view);
}

document.querySelectorAll(".scan-card").forEach((c) =>
  c.addEventListener("click", () => {
    if (c.dataset.kind === "custom") { renderCustomPaths(); showScanView("custom"); }
    else startScan(c.dataset.kind);
  })
);

function renderCustomPaths() {
  const list = $("custom-paths");
  $("btn-custom-start").disabled = customPaths.length === 0;
  if (!customPaths.length) { list.innerHTML = '<div class="empty-small">Nothing selected yet.</div>'; return; }
  list.innerHTML = customPaths
    .map((p, i) => `<div class="path-item"><span class="mono">${esc(p)}</span><button class="icon-btn" data-i="${i}" title="Remove"><svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></svg></button></div>`)
    .join("");
  list.querySelectorAll(".icon-btn").forEach((b) => b.addEventListener("click", () => { customPaths.splice(+b.dataset.i, 1); renderCustomPaths(); }));
}
async function addPaths(folders) {
  const picked = await invoke("pick_paths", { folders });
  for (const p of picked) if (!customPaths.includes(p)) customPaths.push(p);
  renderCustomPaths();
}
$("btn-add-folders").addEventListener("click", () => addPaths(true));
$("btn-add-files").addEventListener("click", () => addPaths(false));
$("btn-custom-back").addEventListener("click", () => showScanView("choose"));
$("btn-custom-start").addEventListener("click", () => startScan("custom"));

async function startScan(kind) {
  try {
    await invoke("start_scan", { kind, paths: kind === "custom" ? customPaths : [], memory: $("opt-memory").checked });
  } catch (e) { toast(e); return; }
  scanning = true;
  scanKind = kind;
  scanStart = Date.now();
  liveCount = 0;
  $("run-title").textContent = `${kind[0].toUpperCase() + kind.slice(1)} scan in progress`;
  $("run-current").textContent = "Preparing…";
  for (const id of ["run-files", "run-threats"]) $(id).textContent = "0";
  $("run-bytes").textContent = "0 KB";
  $("live-findings").innerHTML = "";
  renderSteps(null);
  showScanView("running");
  showPage("scan");
  clearInterval(timer);
  timer = setInterval(() => ($("run-time").textContent = fmtTime(Date.now() - scanStart)), 500);
  refreshStatus();
}

function renderSteps(phase) {
  const steps = PHASES[scanKind];
  const idx = steps.findIndex(([p]) => p === phase);
  $("run-steps").innerHTML = steps
    .map(([, label], i) => `<span class="step ${i < idx || phase === "done" ? "done" : i === idx ? "now" : ""}">${esc(label)}</span>`)
    .join("");
}

$("btn-cancel").addEventListener("click", async () => {
  await invoke("cancel_scan");
  $("run-current").textContent = "Cancelling…";
});

listen("scan-progress", ({ payload: p }) => {
  if (!scanning) return;
  renderSteps(p.phase);
  $("run-files").textContent = fmtNum(p.files_scanned);
  $("run-bytes").textContent = fmtBytes(p.bytes_scanned);
  $("run-threats").textContent = fmtNum(p.findings);
  if (p.current) $("run-current").textContent = p.current.length > 110 ? `…${p.current.slice(-109)}` : p.current;
});

listen("scan-finding", ({ payload: f }) => {
  liveCount++;
  if (liveCount > 50) return; // the full list is shown at the end
  const el = document.createElement("div");
  el.className = "live-item";
  el.innerHTML = `<span class="badge ${f.severity}">${SEV_LABEL[f.severity]}</span><b>${esc(f.name)}</b><span class="mono">${esc(f.path || "")}</span>`;
  $("live-findings").prepend(el);
});

listen("scan-done", ({ payload: report }) => {
  scanning = false;
  clearInterval(timer);
  currentReport = report;
  renderResults();
  showScanView("results");
  refreshStatus();
});

// ---------- Results ----------
function findingTarget(f) {
  if (f.path) return f.path;
  if (f.pid) return `PID ${f.pid}`;
  return "";
}

function renderResults() {
  const r = currentReport;
  const n = r.findings.length;
  const secs = (new Date(r.finished) - new Date(r.started)) / 1000;
  const head = $("result-head");
  head.className = `result-head ${n ? "state-bad" : ""}`;
  const title = r.cancelled ? "Scan cancelled" : n ? `${n} threat${n === 1 ? "" : "s"} found` : "No threats found";
  head.innerHTML = `
    <div class="hero-shield"><svg viewBox="0 0 24 24">${n ? ICON_BAD : ICON_OK}</svg></div>
    <div><h1>${esc(title)}</h1>
    <p>${fmtNum(r.files_scanned)} files · ${fmtBytes(r.bytes_scanned)} · ${fmtTime(secs * 1000)} · ${fmtNum(r.skipped_signed)} trusted signed programs fast-tracked</p></div>`;
  $("result-notes").innerHTML = r.notes.map((t) => `<div class="note">${esc(t)}</div>`).join("");
  $("result-card").classList.toggle("hidden", !n);

  $("findings").innerHTML = r.findings
    .map(
      (f) => `
    <div class="finding" data-id="${esc(f.id)}">
      <div class="finding-main">
        <input type="checkbox" class="pick" ${f.severity !== "suspicious" ? "checked" : ""} />
        <span class="badge ${f.severity}">${SEV_LABEL[f.severity]}</span>
        <div style="min-width:0"><div class="finding-name">${esc(f.name)}</div><div class="finding-path">${esc(findingTarget(f))}</div></div>
        <span class="finding-cat">${esc(CATEGORY[f.category] || f.category)}</span>
        <span class="chev">${CHEV}</span>
      </div>
      <div class="finding-details">
        <ul>${f.details.map((d) => `<li>${esc(d)}</li>`).join("")}</ul>
        ${f.sha256 ? `<span class="mono">SHA-256 ${esc(f.sha256)}</span>` : ""}
      </div>
    </div>`
    )
    .join("");
  document.querySelectorAll(".finding-main").forEach((row) =>
    row.addEventListener("click", (e) => {
      if (e.target.classList.contains("pick")) return;
      row.parentElement.classList.toggle("open");
    })
  );
  $("check-all").checked = false;
}

$("check-all").addEventListener("change", (e) => document.querySelectorAll(".pick").forEach((c) => (c.checked = e.target.checked)));
const selectedIds = () => [...document.querySelectorAll(".finding")].filter((f) => f.querySelector(".pick").checked).map((f) => f.dataset.id);

$("btn-quarantine").addEventListener("click", async () => {
  const ids = selectedIds();
  if (!ids.length) return toast("Select at least one threat.");
  const ok = await confirmBox(
    `Quarantine ${ids.length} item${ids.length === 1 ? "" : "s"}?`,
    "Warden will end any matching running programs, remove their startup entries and move the files into quarantine. You can restore them later.",
    "Quarantine"
  );
  if (!ok) return;
  $("btn-quarantine").disabled = true;
  try {
    const results = await invoke("quarantine_findings", { ids });
    const failed = results.filter((r) => !r.ok);
    const done = new Set(results.filter((r) => r.ok).map((r) => r.finding_id));
    currentReport.findings = currentReport.findings.filter((f) => !done.has(f.id));
    renderResults();
    toast(failed.length ? `${done.size} handled, ${failed.length} failed: ${failed[0].message}` : `${done.size} item${done.size === 1 ? "" : "s"} quarantined.`);
  } catch (e) { toast(e); }
  $("btn-quarantine").disabled = false;
  refreshStatus();
});

$("btn-ignore").addEventListener("click", async () => {
  const ids = selectedIds();
  if (!ids.length) return toast("Select at least one item.");
  await invoke("ignore_findings", { ids });
  currentReport.findings = currentReport.findings.filter((f) => !ids.includes(f.id));
  renderResults();
  refreshStatus();
});
$("btn-new-scan").addEventListener("click", () => showScanView("choose"));

// ---------- Quarantine ----------
async function loadQuarantine() {
  const items = await invoke("list_quarantine");
  const list = $("q-list");
  if (!items.length) {
    list.innerHTML = `<div class="empty"><svg viewBox="0 0 24 24"><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 018 0v3"/></svg><div>Quarantine is empty.</div></div>`;
    return;
  }
  list.innerHTML = items
    .map(
      (i) => `
    <div class="q-item">
      <span class="badge ${i.severity}">${SEV_LABEL[i.severity]}</span>
      <div style="min-width:0"><div class="finding-name">${esc(i.threat_name)}</div><div class="finding-path">${esc(i.original_path || "")}</div></div>
      <div class="q-meta">${esc(new Date(i.quarantined_at).toLocaleString())}<br>${fmtBytes(i.size)}${i.pending_reboot ? " · removed at restart" : ""}</div>
      <div class="q-actions">
        <button class="btn btn-small" data-act="restore" data-id="${esc(i.id)}">Restore</button>
        <button class="btn btn-small btn-danger" data-act="delete" data-id="${esc(i.id)}">Delete</button>
      </div>
    </div>`
    )
    .join("");
  list.querySelectorAll("button").forEach((b) =>
    b.addEventListener("click", async () => {
      const id = b.dataset.id;
      if (b.dataset.act === "restore") {
        if (!(await confirmBox("Restore this file?", "Only restore files you are sure are safe. The file goes back to where it was found.", "Restore"))) return;
        try { toast(`Restored to ${await invoke("restore_item", { id })}`); } catch (e) { toast(e); }
      } else {
        if (!(await confirmBox("Delete permanently?", "This removes the file for good. It can't be undone.", "Delete"))) return;
        try { await invoke("delete_item", { id }); toast("Deleted."); } catch (e) { toast(e); }
      }
      loadQuarantine();
      refreshStatus();
    })
  );
}

// ---------- Settings & updates ----------
async function loadSettings() {
  await refreshStatus();
  const s = await invoke("get_settings");
  $("set-auto").checked = s.auto_update;
  $("set-key").value = s.abuse_ch_auth_key || "";
  $("set-hashes").textContent = fmtNum(status.hash_count);
  $("set-rules").textContent = fmtNum(status.rule_count);
  $("set-updated").textContent = status.last_update ? `${new Date(status.last_update).toLocaleString()} (${ago(status.last_update)})` : "Never";
  $("set-version").textContent = status.version;
  $("set-dir").textContent = status.data_dir;
  $("btn-update").disabled = status.updating;
  if (status.update_errors.length && !status.updating) {
    const log = $("update-log");
    log.classList.remove("hidden");
    log.textContent = status.update_errors.join("\n");
  }
}

async function saveSettings() {
  await invoke("save_settings", { settings: { auto_update: $("set-auto").checked, abuse_ch_auth_key: $("set-key").value.trim() || null } });
}
$("set-auto").addEventListener("change", saveSettings);
$("btn-save-key").addEventListener("click", async () => { await saveSettings(); toast("Saved."); });

$("btn-update").addEventListener("click", async () => {
  try {
    await invoke("run_update");
    $("btn-update").disabled = true;
    const log = $("update-log");
    log.classList.remove("hidden");
    log.textContent = "";
    refreshStatus();
  } catch (e) { toast(e); }
});

listen("update-status", ({ payload: msg }) => {
  const log = $("update-log");
  log.classList.remove("hidden");
  log.textContent += (log.textContent ? "\n" : "") + msg;
  log.scrollTop = log.scrollHeight;
  $("foot-update").textContent = "Updating…";
});

listen("update-done", ({ payload }) => {
  $("btn-update").disabled = false;
  const log = $("update-log");
  if (payload.Err) { log.textContent += `\nFailed: ${payload.Err}`; toast("Update failed. See Settings for details."); }
  else {
    for (const e of payload.Ok) log.textContent += `\nWarning: ${e}`;
    toast("Threat data updated.");
  }
  if ($("page-settings").classList.contains("active")) loadSettings();
  else refreshStatus();
});

// ---------- Start ----------
(async () => {
  currentReport = await invoke("last_report");
  if (currentReport && currentReport.findings.length) { renderResults(); showScanView("results"); }
  else showScanView("choose");
  await refreshStatus();
  if (status.scanning) { scanning = true; showScanView("running"); }
  setInterval(() => { if (!scanning) refreshStatus(); }, 60000);
})();

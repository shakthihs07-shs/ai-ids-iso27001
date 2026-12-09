// Live SOC console. Incident fields such as usernames and paths come from attackers: they reach the page only
// through esc() or textContent, and the CSP allows no inline script.
"use strict";
const $ = id => document.getElementById(id);
const API = document.querySelector('meta[name="tracker-api"]')?.content ?? "";
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = n => Number(n).toLocaleString("en-US");
const regions = new Intl.DisplayNames(["en"], { type: "region" });
const countryName = cc => { try { return cc && cc !== "ZZ" ? regions.of(cc) : "Unknown"; } catch { return cc; } };
const flag = cc => /^[A-Z]{2}$/.test(cc || "") && cc !== "ZZ" ? String.fromCodePoint(...[...cc].map(c => 0x1f1e6 + c.charCodeAt(0) - 65)) : "";
const ago = iso => {
  const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  return s < 60 ? `${Math.round(s)} s ago` : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 86400 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} d ago`;
};
const SEV = ["", "Informational", "Low", "Medium", "High", "Critical"];
const badge = id => `<span class="badge sev-${+id}"><i></i>${SEV[+id] || "?"}</span>`;  // colour plus a word, never colour alone
// MITRE ATT&CK and ATLAS pages for a technique id such as T1110.001 or AML-T0051
const techLink = t => /^T\d{4}(\.\d{3})?$/.test(t) ? `https://attack.mitre.org/techniques/${t.replace(".", "/")}/`
  : /^AML-T\d{4}$/.test(t) ? `https://atlas.mitre.org/techniques/${t.replace("-", ".")}` : null;
const chips = ts => `<span class="chips">${(ts || []).map(t => techLink(t)
  ? `<a class="chip mono" href="${techLink(t)}" target="_blank" rel="noopener">${esc(t)}</a>` : `<span class="chip mono">${esc(t)}</span>`).join("")}</span>`;
let minSev = 3, state = "open", incidents = [], selected = location.hash.slice(1) || null, seen = new Set();

function status(text, on) {
  $("status").className = "pill" + (on ? " on" : "");
  $("status").lastElementChild.textContent = text;
}

async function loadSoc() {
  const s = await fetch(`${API}api/soc?hours=24`).then(r => r.json());
  const age = s.engine_age_seconds;
  status(age == null ? "Engine starting" : age < 180 ? `Live · rules ran ${ago(s.last_run)}` : `Engine delayed · ${ago(s.last_run)}`, age != null && age < 180);
  const sev = Object.fromEntries(s.by_severity.map(r => [r.severity_id, r.count]));
  $("tiles").innerHTML = [
    ["Open incidents", fmt(s.open), "all severities"],
    ["High or critical", fmt((sev[4] || 0) + (sev[5] || 0)), "incidents, last 24 hours"],
    ["Incidents", fmt(s.incidents), "active in the last 24 hours"],
    ["Detection delay", s.detection_delay_seconds == null ? "–" : `${fmt(Math.round(s.detection_delay_seconds / 60))} min`, "first event to alert, average"],
    ["Prompt injection", fmt(s.prompt_injection_events), "attempts in attacker data, 24 h"],
  ].map(([l, v, n]) => `<div class="tile"><div class="label">${l}</div><div class="value">${v}</div><div class="note">${n}</div></div>`).join("");
  $("rules").innerHTML = hbar(s.by_rule.map(r => ({ key: r.key, count: r.alerts })));
}

function hbar(rows) {
  if (!rows.length) return `<p class="empty">No alerts yet.</p>`;
  const W = 640, L = 250, R = 50, bh = 16, rowH = 26, H = rows.length * rowH + 4, max = Math.max(...rows.map(r => r.count));
  let s = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Alerts per rule"><line x1="${L}" x2="${L}" y1="0" y2="${H}" stroke="var(--axis)"/>`;
  rows.forEach((r, i) => {
    const y = i * rowH + (rowH - bh) / 2, w = Math.max(2, (W - L - R) * r.count / max), name = esc(r.key), fit = Math.floor((L - 12) / 6.4);
    s += `<text x="${L - 8}" y="${y + bh / 2 + 4}" text-anchor="end">${name.length > fit ? name.slice(0, fit - 1) + "…" : name}</text>`;
    s += `<rect x="${L}" y="${y}" width="${w}" height="${bh}" rx="3" fill="var(--s2)"/><text class="val" x="${L + w + 6}" y="${y + bh / 2 + 4}">${fmt(r.count)}</text>`;
    s += `<rect x="0" y="${y - 3}" width="${W}" height="${bh + 6}" fill="transparent" data-tip="${esc(`<b>${name}</b><br>${fmt(r.count)} alerts`)}"/>`;
  });
  return s + "</svg>";
}

async function loadQueue() {
  incidents = await fetch(`${API}api/incidents?status=${state}&min_severity=${minSev}&limit=100`).then(r => r.json());
  const first = !seen.size;
  $("queue").innerHTML = incidents.length ? incidents.map(i => `<tr class="row${!first && !seen.has(i.uid) ? " new" : ""}" tabindex="0" data-uid="${esc(i.uid)}" aria-selected="${i.uid === selected}">
    <td>${badge(i.severity_id)}</td>
    <td><span class="mono dim">${esc(i.uid)}</span><br>${esc(i.title)}</td>
    <td class="nowrap" title="${esc(countryName(i.country))}">${flag(i.country)} ${esc(i.src || "sensor")}</td>
    <td class="num">${fmt(i.event_count)}</td>
    <td class="mono dim">${esc((i.techniques || []).slice(0, 3).join(" "))}${(i.techniques || []).length > 3 ? " …" : ""}</td>
    <td class="nowrap" title="${esc(i.end_time)}">${ago(i.end_time)}</td>
    <td class="nowrap">${esc(i.status)}</td></tr>`).join("")
    : `<tr><td colspan="7" class="empty">No incidents at this severity right now. Try "All".</td></tr>`;
  incidents.forEach(i => seen.add(i.uid));
}

async function showDetail(uid) {
  selected = uid;
  history.replaceState(null, "", uid ? `#${uid}` : location.pathname);
  for (const tr of document.querySelectorAll("#queue tr.row")) tr.setAttribute("aria-selected", tr.dataset.uid === uid);
  const box = $("detail");
  if (!uid) { box.hidden = true; return; }
  const r = await fetch(`${API}api/incidents/${encodeURIComponent(uid)}`);
  if (!r.ok) { box.hidden = true; return; }
  const i = await r.json();
  const responses = [...new Set(i.alerts.map(a => a.response).filter(Boolean))];
  box.innerHTML = `<h2>${badge(i.severity_id)} &nbsp;${esc(i.title)}</h2>
    <dl class="kv">
      <dt>Incident</dt><dd class="mono">${esc(i.uid)} · ${esc(i.status)}${i.status_detail ? ` (${esc(i.status_detail)})` : ""}</dd>
      <dt>Source</dt><dd>${flag(i.country)} ${esc(i.src || "sensor-wide")} ${i.country ? `· ${esc(countryName(i.country))}` : ""}</dd>
      <dt>Active</dt><dd>${esc(new Date(i.start_time).toLocaleString())} – ${esc(new Date(i.end_time).toLocaleString())}</dd>
      <dt>Tactics</dt><dd>${esc((i.tactics || []).join(", "))}</dd>
      <dt>Techniques</dt><dd>${chips(i.techniques)}</dd>
    </dl>
    <div class="summary" id="summary"></div>
    <div id="ai"></div>
    <h2 style="margin-top:14px">Timeline</h2>
    <div class="scroll"><table><thead><tr><th>Window</th><th>Rule</th><th>Level</th><th class="num">Events</th><th>Seen</th></tr></thead><tbody>${i.alerts.map(a => `<tr>
      <td class="nowrap">${esc(new Date(a.first_seen).toLocaleString())}</td><td>${esc(a.rule_title)}</td>
      <td>${badge(SEV.findIndex(s => s.toLowerCase() === a.level))}</td><td class="num">${fmt(a.count)}</td>
      <td class="mono wrap">${esc(Object.entries(a.samples).filter(([k]) => ["username", "path", "command"].includes(k))
        .flatMap(([k, v]) => v.slice(0, 3).map(([x]) => `${k}: ${x}`)).join(" · "))}</td></tr>`).join("")}</tbody></table></div>
    <h2 style="margin-top:14px">Recommended response</h2>
    <ul style="margin:4px 0 0;padding-left:20px;font-size:14px">${responses.map(t => `<li>${esc(t)}</li>`).join("")}</ul>`;
  $("summary").textContent = i.summary;  // attacker strings inside: text only
  if (i.analysis) {
    const a = i.analysis, sev = a.suggested_severity ? SEV[a.suggested_severity] : "none";
    $("ai").innerHTML = `<div class="ai"><div class="label">AI analyst · ${esc(a.model || "")} · advisory only: the rules decide the severity</div>
      <div id="ai-text"></div>
      <div class="sub" style="margin:8px 0 0">Likely intent: <b>${esc((a.intent || "unclear").replaceAll("_", " "))}</b> · confidence ${esc(a.confidence || "–")} ·
        the AI would rate it ${esc(sev)} (rules: ${esc(i.severity)})${a.needs_human ? " · <b>needs a human</b>" : ""}<br>
        Looked at: ${esc((a.lookups || []).length ? a.lookups.map(x => x.replaceAll("_", " ")).join(", ") : "the incident facts only")}</div>
      <ul id="ai-actions" style="margin:6px 0 0;padding-left:20px"></ul></div>`;
    $("ai-text").textContent = a.summary || "";                       // model output can repeat attacker strings: text only
    for (const t of a.actions || []) { const li = document.createElement("li"); li.textContent = t; $("ai-actions").append(li); }
  }
  box.hidden = false;
}

// ---------- controls ----------
for (const [id, set] of [["sev", v => { minSev = +v; }], ["state", v => { state = v; }]]) {
  $(id).onclick = ev => {
    const b = ev.target.closest("button"); if (!b) return;
    for (const x of $(id).children) x.setAttribute("aria-pressed", x === b);
    set(b.dataset.v); loadQueue().catch(() => {});
  };
}
$("queue").onclick = ev => { const tr = ev.target.closest("tr.row"); if (tr) showDetail(tr.dataset.uid).then(() => $("detail").scrollIntoView({ behavior: "smooth", block: "start" })); };
$("queue").onkeydown = ev => { if (ev.key === "Enter") $("queue").onclick(ev); };
document.addEventListener("pointermove", ev => {
  const t = ev.target.closest?.("[data-tip]"), tip = $("tip");
  if (!t) { tip.style.opacity = 0; return; }
  tip.innerHTML = t.dataset.tip;  // built from esc()'d text above
  tip.style.left = Math.min(ev.clientX + 14, innerWidth - tip.offsetWidth - 8) + "px";
  tip.style.top = ev.clientY + 14 + "px";
  tip.style.opacity = 1;
});

function refresh() {
  return Promise.all([loadSoc(), loadQueue()]).catch(() => status("SOC offline", false));
}
refresh().then(() => selected && showDetail(selected).catch(() => {}));
setInterval(refresh, 30000);

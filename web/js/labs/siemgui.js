// A FortiSIEM-style supervisor console for the lab's SIEM: Dashboard, Incidents, Analytics (search
// builder), Rules (list and a correlation-rule editor that replays the lab's attack and baseline
// streams), CMDB. Drawn in FortiTatake's own style. Every action runs as the console command it stands
// for (`rule new ...`, `incident 7012 clear ...`), so it's recorded, replayed and graded like typed ones,
// and the command is shown, so the GUI also teaches the CLI.
import { h, $, $$, esc } from "../core.js";
import { intToIp } from "./net.js";
import { frameControls } from "./edrgui.js";

const SEV = (s) => (s >= 9 ? "high" : s >= 5 ? "med" : "low");
const SEVL = { high: "High", med: "Medium", low: "Low" };
// attributes the rule editor offers first; the rest come from the events themselves
const COMMON = ["eventType", "reptDevName", "srcIpAddr", "destIpAddr", "destIpPort", "user", "hostName", "logonType", "logonProcess", "failureCode", "preAuthType", "ticketEncType", "svcName", "procName", "parentProcName", "command", "targetImage", "grantedAccess", "shareName", "properties", "taskName", "certSubject", "ipsSignature", "severity", "action"];
const OPS = [["is", "is"], ["any", "is any of (a|b)"], ["glob", "matches (*)"], ["has", "contains"], ["not", "is not"]];
const quote = (t) => (/\s|"/.test(t) ? `"${t.replace(/"/g, "")}"` : t);

// a condition row -> the value pattern evalCustom understands
const pattern = (c) => (c.op === "has" ? `~${c.v}` : c.op === "not" ? `!${c.v}` : c.v);
function unpattern(k, v) {
  v = String(v);
  if (v.startsWith("~")) return { k, op: "has", v: v.slice(1) };
  if (v.startsWith("!")) return { k, op: "not", v: v.slice(1) };
  if (v.includes("|")) return { k, op: "any", v };
  if (v.includes("*")) return { k, op: "glob", v };
  return { k, op: "is", v };
}

export function ruleCommand(d) {
  const where = d.conds.filter((c) => c.k && c.v !== "").map((c) => quote(`${c.k}=${pattern(c)}`));
  const agg = d.agg === "distinct" && d.distinct ? `distinct ${d.distinct}` : "count";
  return `rule new ${quote(d.name)} where ${where.join(" ")}${d.group.length ? ` group ${d.group.join(",")}` : ""} ${agg} >= ${Number(d.threshold) || 1} window ${Number(d.window) || 300} sev ${Number(d.sev) || 7}`;
}

export function openSiemGui({ run, siemId, exec, mount, onTerminal, onClose }) {
  const lab = run.lab;
  const siem = lab.dev(siemId);
  let tab = "incidents", sel = null, flash = "";
  let q = { conds: [{ k: "eventType", op: "glob", v: "" }], by: "", last: 50 }, qres = null;
  let draft = null; // rule being edited
  const el = h(`<section class="edr-gui siem-gui" role="dialog" aria-label="SIEM console on ${esc(siemId)}" tabindex="-1">
    <header class="edr-top"><span class="edr-brand">SIEM Supervisor</span><span class="edr-host">${esc(siem.hostname || siemId)} · ${esc(intToIp((siem.ip && siem.ip()) || 0))}</span></header>
    <nav class="edr-nav" role="tablist">
      ${[["dash", "Dashboard"], ["incidents", "Incidents"], ["analytics", "Analytics"], ["rules", "Rules"], ["cmdb", "CMDB"]].map(([k, l]) => `<button role="tab" data-t="${k}">${l}</button>`).join("")}
    </nav>
    <main class="edr-main"></main>
  </section>`);
  const main = $(".edr-main", el);
  const ctl = frameControls(el, { mount, onTerminal, onClose: () => close() });
  const act = (cmd) => { const out = exec(siemId, cmd); flash = `<div class="siem-flash"><code>${esc(cmd)}</code><span>${esc(String(out || "").split("\n")[0])}</span></div>`; render(); return out; };
  const events = () => lab.siemEvents(siem);
  const incidents = () => lab.siemIncidents(siem);
  const rules = () => { lab.siemConsole(siem, "rules"); return siem.siem.rules; };
  const attrs = () => { const s = new Set(COMMON); for (const e of events().slice(-400)) for (const k of Object.keys(e)) if (!["raw", "seq", "time", "date", "msg", "reptDevIp"].includes(k)) s.add(k); return [...s]; };
  const sevBadge = (s) => `<span class="siem-sev siem-${SEV(s)}">${SEVL[SEV(s)]} · ${s}</span>`;
  const opts = (list, cur) => list.map((x) => `<option${x === cur ? " selected" : ""}>${esc(x)}</option>`).join("");
  // the lab's replays for a rule (the checks that test it): what "Test" runs it against
  const replays = (name) => (run.def.parts || []).flatMap((p) => p.checks || []).map((c) => c.siem).filter((s) => s && s.test_rule && s.dev === siemId && (!name || s.test_rule.toLowerCase() === name.toLowerCase()));

  const views = {
    dash() {
      const inc = incidents().filter((i) => i.status !== "Cleared"), ev = events();
      const devs = new Set(ev.map((e) => e.reptDevName));
      const top = new Map(); for (const e of ev) top.set(e.eventType, (top.get(e.eventType) || 0) + 1);
      return `<div class="edr-cards">
        ${["high", "med", "low"].map((s) => `<div class="edr-card"><span class="edr-n">${inc.filter((i) => SEV(i.sev) === s).length}</span><span class="siem-sev siem-${s}">${SEVL[s]} incidents</span></div>`).join("")}
        <div class="edr-card"><span class="edr-n">${ev.length}</span><span>events received</span></div>
        <div class="edr-card"><span class="edr-n">${devs.size}</span><span>devices reporting</span></div>
        <div class="edr-card"><span class="edr-n">${rules().filter((r) => r.on).length}</span><span>rules enabled</span></div></div>
        <h4>Top event types</h4><div class="siem-bars">${[...top.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k, n]) => `<button class="siem-bar" data-search="${esc(k)}"><span style="--w:${Math.max(4, Math.round((n / Math.max(...top.values())) * 100))}%"></span><b>${esc(k)}</b><i>${n}</i></button>`).join("") || "<p>No events yet: nothing is sending logs to this SIEM.</p>"}</div>
        <h4>Open incidents</h4>${inc.slice(0, 5).map((i) => `<button class="edr-row siem-irow" data-inc="${i.id}">${sevBadge(i.sev)}<b>${esc(i.rule)}</b><span>${esc(Object.values(i.attrs).join(" · "))}</span><span>${i.count} events</span><time>${esc(i.last)}</time></button>`).join("") || "<p>No open incidents.</p>"}`;
    },
    incidents() {
      const all = incidents();
      const i = all.find((x) => x.id === sel);
      const list = `<div class="edr-list" role="list">${all.map((x) => `<div role="listitem" class="edr-item${x.id === sel ? " open" : ""}"><button class="edr-row siem-irow" data-inc="${x.id}" aria-expanded="${x.id === sel}">${sevBadge(x.sev)}<b>${esc(x.rule)}</b><span>${esc(Object.entries(x.attrs).map(([k, v]) => `${k}=${v}`).join(" "))}</span><span class="siem-st siem-st-${x.status.replace(/\s/g, "").toLowerCase()}">${esc(x.status)}${x.owner ? ` · ${esc(x.owner)}` : ""}</span><time>${esc(x.first)}–${esc(x.last)}</time></button>${x.id === sel ? detail(x) : ""}</div>`).join("") || "<p>No incidents. Enabled rules raise them from the events received.</p>"}</div>`;
      void i;
      return list;
    },
    analytics() {
      const at = attrs();
      return `<p class="siem-help">Build a search over the events this SIEM received. A value may end in <code>*</code>.</p>
        <div class="siem-conds">${q.conds.map((c, n) => `<div class="siem-cond"><select data-qk="${n}" aria-label="Attribute">${opts(at, c.k)}</select><span>=</span><input data-qv="${n}" value="${esc(c.v)}" placeholder="value or prefix*" aria-label="Value"><button class="ghost small" data-qdel="${n}" aria-label="Remove this condition">✕</button></div>`).join("")}</div>
        <div class="edr-bar"><button class="ghost small" data-qadd>+ Condition</button><label class="small">Group by <select data-qby><option value="">(none)</option>${opts(at, q.by)}</select></label><label class="small">Show last <input data-qlast type="number" min="5" max="500" value="${q.last}" style="width:5em"></label><button data-qrun>Run</button><button class="ghost" data-q2rule title="Start a correlation rule with these conditions">New rule from search</button></div>
        ${qres === null ? "" : `<pre class="edr-pre siem-out">${esc(qres)}</pre>`}`;
    },
    rules() {
      if (draft) return editor();
      const rs = rules();
      return `<div class="edr-bar"><button data-rnew>+ New correlation rule</button></div>
        <div class="edr-list">${rs.map((r, n) => `<div class="siem-rule${r.on ? "" : " off"}"><label class="siem-sw"><input type="checkbox" data-ron="${n}" ${r.on ? "checked" : ""}><span>${r.on ? "Enabled" : "Disabled"}</span></label><div class="siem-rmain"><b>${esc(r.name)}</b>${r.custom ? ' <span class="tag">custom</span>' : ""}<small>${esc(r.desc || "")}</small>${(r.exceptions || []).length ? `<small>Exceptions: ${r.exceptions.map((x) => esc(Object.entries(x).map(([k, v]) => `${k}=${v}`).join(" "))).join("; ")}</small>` : ""}</div>${sevBadge(r.sev)}${r.threshold && !r.custom ? `<label class="small">Threshold <input type="number" min="1" data-rthr="${n}" value="${r.threshold}" style="width:4.5em"></label>` : ""}${r.custom ? `<button class="ghost small" data-redit="${n}">Edit</button><button class="ghost small" data-rtest="${n}">Test</button><button class="ghost small" data-rdel="${n}">Delete</button>` : ""}</div>`).join("")}</div>`;
    },
    cmdb() {
      const seen = new Map();
      for (const e of events()) { const x = seen.get(e.reptDevName) || { n: 0, e }; x.n++; x.e = e; seen.set(e.reptDevName, x); }
      return `<table class="siem-tab"><thead><tr><th>Name</th><th>Type</th><th>IP</th><th>Events</th><th>Last event</th></tr></thead><tbody>${[...seen.entries()].map(([n, x]) => `<tr><td><button class="linkish" data-search-dev="${esc(n)}">${esc(n)}</button></td><td>${x.e.eventType.startsWith("FortiGate") ? "Firewall (FortiOS)" : x.e.eventType.startsWith("Win") ? "Windows server" : "Device"}</td><td>${esc(x.e.reptDevIp || "")}</td><td>${x.n}</td><td>${esc(x.e.date)} ${esc(x.e.time)}</td></tr>`).join("") || `<tr><td colspan="5">No devices yet: nothing is sending events to this SIEM. Check the syslog settings, the route and the policy on the way.</td></tr>`}</tbody></table>`;
    },
  };
  function detail(i) {
    const keys = Object.keys(i.attrs);
    return `<div class="edr-detail">
      <dl class="edr-raw"><dt>Rule</dt><dd>${esc(i.rule)} (severity ${i.sev})</dd><dt>Status</dt><dd>${esc(i.status)}${i.owner ? ` · owner ${esc(i.owner)}` : ""}${i.note ? ` · ${esc(i.note)}` : ""}</dd>
      ${keys.map((k) => `<dt>${esc(k)}</dt><dd>${esc(i.attrs[k])}</dd>`).join("")}<dt>Events</dt><dd>${i.count}, ${esc(i.first)} to ${esc(i.last)}</dd></dl>
      <h4>Triggering events</h4><pre class="edr-pre">${esc(i.events.slice(0, 30).map((e) => `${e.time} ${e.eventType} ${e.raw}`).join("\n"))}</pre>
      <div class="edr-acts">
        <label>Assign to <input data-owner value="${esc(i.owner || "")}" placeholder="analyst" style="width:8em"></label><button data-assign>Assign</button>
        <label>Clear with reason <input data-reason placeholder="false positive: backup job" style="width:14em"></label><button data-clear>Clear</button>
        ${keys.length ? `<label>Exception on <select data-exk>${keys.map((k) => `<option>${esc(k)}</option>`).join("")}</select></label><button data-exc title="Stop this rule from firing for this value">Add rule exception</button>` : ""}
      </div></div>`;
  }
  function editor() {
    const d = draft, at = attrs();
    const rep = replays(d.name);
    return `<h4>${d.orig ? "Edit" : "New"} correlation rule</h4>
      <div class="siem-form">
        <label>Name <input data-dn value="${esc(d.name)}" placeholder="Kerberos password spray"></label>
        <label>Severity <input data-dsev type="number" min="1" max="10" value="${d.sev}"></label>
      </div>
      <h4>Filter: events that count</h4>
      <div class="siem-conds">${d.conds.map((c, n) => `<div class="siem-cond"><select data-ck="${n}" aria-label="Attribute">${opts(at, c.k)}</select><select data-co="${n}" aria-label="Operator">${OPS.map(([v, l]) => `<option value="${v}"${v === c.op ? " selected" : ""}>${l}</option>`).join("")}</select><input data-cv="${n}" value="${esc(c.v)}" placeholder="${c.op === "any" ? "a|b|c" : c.op === "glob" ? "Win-Security-47*" : "value"}" aria-label="Value"><button class="ghost small" data-cdel="${n}" aria-label="Remove this condition">✕</button></div>`).join("")}</div>
      <button class="ghost small" data-cadd>+ Condition</button>
      <h4>Aggregate</h4>
      <div class="siem-form">
        <label>Group by <span class="siem-chips">${d.group.map((g, n) => `<button class="tag" data-gdel="${n}" title="Remove">${esc(g)} ✕</button>`).join("")}<select data-gadd><option value="">+ attribute</option>${opts(at.filter((a) => !d.group.includes(a)), "")}</select></span></label>
        <label>Measure <select data-dagg><option value="count"${d.agg === "count" ? " selected" : ""}>count of events</option><option value="distinct"${d.agg === "distinct" ? " selected" : ""}>distinct count of</option></select>${d.agg === "distinct" ? `<select data-ddist>${opts(at, d.distinct)}</select>` : ""}</label>
        <label>Fires at ≥ <input data-dthr type="number" min="1" value="${d.threshold}"></label>
        <label>Within (seconds) <input data-dwin type="number" min="1" value="${d.window}"></label>
      </div>
      <p class="siem-help">The rule as a command:</p><pre class="edr-pre siem-cmd">${esc(ruleCommand(d))}</pre>
      <div class="edr-bar"><button data-dsave>Save and enable</button>${rep.length ? `<button class="ghost" data-dtest>Save and test against the replays</button>` : ""}<button class="ghost" data-dcancel>Cancel</button></div>
      ${d.test ? `<div class="siem-test">${d.test}</div>` : ""}`;
  }
  const runSearch = () => {
    const parts = q.conds.filter((c) => c.k && c.v).map((c) => quote(`${c.k}=${c.v}`));
    const cmd = `analytics ${parts.join(" ")}${q.by ? ` group-by=${q.by}` : ""} last=${q.last}`.replace(/\s+/g, " ");
    qres = exec(siemId, cmd);
    flash = `<div class="siem-flash"><code>${esc(cmd)}</code></div>`;
    render();
  };
  const testDraft = () => {
    const rep = replays(draft.name);
    if (!rep.length) return;
    const r = rep[0];
    const hit = lab.siemTestRule(siem, draft.name, r.attack || []), fp = lab.siemTestRule(siem, draft.name, r.baseline || []);
    draft.test = hit === null ? "Save the rule first." : `<b>Attack replay:</b> ${hit ? `fires (${hit} incident${hit > 1 ? "s" : ""})` : "stays quiet: check the filter, the grouping and the threshold against the attack's events"}. <b>Normal week:</b> ${fp ? `fires ${fp} time${fp > 1 ? "s" : ""}: it would page someone for nothing` : "quiet"}.`;
  };
  const render = () => {
    $$(".edr-nav button", el).forEach((b) => b.setAttribute("aria-selected", b.dataset.t === tab));
    main.innerHTML = flash + views[tab]();
    flash = "";
    // navigation
    $$("[data-inc]", main).forEach((b) => (b.onclick = () => { const id = Number(b.dataset.inc); sel = sel === id && tab === "incidents" ? null : id; tab = "incidents"; render(); }));
    $$("[data-search]", main).forEach((b) => (b.onclick = () => { q = { conds: [{ k: "eventType", op: "is", v: b.dataset.search }], by: "", last: 50 }; tab = "analytics"; runSearch(); }));
    $$("[data-search-dev]", main).forEach((b) => (b.onclick = () => { q = { conds: [{ k: "reptDevName", op: "is", v: b.dataset.searchDev }], by: "eventType", last: 50 }; tab = "analytics"; runSearch(); }));
    // incident actions
    const cur = incidents().find((x) => x.id === sel);
    const on = (s, f) => { const b = $(s, main); if (b) b.onclick = f; };
    on("[data-assign]", () => cur && act(`incident ${cur.id} assign ${quote($("[data-owner]", main).value.trim() || "analyst")}`));
    on("[data-clear]", () => cur && act(`incident ${cur.id} clear ${quote($("[data-reason]", main).value.trim() || "reviewed")}`));
    on("[data-exc]", () => { if (!cur) return; const k = $("[data-exk]", main).value; act(`rule ${quote(cur.rule)} exception ${quote(`${k}=${cur.attrs[k]}`)}`); });
    // analytics
    $$("[data-qk]", main).forEach((s) => (s.onchange = () => { q.conds[s.dataset.qk].k = s.value; }));
    $$("[data-qv]", main).forEach((s) => { s.oninput = () => { q.conds[s.dataset.qv].v = s.value; }; s.onkeydown = (e) => { if (e.key === "Enter") runSearch(); }; });
    $$("[data-qdel]", main).forEach((b) => (b.onclick = () => { q.conds.splice(Number(b.dataset.qdel), 1); if (!q.conds.length) q.conds.push({ k: "eventType", op: "glob", v: "" }); render(); }));
    on("[data-qadd]", () => { q.conds.push({ k: "srcIpAddr", op: "is", v: "" }); render(); });
    const qby = $("[data-qby]", main); if (qby) qby.onchange = () => { q.by = qby.value; };
    const ql = $("[data-qlast]", main); if (ql) ql.onchange = () => { q.last = Math.max(5, Math.min(500, Number(ql.value) || 50)); };
    on("[data-qrun]", runSearch);
    on("[data-q2rule]", () => { draft = { name: "", sev: 7, conds: q.conds.filter((c) => c.v).map((c) => ({ ...c, op: c.v.includes("*") ? "glob" : "is" })), group: q.by ? [q.by] : [], agg: "count", distinct: "user", threshold: 5, window: 600 }; if (!draft.conds.length) draft.conds.push({ k: "eventType", op: "is", v: "" }); tab = "rules"; render(); });
    // rules list
    const rs = siem.siem && siem.siem.rules ? siem.siem.rules : [];
    $$("[data-ron]", main).forEach((c) => (c.onchange = () => { const r = rs[c.dataset.ron]; act(`rule ${quote(r.name)} ${c.checked ? "enable" : "disable"}`); }));
    $$("[data-rthr]", main).forEach((c) => (c.onchange = () => { const r = rs[c.dataset.rthr]; if (Number(c.value) > 0) act(`rule ${quote(r.name)} threshold ${Number(c.value)}`); }));
    $$("[data-rdel]", main).forEach((b) => (b.onclick = () => act(`rule delete ${quote(rs[b.dataset.rdel].name)}`)));
    $$("[data-redit]", main).forEach((b) => (b.onclick = () => { const r = rs[b.dataset.redit]; draft = { orig: r.name, name: r.name, sev: r.sev, conds: Object.entries(r.where || {}).map(([k, v]) => unpattern(k, v)), group: [...(r.group || [])], agg: r.distinct ? "distinct" : "count", distinct: r.distinct || "user", threshold: r.threshold || 1, window: r.window || 300 }; render(); }));
    $$("[data-rtest]", main).forEach((b) => (b.onclick = () => { const r = rs[b.dataset.rtest]; const rep = replays(r.name); if (!rep.length) { flash = `<div class="siem-flash"><span>No replay in this lab tests "${esc(r.name)}". The checks name the rules they replay.</span></div>`; render(); return; } const hit = lab.siemTestRule(siem, r.name, rep[0].attack || []), fp = lab.siemTestRule(siem, r.name, rep[0].baseline || []); flash = `<div class="siem-flash"><span><b>${esc(r.name)}</b>: attack replay ${hit ? `fires (${hit})` : "quiet"}, normal week ${fp ? `fires ${fp} time(s)` : "quiet"}.</span></div>`; render(); }));
    on("[data-rnew]", () => { draft = { name: "", sev: 7, conds: [{ k: "eventType", op: "is", v: "" }], group: [], agg: "count", distinct: "user", threshold: 5, window: 600 }; render(); });
    // editor
    if (draft && tab === "rules") {
      const d = draft;
      const bind = (s, f, ev = "oninput") => { const x = $(s, main); if (x) x[ev] = () => { f(x.value); const pre = $(".siem-cmd", main); if (pre) pre.textContent = ruleCommand(d); }; };
      bind("[data-dn]", (v) => (d.name = v)); bind("[data-dsev]", (v) => (d.sev = v)); bind("[data-dthr]", (v) => (d.threshold = v)); bind("[data-dwin]", (v) => (d.window = v));
      $$("[data-ck]", main).forEach((s) => (s.onchange = () => { d.conds[s.dataset.ck].k = s.value; $(".siem-cmd", main).textContent = ruleCommand(d); }));
      $$("[data-co]", main).forEach((s) => (s.onchange = () => { d.conds[s.dataset.co].op = s.value; render(); }));
      $$("[data-cv]", main).forEach((s) => (s.oninput = () => { d.conds[s.dataset.cv].v = s.value; $(".siem-cmd", main).textContent = ruleCommand(d); }));
      $$("[data-cdel]", main).forEach((b) => (b.onclick = () => { d.conds.splice(Number(b.dataset.cdel), 1); render(); }));
      on("[data-cadd]", () => { d.conds.push({ k: "srcIpAddr", op: "is", v: "" }); render(); });
      $$("[data-gdel]", main).forEach((b) => (b.onclick = () => { d.group.splice(Number(b.dataset.gdel), 1); render(); }));
      const ga = $("[data-gadd]", main); if (ga) ga.onchange = () => { if (ga.value) d.group.push(ga.value); render(); };
      const ag = $("[data-dagg]", main); if (ag) ag.onchange = () => { d.agg = ag.value; render(); };
      const dd = $("[data-ddist]", main); if (dd) dd.onchange = () => { d.distinct = dd.value; $(".siem-cmd", main).textContent = ruleCommand(d); };
      const save = () => {
        if (!d.name.trim()) { d.test = "Give the rule a name."; render(); return false; }
        if (!d.conds.some((c) => c.k && c.v !== "")) { d.test = "Add at least one filter with a value (for example eventType is Win-Security-4771)."; render(); return false; }
        if (d.orig && d.orig.toLowerCase() !== d.name.trim().toLowerCase()) exec(siemId, `rule delete ${quote(d.orig)}`);
        const out = act(ruleCommand(d));
        if (/saved/.test(out)) { d.orig = d.name; return true; }
        d.test = esc(out); render(); return false;
      };
      on("[data-dsave]", () => { if (save()) { draft = null; render(); } });
      on("[data-dtest]", () => { if (save()) { testDraft(); render(); } });
      on("[data-dcancel]", () => { draft = null; render(); });
    }
  };
  $$(".edr-nav button", el).forEach((b) => (b.onclick = () => { tab = b.dataset.t; if (tab !== "rules") draft = null; render(); }));
  const timer = setInterval(() => {
    if (!document.body.contains(el)) { clearInterval(timer); return; }
    const a = document.activeElement;
    if (draft || tab === "analytics" || (el.contains(a) && /^(SELECT|INPUT)$/.test(a.tagName))) return; // never redraw under the user's hands
    render();
  }, 3000);
  const close = () => { clearInterval(timer); el.remove(); onClose && onClose(); };
  render();
  ctl.show();
  return { close, el };
}

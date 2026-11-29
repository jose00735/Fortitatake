// Deep routing and SD-WAN troubleshooting on the simulated FortiGate: the RIB filtered by protocol,
// the FIB (`get router info kernel`, `diagnose ip route list`), policy routes as the kernel holds them
// (`diagnose firewall proute list`: SD-WAN rules and `router policy`), SLA logs per member, zones,
// the address list and link monitors. All built from the same model the forwarding uses.
import { Lab } from "./sim.js";
import { intToIp, prefixStr, ipToInt, network } from "./net.js";

const maskOf = (len) => intToIp(len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0);
const ok = (rest, words) => rest.length >= words.length && words.every((x, i) => x.startsWith(rest[i]) && rest[i].length >= Math.min(2, x.length));
const PROTO_NUM = { C: 2, S: 11, O: 188, B: 186, R: 189, K: 3 };
const TYPE_WORD = { static: "S", connected: "C", ospf: "O", bgp: "B", rip: "R", isis: "i" };

Lab.prototype.routeDiag = function (fg, rest, raw, head) {
  const intfs = this.fgtIntfs(fg);
  const idx = (name) => { const i = intfs.findIndex((x) => x.name === name); return i < 0 ? 0 : i + 3; };
  const dev = (name) => `${idx(name)}(${name})`;

  // ---- get router info routing-table <static|connected|ospf|bgp|rip|isis> and details without an address
  if (head === "get" && ok(rest, ["router", "info", "routing-table"]) && rest[3]) {
    const t = Object.keys(TYPE_WORD).find((k) => k.startsWith(rest[3]) && rest[3].length >= 2);
    const { active } = this.fgtRoutes(fg);
    if (t) {
      const code = TYPE_WORD[t];
      const L = active.filter((r) => (code === "O" ? /^O|^IA|^N|^E/.test(r.type) : r.type === code)).sort((a, b) => a.dst.ip - b.dst.ip || a.dst.len - b.dst.len)
        .map((r) => { const c = (r.type + (r.dst.len === 0 ? "*" : "")).padEnd(8); return r.type === "C" ? `${c}${prefixStr(r.dst)} is directly connected, ${r.dev}` : r.blackhole ? `${c}${prefixStr(r.dst)} [${r.distance}/0] is a summary, Null, [${r.priority}/0]` : `${c}${prefixStr(r.dst)} [${r.distance}/${r.metric || 0}] via ${intToIp(r.gw)}, ${r.dev}${r.type === "S" ? `, [${r.priority}/0]` : ", 00:12:41"}`; });
      return L.join("\n");
    }
    if ("details".startsWith(rest[3]) && !raw[4]) {
      return ["Routing table for VRF=0", ...active.map((r) => `Routing entry for ${prefixStr(r.dst)}\n  Known via "${r.type === "C" ? "connected" : r.type === "B" ? "bgp" : /^O/.test(r.type) ? "ospf" : "static"}", distance ${r.distance}, metric ${r.metric || 0}, best${r.type === "S" ? `\n  Last update 00:12:41 ago` : ""}\n  * ${r.type === "C" ? `directly connected, ${r.dev}` : r.blackhole ? "Null" : `vrf 0 ${intToIp(r.gw)}, via ${r.dev}`}${r.type === "S" ? `, priority ${r.priority}` : ""}`)].join("\n\n");
    }
  }

  // ---- the FIB: what the kernel forwards with (table 254), plus the local and broadcast routes (table 255)
  const fib = () => {
    const { active } = this.fgtRoutes(fg);
    const L = [];
    for (const r of [...active].sort((a, b) => b.dst.len - a.dst.len || a.dst.ip - b.dst.ip)) {
      const p = `${intToIp(r.dst.ip)}/${maskOf(r.dst.len)}/${r.dst.len}`;
      if (r.blackhole) { L.push(`tab=254 vf=0 scope=0 type=6 proto=${PROTO_NUM.S} prio=${r.priority || 0} ${p}->0.0.0.0/0 pref=0.0.0.0 gwy=0.0.0.0 dev=0(Null)`); continue; }
      const scope = r.type === "C" ? 253 : 0;
      const i = intfs.find((x) => x.name === r.dev);
      L.push(`tab=254 vf=0 scope=${scope} type=1 proto=${PROTO_NUM[r.type[0]] || 11} prio=${r.type === "C" ? 0 : r.priority || 0} ${p}->0.0.0.0/0 pref=${r.type === "C" && i && i.prefix ? intToIp(i.prefix.ip) : "0.0.0.0"} gwy=${r.type === "C" ? "0.0.0.0" : intToIp(r.gw || 0)} dev=${dev(r.dev)}`);
    }
    for (const i of intfs) if (i.up && i.prefix) {
      L.push(`tab=255 vf=0 scope=254 type=2 proto=2 prio=0 0.0.0.0/0.0.0.0/0->${intToIp(i.prefix.ip)}/32 pref=${intToIp(i.prefix.ip)} gwy=0.0.0.0 dev=${dev(i.name)}`);
      const bc = (network(i.prefix) | (~((0xffffffff << (32 - i.prefix.len)) >>> 0) >>> 0)) >>> 0;
      if (i.prefix.len < 31) L.push(`tab=255 vf=0 scope=253 type=3 proto=2 prio=0 0.0.0.0/0.0.0.0/0->${intToIp(bc)}/32 pref=${intToIp(i.prefix.ip)} gwy=0.0.0.0 dev=${dev(i.name)}`);
    }
    return L.join("\n");
  };
  if (head === "get" && ok(rest, ["router", "info", "kernel"])) return fib();
  if (head === "diagnose" && ok(rest, ["ip", "route", "list"])) return fib();
  if (head === "diagnose" && ok(rest, ["ip", "rtcache", "list"])) {
    const seen = new Map();
    for (const s of fg.sessList || []) { const k = `${s.orig.src}>${s.orig.dst}`; if (!seen.has(k)) seen.set(k, s); }
    return [...seen.values()].slice(-20).map((s) => `family=02 tab=254 vrf=0 vf=0 type=01 tos=0 flag=00000200\n${intToIp(s.orig.src)}@${idx(s.in)}(${s.in})->${intToIp(s.orig.dst)}@${idx(s.out)}(${s.out}) gwy=${intToIp(s.gw || 0)} prefsrc=0.0.0.0\nci: ref=0 lastused=1 expire=0 err=00000000 used=1 br=0 pmtu=1500`).join("\n\n") || "(empty: the route cache fills as traffic crosses the FortiGate)";
  }
  if (head === "diagnose" && ok(rest, ["ip", "address", "list"])) {
    return intfs.filter((i) => i.prefix).map((i) => `IP=${intToIp(i.prefix.ip)}->${intToIp(i.prefix.ip)}/${maskOf(i.prefix.len)} index=${idx(i.name)} devname=${i.name}`).concat(["IP=127.0.0.1->127.0.0.1/255.0.0.0 index=1 devname=root"]).join("\n");
  }

  // ---- policy routes as the kernel holds them: SD-WAN rules (with the member order they'd use now) and router policy
  if (head === "diagnose" && ok(rest, ["firewall", "proute", "list"])) {
    const out = ["list route policy info(vf=root):", ""];
    for (const r of fg.entries("router policy")) {
      const v = (a) => fg.val("router policy", r, a);
      if ((v("status")[0] || "enable") === "disable") continue;
      const oi = v("output-device")[0];
      out.push(`id=${r.key} dscp_tag=0xff 0xff flags=0x0 tos=0x00 tos_mask=0x00 protocol=${v("protocol")[0] || 0} sport=${v("start-source-port")[0] || 0}-${v("end-source-port")[0] || 65535} iif=${(v("input-device")[0] && dev(v("input-device")[0])) || "0(any)"} dport=${v("start-port")[0] || 1}-${v("end-port")[0] || 65535} path(1) oif=${oi ? dev(oi) : "0(any)"} gwy=${v("gateway")[0] || "0.0.0.0"}`);
      out.push(`source(1): ${(v("src")[0] || "0.0.0.0/0.0.0.0").replace(" ", "/")}`, `destination(1): ${(v("dst")[0] || "0.0.0.0/0.0.0.0").replace(" ", "/")}`, `hit_count=0 last_used=2026-11-28 23:40:12`, "");
    }
    const cfg = this.sdwanCfg(fg);
    if (cfg.on) for (const s of cfg.services) {
      if (!s.status) continue;
      const order = s.prio.map((q) => cfg.members.find((m) => m.seq === q)).filter(Boolean);
      const hc = cfg.hcs.find((h) => h.name === (s.hc[0] || (s.slas[0] && s.slas[0].hc)));
      const alive = order.filter((m) => this.memberAlive(fg, cfg, m));
      let path = alive;
      if (s.mode === "priority" && hc) { const met = (m) => { const r = this.memberHealth(fg, m, hc); return s.lcf === "jitter" ? r.jitter : s.lcf === "packet-loss" ? r.loss : r.latency; }; path = [...alive].sort((a, b) => met(a) - met(b)); }
      else if (s.mode === "sla" && s.slas.length) {
        const meets = (m) => s.slas.every((sl) => { const h = cfg.hcs.find((x) => x.name === sl.hc); if (!h) return false; const i = h.slas.findIndex((x) => String(x.id) === String(sl.id)); return i >= 0 && this.memberHealth(fg, m, h).sla[i]; });
        path = [...alive.filter(meets), ...alive.filter((m) => !meets(m))];
      }
      const id = 2133196800 + Number(s.id);
      out.push(`id=${id}(0x${id.toString(16)}) vwl_service=${s.id}(${s.name}) vwl_mbr_seq=${path.map((m) => m.seq).join(" ") || "none"} dscp_tag=0xff 0xff flags=0x0 tos=0x00 tos_mask=0x00 protocol=${s.proto} sport=0-65535 iif=${s.input.length ? s.input.map(dev).join(" ") : "0"} dport=${s.sp}-${s.ep} path(${path.length})${path.map((m) => ` oif=${dev(m.intf)}`).join("")}${path.length ? "" : " (no member alive: traffic falls back to the routing table)"}`);
      out.push(`source(${s.src.length || 1}): ${s.src.length ? s.src.join(" ") : "0.0.0.0-255.255.255.255"}`, `destination(${s.dst.length || 1}): ${s.dst.length ? s.dst.join(" ") : "0.0.0.0-255.255.255.255"}`, `hit_count=0 last_used=2026-11-28 23:40:12`, "");
    }
    return out.length > 2 ? out.join("\n") : "list route policy info(vf=root):\n(no policy routes: no SD-WAN rules and no router policy)";
  }

  // ---- SD-WAN: SLA logs, zones, link monitor; the old virtual-wan-link name points to the new one
  if (head === "diagnose" && ok(rest, ["sys", "virtual-wan-link"])) return `command parse error before 'virtual-wan-link'\n(FortiTatake: renamed in FortiOS 6.4. Use diagnose sys sdwan ${rest.slice(2).join(" ")}.)`;
  if (head === "diagnose" && ok(rest, ["sys", "sdwan"])) {
    const cfg = this.sdwanCfg(fg);
    const sub = rest[2] || "";
    const now = Math.floor(this.clock / 1000);
    const series = (m, hc) => {
      const r = this.memberHealth(fg, m, hc);
      const L = [];
      for (let k = 9; k >= 0; k--) {
        const t = new Date((now - k) * 1000).toISOString().replace("T", " ").slice(0, 19);
        const wob = ((k * 7 + Number(m.seq) * 3) % 5) / 10;
        L.push(r.alive ? `Timestamp: ${t}, used inbandwidth: 3kbps, used outbandwidth: 2kbps, used bibandwidth: 5kbps, tx bytes: 1204bytes, rx bytes: 3410bytes, latency: ${(r.latency + wob).toFixed(3)}, jitter: ${(r.jitter + wob / 2).toFixed(3)}, packetloss: ${r.loss.toFixed(3)}%`
          : `Timestamp: ${t}, link down: ${r.why || "no reply"}, packetloss: 100.000%`);
      }
      return L.join("\n");
    };
    if ("intf-sla-log".startsWith(sub) && sub.length >= 4) {
      const name = raw[3];
      const m = cfg.members.find((x) => x.intf === name);
      if (!m) return name ? `${name} is not an SD-WAN member.` : "Usage: diagnose sys sdwan intf-sla-log <interface>";
      const hcs = cfg.hcs.filter((h) => h.members.includes(m.seq));
      return hcs.length ? hcs.map((h) => `Health Check(${h.name}) ${m.intf}:\n${series(m, h)}`).join("\n") : `${name}: no health check measures this member.`;
    }
    if ("sla-log".startsWith(sub) && sub.length >= 2) {
      const h = cfg.hcs.find((x) => x.name === raw[3]);
      if (!h) return raw[3] ? `Health check ${raw[3]} not found.` : "Usage: diagnose sys sdwan sla-log <health-check> <member seq>";
      const m = cfg.members.find((x) => String(x.seq) === String(raw[4] || h.members[0]));
      return m ? `Health Check(${h.name}) Seq(${m.seq} ${m.intf}):\n${series(m, h)}` : `Member ${raw[4]} not found.`;
    }
    if ("zone".startsWith(sub) && sub.length >= 1) {
      const zones = [...new Set(["virtual-wan-link", ...cfg.members.map((m) => m.zone)])];
      return zones.map((z) => `Zone ${z} index=${zones.indexOf(z) + 1}, members: ${cfg.members.filter((m) => m.zone === z).map((m) => m.seq).join(" ") || "none"}`).join("\n");
    }
    if ("service4".startsWith(sub) && sub === "service4") return this.sdwanDiag(fg, ["sys", "sdwan", "service"]);
    if ("neighbor".startsWith(sub) && sub.length >= 2) return "SD-WAN neighbor: no BGP neighbor configured under config system sdwan / config neighbor.";
    if (!sub) return "diagnose sys sdwan member | health-check [name] | service [id] | intf-sla-log <intf> | sla-log <health-check> <seq> | zone | neighbor";
    return null;
  }
  if (head === "diagnose" && ok(rest, ["sys", "link-monitor"])) {
    const lm = fg.entries("system link-monitor");
    if (!lm.length) return "There is no link monitor configured.";
    return lm.map((e) => {
      const v = (a) => (fg.val("system link-monitor", e, a)[0] || "");
      const srv = v("server").split(/\s+/)[0];
      const i = intfs.find((x) => x.name === v("srcintf"));
      let alive = false;
      if (i && i.up && ipToInt(srv) !== null) { this.quiet = (this.quiet || 0) + 1; try { alive = this.probe(fg.id, { dst: ipToInt(srv), proto: 1, src: i.prefix ? i.prefix.ip : 0, via: { intf: i.name, gw: ipToInt(v("gateway-ip") || "0.0.0.0") } }).ok; } finally { this.quiet--; } }
      return `Link Monitor: ${e.key}, Status: ${alive ? "alive" : "die"}, Server num(1), cfg_version=0 HA state: local(primary), shared(primary)\nFlags=0x1 init, Create time: 2026-11-28 22:10:03\nSource interface: ${v("srcintf")} (${idx(v("srcintf"))})\nGateway: ${v("gateway-ip") || "0.0.0.0"}\nInterval: 500 ms\n  Peer: ${srv}(${srv})\n        Source IP(${i && i.prefix ? intToIp(i.prefix.ip) : "0.0.0.0"})\n        Route: ${i && i.prefix ? intToIp(i.prefix.ip) : "0.0.0.0"}->${srv}/32, gwy(${v("gateway-ip") || "0.0.0.0"})\n        protocol: ${v("protocol") || "ping"}, state: ${alive ? "alive" : "die"}\n                Latency(Min/Max/Avg): ${alive ? "1.512/3.204/2.077" : "0/0/0"} ms\n                Packet lost: ${alive ? "0.000" : "100.000"}%`;
    }).join("\n\n");
  }
  if (head === "diagnose" && ok(rest, ["hardware", "deviceinfo", "nic"])) {
    const i = intfs.find((x) => x.name === raw[3]);
    if (!i) return raw[3] ? `${raw[3]}: no such device` : intfs.filter((x) => x.type === "physical").map((x) => x.name).join("\n");
    return `Description     :FortiASIC NP6XLITE Adapter\nName            :${i.name}\nAdmin           :${i.admin ? "up" : "down"}\nnetdev status   :${i.up ? "up" : "down"}\nLink_Status     :${i.up ? "Up" : "Down"}\nSpeed           :${i.up ? 1000 : 0}\nDuplex          :${i.up ? "Full" : "Half"}\nCurrent_HWaddr  :00:09:0f:09:00:${String(idx(i.name)).padStart(2, "0")}\nRx_Packets      :184213\nTx_Packets      :167402\nRx_Errors       :0\nTx_Errors       :0`;
  }
  return null;
};

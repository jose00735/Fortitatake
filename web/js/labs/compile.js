// FortiOS → Linux compiler for FortiTatake OS. Turns a running lab (its devices, cabling and the
// FortiGates' current configuration) into what the engine builds inside the VM: one network namespace
// per device, a switching fabric of Linux bridges, addresses and routes, an nftables ruleset per
// FortiGate (policies, VIPs, NAT, allowaccess) and the servers each device runs.
// The simulator still explains what happened (policy ids, trace lines); the kernel decides whether
// packets get through.
import { trafficCompile } from "./traffic.js";
import { ipsPlan, ipsNft, ipsLoadReq, ATTACKER_IP } from "./ips.js";
import { NOT_INTERNET_CIDRS } from "./sim.js";
import { FortiGate } from "./fgt.js";
import { fgView, routerViews, viewsAt, swanConf, cname } from "./ike.js";
import { ipToInt, intToIp, parsePrefix, prefixStr, network, isPrivate, inPrefix } from "./net.js";

// what each kind of device announces in the SSH version exchange
const SSH_BANNER = { windows: "SSH-2.0-OpenSSH_for_Windows_9.5", linux: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", ios: "SSH-2.0-Cisco-1.25", fortios: "SSH-2.0-FortiSSH_7.4" };

export const FABRIC = "FTK-FABRIC";
const NSOK = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
const IFOK = /^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$/;
const PRIVATE = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 }";
const ADMIN = { https: ["tcp", 443], http: ["tcp", 80], ssh: ["tcp", 22], telnet: ["tcp", 23], fgfm: ["tcp", 541], snmp: ["udp", 161] };
const adminPorts = (fg) => {
  const g = fg.obj("system global");
  return { ...ADMIN, https: ["tcp", Number(fg.one("system global", g, "admin-sport") || 443)], ssh: ["tcp", Number(fg.one("system global", g, "admin-ssh-port") || 22)] };
};

// What the compiler can't build yet: the lab then stays on the simulator.
export function unsupported(lab) {
  const why = [];
  for (const d of lab.devices.values()) {
    if (!NSOK.test(d.id)) why.push(`device name ${d.id}`);
    if (d instanceof FortiGate) {
      if (!["fortigate", "fortianalyzer", "fortimanager"].includes(d.kind)) { why.push(`${d.kind} ${d.id}`); continue; }
      if (d.kind !== "fortigate") continue; // FortiAnalyzer/FortiManager: appliances on the network
      if (d.parent || (d.allVdoms && d.allVdoms().length > 1)) why.push(`VDOMs on ${d.id}`);
      for (const p1 of d.entries("vpn ipsec phase1-interface")) {
        if (d.one("vpn ipsec phase1-interface", p1, "type") === "dynamic") why.push(`dial-up IPsec on ${d.id}`);
        if (!IFOK.test(p1.key)) why.push(`tunnel name ${p1.key} on ${d.id}`);
      }
      try { if (d.one("system sdwan", d.obj("system sdwan"), "status") === "enable") why.push(`SD-WAN on ${d.id}`); } catch { /* no SD-WAN */ }
      try { const m = d.one("system ha", d.obj("system ha"), "mode"); if (m && m !== "standalone") why.push(`HA on ${d.id}`); } catch { /* no HA */ }
    } else if (d.kind === "fortiswitch") { /* cabled through: switchSegments() already gives the broadcast domains */ }
  }
  return why;
}

export function agentAtLeast(lab, v) {
  const a = String(lab.agentVer || "0").split(".").map(Number), b = v.split(".").map(Number);
  for (let i = 0; i < 3; i++) { if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) > (b[i] || 0); }
  return true;
}

export function compile(lab) {
  const topo = { devices: [], links: [], bridges: [], addrs: [], routes: [], vlans: [], dummies: [], proxies: [], mtus: [] };
  const frr = {}; // ns -> {conf, daemons}: FRR instances (stage 4)
  const frrOn = agentAtLeast(lab, "0.15");
  const extra = {}; // ns -> ip batch lines run after the topology (IPsec tunnels and the routes through them)
  const ike = {}; // ns -> {conf, up: {conn: [children]}}: strongSwan instances (stage 6)
  const ikeOn = agentAtLeast(lab, "0.16") && lab.agentIke !== false;
  const nft = {};
  const listen = [];
  const edrLog = {};
  const where = {}; // ip -> device id (who owns an address)
  const segs = lab.segments.filter((s) => !s.cable && !s.vlink);
  const devs = [...lab.devices.values()].filter((d) => d.kind !== "fortiswitch");
  const kindOf = (d) => (d instanceof FortiGate ? "fortigate" : d.kind);

  for (const d of devs) topo.devices.push({ name: d.id, kind: kindOf(d), forward: (d instanceof FortiGate && d.kind === "fortigate") || d.kind === "router" || d.kind === "cloud", sysctl: {} });
  topo.devices.push({ name: FABRIC, kind: "fabric", forward: false, sysctl: {} });

  // ----- physical attachments: one cable per (device, port), carrying one or more segments -----
  const cloudPort = new Map(); // seg id -> port name on the cloud
  let cloudN = 0;
  const portName = (m) => {
    const d = lab.dev(m.dev);
    if (!d) return null;
    if (d.kind === "cloud") { const s = segs.find((x) => x.members.includes(m)); if (!cloudPort.has(s.id)) cloudPort.set(s.id, "net" + cloudN++); return cloudPort.get(s.id); }
    if (["host", "server", "fortisiem", "fortiedr"].includes(d.kind)) return m.port || d.port || "eth0";
    return m.port;
  };
  const att = new Map(); // "dev|port" -> {dev, port, segs: [{seg, vlan}]}
  for (const s of segs) for (const m of s.members) {
    const d = lab.dev(m.dev);
    if (!d || d.kind === "fortiswitch") continue;
    const port = portName(m);
    if (!port || !IFOK.test(port)) continue;
    const k = m.dev + "|" + port;
    if (!att.has(k)) att.set(k, { dev: m.dev, port, down: false, segs: [] });
    const a = att.get(k);
    a.segs.push({ seg: s, vlan: m.vlan || 0 });
    if (m.down) a.down = true;
  }
  // bridges: segments that share a cable must share a bridge
  const parent = new Map(segs.map((s) => [s.id, s.id]));
  const find = (x) => { while (parent.get(x) !== x) x = parent.get(x); return x; };
  for (const a of att.values()) for (let i = 1; i < a.segs.length; i++) parent.set(find(a.segs[i].seg.id), find(a.segs[0].seg.id));
  const comp = new Map();
  for (const s of segs) { const r = find(s.id); if (!comp.has(r)) comp.set(r, { name: "br" + comp.size, segs: [], ports: [] }); comp.get(r).segs.push(s); }
  // VLAN ids on the fabric: a segment carried tagged uses its tag, an access-only one gets its own id
  const vid = new Map();
  segs.forEach((s, i) => { const t = s.members.find((m) => m.vlan); vid.set(s.id, t ? t.vlan : 3000 + i); });
  let pn = 0;
  for (const a of att.values()) {
    const fp = "p" + pn++;
    topo.links.push({ a: { dev: a.dev, if: a.port }, b: { dev: FABRIC, if: fp }, down: a.down || a.segs.every((x) => x.seg.down) });
    const live = a.segs.filter((x) => !x.seg.down);
    const access = live.find((x) => !x.vlan);
    const c = comp.get(find(a.segs[0].seg.id));
    c.ports.push({ if: fp, pvid: access ? vid.get(access.seg.id) : 0, untagged: !!access, vlans: live.filter((x) => x.vlan).map((x) => vid.get(x.seg.id)) });
  }
  for (const c of comp.values()) if (c.ports.length) topo.bridges.push({ dev: FABRIC, name: c.name, vlan_filtering: true, stp: false, ports: c.ports });
  const attached = (dev, port) => att.has(dev + "|" + port);

  // ----- hosts and servers -----
  // collectors: keep: true makes the agent keep each log line that arrives
  const COLLECT = { fortisiem: [{ proto: "udp", port: 514, keep: true }, { proto: "tcp", port: 514, keep: true }, { proto: "tcp", port: 443, keep: true }], fortiedr: [{ proto: "tcp", port: 8081 }, { proto: "tcp", port: 555, keep: true }, { proto: "tcp", port: 443 }] };
  for (const h of devs.filter((d) => ["host", "server", "fortisiem", "fortiedr"].includes(d.kind))) {
    const port = h.port || "eth0";
    if (!attached(h.id, port)) topo.dummies.push({ dev: h.id, if: port, down: true });
    const p = h.addr();
    if (p) { topo.addrs.push({ dev: h.id, if: port, cidr: `${intToIp(p.ip)}/${p.len}` }); where[p.ip] = h.id; }
    const gw = h.gateway();
    if (p && gw) topo.routes.push({ dev: h.id, dst: "default", via: intToIp(gw) });
    const binds = [];
    for (const s of h.services) { const m = s.match(/^(tcp|udp)\/(\d+)$/); if (m) binds.push({ proto: m[1], port: Number(m[2]) }); }
    for (const b of COLLECT[h.kind] || []) { const x = binds.find((y) => y.proto === b.proto && y.port === b.port); if (x) Object.assign(x, b); else binds.push(b); }
    // SSH and Telnet consoles, answered by FortiTatake (agent console.* ops)
    for (const b of binds) if (b.proto === "tcp" && (b.port === 22 || b.port === 23) && !b.keep) Object.assign(b, { mode: b.port === 22 ? "ssh" : "telnet" }, b.port === 22 ? { banner: SSH_BANNER[h.os] || SSH_BANNER.linux } : {});
    listen.push({ ns: h.id, binds });
    if (!h.services.has("icmp")) nft[h.id] = "table ip ftk {\n chain ftk_in { type filter hook input priority 0; policy accept;\n  icmp type echo-request drop\n }\n}";
    // FortiEDR collector (agent 0.13+): every new outbound flow goes to the kernel log for the collector
    if (h.spec && h.spec.edr && agentAtLeast(lab, "0.13")) edrLog[h.id] = `table ip ftkedrlog {\n chain out { type filter hook output priority 0; policy accept;\n  ct state new log prefix "FTKE ${h.id} "\n }\n}`;
    // FortiEDR isolation: the host talks to its EDR manager and nothing else, enforced by its own kernel
    const iso = lab.edrIsolated && lab.edrIsolated(h);
    if (iso && iso.ip && iso.ip()) {
      const m = intToIp(iso.ip());
      nft[h.id] = `table ip ftk {\n chain ftk_in { type filter hook input priority 0; policy drop;\n  iif "lo" accept\n  ip saddr ${m} accept\n }\n chain ftk_out { type filter hook output priority 0; policy drop;\n  oif "lo" accept\n  ip daddr ${m} accept\n }\n}`;
    }
  }

  // ----- the Internet -----
  const clouds = devs.filter((d) => d.kind === "cloud");
  const cloudIp = new Map(); // seg id -> ip the cloud uses on it
  for (const c of clouds) {
    for (const s of segs.filter((x) => x.members.some((m) => m.dev === c.id))) {
      const port = cloudPort.get(s.id);
      const others = s.members.map((m) => lab.dev(m.dev)).filter((d) => d && d.kind === "router");
      const ifs = others.flatMap((r) => r.ifaces.filter((i) => i.prefix && s.members.some((m) => m.dev === r.id && m.port === i.name)));
      if (!ifs.length) continue;
      const pre = ifs[0].prefix;
      const used = new Set(ifs.map((i) => i.prefix.ip));
      let ip = network(pre) + 1;
      while (used.has(ip)) ip++;
      cloudIp.set(s.id, ip);
      topo.addrs.push({ dev: c.id, if: port, cidr: `${intToIp(ip)}/${pre.len}` });
      // the cloud routes each ISP's public space back to that ISP
      for (const r of others) {
        const rif = ifs.find((i) => s.members.some((m) => m.dev === r.id && m.port === i.name));
        if (!rif) continue;
        const pubs = [...r.ifaces.filter((i) => i !== rif && i.prefix).map((i) => i.prefix), ...(r.spec.announce || []).map((a) => parsePrefix(a)), ...r.routes.filter((x) => x.dst && x.dst.len > 0).map((x) => x.dst)];
        for (const p of pubs) if (p && !isPrivate(p.ip)) topo.routes.push({ dev: c.id, dst: prefixStr(p), via: intToIp(rif.prefix.ip) });
      }
    }
    const binds = [];
    for (const h of c.hosts) {
      topo.addrs.push({ dev: c.id, if: "lo", cidr: intToIp(h.ip) + "/32" });
      where[h.ip] = c.id;
      for (const s of h.services) { const m = s.match(/^(tcp|udp)\/(\d+)$/); if (m) binds.push({ ip: intToIp(h.ip), proto: m[1], port: Number(m[2]) }); }
    }
    const names = {};
    for (const [n, ip] of lab.names) names[n] = intToIp(ip);
    // the real Internet's door (one per lab): DNS questions and pings for real addresses go out
    // through FortiTatake's relay; web requests for them get the lab's stand-in server
    if (!topo.internet) {
      const labIps = c.hosts.map((h) => intToIp(h.ip));
      topo.internet = { ns: c.id, hosts: c.hosts.filter((h) => h.services.has("icmp")).map((h) => intToIp(h.ip)) };
      topo.routes.push({ dev: c.id, dst: "0.0.0.0/0", type: "blackhole" });
      topo.devices.find((d) => d.name === c.id).sysctl["net.ipv4.icmp_echo_ignore_all"] = "1"; // the agent answers pings
      binds.push({ proto: "tcp", port: 18080, web: "http" }, { proto: "tcp", port: 18443, web: "https" });
      nft[c.id] = `table ip ftk {\n chain ftk_pre { type nat hook prerouting priority -100; policy accept;\n${labIps.length ? `  ip daddr { ${labIps.join(", ")} } return\n` : ""}  ip daddr { ${NOT_INTERNET_CIDRS.join(", ")} } return\n  tcp dport 80 redirect to :18080\n  tcp dport 443 redirect to :18443\n }\n}`;
    }
    listen.push({ ns: c.id, binds, names });
  }

  // ----- ISP routers -----
  for (const r of devs.filter((d) => d.kind === "router")) {
    for (const i of r.ifaces) {
      if (!IFOK.test(i.name)) continue;
      if (!attached(r.id, i.name)) topo.dummies.push({ dev: r.id, if: i.name, down: true });
      if (i.prefix && i.up !== false) { topo.addrs.push({ dev: r.id, if: i.name, cidr: `${intToIp(i.prefix.ip)}/${i.prefix.len}` }); where[i.prefix.ip] = r.id; }
    }
    const up = segs.find((s) => s.members.some((m) => m.dev === r.id) && s.members.some((m) => (lab.dev(m.dev) || {}).kind === "cloud"));
    const upIf = up && up.members.find((m) => m.dev === r.id).port;
    const rTun = ikeOn ? routerIpsec(lab, r, extra, ike) : new Set();
    for (const rt of r.routes) {
      const dst = rt.dst.len === 0 ? "default" : prefixStr(rt.dst);
      if (rTun.has(rt.dev)) (extra[r.id] = extra[r.id] || []).push(`route replace ${dst} dev ${rt.dev}`);
      else if (rt.dev === "null") topo.routes.push({ dev: r.id, dst, type: "blackhole" });
      else if (rt.dev === "internet" || rt.via === null) { if (up && cloudIp.has(up.id)) topo.routes.push({ dev: r.id, dst, via: intToIp(cloudIp.get(up.id)) }); }
      else topo.routes.push({ dev: r.id, dst, via: intToIp(rt.via) });
    }
    // routes the simulator's OSPF/BGP gave this router (with FRR, agent 0.15+, the router learns them for real)
    if (r.mtu && r.mtu !== 1500) for (const i of r.ifaces) if (i.prefix && IFOK.test(i.name)) topo.mtus.push({ dev: r.id, if: i.name, mtu: r.mtu });
    if (frrOn) { const f = lab.frrConf(r); if (f.conf) { frr[r.id] = f; continue; } }
    for (const x of lab.routerDynamic(r) || []) {
      const dst = x.dst.len === 0 ? "default" : prefixStr(x.dst);
      if (x.gw && !r.routes.some((y) => y.dst && prefixStr(y.dst) === prefixStr(x.dst))) topo.routes.push({ dev: r.id, dst, via: intToIp(x.gw) });
    }
    // vty lines: SSH and Telnet into the router's IOS-style CLI
    listen.push({ ns: r.id, binds: [{ proto: "tcp", port: 22, mode: "ssh", banner: SSH_BANNER.ios }, { proto: "tcp", port: 23, mode: "telnet" }] });
    // ISPs don't carry private addresses across the Internet
    if (r.dropPrivate && upIf) nft[r.id] = `table ip ftk {\n chain ftk_fwd { type filter hook forward priority 0; policy accept;\n  oifname "${upIf}" ip saddr ${PRIVATE} drop\n  oifname "${upIf}" ip daddr ${PRIVATE} drop\n }\n}`;
  }

  // ----- FortiGates -----
  const notes = [];
  const auth = {}, dhcp = {};
  for (const fg of devs.filter((d) => d instanceof FortiGate)) {
    const dev = topo.devices.find((x) => x.name === fg.id);
    dev.sysctl = { "net.ipv4.conf.all.arp_ignore": "1", "net.ipv4.conf.all.rp_filter": "0", "net.ipv4.conf.default.rp_filter": "0",
      // session list: byte/packet counters and FortiOS-like timers
      "net.netfilter.nf_conntrack_acct": "1", "net.netfilter.nf_conntrack_tcp_timeout_established": "3600", "net.netfilter.nf_conntrack_udp_timeout_stream": "180",
      // sessions end (and are logged) as soon as they close, like a FortiGate, not after Linux's TIME_WAIT
      "net.netfilter.nf_conntrack_tcp_timeout_time_wait": "1", "net.netfilter.nf_conntrack_tcp_timeout_close": "1", "net.netfilter.nf_conntrack_tcp_timeout_fin_wait": "2",
      "net.netfilter.nf_conntrack_tcp_timeout_last_ack": "2", "net.netfilter.nf_conntrack_icmp_timeout": "10", "net.netfilter.nf_conntrack_udp_timeout": "10",
      // session events for traffic logs, always on (the default "auto" stops after an nftables reload)
      "net.netfilter.nf_conntrack_events": "1" };
    const intfs = lab.fgtIntfs(fg);
    for (const i of intfs) {
      if (!IFOK.test(i.name)) { notes.push(`${fg.id}: interface name ${i.name} is too long for Linux`); continue; }
      if (i.type === "vlan") topo.vlans.push({ dev: fg.id, if: i.name, parent: i.parent, id: i.vlan, down: !i.admin });
      else if (i.type === "loopback") topo.dummies.push({ dev: fg.id, if: i.name, down: !i.admin });
      else if (i.type === "tunnel" || i.type === "vdom-link") continue;
      else if (!attached(fg.id, i.name)) topo.dummies.push({ dev: fg.id, if: i.name, down: true });
      else if (!i.admin) { const l = topo.links.find((x) => x.a.dev === fg.id && x.a.if === i.name); if (l) l.down = true; }
      if (i.prefix) { topo.addrs.push({ dev: fg.id, if: i.name, cidr: `${intToIp(i.prefix.ip)}/${i.prefix.len}` }); where[i.prefix.ip] = fg.id; }
      if (i.srcCheck) dev.sysctl[`net.ipv4.conf.${i.name}.rp_filter`] = "0"; // FortiOS's RPF is looser than Linux strict mode
    }
    const tunnels = fg.kind === "fortigate" ? (ikeOn ? fgIpsec(lab, fg, intfs, extra, ike) : ipsec(lab, fg, intfs, extra)) : new Set();
    const { active } = lab.fgtRoutes(fg);
    const seen = new Set();
    const fgFrr = frrOn && fg.kind === "fortigate" ? lab.frrConf(fg) : { conf: "" };
    if (fgFrr.conf) frr[fg.id] = fgFrr;
    for (const i of intfs) if (i.mtu && i.mtu !== 1500 && i.prefix && IFOK.test(i.name) && i.type !== "tunnel") topo.mtus.push({ dev: fg.id, if: i.name, mtu: i.mtu });
    for (const r of active) {
      if (r.type === "C" || r.inactive) continue;
      if (fgFrr.conf && /^(O|B)/.test(r.type)) continue; // FRR learns these
      const dst = r.dst.len === 0 ? "default" : prefixStr(r.dst);
      if (seen.has(dst)) continue; // ECMP: Linux gets the first path
      seen.add(dst);
      if (tunnels.has(r.dev)) { (extra[fg.id] = extra[fg.id] || []).push(`route replace ${dst} dev ${r.dev}`); continue; }
      if (r.blackhole) topo.routes.push({ dev: fg.id, dst, type: "blackhole" });
      else if (r.gw) topo.routes.push({ dev: fg.id, dst, via: intToIp(r.gw), if: r.dev });
      else topo.routes.push({ dev: fg.id, dst, if: r.dev });
    }
    if (fg.kind !== "fortigate") {
      // FortiAnalyzer (OFTP on TCP 514, kept line by line) and FortiManager (FGFM on TCP 541): no firewall
      listen.push({ ns: fg.id, binds: fg.kind === "fortianalyzer" ? [{ proto: "tcp", port: 514, keep: true }, { proto: "tcp", port: 443 }, { proto: "tcp", port: 22 }] : [{ proto: "tcp", port: 541 }, { proto: "tcp", port: 443 }, { proto: "tcp", port: 22 }] });
      continue;
    }
    const out = fgtRules(lab, fg, intfs, notes);
    nft[fg.id] = out.rules;
    if (out.auth) auth[fg.id] = out.auth;
    if (agentAtLeast(lab, "0.17")) { const pools = dhcpPools(lab, fg, intfs); if (pools.length) dhcp[fg.id] = pools; }
    // VIP and IP-pool addresses the FortiGate answers ARP for: extra /32s on the interface
    for (const p of out.proxies) if (!topo.addrs.some((a) => a.dev === p.dev && a.cidr === p.cidr)) topo.addrs.push({ dev: p.dev, if: p.if, cidr: p.cidr });
    const ap = adminPorts(fg);
    listen.push({ ns: fg.id, binds: [...new Set([ap.https[1], 80, ap.ssh[1], 23])].map((port) => ({ proto: "tcp", port, ...(port === ap.ssh[1] ? { mode: "ssh", banner: SSH_BANNER.fortios } : port === 23 && port !== ap.https[1] ? { mode: "telnet" } : {}) })).concat(out.dns ? [{ proto: "udp", port: 53 }] : []), names: out.dns ? Object.fromEntries([...lab.names].map(([n, ip]) => [n, intToIp(ip)])) : undefined });
  }
  for (const [id, t] of Object.entries(edrLog)) nft[id] = nft[id] ? nft[id] + "\n" + t : t;
  trafficCompile(lab, { topo, listen });
  // IPS (agent 0.12+, a kernel with NFQUEUE): one queue per policy with a sensor, read by the agent
  const ips = {};
  if (agentAtLeast(lab, "0.12")) {
    for (const fg of devs.filter((d) => d instanceof FortiGate && d.kind === "fortigate" && nft[d.id])) {
      const plan = ipsPlan(lab, fg);
      const t = ipsNft(lab, fg, plan);
      if (t) nft[fg.id] += "\n" + t;
      ips[fg.id] = ipsLoadReq(fg, plan);
    }
    // the lab Internet's attacker address, for the attack runner
    if (topo.internet) topo.addrs.push({ dev: topo.internet.ns, if: "lo", cidr: ATTACKER_IP + "/32" });
  }
  return { topo, nft, listen, where, notes, extra, ips, frr, ike, auth, dhcp, ver: lab.ver };
}

// ---------------------------------------------------------------- IPsec
// The tunnel interface is a Linux xfrm interface and the traffic is real ESP (AES-GCM) between the two
// FortiGates' public addresses, visible to the sniffer as ESP. IKE itself isn't run: FortiTatake decides
// whether phase 1 and phase 2 come up from both ends' settings (vpn.js negotiate) and installs the SAs.
const fnv = (str) => { let h = 2166136261; for (const c of str) { h ^= c.charCodeAt(0); h = Math.imul(h, 16777619) >>> 0; } return h; };
const hexKey = (seed, bytes) => { let out = ""; for (let i = 0; out.length < bytes * 2; i++) out += fnv(seed + ":" + i).toString(16).padStart(8, "0"); return "0x" + out.slice(0, bytes * 2); };
function ipsec(lab, fg, intfs, extra) {
  const P1 = "vpn ipsec phase1-interface";
  const names = new Set();
  const L = (extra[fg.id] = extra[fg.id] || []);
  fg.entries(P1).forEach((p1, i) => {
    const name = p1.key, ifId = i + 1;
    names.add(name);
    const wan = fg.one(P1, p1, "interface");
    const info = lab.tunnelInfo(fg, name) || {};
    L.push(`link del ${name}`, `link add ${name} type xfrm dev ${wan} if_id ${ifId}`);
    const ti = intfs.find((x) => x.name === name);
    if (ti && ti.prefix) L.push(`addr add ${intToIp(ti.prefix.ip)}/32 dev ${name}`);
    if (!info.up || !info.peer || !info.local) { L.push(`link set ${name} down`); return; }
    const me = intToIp(info.local), peer = intToIp(info.peer.gw);
    const pair = [`${fg.id}|${name}`, `${info.peer.fg.id}|${info.peer.p1}`].sort().join("<>");
    const psk = String(fg.one(P1, p1, "psksecret") || "");
    const spi = (from, to) => "0x" + ((fnv(pair + from + ">" + to) | 0x100) >>> 0).toString(16);
    const key = (from, to) => hexKey(pair + psk + from + to, 20); // 16-byte AES key + 4-byte salt
    L.push(`link set ${name} up`,
      `xfrm state add src ${me} dst ${peer} proto esp spi ${spi(me, peer)} reqid ${ifId} mode tunnel if_id ${ifId} aead 'rfc4106(gcm(aes))' ${key(me, peer)} 128`,
      `xfrm state add src ${peer} dst ${me} proto esp spi ${spi(peer, me)} reqid ${ifId} mode tunnel if_id ${ifId} aead 'rfc4106(gcm(aes))' ${key(peer, me)} 128`,
      `xfrm policy add src 0.0.0.0/0 dst 0.0.0.0/0 dir out if_id ${ifId} tmpl src ${me} dst ${peer} proto esp reqid ${ifId} mode tunnel`,
      `xfrm policy add src 0.0.0.0/0 dst 0.0.0.0/0 dir in if_id ${ifId} tmpl src ${peer} dst ${me} proto esp reqid ${ifId} mode tunnel`,
      `xfrm policy add src 0.0.0.0/0 dst 0.0.0.0/0 dir fwd if_id ${ifId} tmpl src ${peer} dst ${me} proto esp reqid ${ifId} mode tunnel`);
  });
  if (names.size) L.unshift("xfrm state flush", "xfrm policy flush");
  return names;
}

// Stage 6 (agent 0.16+): the same xfrm interfaces, but the SAs come from strongSwan. Each FortiGate's
// phase1/phase2 entries (and a router's ipsec spec) become swanctl connections, so IKE really runs between
// the namespaces and a mismatch keeps the tunnel down on the kernel too, for the same reason.
function peerIds(lab, views) {
  const out = {};
  for (const vw of views) out[vw.name] = viewsAt(lab, vw.remoteGw).filter((w) => w.remoteGw === vw.local && w.localid).map((w) => w.localid);
  return out;
}
function ikeUp(lab, fg, name) {
  const info = lab.tunnelInfo(fg, name);
  return info && info.up ? info.p2.filter((x) => x.up).map((x) => cname(x.name)) : [];
}
function fgIpsec(lab, fg, intfs, extra, ike) {
  const names = new Set();
  const L = (extra[fg.id] = extra[fg.id] || []);
  const views = [];
  const up = {};
  for (const p1 of fg.entries("vpn ipsec phase1-interface")) {
    const vw = fgView(lab, fg, p1);
    names.add(vw.name);
    L.push(`link del ${vw.name}`, `link add ${vw.name} type xfrm dev ${vw.wan} if_id ${vw.ifId}`);
    const ti = intfs.find((x) => x.name === vw.name);
    if (ti && ti.prefix) L.push(`addr add ${intToIp(ti.prefix.ip)}/32 dev ${vw.name}`);
    L.push(`link set ${vw.name} up`);
    views.push(vw);
    up[cname(vw.name)] = ikeUp(lab, fg, vw.name);
  }
  const conf = swanConf(views, peerIds(lab, views));
  if (conf) ike[fg.id] = { conf, up };
  return names;
}
function routerIpsec(lab, r, extra, ike) {
  const views = routerViews(lab, r);
  const names = new Set();
  if (!views.length) return names;
  const L = (extra[r.id] = extra[r.id] || []);
  const up = {};
  for (const vw of views) {
    if (!IFOK.test(vw.name) || !vw.wan) continue;
    names.add(vw.name);
    L.push(`link del ${vw.name}`, `link add ${vw.name} type xfrm dev ${vw.wan} if_id ${vw.ifId}`, `link set ${vw.name} up`);
    const t = lab.routerTunnel ? lab.routerTunnel(r, vw.name) : null;
    up[cname(vw.name)] = t && t.info.up ? t.info.p2.filter((x) => x.up).map((x) => cname(x.peer)) : [];
  }
  const conf = swanConf(views.filter((v) => names.has(v.name)), peerIds(lab, views));
  if (conf) ike[r.id] = { conf, up };
  return names;
}

// ---------------------------------------------------------------- FortiGate → nftables

function fgtRules(lab, fg, intfs, notes) {
  const q = (s) => `"${String(s).replace(/"/g, "")}"`;
  const set = (xs) => (xs.length === 1 ? xs[0] : `{ ${xs.join(", ")} }`);
  const zoneMembers = (name) => { const z = fg.entry("system zone", name); return z ? fg.val("system zone", z, "interface") : [name]; };
  const ifMatch = (dir, names) => (names.includes("any") || !names.length ? "" : `${dir} ${set([...new Set(names.flatMap(zoneMembers))].map(q))} `);
  const proxies = [];

  // addresses → list of nft address terms ("10.0.0.0/24", "10.0.0.5-10.0.0.9"); null = any
  const addr = (name, depth = 0) => {
    if (depth > 8 || name === "none") return [];
    if (name === "all") return null;
    const a = fg.entry("firewall address", name);
    if (a) {
      const t = fg.one("firewall address", a, "type");
      if (t === "iprange") return [`${fg.one("firewall address", a, "start-ip")}-${fg.one("firewall address", a, "end-ip")}`];
      if (t === "fqdn") { const ip = lab.lookupName(fg.one("firewall address", a, "fqdn")); return ip ? [intToIp(ip)] : []; }
      if (t === "interface-subnet") { const i = intfs.find((x) => x.name === fg.one("firewall address", a, "interface")); return i && i.prefix ? [prefixStr(i.prefix)] : []; }
      if (t === "geography" || t === "mac" || t === "dynamic") { notes.push(`${fg.id}: address ${name} (${t}) isn't compiled`); return []; }
      const p = parsePrefix(fg.one("firewall address", a, "subnet"));
      return p ? [p.len === 0 ? null : prefixStr(p)].filter((x) => x !== undefined) : [];
    }
    const ext = lab.externalAddrs && lab.externalAddrs(fg, name);
    if (ext) return ext.map(intToIp);
    const g = fg.entry("firewall addrgrp", name);
    if (g) {
      const parts = fg.val("firewall addrgrp", g, "member").map((m) => addr(m, depth + 1));
      if (parts.some((p) => p === null)) return null;
      if (fg.one("firewall addrgrp", g, "exclude") === "enable") notes.push(`${fg.id}: exclude-member in ${name} isn't compiled`);
      return parts.flat().filter(Boolean);
    }
    return [];
  };
  const addrs = (names) => { const parts = names.filter((n) => !fg.entry("firewall vip", n) && !fg.entry("firewall vipgrp", n)).map((n) => addr(n)); return parts.some((p) => p === null || (Array.isArray(p) && p.includes(null))) ? null : [...new Set(parts.flat())]; };

  // services → list of terms: {proto: "tcp"|"udp"|"icmp"|number|null, ports: ["80", "1000-2000"], icmp: type}
  const svc = (name, depth = 0) => {
    if (depth > 8) return [];
    const s = fg.entry("firewall service custom", name);
    if (s) {
      const proto = fg.one("firewall service custom", s, "protocol") || "TCP/UDP/SCTP";
      if (proto === "IP") { const n = Number(fg.one("firewall service custom", s, "protocol-number") || 0); return [{ proto: n || null }]; }
      if (proto === "ICMP") { const t = (s.attrs.get("icmptype") || [])[0]; return [{ proto: "icmp", icmp: t !== undefined ? Number(t) : null }]; }
      const out = [];
      for (const [key, p] of [["tcp-portrange", "tcp"], ["udp-portrange", "udp"]]) {
        const ports = (s.attrs.get(key) || []).join(" ").split(/\s+/).filter(Boolean).map((r) => r.split(":")[0]);
        if (ports.length) out.push({ proto: p, ports });
      }
      return out;
    }
    const g = fg.entry("firewall service group", name);
    if (g) return fg.val("firewall service group", g, "member").flatMap((m) => svc(m, depth + 1));
    return [];
  };
  const svcTerm = (t) => {
    if (t.proto === null) return "";
    if (typeof t.proto === "number") return `ip protocol ${t.proto} `;
    if (t.proto === "icmp") return t.icmp === null ? "ip protocol icmp " : `icmp type ${t.icmp} `;
    return `${t.proto} dport ${set(t.ports)} `;
  };

  // VIPs: DNAT in prerouting, marked so policies know the session came through a VIP
  const vips = fg.entries("firewall vip");
  const vipIdx = new Map(vips.map((v, i) => [v.key, i + 1]));
  const policies = fg.entries("firewall policy").filter((p) => fg.one("firewall policy", p, "status") !== "disable");
  const vipOf = (names, depth = 0) => names.flatMap((n) => { if (vipIdx.has(n)) return [n]; const g = fg.entry("firewall vipgrp", n); return g && depth < 6 ? vipOf(fg.val("firewall vipgrp", g, "member"), depth + 1) : []; });
  const usedVips = new Set(policies.filter((p) => fg.one("firewall policy", p, "action") === "accept").flatMap((p) => vipOf(fg.val("firewall policy", p, "dstaddr"))));
  const pre = [];
  for (const v of vips) {
    if (!usedVips.has(v.key)) continue; // FortiOS doesn't translate until a policy uses the VIP
    const ext = String(fg.one("firewall vip", v, "extip") || "").split("-")[0];
    const mapped = String(fg.val("firewall vip", v, "mappedip")[0] || "").split("-")[0];
    if (!ipToInt(ext) || !ipToInt(mapped)) continue;
    const ei = fg.one("firewall vip", v, "extintf") || "any";
    const pf = fg.one("firewall vip", v, "portforward") === "enable";
    let m = `${ei === "any" ? "" : `iifname ${q(ei)} `}ip daddr ${ext} `;
    let to = mapped;
    if (pf) {
      const proto = (fg.one("firewall vip", v, "protocol") || "tcp").toLowerCase();
      const [lo, hi] = String(fg.one("firewall vip", v, "extport") || "0").split("-").map(Number);
      const mp = Number(String(fg.one("firewall vip", v, "mappedport") || lo).split("-")[0]);
      m += `${proto} dport ${hi ? `${lo}-${hi}` : lo} `;
      to = hi && hi > lo ? `${mapped}:${mp}-${mp + (hi - lo)}` : `${mapped}:${mp}`;
    }
    pre.push(`  ${m}meta mark set ${vipIdx.get(v.key)} dnat ip to ${to}`);
    if (fg.one("firewall vip", v, "arp-reply") !== "disable" && !intfs.some((i) => i.prefix && intToIp(i.prefix.ip) === ext))
      for (const i of intfs.filter((x) => (ei === "any" || x.name === ei) && x.prefix && (x.prefix.ip ^ ipToInt(ext)) >>> (32 - x.prefix.len) === 0)) proxies.push({ dev: fg.id, if: i.name, cidr: ext + "/32" });
  }

  // policies, in FortiOS order: first match wins
  const fwd = [], post = [];
  const idOn = agentAtLeast(lab, "0.17");
  const idPols = [], authPre = [];
  let auto = 900000;
  for (const p of policies) {
    const v = (a) => fg.val("firewall policy", p, a);
    const id = /^\d+$/.test(p.key) ? Number(p.key) : auto++;
    if (!lab.schedMatch(fg, fg.one("firewall policy", p, "schedule"))) continue; // the lab clock decides schedules
    const ident = v("groups").length || v("users").length;
    if (ident && !idOn) { notes.push(`${fg.id}: identity policy ${p.key} isn't compiled (FortiTatake OS 0.17+ runs firewall authentication)`); continue; }
    const action = fg.one("firewall policy", p, "action") === "accept" ? "accept" : "drop";
    const head = ifMatch("iifname", v("srcintf")) + ifMatch("oifname", v("dstintf"));
    const sneg = fg.one("firewall policy", p, "srcaddr-negate") === "enable" ? "!= " : "";
    const dneg = fg.one("firewall policy", p, "dstaddr-negate") === "enable" ? "!= " : "";
    const src = addrs(v("srcaddr"));
    if (src && !src.length && !sneg) continue;
    const sm = src === null ? "" : src.length ? `ip saddr ${sneg}${set(src)} ` : "";
    // destination: through a VIP the policy must name the VIP (it then sees the mapped address)
    const pv = vipOf(v("dstaddr"));
    const dsts = [];
    if (pv.length) dsts.push(`meta mark ${set(pv.map((n) => vipIdx.get(n)))} `);
    const dst = addrs(v("dstaddr"));
    if (dst === null) dsts.push("meta mark 0 ");
    else if (dst.length) dsts.push(`meta mark 0 ip daddr ${dneg}${set(dst)} `);
    const terms = v("service").flatMap((s) => svc(s));
    // deny logs go to the kernel log, which FortiTatake turns into FortiOS traffic logs (reallog.js)
    const logDeny = action === "drop" && fg.one("firewall policy", p, "logtraffic") !== "disable" ? `log prefix "FTKD ${fg.id} ${id} " ` : "";
    // identity-based policy: only sources a portal login put in this policy's set match; the rest fall
    // through to later policies, and their web traffic is sent to the authentication portal on port 1000
    let im = "";
    if (ident) {
      const setName = `ap${idPols.length + 1}`;
      idPols.push({ id, set: setName, groups: v("groups"), users: v("users"), srcintf: v("srcintf") });
      im = `ip saddr @${setName} `;
      const webDst = dst === null ? "" : dst.length ? `ip daddr ${dneg}${set(dst)} ` : null;
      if (action === "accept" && webDst !== null && (!terms.length || terms.some((t) => t.proto === null || (t.proto === "tcp" && t.ports.some((x) => x === "80" || /^(\d+)-(\d+)$/.test(x) && Number(x.split("-")[0]) <= 80 && Number(x.split("-")[1]) >= 80)))))
        authPre.push(`  ${ifMatch("iifname", v("srcintf"))}${sm}${webDst}ip saddr != @ag_any tcp dport 80 redirect to :1000`);
    }
    for (const dm of dsts) for (const t of terms.length ? terms : []) fwd.push(`  ${head}${sm}${im}${dm}${svcTerm(t)}ct mark set ${id} ${logDeny}${action}`);
    if (action === "accept" && fg.one("firewall policy", p, "nat") === "enable") {
      const outIfs = ifMatch("oifname", v("dstintf"));
      const poolName = fg.one("firewall policy", p, "ippool") === "enable" ? v("poolname")[0] : null;
      const pool = poolName && fg.entry("firewall ippool", poolName);
      if (pool) {
        const lo = fg.one("firewall ippool", pool, "startip"), hi = fg.one("firewall ippool", pool, "endip");
        post.push(`  ct mark ${id} ${outIfs}snat ip to ${lo === hi ? lo : `${lo}-${hi}`}`);
        if (fg.one("firewall ippool", pool, "arp-reply") !== "disable") {
          for (let n = ipToInt(lo); n <= ipToInt(hi) && n - ipToInt(lo) < 64; n++)
            for (const i of intfs.filter((x) => x.prefix && !intfs.some((y) => y.prefix && y.prefix.ip === n) && (x.prefix.ip ^ n) >>> (32 - x.prefix.len) === 0)) proxies.push({ dev: fg.id, if: i.name, cidr: intToIp(n) + "/32" });
        }
      } else post.push(`  ct mark ${id} ${outIfs}masquerade`);
    }
  }

  // local-in: allowaccess on the interface the packet arrives on, trusted hosts for admin logins
  const trust = [];
  for (const a of fg.entries("system admin")) for (let i = 1; i <= 10; i++) { const t = a.attrs.get("trusthost" + i); if (t) { const p = parsePrefix(t[0]); if (p) trust.push(p.len === 0 ? null : prefixStr(p)); } }
  const own = intfs.filter((i) => i.prefix).map((i) => intToIp(i.prefix.ip));
  const ownM = own.length ? `ip daddr ${set(own)} ` : "";
  const trustM = !trust.length || trust.includes(null) ? "" : `ip saddr ${set([...new Set(trust)])} `;
  const inp = [];
  let dns = false;
  for (const i of intfs) {
    if (!IFOK.test(i.name)) continue;
    for (const a of i.allow || []) {
      if (a === "ping") inp.push(`  iifname ${q(i.name)} ${ownM}icmp type echo-request accept`);
      const svcDef = adminPorts(fg)[a];
      if (svcDef) inp.push(`  iifname ${q(i.name)} ${ownM}${["https", "http", "ssh", "telnet"].includes(a) ? trustM : ""}${svcDef[0]} dport ${svcDef[1]} accept`);
    }
  }
  for (const e of fg.entries("system dns-server")) { dns = true; inp.push(`  iifname ${q(e.key)} udp dport 53 accept`); }
  // routing protocols the FortiGate runs (FRR in its namespace): OSPF from its neighbours, BGP from configured peers
  if (fg.cfg.get("router ospf")) inp.push(`  ip protocol 89 accept`);
  // IKE on the interfaces a phase1 is bound to (strongSwan runs IKE for real with agent 0.16+)
  { const ikeIf = [...new Set(fg.entries("vpn ipsec phase1-interface").map((p) => fg.one("vpn ipsec phase1-interface", p, "interface")).filter(Boolean))]; if (ikeIf.length) inp.push(`  iifname ${set(ikeIf.map(q))} udp dport { 500, 4500 } accept`); }
  const bgpRoot = fg.cfg.get("router bgp");
  if (bgpRoot) { const nb = bgpRoot.children.get("neighbor"); const peers = nb ? nb.list().map((e) => e.key).filter((x) => /^\d+\.\d+\.\d+\.\d+$/.test(x)) : []; if (peers.length) inp.push(`  ip saddr { ${peers.join(", ")} } tcp dport 179 accept`); }
  for (const s of fg.entries("system dhcp server")) { const i = fg.one("system dhcp server", s, "interface"); if (i) inp.push(`  iifname ${q(i)} udp dport 67 accept`); }
  const auth = idPols.length ? authPlan(lab, fg, idPols) : null;
  if (auth) {
    const ifs = [...new Set(idPols.flatMap((x) => x.srcintf).filter((x) => x !== "any").flatMap(zoneMembers))];
    inp.push(`  ${ifs.length && !idPols.some((x) => x.srcintf.includes("any")) ? `iifname ${set(ifs.map(q))} ` : ""}tcp dport 1000 accept`);
  }
  // the sets start empty; who is logged in already is added after a reload (real.js), so the ruleset text stays the same
  const sets = auth ? [...idPols.map((x) => x.set), "ag_any"].map((n) => ` set ${n} { type ipv4_addr; flags timeout; }\n`).join("") : "";

  const rules = `table ip ftk {
${sets} chain ftk_pre { type nat hook prerouting priority dstnat; policy accept;
${pre.concat(authPre).join("\n")}
 }
 chain ftk_fwd { type filter hook forward priority filter; policy drop;
  ct state established,related accept
  ct state invalid drop
${fwd.join("\n")}${fg.one("log setting", fg.obj("log setting"), "fwpolicy-implicit-log") === "enable" ? `\n  log prefix "FTKD ${fg.id} 0 " drop` : ""}
 }
 chain ftk_post { type nat hook postrouting priority srcnat; policy accept;
${post.join("\n")}
 }
 chain ftk_in { type filter hook input priority filter; policy drop;
  ct state established,related accept
  iif "lo" accept
  ip protocol esp accept
${inp.join("\n")}
 }
}`;
  return { rules, proxies, dns, auth };
}

// config system dhcp server -> the agent's DHCP server (agent 0.17+), so a lab PC's renew is a real DORA
function dhcpPools(lab, fg, intfs) {
  const S = "system dhcp server", out = [];
  for (const srv of fg.entries(S)) {
    if (fg.one(S, srv, "status") === "disable") continue;
    const i = intfs.find((x) => x.name === fg.one(S, srv, "interface"));
    const ranges = srv.children.get("ip-range");
    const r = ranges && ranges.list()[0];
    if (!i || !i.prefix || !r || !IFOK.test(i.name)) continue;
    const start = fg.val(S, r, "start-ip", ["ip-range"])[0], end = fg.val(S, r, "end-ip", ["ip-range"])[0];
    if (!ipToInt(start) || !ipToInt(end) || !inPrefix(ipToInt(start), i.prefix)) continue; // FortiOS serves nothing from a range outside the interface subnet
    const mask = fg.one(S, srv, "netmask");
    const svc = fg.one(S, srv, "dns-service");
    const dns = svc === "local" ? [i.prefix.ip] : svc === "default" ? lab.fgtDns(fg) : ["dns-server1", "dns-server2"].map((k) => fg.one(S, srv, k)).filter((x) => x && x !== "0.0.0.0").map(ipToInt);
    const gw = fg.one(S, srv, "default-gateway");
    out.push({ intf: i.name, server: intToIp(i.prefix.ip), start, end, mask: mask && mask !== "0.0.0.0" ? mask : lenMask(i.prefix.len), router: gw && gw !== "0.0.0.0" ? gw : "", dns: dns.map(intToIp), lease: Number(fg.one(S, srv, "lease-time") || 604800) });
  }
  return out;
}
const lenMask = (len) => { const m = len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0; return [24, 16, 8, 0].map((s) => (m >>> s) & 255).join("."); };

// Firewall authentication on the real network (agent 0.17+): which credentials the portal accepts and
// which identity policies each one opens, worked out here with the same LDAP/RADIUS/local checks the
// simulator uses (FortiTatake knows the directory's users), plus who is already logged in: the
// simulator's auth list and FSSO logons, which a ruleset reload must not forget.
function authPlan(lab, fg, idPols) {
  const lcs = (x) => String(x || "").toLowerCase();
  const cands = new Map();
  const add = (user, pass) => { if (user && pass !== undefined && pass !== "") cands.set(lcs(user) + "\0" + pass, { user: String(user), pass: String(pass) }); };
  for (const u of fg.entries("user local")) add(u.key, (u.attrs.get("passwd") || [""])[0]);
  for (const d of lab.devices.values()) {
    const dir = d.spec && d.spec.directory;
    if (!dir) continue;
    for (const u of dir.users || []) { add(u.sam, u.pass); if (dir.domain) add(`${u.sam}@${dir.domain}`, u.pass); }
  }
  const creds = [];
  const setsFor = (who) => idPols.filter((x) => lab.identityOk(fg, who, x.groups, x.users)).map((x) => x.set);
  lab.quiet = (lab.quiet || 0) + 1;
  try {
    for (const c of cands.values()) {
      const r = lab.groupsForLogin(fg, c.user, c.pass);
      if (!r.ok) continue;
      const sets = setsFor({ method: r.method, fgGroups: r.groups, localUser: r.localUser, user: c.user });
      creds.push({ user: c.user, pass: c.pass, groups: r.groups, sets });
    }
  } finally { lab.quiet--; }
  const mins = Number(fg.one("user setting", fg.obj("user setting"), "auth-timeout") || 5);
  const now = {};
  const put = (set, el) => { const L = (now[set] = now[set] || []); const ip = el.split(" ")[0]; if (!L.some((x) => x.split(" ")[0] === ip)) L.push(el); };
  for (const a of fg.authList || []) {
    const left = Math.max(30, Math.round(mins * 60 - (lab.clock - a.since) / 1000));
    for (const st of setsFor(a)) put(st, `${intToIp(a.ip)} timeout ${left}s`);
    put("ag_any", `${intToIp(a.ip)} timeout ${left}s`);
  }
  // FSSO logons stay when a check wants nobody logged in through the portal (`fresh`)
  const fixed = {};
  for (const ag of lab.fssoAgents ? lab.fssoAgents(fg) : []) for (const l of ag.logons) {
    const who = { ip: l.ip, user: l.user, method: "fsso", fgGroups: lab.fssoGroupsFor(fg, l.groups) };
    for (const st of [...setsFor(who), "ag_any"]) { put(st, intToIp(l.ip)); (fixed[st] = fixed[st] || []).includes(intToIp(l.ip)) || fixed[st].push(intToIp(l.ip)); }
  }
  return { now, fixed, serve: { port: 1000, all_set: "ag_any", timeout: mins * 60, creds } };
}

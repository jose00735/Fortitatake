// Cisco IOS-XE configuration for the lab routers beyond interfaces and static routes: IKEv2/IKEv1
// crypto with VTI tunnels, OSPF and BGP. The router keeps an IOS-shaped crypto model (built from the
// lab's ipsec spec on first use) and edits its OSPF/BGP spec in place, so the simulator, the real
// network (strongSwan and FRR in the router's namespace) and `show running-config` all read the same thing.
import { ipToInt, intToIp, parsePrefix, inPrefix, network, prefixStr } from "./net.js";

const ab = (word, full, min = 2) => word && word.length >= Math.min(min, full.length) && full.startsWith(word);
const isIp = (s) => /^\d+\.\d+\.\d+\.\d+$/.test(String(s || "")) && ipToInt(s) !== null;
const maskStr = (len) => intToIp(len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0);
const wild = (len) => intToIp(~(len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0) >>> 0);
const lenOfMask = (m) => { const n = ipToInt(m); if (n === null) return null; let l = 0; for (let i = 31; i >= 0 && (n >>> i) & 1; i--) l++; return l; };
const lenOfWild = (w) => { const n = ipToInt(w); return n === null ? null : lenOfMask(intToIp(~n >>> 0)); };
const INVALID = "                ^\n% Invalid input detected at '^' marker.";

// ---------------------------------------------------------------- the crypto model
// FortiOS-style proposal names <-> IOS words
const ENC_TO_IOS = { aes128: "aes-cbc-128", aes192: "aes-cbc-192", aes256: "aes-cbc-256", aes128gcm: "aes-gcm-128", aes256gcm: "aes-gcm-256", "3des": "3des", des: "des", chacha20poly1305: "chacha20-poly1305" };
const IOS_TO_ENC = Object.fromEntries(Object.entries(ENC_TO_IOS).map(([a, b]) => [b, a]));
const split = (p) => { const i = p.indexOf("-"); return i < 0 ? [p, ""] : [p.slice(0, i), p.slice(i + 1)]; };
const TS_ENC = { aes128: "esp-aes", aes192: "esp-aes 192", aes256: "esp-aes 256", aes128gcm: "esp-gcm", aes256gcm: "esp-gcm 256", "3des": "esp-3des", des: "esp-des", null: "esp-null" };
const TS_INT = { md5: "esp-md5-hmac", sha1: "esp-sha-hmac", sha256: "esp-sha256-hmac", sha384: "esp-sha384-hmac", sha512: "esp-sha512-hmac" };
const INT_FROM_TS = Object.fromEntries(Object.entries(TS_INT).map(([a, b]) => [b, a]));

export function cryptoOf(r) {
  if (r.crypto) return r.crypto;
  const c = { v2props: {}, v2pols: {}, keyrings: {}, v2profs: {}, isakmp: {}, isakmpKeys: [], ts: {}, ipsecProfs: {}, tunnels: {}, legacy: [] };
  for (const t of (r.spec && r.spec.ipsec) || []) {
    const vti = (t.p2 || [{}]).length === 1 && ["local", "remote"].every((k) => !(t.p2 || [{}])[0][k] || /\/0$/.test((t.p2 || [{}])[0][k]));
    if (!vti) { c.legacy.push(t); continue; }
    const tag = t.name.toUpperCase();
    const props = (t.proposal || ["aes256-sha256"]).map(String), groups = (t.dhgrp || [14]).map(String);
    const wan = (r.ifaces.find((i) => i.name === t.iface) || r.ifaces[0]);
    if (String(t.ike || 2) === "2") {
      const names = props.map((p, i) => {
        const [e, h] = split(p);
        c.v2props[`${tag}-PROP-${i + 1}`] = { enc: [ENC_TO_IOS[e] || e], integ: /^prf/.test(h) ? [] : [h], prf: /^prf/.test(h) ? [h.slice(3)] : [], group: groups };
        return `${tag}-PROP-${i + 1}`;
      });
      c.v2pols[`${tag}-POL`] = { local: wan && wan.prefix ? [intToIp(wan.prefix.ip)] : [], proposals: names };
      c.keyrings[`${tag}-KEYS`] = { peers: { [t.peer]: { address: t.peer, psk: String(t.psk || "") } } };
      c.v2profs[`${tag}-PROFILE`] = { remote: t.peerid ? { type: "fqdn", value: t.peerid } : { type: "address", value: t.peer }, local: t.localid ? { type: "fqdn", value: t.localid } : { type: "address", value: wan && wan.prefix ? intToIp(wan.prefix.ip) : "" }, keyring: `${tag}-KEYS` };
    } else {
      props.forEach((p, i) => { const [e, h] = split(p); c.isakmp[(i + 1) * 10] = { enc: ENC_TO_IOS[e] || e, hash: h, group: groups[0] }; });
      c.isakmpKeys.push({ key: String(t.psk || ""), address: t.peer });
      c.aggressive = t.mode === "aggressive";
    }
    const p2 = (t.p2 || [{}])[0];
    const [e2, h2] = split(String((p2.proposal || props)[0]));
    c.ts[`${tag}-TS`] = { esp: [TS_ENC[e2] || `esp-${e2}`, ...(/gcm|chacha/.test(e2) || !h2 ? [] : [TS_INT[h2] || `esp-${h2}-hmac`])], mode: "tunnel" };
    const pfs = p2.pfs === false ? null : p2.pfs === undefined ? groups[0] : [].concat(p2.pfs)[0];
    c.ipsecProfs[`${tag}-IPSEC`] = { ts: `${tag}-TS`, pfs: pfs ? String(pfs) : null, ikev2: String(t.ike || 2) === "2" ? `${tag}-PROFILE` : null };
    c.tunnels[t.name] = { source: wan ? wan.name : "", dest: t.peer, mode: "ipsec ipv4", protection: `${tag}-IPSEC`, unnumbered: wan ? wan.name : "" };
  }
  r.crypto = c;
  return c;
}

// the IKE views (ike.js shape) the router's crypto config amounts to
export function iosViews(r) {
  const c = cryptoOf(r);
  const views = [];
  let idx = 0;
  for (const [name, t] of Object.entries(c.tunnels)) {
    idx++;
    const prof = c.ipsecProfs[t.protection];
    if (t.shut) continue;
    if (!prof || !/^ipsec ipv4/.test(t.mode || "") || !t.dest) continue;
    const src = r.ifaces.find((i) => i.name === t.source);
    const ts = c.ts[prof.ts];
    let ver = prof.ikev2 ? "2" : "1", proposals = [], dhgrps = [], psk = "", localid = "", peerid = "";
    if (ver === "2") {
      const pr = c.v2profs[prof.ikev2] || {};
      const pols = Object.values(c.v2pols).filter((p) => !p.local.length || (src && src.prefix && p.local.includes(intToIp(src.prefix.ip))));
      const blocks = pols.length ? pols.flatMap((p) => p.proposals.map((n) => c.v2props[n]).filter(Boolean)) : [{ enc: ["aes-cbc-256", "aes-cbc-128"], integ: ["sha512", "sha384", "sha256"], prf: [], group: ["19", "20", "14"] }];
      for (const b of blocks) {
        for (const e of b.enc) {
          const fe = IOS_TO_ENC[e] || e.replace("aes-cbc-", "aes");
          for (const h of /gcm|chacha/.test(fe) ? b.prf.map((x) => "prf" + x) : b.integ) proposals.push(`${fe}-${h}`);
        }
        for (const g of b.group) if (!dhgrps.includes(String(g))) dhgrps.push(String(g));
      }
      const kr = c.keyrings[pr.keyring] || { peers: {} };
      const peer = Object.values(kr.peers).find((p) => p.address === t.dest) || Object.values(kr.peers).find((p) => !p.address);
      psk = peer ? peer.psk : "";
      if (pr.remote && pr.remote.type === "fqdn") peerid = pr.remote.value;
      if (pr.local && pr.local.type === "fqdn") localid = pr.local.value;
    } else {
      for (const k of Object.keys(c.isakmp).sort((a, b) => a - b)) {
        const p = c.isakmp[k];
        const fe = IOS_TO_ENC[p.enc] || String(p.enc).replace("aes-cbc-", "aes").replace(/^aes$/, "aes128");
        proposals.push(`${fe}-${p.hash === "sha" ? "sha1" : p.hash || "sha1"}`);
        if (!dhgrps.includes(String(p.group || 2))) dhgrps.push(String(p.group || 2));
      }
      const k = c.isakmpKeys.find((x) => x.address === t.dest || x.address === "0.0.0.0");
      psk = k ? k.key : "";
    }
    let p2prop = "aes256-sha256";
    if (ts) {
      const e = ts.esp.find((x) => /^esp-(aes|gcm|3des|des|null)/.test(x)) || "esp-aes 256";
      const h = ts.esp.find((x) => INT_FROM_TS[x]);
      const fe = Object.entries(TS_ENC).find(([, v]) => v === e)?.[0] || "aes128";
      p2prop = /gcm/.test(fe) ? fe : `${fe}-${h ? INT_FROM_TS[h] : "sha1"}`;
    }
    views.push({
      dev: r, kind: "router", name, ifId: idx, wan: t.source, type: "static",
      local: src && src.prefix ? src.prefix.ip : null, remoteGw: ipToInt(t.dest) || 0,
      ver, mode: c.aggressive ? "aggressive" : "main", proposals, dhgrps, psk, localid, peerid,
      advpn: { sender: false, receiver: false, networkId: 0 },
      p2s: [{ name: `${name}-1`, src: { ip: 0, len: 0 }, dst: { ip: 0, len: 0 }, proposals: [p2prop], pfs: !!prof.pfs, dhgrps: prof.pfs ? [String(prof.pfs)] : [] }],
    });
  }
  return views;
}
export const iosTunnelNames = (r) => (r.crypto || (r.spec && r.spec.ipsec)) ? new Set(Object.keys(cryptoOf(r).tunnels)) : new Set();

// ---------------------------------------------------------------- show running-config
export function iosRunning(lab, r) {
  const c = r.crypto || (r.spec && r.spec.ipsec ? cryptoOf(r) : null);
  const o = r.spec && r.spec.ospf, b = r.spec && r.spec.bgp;
  const L = ["Building configuration...", "", `Current configuration : ${2114 + (c ? 900 : 0)} bytes`, "!", "version 17.9", "service timestamps log datetime msec", "!", `hostname ${r.hostname || r.id}`, "!", `ip domain name ${r.domain || "isp.lab"}`, ...((r.dns || []).length ? [`ip name-server ${r.dns.join(" ")}`] : []), "!", "username noc privilege 15 secret 9 $9$ftk$lab", "!"];
  if (c) {
    for (const [n, p] of Object.entries(c.v2props)) L.push(`crypto ikev2 proposal ${n}`, ` encryption ${p.enc.join(" ")}`, ...(p.integ.length ? [` integrity ${p.integ.join(" ")}`] : []), ...(p.prf.length ? [` prf ${p.prf.join(" ")}`] : []), ` group ${p.group.join(" ")}`, "!");
    for (const [n, p] of Object.entries(c.v2pols)) L.push(`crypto ikev2 policy ${n}`, ...p.local.map((x) => ` match address local ${x}`), ...p.proposals.map((x) => ` proposal ${x}`), "!");
    for (const [n, k] of Object.entries(c.keyrings)) L.push(`crypto ikev2 keyring ${n}`, ...Object.entries(k.peers).flatMap(([pn, p]) => [` peer ${pn}`, ...(p.address ? [`  address ${p.address}`] : []), `  pre-shared-key 6 ${obscure(p.psk)}`, " !"]), "!");
    for (const [n, p] of Object.entries(c.v2profs)) L.push(`crypto ikev2 profile ${n}`, ...(p.remote ? [` match identity remote ${p.remote.type === "fqdn" ? `fqdn ${p.remote.value}` : `address ${p.remote.value} 255.255.255.255`}`] : []), ...(p.local && p.local.value ? [` identity local ${p.local.type} ${p.local.value}`] : []), " authentication remote pre-share", " authentication local pre-share", ...(p.keyring ? [` keyring local ${p.keyring}`] : []), "!");
    for (const k of Object.keys(c.isakmp).sort((a, b) => a - b)) { const p = c.isakmp[k]; L.push(`crypto isakmp policy ${k}`, ` encr ${String(p.enc).replace("aes-cbc-128", "aes").replace("aes-cbc-", "aes ")}`, ` hash ${p.hash || "sha"}`, " authentication pre-share", ` group ${p.group || 2}`, "!"); }
    for (const k of c.isakmpKeys) L.push(`crypto isakmp key 6 ${obscure(k.key)} address ${k.address}`);
    if (c.isakmpKeys.length) L.push("!");
    for (const [n, t] of Object.entries(c.ts)) L.push(`crypto ipsec transform-set ${n} ${t.esp.join(" ")}`, ` mode ${t.mode || "tunnel"}`, "!");
    for (const [n, p] of Object.entries(c.ipsecProfs)) L.push(`crypto ipsec profile ${n}`, ...(p.ts ? [` set transform-set ${p.ts}`] : []), ...(p.pfs ? [` set pfs group${p.pfs}`] : []), ...(p.ikev2 ? [` set ikev2-profile ${p.ikev2}`] : []), "!");
    for (const t of c.legacy) L.push(`! ${t.name}: crypto map to ${t.peer} (selector-based, read-only in this lab)`, "!");
  }
  for (const i of r.ifaces) {
    const oi = o && (o.interfaces || []).find((x) => x.name === i.name);
    L.push(`interface ${i.name}`, ...(i.description ? [` description ${i.description}`] : []), i.prefix ? ` ip address ${intToIp(i.prefix.ip)} ${maskStr(i.prefix.len)}` : " no ip address", ...(i.mtu && i.mtu !== 1500 ? [` ip mtu ${i.mtu}`] : []), ...(oi ? ospfIfLines(oi) : []), ...(r.dropPrivate && /inet|internet|up/i.test(i.name) ? [" ip access-group ISP-BOGON-FILTER out"] : []), i.up === false ? " shutdown" : " no shutdown", "!");
  }
  if (c) for (const [n, t] of Object.entries(c.tunnels)) L.push(`interface ${n}`, ...(t.ip ? [` ip address ${t.ip}`] : t.unnumbered ? [` ip unnumbered ${t.unnumbered}`] : [" no ip address"]), ...(t.source ? [` tunnel source ${t.source}`] : []), ` tunnel mode ${t.mode || "gre ip"}`, ...(t.dest ? [` tunnel destination ${t.dest}`] : []), ...(t.protection ? [` tunnel protection ipsec profile ${t.protection}`] : []), ...(t.shut ? [" shutdown"] : []), "!");
  if (o) {
    L.push("router ospf 1", ...(o.router_id ? [` router-id ${o.router_id}`] : []), ...(o.redistribute_connected ? [" redistribute connected subnets"] : []), ...(o.redistribute_static ? [" redistribute static subnets"] : []), ...(o.default_originate ? [" default-information originate always"] : []));
    for (const a of [...new Set((o.interfaces || []).filter((x) => x.area_type && x.area_type !== "regular").map((x) => `${x.area || "0.0.0.0"}|${x.area_type}`))]) { const [ar, ty] = a.split("|"); L.push(` area ${ar} ${ty}`); }
    for (const x of o.interfaces || []) { const i = r.ifaces.find((y) => y.name === x.name); if (i && i.prefix) L.push(` network ${intToIp(network(i.prefix))} ${wild(i.prefix.len)} area ${x.area || "0"}`); if (x.passive) L.push(` passive-interface ${x.name}`); }
    L.push("!");
  }
  if (b) {
    L.push(`router bgp ${b.as}`, ...(b.router_id ? [` bgp router-id ${b.router_id}`] : []), " bgp log-neighbor-changes");
    for (const n of b.neighbors || []) L.push(` neighbor ${n.ip} remote-as ${n.remote_as}`, ...(n.password ? [` neighbor ${n.ip} password 7 ${obscure(n.password)}`] : []), ...(n.multihop ? [` neighbor ${n.ip} ebgp-multihop ${n.multihop === true ? 2 : n.multihop}`] : []), ...(n.shutdown ? [` neighbor ${n.ip} shutdown`] : []));
    L.push(" !", " address-family ipv4");
    for (const p of [...(b.networks || []), ...(b.internet || [])]) { const x = parsePrefix(p); if (x) L.push(`  network ${intToIp(network(x))} mask ${maskStr(x.len)}`); }
    for (const n of b.neighbors || []) L.push(`  neighbor ${n.ip} activate`, ...(n.next_hop_self ? [`  neighbor ${n.ip} next-hop-self`] : []), ...(n.default_originate ? [`  neighbor ${n.ip} default-originate`] : []), ...(n.rr_client ? [`  neighbor ${n.ip} route-reflector-client`] : []));
    L.push(" exit-address-family", "!");
  }
  for (const x of r.routes) L.push(`ip route ${intToIp(x.dst.ip)} ${maskStr(x.dst.len)} ${x.via ? intToIp(x.via) : x.dev === "null" ? "Null0" : x.dev && x.dev !== "internet" ? x.dev : (r.ifaces.find((i) => /inet|internet|up/i.test(i.name)) || r.ifaces[0]).name}`);
  if (r.dropPrivate) L.push("!", "ip access-list extended ISP-BOGON-FILTER", " 10 deny ip 10.0.0.0 0.255.255.255 any", " 20 deny ip 172.16.0.0 0.15.255.255 any", " 30 deny ip 192.168.0.0 0.0.255.255 any", " 40 deny ip 100.64.0.0 0.63.255.255 any", " 1000 permit ip any any");
  L.push("!", "line vty 0 4", " login local", " transport input ssh telnet", "!", "end");
  return L.join("\n");
}
function ospfIfLines(x) {
  const L = [];
  if (x.cost && x.cost !== 10) L.push(` ip ospf cost ${x.cost}`);
  if (x.hello && x.hello !== 10) L.push(` ip ospf hello-interval ${x.hello}`);
  if (x.dead && x.dead !== (x.hello ? x.hello * 4 : 40)) L.push(` ip ospf dead-interval ${x.dead}`);
  if (x.type === "point-to-point") L.push(" ip ospf network point-to-point");
  if (x.mtu_ignore) L.push(" ip ospf mtu-ignore");
  if (x.priority !== undefined && x.priority !== 1) L.push(` ip ospf priority ${x.priority}`);
  if (x.auth && x.auth.type === "md5") L.push(" ip ospf authentication message-digest", ` ip ospf message-digest-key ${x.auth.id || 1} md5 7 ${obscure(x.auth.key)}`);
  else if (x.auth && x.auth.type) L.push(" ip ospf authentication", ` ip ospf authentication-key 7 ${obscure(x.auth.key)}`);
  return L;
}
// IOS shows keys "encrypted"; the lab keeps them readable in the brief or from the partner
function obscure(s) { let h = 2166136261; for (const ch of String(s || "")) h = Math.imul(h ^ ch.charCodeAt(0), 16777619) >>> 0; return (h.toString(16) + (h * 7 >>> 0).toString(16)).toUpperCase().padEnd(16, "0"); }

// ---------------------------------------------------------------- configuration commands
export const IOS_MODES = { "ikev2-proposal": "config-ikev2-proposal", "ikev2-policy": "config-ikev2-policy", "ikev2-keyring": "config-ikev2-keyring", "ikev2-peer": "config-ikev2-keyring-peer", "ikev2-profile": "config-ikev2-profile", isakmp: "config-isakmp", ts: "cfg-crypto-trans", "ipsec-profile": "ipsec-profile", ospf: "config-router", bgp: "config-router", "bgp-af": "config-router-af" };

export function iosConfig(lab, r, m, no, w, rw, changed) {
  const c = () => cryptoOf(r);
  const sub = r.sub;
  const done = () => { changed(lab); return ""; };
  // leaving a sub-mode
  if (sub && w[0] === "exit" || sub && ab(w[0], "exit-address-family", 6)) {
    if (sub.kind === "ikev2-peer") r.sub = { kind: "ikev2-keyring", name: sub.ring };
    else if (sub.kind === "bgp-af") r.sub = { kind: "bgp" };
    else { r.sub = null; r.mode = "config"; }
    return "";
  }
  // global: entering crypto / routing sub-modes
  if (m === "config" && w[0] === "crypto") {
    if (ab(w[1], "ikev2") && ab(w[2], "proposal")) { const n = rw[3]; if (!n) return "% Incomplete command."; if (no) { delete c().v2props[n]; return done(); } c().v2props[n] = c().v2props[n] || { enc: [], integ: [], prf: [], group: [] }; r.mode = "sub"; r.sub = { kind: "ikev2-proposal", name: n }; return "IKEv2 proposal MUST have at least an encryption algorithm, an integrity algorithm and a dh group configured"; }
    if (ab(w[1], "ikev2") && ab(w[2], "policy")) { const n = rw[3]; if (!n) return "% Incomplete command."; if (no) { delete c().v2pols[n]; return done(); } c().v2pols[n] = c().v2pols[n] || { local: [], proposals: [] }; r.mode = "sub"; r.sub = { kind: "ikev2-policy", name: n }; return ""; }
    if (ab(w[1], "ikev2") && ab(w[2], "keyring")) { const n = rw[3]; if (!n) return "% Incomplete command."; if (no) { delete c().keyrings[n]; return done(); } c().keyrings[n] = c().keyrings[n] || { peers: {} }; r.mode = "sub"; r.sub = { kind: "ikev2-keyring", name: n }; return ""; }
    if (ab(w[1], "ikev2") && ab(w[2], "profile")) { const n = rw[3]; if (!n) return "% Incomplete command."; if (no) { delete c().v2profs[n]; return done(); } c().v2profs[n] = c().v2profs[n] || { remote: null, local: null, keyring: "" }; r.mode = "sub"; r.sub = { kind: "ikev2-profile", name: n }; return ""; }
    if (ab(w[1], "isakmp") && ab(w[2], "policy")) { const n = Number(rw[3]); if (!n) return "% Incomplete command."; if (no) { delete c().isakmp[n]; return done(); } c().isakmp[n] = c().isakmp[n] || { enc: "des", hash: "sha", group: "1" }; r.mode = "sub"; r.sub = { kind: "isakmp", name: n }; return ""; }
    if (ab(w[1], "isakmp") && ab(w[2], "key")) {
      // crypto isakmp key [0|6] <key> address <ip>
      let i = 3; if (/^[06]$/.test(rw[i])) i++;
      const key = rw[i], ai = w.indexOf("address");
      if (!key || ai < 0 || !isIp(rw[ai + 1])) return "% Incomplete command.\n(crypto isakmp key <key> address <peer-ip>)";
      c().isakmpKeys = c().isakmpKeys.filter((x) => x.address !== rw[ai + 1]);
      if (!no) c().isakmpKeys.push({ key, address: rw[ai + 1] });
      return done();
    }
    if (ab(w[1], "isakmp") && ab(w[2], "aggressive-mode")) { c().aggressive = !no; return done(); }
    if (ab(w[1], "ipsec") && ab(w[2], "transform-set")) {
      const n = rw[3]; if (!n) return "% Incomplete command.";
      if (no) { delete c().ts[n]; return done(); }
      const esp = rw.slice(4).join(" ").toLowerCase().match(/esp-(aes|gcm)( (128|192|256))?|esp-[a-z0-9-]+/g) || [];
      if (!esp.length && !c().ts[n]) return "% Incomplete command.\n(crypto ipsec transform-set <name> esp-aes 256 esp-sha256-hmac)";
      if (esp.length) c().ts[n] = { esp, mode: (c().ts[n] && c().ts[n].mode) || "tunnel" };
      r.mode = "sub"; r.sub = { kind: "ts", name: n }; changed(lab); return "";
    }
    if (ab(w[1], "ipsec") && ab(w[2], "profile")) { const n = rw[3]; if (!n) return "% Incomplete command."; if (no) { delete c().ipsecProfs[n]; return done(); } c().ipsecProfs[n] = c().ipsecProfs[n] || { ts: "", pfs: null, ikev2: null }; r.mode = "sub"; r.sub = { kind: "ipsec-profile", name: n }; return ""; }
    return "% Supported: crypto ikev2 proposal|policy|keyring|profile <name>, crypto isakmp policy <n> | key <key> address <ip>, crypto ipsec transform-set <name> <transforms>, crypto ipsec profile <name>";
  }
  if (m === "config" && w[0] === "router" && ab(w[1], "ospf")) {
    if (no) { if (r.spec) delete r.spec.ospf; return done(); }
    r.spec = r.spec || {}; r.spec.ospf = r.spec.ospf || { interfaces: [] };
    r.mode = "sub"; r.sub = { kind: "ospf" }; return "";
  }
  if (m === "config" && w[0] === "router" && ab(w[1], "bgp")) {
    const as = Number(rw[2]);
    if (!as) return "% Incomplete command.";
    r.spec = r.spec || {};
    if (no) { if (r.spec.bgp && Number(r.spec.bgp.as) === as) delete r.spec.bgp; return done(); }
    if (r.spec.bgp && Number(r.spec.bgp.as) !== as) return `% BGP is already running; AS is ${r.spec.bgp.as}`;
    r.spec.bgp = r.spec.bgp || { as, neighbors: [], networks: [] };
    r.mode = "sub"; r.sub = { kind: "bgp" }; return "";
  }
  // a tunnel interface (interface TunnelN), created on first use
  if (m === "config" && ab(w[0], "interface", 3) && /^tu(n(n(el?)?)?)?\d+$/i.test(rw.slice(1).join(""))) {
    const n = "Tunnel" + rw.slice(1).join("").replace(/^\D+/, "");
    if (no) { delete c().tunnels[n]; r.routes = r.routes.filter((x) => x.dev !== n); return done(); }
    c().tunnels[n] = c().tunnels[n] || { source: "", dest: "", mode: "gre ip", protection: "", unnumbered: "" };
    r.mode = "if"; r.cfgIf = n; r.cfgTun = true;
    return "";
  }
  // routes out of an interface (a VTI): ip route <net> <mask> TunnelN
  if (m === "config" && w[0] === "ip" && ab(w[1], "route", 2) && rw[4] && /^tu/i.test(rw[4])) {
    const dst = rw[2], mask = rw[3];
    if (!isIp(dst) || !isIp(mask)) return "% Incomplete command.";
    const n = "Tunnel" + rw[4].replace(/^\D+/, "");
    const dp = { ip: ipToInt(dst), len: lenOfMask(mask) };
    r.routes = r.routes.filter((x) => !(x.dst.ip === dp.ip && x.dst.len === dp.len && x.dev === n));
    if (!no) { if (!c().tunnels[n]) return `% Interface ${n} doesn't exist`; r.routes.push({ dst: dp, via: null, dev: n, user: true }); }
    return done();
  }
  if (m === "config" && w[0] === "ip" && ab(w[1], "domain", 3)) { const v = rw[rw.length - 1]; r.domain = no ? "" : v; return ""; }

  // interface configuration: tunnel interfaces and OSPF per interface
  if (m === "if" && r.cfgTun) {
    const t = c().tunnels[r.cfgIf];
    if (ab(w[0], "tunnel") && ab(w[1], "source")) { const i = r.ifaces.find((x) => x.name.toLowerCase() === String(rw[2] || "").toLowerCase()) || r.ifaces.find((x) => x.prefix && intToIp(x.prefix.ip) === rw[2]); if (!no && !i) return "% Invalid source interface"; t.source = no ? "" : i.name; return done(); }
    if (ab(w[0], "tunnel") && ab(w[1], "destination")) { if (!no && !isIp(rw[2])) return "% Incomplete command."; t.dest = no ? "" : rw[2]; return done(); }
    if (ab(w[0], "tunnel") && ab(w[1], "mode")) { t.mode = no ? "gre ip" : rw.slice(2).join(" ").toLowerCase(); return done(); }
    if (ab(w[0], "tunnel") && ab(w[1], "protection")) { const n = rw[rw.length - 1]; if (!no && !c().ipsecProfs[n]) return `% IPSec profile ${n} not found`; t.protection = no ? "" : n; return done(); }
    if (w[0] === "ip" && ab(w[1], "unnumbered")) { t.unnumbered = no ? "" : rw[2]; t.ip = ""; return done(); }
    if (w[0] === "ip" && ab(w[1], "address", 2)) { t.ip = no ? "" : `${rw[2]} ${rw[3]}`; t.unnumbered = ""; return done(); }
    if (ab(w[0], "shutdown", 2)) { t.shut = !no; return done(); }
    if (ab(w[0], "description", 3)) return "";
    return INVALID;
  }
  if (m === "if" && w[0] === "ip" && (ab(w[1], "ospf") || ab(w[1], "mtu"))) {
    const i = r.ifaces.find((x) => x.name === r.cfgIf);
    if (ab(w[1], "mtu")) { i.mtu = no ? 1500 : Number(rw[2]) || 1500; const oi = ospfIf(r, i.name, false); if (oi) oi.mtu = no ? undefined : i.mtu; return done(); }
    const k = w[2] || "";
    if (/^\d+$/.test(k) && w[3] === "area") { if (no) { removeOspfIf(r, i.name); return done(); } ospfIf(r, i.name, true).area = rw[4]; return done(); }
    const oi = ospfIf(r, i.name, !no);
    if (!oi) return "";
    if (ab(k, "cost")) oi.cost = no ? 10 : Number(rw[3]);
    else if (ab(k, "hello-interval")) oi.hello = no ? 10 : Number(rw[3]);
    else if (ab(k, "dead-interval")) oi.dead = no ? undefined : Number(rw[3]);
    else if (ab(k, "network")) oi.type = no ? "broadcast" : /point/.test(w[3] || "") ? "point-to-point" : "broadcast";
    else if (ab(k, "mtu-ignore")) oi.mtu_ignore = !no;
    else if (ab(k, "priority")) oi.priority = no ? 1 : Number(rw[3]);
    else if (ab(k, "message-digest-key")) { if (no) { if (oi.auth) delete oi.auth.key; } else { const kk = rw[rw.length - 1]; oi.auth = { ...(oi.auth || {}), type: "md5", id: Number(rw[3]) || 1, key: kk }; } }
    else if (ab(k, "authentication-key")) { if (no) delete oi.auth; else oi.auth = { type: "text", key: rw[rw.length - 1] }; }
    else if (ab(k, "authentication")) { if (no || w[3] === "null") delete oi.auth; else oi.auth = { ...(oi.auth || {}), type: w[3] && w[3].startsWith("message") ? "md5" : "text" }; }
    else return "% Supported: ip ospf <pid> area <a> | cost | hello-interval | dead-interval | network point-to-point|broadcast | mtu-ignore | priority | authentication [message-digest|null] | message-digest-key <id> md5 <key> | authentication-key <key>";
    return done();
  }

  if (m !== "sub" || !sub) return null;
  const cc = c();
  switch (sub.kind) {
    case "ikev2-proposal": {
      const p = cc.v2props[sub.name];
      if (ab(w[0], "encryption")) { p.enc = no ? [] : rw.slice(1).map((x) => x.toLowerCase()); return done(); }
      if (ab(w[0], "integrity")) { p.integ = no ? [] : rw.slice(1).map((x) => x.toLowerCase()); return done(); }
      if (ab(w[0], "prf")) { p.prf = no ? [] : rw.slice(1).map((x) => x.toLowerCase()); return done(); }
      if (ab(w[0], "group")) { p.group = no ? [] : rw.slice(1); return done(); }
      return "% Supported: encryption aes-cbc-256 aes-cbc-128 aes-gcm-256 ..., integrity sha256 sha1 ..., prf sha384, group 14 19 20";
    }
    case "ikev2-policy": {
      const p = cc.v2pols[sub.name];
      if (ab(w[0], "proposal")) { p.proposals = p.proposals.filter((x) => x !== rw[1]); if (!no) { if (!cc.v2props[rw[1]]) return `% Proposal ${rw[1]} not found`; p.proposals.push(rw[1]); } return done(); }
      if (ab(w[0], "match") && ab(w[1], "address")) { const ip = rw[rw.length - 1]; p.local = p.local.filter((x) => x !== ip); if (!no) p.local.push(ip); return done(); }
      return "% Supported: proposal <name>, match address local <ip>";
    }
    case "ikev2-keyring": {
      if (ab(w[0], "peer")) { const n = rw[1]; if (!n) return "% Incomplete command."; const k = cc.keyrings[sub.name]; if (no) { delete k.peers[n]; return done(); } k.peers[n] = k.peers[n] || { address: isIp(n) ? n : "", psk: "" }; r.sub = { kind: "ikev2-peer", ring: sub.name, name: n }; return ""; }
      return "% Supported: peer <name>";
    }
    case "ikev2-peer": {
      const p = cc.keyrings[sub.ring].peers[sub.name];
      if (ab(w[0], "address")) { p.address = no ? "" : rw[1]; return done(); }
      if (ab(w[0], "pre-shared-key")) { let i = 1; if (/^(local|remote)$/.test(w[i])) i++; if (/^[06]$/.test(rw[i])) i++; p.psk = no ? "" : rw[i] || ""; return done(); }
      return "% Supported: address <ip>, pre-shared-key <key>";
    }
    case "ikev2-profile": {
      const p = cc.v2profs[sub.name];
      if (ab(w[0], "match") && ab(w[1], "identity")) {
        if (no) { p.remote = null; return done(); }
        const t = w[3], v = rw[4];
        if (ab(t, "fqdn")) p.remote = { type: "fqdn", value: v }; else if (ab(t, "address")) p.remote = { type: "address", value: v }; else if (ab(t, "email")) p.remote = { type: "fqdn", value: v }; else return "% match identity remote address <ip> <mask> | fqdn <name>";
        return done();
      }
      if (ab(w[0], "identity") && ab(w[1], "local")) { if (no) { p.local = null; return done(); } p.local = { type: ab(w[2], "fqdn") ? "fqdn" : "address", value: rw[3] }; return done(); }
      if (ab(w[0], "keyring")) { const n = rw[rw.length - 1]; if (!no && !cc.keyrings[n]) return `% Keyring ${n} not found`; p.keyring = no ? "" : n; return done(); }
      if (ab(w[0], "authentication")) return "";
      if (ab(w[0], "lifetime") || ab(w[0], "dpd")) return "";
      return "% Supported: match identity remote address|fqdn, identity local address|fqdn, authentication local|remote pre-share, keyring local <name>";
    }
    case "isakmp": {
      const p = cc.isakmp[sub.name];
      if (ab(w[0], "encryption") || w[0] === "encr") { const v = (w[1] || "des") + (w[2] ? " " + w[2] : ""); p.enc = { aes: "aes-cbc-128", "aes 128": "aes-cbc-128", "aes 192": "aes-cbc-192", "aes 256": "aes-cbc-256", "3des": "3des", des: "des" }[v] || v; return done(); }
      if (ab(w[0], "hash")) { p.hash = w[1] || "sha"; return done(); }
      if (ab(w[0], "group")) { p.group = rw[1]; return done(); }
      if (ab(w[0], "authentication") || ab(w[0], "lifetime")) return "";
      return "% Supported: encryption aes 256|3des, hash sha|sha256|md5, group <n>, authentication pre-share";
    }
    case "ts": { if (ab(w[0], "mode")) { cc.ts[sub.name].mode = w[1] || "tunnel"; return done(); } return "% Supported: mode tunnel|transport"; }
    case "ipsec-profile": {
      const p = cc.ipsecProfs[sub.name];
      if (w[0] === "set" && ab(w[1], "transform-set")) { if (!no && !cc.ts[rw[2]]) return `% Transform set ${rw[2]} not found`; p.ts = no ? "" : rw[2]; return done(); }
      if (w[0] === "set" && ab(w[1], "pfs")) { p.pfs = no ? null : String(rw[2] || "group14").replace(/^group/i, ""); return done(); }
      if (w[0] === "set" && ab(w[1], "ikev2-profile")) { if (!no && !cc.v2profs[rw[2]]) return `% IKEv2 profile ${rw[2]} not found`; p.ikev2 = no ? null : rw[2]; return done(); }
      if (w[0] === "set" && ab(w[1], "security-association")) return "";
      return "% Supported: set transform-set <name>, set pfs group14, set ikev2-profile <name>";
    }
    case "ospf": {
      const o = r.spec.ospf;
      if (ab(w[0], "router-id")) { o.router_id = no ? undefined : rw[1]; return done(); }
      if (ab(w[0], "network")) {
        const net = rw[1], wc = rw[2], area = rw[4];
        if (!isIp(net) || !isIp(wc) || w[3] !== "area") return "% network <address> <wildcard> area <area>";
        const pr = { ip: ipToInt(net), len: lenOfWild(wc) };
        for (const i of r.ifaces.filter((x) => x.prefix && inPrefix(x.prefix.ip, pr))) { if (no) removeOspfIf(r, i.name); else ospfIf(r, i.name, true).area = area; }
        return done();
      }
      if (ab(w[0], "passive-interface")) { const oi = ospfIf(r, rw[1], false); if (oi) oi.passive = !no; return done(); }
      if (ab(w[0], "redistribute")) { if (ab(w[1], "connected")) o.redistribute_connected = !no; else if (ab(w[1], "static")) o.redistribute_static = !no; else return "% redistribute connected|static [subnets]"; return done(); }
      if (ab(w[0], "default-information")) { o.default_originate = !no; return done(); }
      if (ab(w[0], "area")) { const a = rw[1], t = w[2]; for (const x of o.interfaces.filter((y) => String(y.area || "0") === a)) { if (ab(t, "stub") || ab(t, "nssa")) x.area_type = no ? "regular" : ab(t, "stub") ? "stub" : "nssa"; else if (ab(t, "authentication")) { if (no) delete x.auth; else x.auth = { ...(x.auth || {}), type: w[3] && w[3].startsWith("message") ? "md5" : "text" }; } } return done(); }
      if (ab(w[0], "log-adjacency-changes") || ab(w[0], "auto-cost")) return "";
      return "% Supported: router-id, network <net> <wildcard> area <a>, passive-interface <if>, redistribute connected|static, default-information originate, area <a> stub|nssa|authentication";
    }
    case "bgp": case "bgp-af": {
      const b = r.spec.bgp;
      if (ab(w[0], "address-family")) { r.sub = { kind: "bgp-af" }; return ""; }
      if (w[0] === "bgp" && ab(w[1], "router-id")) { b.router_id = no ? undefined : rw[2]; return done(); }
      if (w[0] === "bgp") return "";
      if (ab(w[0], "network")) {
        const net = rw[1], mi = w.indexOf("mask"), mask = mi > 0 ? rw[mi + 1] : null;
        if (!isIp(net)) return "% network <address> mask <mask>";
        const p = `${net}/${mask ? lenOfMask(mask) : 24}`;
        b.networks = (b.networks || []).filter((x) => prefixStr(parsePrefix(x)) !== prefixStr(parsePrefix(p)));
        b.internet = (b.internet || []).filter((x) => prefixStr(parsePrefix(x)) !== prefixStr(parsePrefix(p)));
        if (!no) b.networks.push(p);
        return done();
      }
      if (ab(w[0], "neighbor")) {
        const ip = rw[1];
        if (!isIp(ip)) return "% neighbor <ip> remote-as <as> | password <p> | shutdown | ebgp-multihop [n] | next-hop-self | default-originate | route-reflector-client";
        b.neighbors = b.neighbors || [];
        let n = b.neighbors.find((x) => x.ip === ip);
        const k = w[2] || "";
        if (no && (!k || ab(k, "remote-as"))) { b.neighbors = b.neighbors.filter((x) => x.ip !== ip); return done(); }
        if (ab(k, "remote-as")) { if (!n) { n = { ip, remote_as: Number(rw[3]) }; b.neighbors.push(n); } else n.remote_as = Number(rw[3]); return done(); }
        if (ab(k, "activate")) return "";
        if (!n) return `% Specify remote-as or peer-group commands first`;
        if (ab(k, "password")) n.password = no ? "" : rw[rw.length - 1];
        else if (ab(k, "shutdown")) n.shutdown = !no;
        else if (ab(k, "ebgp-multihop")) n.multihop = no ? false : Number(rw[3]) || 2;
        else if (ab(k, "next-hop-self")) n.next_hop_self = !no;
        else if (ab(k, "default-originate")) n.default_originate = !no;
        else if (ab(k, "route-reflector-client")) n.rr_client = !no;
        else if (ab(k, "update-source") || ab(k, "description") || ab(k, "timers") || ab(k, "send-community")) return "";
        else return INVALID;
        return done();
      }
      return "% Supported: bgp router-id, neighbor <ip> remote-as|password|shutdown|ebgp-multihop|next-hop-self|default-originate|route-reflector-client, network <net> mask <mask>, address-family ipv4";
    }
  }
  return null;
}
function ospfIf(r, name, create) {
  const o = r.spec && r.spec.ospf;
  if (!o) return null;
  o.interfaces = o.interfaces || [];
  let x = o.interfaces.find((y) => y.name === name);
  if (!x && create) { x = { name, area: "0" }; o.interfaces.push(x); }
  return x || null;
}
function removeOspfIf(r, name) { const o = r.spec && r.spec.ospf; if (o) o.interfaces = (o.interfaces || []).filter((y) => y.name !== name); }

export const IOS_CONFIG_HELP = "Crypto: crypto ikev2 proposal|policy|keyring|profile <name>, crypto isakmp policy <n>, crypto isakmp key <key> address <ip>, crypto ipsec transform-set <name> esp-aes 256 esp-sha256-hmac, crypto ipsec profile <name>, interface Tunnel<n> (tunnel source|destination|mode ipsec ipv4|protection ipsec profile, ip unnumbered <if>), ip route <net> <mask> Tunnel<n>\nRouting: router ospf 1 (router-id, network <net> <wildcard> area <a>, passive-interface, redistribute, area <a> stub|authentication), interface: ip ospf cost|hello-interval|dead-interval|network|mtu-ignore|authentication|message-digest-key, ip mtu; router bgp <as> (neighbor <ip> remote-as|password|shutdown|ebgp-multihop|next-hop-self, network <net> mask <mask>)\nOther: ip domain name <name>, exit (one level up)";

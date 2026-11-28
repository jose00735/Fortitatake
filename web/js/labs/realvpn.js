// FortiOS VPN troubleshooting output from the real network: the IKE and IPsec SAs strongSwan holds
// in a FortiGate's namespace (swanctl --list-sas) shown the way the FortiGate commands show them, and
// charon's log turned into the IKE debug stream.

const maskOf = (len) => { const m = len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0; return [24, 16, 8, 0].map((s) => (m >>> s) & 255).join("."); };
const sel = (cidr) => { const [ip, len] = String(cidr || "0.0.0.0/0").split("/"); return `0:${ip}/${maskOf(Number(len ?? 32))}:0`; };

// swanctl --list-sas -> [{name, uid, state, version, me, peer, meId, peerId, alg, age, children: [...]}]
export function parseSas(raw) {
  const out = [];
  let ike = null, child = null;
  for (const line of String(raw || "").split("\n")) {
    let m;
    if ((m = /^([\w.-]+): #(\d+), (\w+), (IKEv\d), (\S+)_([ir])(\*?) (\S+)_([ir])(\*?)/.exec(line))) {
      ike = { name: m[1], uid: Number(m[2]), state: m[3], version: m[4].replace("IKEv", ""), spiI: m[5], spiR: m[8], initiator: m[6] === "i" ? !!m[7] : !!m[10], children: [] };
      out.push(ike); child = null; continue;
    }
    if (!ike) continue;
    if ((m = /^\s{2}local\s+'([^']*)' @ ([\d.]+)\[(\d+)\]/.exec(line))) { ike.meId = m[1]; ike.me = m[2]; ike.mePort = m[3]; continue; }
    if ((m = /^\s{2}remote\s+'([^']*)' @ ([\d.]+)\[(\d+)\]/.exec(line))) { ike.peerId = m[1]; ike.peer = m[2]; ike.peerPort = m[3]; continue; }
    if ((m = /^\s{2}([A-Z0-9_]+-\d+\/\S+)$/.exec(line)) && !child) { ike.alg = m[1]; continue; }
    if ((m = /^\s{2}established (\d+)s ago(?:, rekeying in (\d+)s)?/.exec(line))) { ike.age = Number(m[1]); ike.rekey = Number(m[2] || 0); continue; }
    if ((m = /^\s{2}([\w.-]+): #(\d+), reqid (\d+), (\w+), (\w+), (\S+)/.exec(line))) {
      child = { name: m[1], state: m[4], mode: m[5], alg: m[6], bytesIn: 0, pktsIn: 0, bytesOut: 0, pktsOut: 0 };
      ike.children.push(child); continue;
    }
    if (!child) continue;
    if ((m = /^\s{4}installed (\d+)s ago(?:, rekeying in (\d+)s)?(?:, expires in (\d+)s)?/.exec(line))) { child.age = Number(m[1]); child.rekey = Number(m[2] || 0); child.expires = Number(m[3] || 0); continue; }
    if ((m = /^\s{4}in\s+([0-9a-f]+)(?:_i)?,\s+(\d+) bytes,\s+(\d+) packets/.exec(line))) { child.spiIn = m[1]; child.bytesIn = Number(m[2]); child.pktsIn = Number(m[3]); continue; }
    if ((m = /^\s{4}out\s+([0-9a-f]+)(?:_o)?,\s+(\d+) bytes,\s+(\d+) packets/.exec(line))) { child.spiOut = m[1]; child.bytesOut = Number(m[2]); child.pktsOut = Number(m[3]); continue; }
    if ((m = /^\s{4}local\s+(\S+)/.exec(line))) { child.local = m[1]; continue; }
    if ((m = /^\s{4}remote\s+(\S+)/.exec(line))) { child.remote = m[1]; continue; }
  }
  return out;
}

// the strongSwan names back to the phase1/phase2 names
const live = (sas, name) => sas.filter((x) => x.name === name && x.state === "ESTABLISHED");
const enc = (alg) => String(alg || "").split("/")[0].replace("AES_CBC-", "aes").replace("AES_GCM_16-", "aes-gcm").replace("CHACHA20_POLY1305", "chacha20poly1305").toLowerCase();

export function realSummary(views, sas) {
  return views.map((v) => {
    const s = live(sas, v.conn)[0];
    const ch = s ? s.children.filter((c) => c.state === "INSTALLED") : [];
    const rx = ch.reduce((a, c) => a + c.pktsIn, 0), tx = ch.reduce((a, c) => a + c.pktsOut, 0);
    return `'${v.name}' ${v.remoteGw}:0  selectors(total,up): ${v.p2.length}/${ch.length}  rx(pkt,err): ${rx}/0  tx(pkt,err): ${tx}/${s ? 0 : 1}`;
  }).join("\n");
}

export function realGateways(views, sas, intfOf) {
  const out = [];
  for (const v of views) {
    const s = live(sas, v.conn)[0] || sas.find((x) => x.name === v.conn);
    const ok = s && s.state === "ESTABLISHED";
    out.push(`vd: root/0\nname: ${v.name}\nversion: ${v.ver}\ninterface: ${intfOf(v)} 3\naddr: ${v.local}:500 -> ${v.remoteGw}:500\ncreated: ${s ? s.age || 0 : 0}s ago\nIKE SA: created 1/1  established ${ok ? "1/1" : "0/1"}  time ${ok ? "10/10/10" : "0/0/0"} ms\nIPsec SA: created ${v.p2.length}/${v.p2.length}  established ${s ? s.children.filter((c) => c.state === "INSTALLED").length : 0}/${v.p2.length}  time 0/0/0 ms\n` +
      (ok ? `\n  id/spi: ${s.uid} ${s.spiI}/${s.spiR}\n  direction: ${s.initiator ? "initiator" : "responder"}\n  status: established ${s.age}-${s.age}s ago = 10ms\n  proposal: ${s.alg}\n  child: no\n  peer-id: ${s.peerId}\n  message-id sent/recv: 2/2\n  lifetime/rekey: 86400/${s.rekey || 0}\n` : `\n  status: ${s ? s.state.toLowerCase() : "not established (see the IKE debug)"}\n`));
  }
  return out.join("\n");
}

export function realTunnels(views, sas) {
  const out = ["list all ipsec tunnel in vd 0"];
  for (const v of views) {
    const s = live(sas, v.conn)[0];
    const ch = s ? s.children : [];
    const up = ch.filter((c) => c.state === "INSTALLED");
    const sum = (k) => up.reduce((a, c) => a + c[k], 0);
    out.push("------------------------------------------------------",
      `name=${v.name} ver=${v.ver} serial=1 ${v.local}:0->${v.remoteGw}:0 tun_id=${v.remoteGw} dst_mtu=1500 dpd-link=on weight=1`,
      `bound_if=3 lgwy=static/1 tun=intf mode=auto/1 encap=none/552 options[0228]=frag-rfc  run_state=0 role=primary accept_traffic=1 overlay_id=0`,
      `proxyid_num=${v.p2.length} child_num=0 refcnt=${up.length ? 4 : 2} ilast=1 olast=1 ad=/0`,
      `stat: rxp=${sum("pktsIn")} txp=${sum("pktsOut")} rxb=${sum("bytesIn")} txb=${sum("bytesOut")}`,
      `dpd: mode=on-demand on=1 idle=20000ms retry=3 count=0 seqno=0`, `natt: mode=none draft=0 interval=0 remote_port=0`);
    for (const p of v.p2) {
      const c = up.find((x) => x.name === p.conn);
      out.push(`proxyid=${p.name} proto=0 sa=${c ? 1 : 0} ref=2 serial=1 auto-negotiate`, `  src: ${sel(c ? c.local : p.src)}`, `  dst: ${sel(c ? c.remote : p.dst)}`);
      if (c) out.push(`  SA:  ref=3 options=10226 type=00 soft=0 mtu=1438 expire=${c.expires || 0}/0B replaywin=2048`, `       seqno=${c.pktsOut.toString(16)} esn=0 replaywin_lastseq=${c.pktsIn.toString(16).padStart(8, "0")} qat=0 rekey=0 hash_search_len=1`, `  life: type=01 bytes=0/0 timeout=${c.expires || 0}/43200`, `  dec: spi=${c.spiIn} esp=${enc(c.alg)} key=32 (hidden)`, `  enc: spi=${c.spiOut} esp=${enc(c.alg)} key=32 (hidden)`, `  npu_flag=00 npu_rgwy=${v.remoteGw} npu_lgwy=${v.local} npu_selid=0 dec_npuid=0 enc_npuid=0`);
    }
  }
  return out.join("\n");
}

// "Nov 28 15:00:01 12[IKE] <TDV|1> initiating IKE_SA TDV[1] to 198.51.100.42" -> "ike 0:TDV:1: initiating ..."
export function ikeLogLine(line, names) {
  const m = /^\w{3}\s+\d+\s+[\d:]+\s+\d+\[(\w+)\]\s+(?:<([\w.-]+)\|(\d+)>\s+)?(.*)$/.exec(line);
  if (!m) return null;
  const [, grp, conn, uid, msg] = m;
  if (!["IKE", "CFG", "ENC", "NET", "CHD"].includes(grp)) return null;
  const n = conn ? names[conn] || conn : "";
  return `ike 0${n ? `:${n}` : ""}${uid ? `:${uid}` : ""}: ${msg}`;
}

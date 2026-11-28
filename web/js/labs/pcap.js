// A .pcap built from the simulator's packets, so a wire can be opened in Wireshark even without
// FortiTatake OS: raw IPv4 frames (link type 101) with real headers and checksums, ISAKMP, ESP and
// DHCP payloads shaped like the real thing. On the real network the capture comes from tcpdump instead.
const ip4 = (n) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
const u16 = (n) => [(n >>> 8) & 255, n & 255];
const u32 = (n) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
function csum(bytes) {
  let s = 0;
  for (let i = 0; i < bytes.length; i += 2) s += (bytes[i] << 8) + (bytes[i + 1] || 0);
  while (s >>> 16) s = (s & 0xffff) + (s >>> 16);
  return ~s & 0xffff;
}
const seeded = (seed) => { let x = seed >>> 0 || 1; return () => { x ^= x << 13; x >>>= 0; x ^= x >> 17; x ^= x << 5; x >>>= 0; return x & 255; }; };

function isakmp(p, len) {
  const note = String(p.note || "");
  const v2 = !/main mode|Quick Mode|R-U-THERE|NO-PROPOSAL|INVALID-ID/.test(note);
  const resp = /response|R-U-THERE-ACK|\b[246]\b|Quick Mode 2/.test(note);
  const xchg = v2 ? (/SA_INIT/.test(note) ? 34 : /AUTH/.test(note) ? 35 : 37) : (/Quick/.test(note) ? 32 : /Informational|R-U/.test(note) ? 5 : 2);
  const next = v2 ? (xchg === 34 ? 33 : 46) : (xchg === 2 ? 1 : 8);
  const spiI = [0x8f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78], spiR = xchg === 34 && !resp ? [0, 0, 0, 0, 0, 0, 0, 0] : [0x1d, 0x2c, 0x3b, 0x4a, 0x59, 0x68, 0x77, 0x86];
  const flags = v2 ? (resp ? 0x20 : 0x08) : 0;
  const msgId = xchg === 34 ? 0 : xchg === 35 ? 1 : 2;
  const L = Math.max(28, len);
  const b = [...spiI, ...spiR, next, v2 ? 0x20 : 0x10, xchg, flags, ...u32(msgId), ...u32(L)];
  const r = seeded(L * 31 + xchg);
  while (b.length < L) b.push(r());
  return b;
}
function dhcp(p) {
  const d = p.dhcp || {};
  const type = { Discover: 1, Offer: 2, Request: 3, ACK: 5, NAK: 6 }[d.type] || 1;
  const reply = type === 2 || type === 5;
  const xid = parseInt(d.xid || "1a2b3c4d", 16) >>> 0;
  const mac = [0x00, 0x0c, 0x29, (xid >>> 16) & 255, (xid >>> 8) & 255, xid & 255];
  const b = [reply ? 2 : 1, 1, 6, 0, ...u32(xid), 0, 0, 0x80, 0, 0, 0, 0, 0, ...ip4(reply ? d.yi || 0 : 0), ...ip4(reply ? p.src : 0), 0, 0, 0, 0, ...mac, ...new Array(10).fill(0), ...new Array(64).fill(0), ...new Array(128).fill(0), 0x63, 0x82, 0x53, 0x63, 53, 1, type];
  if (reply) b.push(54, 4, ...ip4(p.src), 51, 4, ...u32(86400), 1, 4, 255, 255, 255, 0);
  if (type === 3 && d.yi) b.push(50, 4, ...ip4(d.yi));
  b.push(255);
  while (b.length < 300) b.push(0);
  return b;
}

export function packetBytes(p) {
  const proto = p.proto;
  let l4 = [];
  if (proto === 1) {
    const pay = new Array(56).fill(0).map((_, i) => (i + 16) & 255);
    l4 = [p.icmpType ?? 8, 0, 0, 0, ...u16(p.icmpId || 1), ...u16(p.seq || 1), ...pay];
    const c = csum(l4); l4[2] = c >> 8; l4[3] = c & 255;
  } else if (proto === 6) {
    const fl = p.flags === "SA" ? 0x12 : p.flags === "A" ? 0x10 : p.flags === "R" ? 0x14 : 0x02;
    l4 = [...u16(p.sport || 0), ...u16(p.dport || 0), ...u32(p.flags === "SA" ? 2214851107 : 3459283734), ...u32(p.flags === "SA" ? 3459283735 : 0), 0x50, fl, ...u16(64240), 0, 0, 0, 0];
    const ph = [...ip4(p.src), ...ip4(p.dst), 0, 6, ...u16(l4.length)];
    const c = csum([...ph, ...l4]); l4[16] = c >> 8; l4[17] = c & 255;
  } else if (proto === 17) {
    let pay;
    if (p.sport === 500 || p.dport === 500 || p.sport === 4500 || p.dport === 4500) pay = isakmp(p, (p.size || 100) - 28);
    else if (p.dhcp || p.dport === 67 || p.dport === 68) pay = dhcp(p);
    else pay = new Array(Math.max(0, (p.size || 40) - 8)).fill(0);
    l4 = [...u16(p.sport || 0), ...u16(p.dport || 0), ...u16(8 + pay.length), 0, 0, ...pay];
    const ph = [...ip4(p.src), ...ip4(p.dst), 0, 17, ...u16(l4.length)];
    const c = csum([...ph, ...l4]) || 0xffff; l4[6] = c >> 8; l4[7] = c & 255;
  } else if (proto === 50) {
    const spi = parseInt(String(p.note || "0x9e8f7a6b").replace(/^0x/, ""), 16) >>> 0;
    const r = seeded(spi);
    l4 = [...u32(spi), ...u32(p.espSeq || 1)];
    while (l4.length < Math.max(24, (p.size || 136) - 20)) l4.push(r());
  } else l4 = new Array(Math.max(0, (p.size || 40) - 20)).fill(0);
  const tot = 20 + l4.length;
  const h = [0x45, 0, ...u16(tot), ...u16((p.ipId || 0x1c46) & 0xffff), 0x40, 0, p.ttl || 64, proto, 0, 0, ...ip4(p.src || 0), ...ip4(p.dst || 0)];
  const c = csum(h); h[10] = c >> 8; h[11] = c & 255;
  return [...h, ...l4];
}

// [{t: ms, pkt}] -> Uint8Array (.pcap, link type 101 = raw IPv4)
export function buildPcap(list) {
  const out = [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 101, 0, 0, 0];
  const le32 = (n) => [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
  let id = 0x1c46;
  for (const { t, pkt } of list) {
    if (!pkt || pkt.src === undefined) continue;
    const bytes = packetBytes({ ...pkt, ipId: id++ });
    const sec = Math.floor(t / 1000), us = Math.floor((t % 1000) * 1000);
    out.push(...le32(sec), ...le32(us), ...le32(bytes.length), ...le32(bytes.length), ...bytes);
  }
  return new Uint8Array(out);
}

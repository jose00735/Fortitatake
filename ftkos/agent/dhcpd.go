package main

// A small DHCP server for FortiGate namespaces (config system dhcp server), so `ipconfig /renew` on a
// lab PC is a real DORA exchange that crosses the wire and shows in the sniffer. One UDP socket per
// served interface (SO_BINDTODEVICE), replies broadcast. Leases are kept in memory per namespace.

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

type dhcpPool struct {
	Intf, Server, Mask, Router string
	Start, End                 uint32
	DNS                        []string
	Lease                      int
	leases                     map[string]uint32 // client MAC -> address
}

var (
	dhcpMu    sync.Mutex
	dhcpConns = map[string][]net.PacketConn{} // ns -> sockets
)

func ip4u(s string) uint32 { ip := net.ParseIP(s).To4(); if ip == nil { return 0 }; return binary.BigEndian.Uint32(ip) }
func u4ip(n uint32) net.IP { b := make(net.IP, 4); binary.BigEndian.PutUint32(b, n); return b }

// dhcp.serve: {ns, pools: [{intf, server, start, end, mask, router, dns: [], lease}]}; an empty list stops it
func dhcpServe(r req) (map[string]any, error) {
	ns := r.str("ns")
	if err := checkNS(ns); err != nil {
		return nil, err
	}
	dhcpStopNS(ns)
	raw, _ := r["pools"].([]any)
	started := []string{}
	failed := []string{}
	for _, x := range raw {
		m, _ := x.(map[string]any)
		s := func(k string) string { v, _ := m[k].(string); return v }
		p := &dhcpPool{Intf: s("intf"), Server: s("server"), Mask: s("mask"), Router: s("router"), Start: ip4u(s("start")), End: ip4u(s("end")), Lease: 86400, leases: map[string]uint32{}}
		if l, ok := m["lease"].(float64); ok && l > 0 {
			p.Lease = int(l)
		}
		if d, ok := m["dns"].([]any); ok {
			for _, v := range d {
				if str, ok := v.(string); ok && net.ParseIP(str) != nil {
					p.DNS = append(p.DNS, str)
				}
			}
		}
		if !nameRe.MatchString(p.Intf) || p.Start == 0 || p.End < p.Start || net.ParseIP(p.Server) == nil {
			failed = append(failed, p.Intf+": bad pool")
			continue
		}
		var conn net.PacketConn
		err := withNetns(ns, func() error {
			lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
				var serr error
				c.Control(func(fd uintptr) {
					syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
					syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
					serr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, p.Intf)
				})
				return serr
			}}
			var err error
			conn, err = lc.ListenPacket(nil, "udp4", "0.0.0.0:67")
			return err
		})
		if err != nil {
			failed = append(failed, p.Intf+": "+err.Error())
			continue
		}
		dhcpMu.Lock()
		dhcpConns[ns] = append(dhcpConns[ns], conn)
		dhcpMu.Unlock()
		go dhcpLoop(conn, p)
		started = append(started, p.Intf)
	}
	return map[string]any{"serving": started, "failed": failed}, nil
}

func dhcpStopNS(ns string) {
	dhcpMu.Lock()
	for _, c := range dhcpConns[ns] {
		c.Close()
	}
	delete(dhcpConns, ns)
	dhcpMu.Unlock()
}

func dhcpStopAll() {
	dhcpMu.Lock()
	all := make([]string, 0, len(dhcpConns))
	for ns := range dhcpConns {
		all = append(all, ns)
	}
	dhcpMu.Unlock()
	for _, ns := range all {
		dhcpStopNS(ns)
	}
}

func dhcpLoop(c net.PacketConn, p *dhcpPool) {
	buf := make([]byte, 1500)
	bc := &net.UDPAddr{IP: net.IPv4bcast, Port: 68}
	for {
		n, _, err := c.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 240 || buf[0] != 1 || binary.BigEndian.Uint32(buf[236:240]) != 0x63825363 {
			continue
		}
		req := append([]byte(nil), buf[:n]...)
		opts := dhcpOpts(req[240:])
		mt := byte(0)
		if v := opts[53]; len(v) == 1 {
			mt = v[0]
		}
		mac := fmt.Sprintf("%x", req[28:34])
		want := uint32(0)
		if v := opts[50]; len(v) == 4 {
			want = binary.BigEndian.Uint32(v)
		}
		if v := binary.BigEndian.Uint32(req[12:16]); want == 0 && v != 0 {
			want = v // ciaddr on a renew
		}
		var reply byte
		switch mt {
		case 1: // DISCOVER
			reply = 2
		case 3: // REQUEST
			reply = 5
		default:
			continue
		}
		ip := p.pick(mac, want)
		if ip == 0 {
			if reply == 5 {
				reply = 6 // NAK
			} else {
				continue
			}
		}
		if reply == 5 {
			p.leases[mac] = ip
		}
		c.WriteTo(p.build(req, reply, ip), bc)
	}
}

func (p *dhcpPool) pick(mac string, want uint32) uint32 {
	inUse := map[uint32]bool{}
	for m, a := range p.leases {
		if m != mac {
			inUse[a] = true
		}
	}
	if want >= p.Start && want <= p.End && !inUse[want] {
		return want
	}
	if a, ok := p.leases[mac]; ok {
		return a
	}
	for a := p.Start; a <= p.End; a++ {
		if !inUse[a] {
			return a
		}
	}
	return 0
}

func (p *dhcpPool) build(req []byte, mt byte, ip uint32) []byte {
	b := make([]byte, 240, 400)
	b[0], b[1], b[2] = 2, 1, 6
	copy(b[4:8], req[4:8])     // xid
	copy(b[10:12], req[10:12]) // flags
	if mt != 6 {
		binary.BigEndian.PutUint32(b[16:20], ip)
	}
	copy(b[20:24], net.ParseIP(p.Server).To4())
	copy(b[28:44], req[28:44]) // chaddr
	binary.BigEndian.PutUint32(b[236:240], 0x63825363)
	b = append(b, 53, 1, mt, 54, 4)
	b = append(b, net.ParseIP(p.Server).To4()...)
	if mt != 6 {
		lease := make([]byte, 4)
		binary.BigEndian.PutUint32(lease, uint32(p.Lease))
		b = append(b, 51, 4)
		b = append(b, lease...)
		if m := net.ParseIP(p.Mask).To4(); m != nil {
			b = append(b, 1, 4)
			b = append(b, m...)
		}
		if rt := net.ParseIP(p.Router).To4(); rt != nil {
			b = append(b, 3, 4)
			b = append(b, rt...)
		}
		if len(p.DNS) > 0 {
			b = append(b, 6, byte(4*len(p.DNS)))
			for _, d := range p.DNS {
				b = append(b, net.ParseIP(d).To4()...)
			}
		}
	}
	b = append(b, 255)
	for len(b) < 300 {
		b = append(b, 0)
	}
	return b
}

func dhcpOpts(b []byte) map[byte][]byte {
	out := map[byte][]byte{}
	for i := 0; i < len(b); {
		t := b[i]
		if t == 255 {
			break
		}
		if t == 0 {
			i++
			continue
		}
		if i+1 >= len(b) {
			break
		}
		l := int(b[i+1])
		if i+2+l > len(b) {
			break
		}
		out[t] = b[i+2 : i+2+l]
		i += 2 + l
	}
	return out
}

// dhcp.client: {ns, intf, request}: one real DORA from a lab PC (busybox udhcpc, which sends from 0.0.0.0
// like any DHCP client). The PC keeps the address the lab gave it; the exchange and its answer are real.
func dhcpClient(r req) (map[string]any, error) {
	ns, intf := r.str("ns"), r.str("intf")
	if err := checkNS(ns); err != nil {
		return nil, err
	}
	if intf == "" {
		intf = "eth0"
	}
	if !nameRe.MatchString(intf) {
		return nil, fmt.Errorf("bad interface %q", intf)
	}
	// the client script does nothing: the PC keeps the address the lab gave it
	script := "/run/ftk/udhcpc-noop.sh"
	os.MkdirAll("/run/ftk", 0o755)
	os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	bin := []string{"udhcpc"}
	if _, err := exec.LookPath("udhcpc"); err != nil {
		bin = []string{"busybox", "udhcpc"}
	}
	args := append(append([]string{"netns", "exec", ns}, bin...), "-i", intf, "-n", "-q", "-f", "-t", "3", "-T", "1", "-A", "1", "-s", script)
	if want := r.str("request"); net.ParseIP(want) != nil {
		args = append(args, "-r", want)
	}
	o, e, code, err := run(12*time.Second, "", append([]string{"ip"}, args...)...)
	text := o + e
	// "got", not "ok": the reply envelope's own "ok" would overwrite it
	res := map[string]any{"got": code == 0 && err == nil && strings.Contains(text, "obtained"), "output": strings.TrimSpace(text)}
	for _, l := range strings.Split(text, "\n") {
		// busybox prints "lease of A obtained from S, lease time N" or "A obtained, lease time N"
		if f := strings.Fields(l); len(f) >= 2 {
			for k := 1; k < len(f); k++ {
				if strings.HasPrefix(f[k], "obtained") && net.ParseIP(f[k-1]) != nil {
					res["address"] = f[k-1]
				}
			}
		}
		if i := strings.Index(l, "lease of "); i >= 0 {
			f := strings.Fields(l[i:])
			if len(f) >= 3 {
				res["address"] = f[2]
			}
			if j := strings.Index(l, "obtained from "); j >= 0 {
				g := strings.Fields(l[j+len("obtained from "):])
				if len(g) > 0 {
					res["server"] = strings.TrimSuffix(g[0], ",")
				}
			}
		}
	}
	return res, nil
}

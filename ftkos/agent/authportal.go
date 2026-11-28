package main

// Firewall authentication for FortiGate namespaces: the captive portal on port 1000 that identity-based
// policies send unauthenticated web traffic to. A successful login adds the client's address to the
// nftables sets of the user groups it qualifies for (with the auth timeout), which the compiled identity
// policies match on. FortiTatake works out which credentials qualify for which groups (local users,
// LDAP/RADIUS directories) and hands the portal that table.

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"
)

type authCred struct {
	User, Pass string
	Groups     []string
	Sets       []string
}

type authPortal struct {
	ns      string
	srv     *http.Server
	creds   []authCred
	allSet  string
	timeout int
	mu      sync.Mutex
	logins  []map[string]any
}

var (
	authMu      sync.Mutex
	authPortals = map[string]*authPortal{}
)

func authStopNS(ns string) {
	authMu.Lock()
	p := authPortals[ns]
	delete(authPortals, ns)
	authMu.Unlock()
	if p != nil && p.srv != nil {
		p.srv.Close()
	}
}

func authStopAll() {
	authMu.Lock()
	all := []string{}
	for ns := range authPortals {
		all = append(all, ns)
	}
	authMu.Unlock()
	for _, ns := range all {
		authStopNS(ns)
	}
}

// auth.serve: {ns, port, all_set, timeout, creds: [{user, pass, groups: [], sets: []}]}; no creds stops it
func authServe(r req) (map[string]any, error) {
	ns := r.str("ns")
	if err := checkNS(ns); err != nil {
		return nil, err
	}
	authStopNS(ns)
	raw, _ := r["creds"].([]any)
	if len(raw) == 0 {
		return map[string]any{"serving": false}, nil
	}
	p := &authPortal{ns: ns, allSet: r.str("all_set"), timeout: int(r.num("timeout", 300))}
	if !nameRe.MatchString(p.allSet) {
		return nil, fmt.Errorf("bad set name")
	}
	strs := func(m map[string]any, k string) []string {
		out := []string{}
		if a, ok := m[k].([]any); ok {
			for _, v := range a {
				if s, ok := v.(string); ok {
					out = append(out, s)
				}
			}
		}
		return out
	}
	for _, x := range raw {
		m, _ := x.(map[string]any)
		u, _ := m["user"].(string)
		pw, _ := m["pass"].(string)
		c := authCred{User: u, Pass: pw, Groups: strs(m, "groups"), Sets: strs(m, "sets")}
		ok := true
		for _, s := range c.Sets {
			if !nameRe.MatchString(s) {
				ok = false
			}
		}
		if ok {
			p.creds = append(p.creds, c)
		}
	}
	port := int(r.num("port", 1000))
	var l net.Listener
	err := withNetns(ns, func() error {
		var err error
		l, err = net.Listen("tcp4", "0.0.0.0:"+strconv.Itoa(port))
		return err
	})
	if err != nil {
		return nil, err
	}
	p.srv = &http.Server{Handler: http.HandlerFunc(p.handle), ReadHeaderTimeout: 5 * time.Second}
	go p.srv.Serve(l)
	authMu.Lock()
	authPortals[ns] = p
	authMu.Unlock()
	return map[string]any{"serving": true, "port": port, "users": len(p.creds)}, nil
}

const portalPage = `<!doctype html><html><head><title>Firewall Authentication</title></head><body>
<h1>Authentication Required</h1><p>Please enter your username and password to continue.</p>
<form method="post" action="/fgtauth"><input type="hidden" name="magic" value="%s">
<label>Username <input name="username"></label><label>Password <input name="password" type="password"></label>
<button type="submit">Continue</button></form></body></html>`

func (p *authPortal) handle(w http.ResponseWriter, r *http.Request) {
	local := ""
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		local, _, _ = net.SplitHostPort(a.String())
	}
	if r.URL.Path != "/fgtauth" {
		// intercepted web traffic: send the browser to the portal
		b := make([]byte, 8)
		rand.Read(b)
		http.Redirect(w, r, fmt.Sprintf("http://%s:1000/fgtauth?%s", local, hex.EncodeToString(b)), http.StatusSeeOther)
		return
	}
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, portalPage, html.EscapeString(r.URL.RawQuery))
		return
	}
	r.ParseForm()
	user, pass := r.PostForm.Get("username"), r.PostForm.Get("password")
	src, _, _ := net.SplitHostPort(r.RemoteAddr)
	var hit *authCred
	for i := range p.creds {
		if strings.EqualFold(p.creds[i].User, user) && p.creds[i].Pass == pass {
			hit = &p.creds[i]
			break
		}
	}
	p.mu.Lock()
	p.logins = append(p.logins, map[string]any{"t": time.Now().Unix(), "src": src, "user": user, "ok": hit != nil})
	p.mu.Unlock()
	w.Header().Set("Content-Type", "text/html")
	if hit == nil {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "<html><body><h1>Authentication Failed</h1><p>Authentication failed. Please try again.</p></body></html>")
		return
	}
	for _, s := range append(append([]string{}, hit.Sets...), p.allSet) {
		exec.Command("ip", "netns", "exec", p.ns, "nft", "add", "element", "ip", "ftk", s, fmt.Sprintf("{ %s timeout %ds }", src, p.timeout)).Run()
	}
	fmt.Fprintf(w, "<html><body><h1>Authentication Successful</h1><p>user=%s groups=%s</p></body></html>", html.EscapeString(hit.User), html.EscapeString(strings.Join(hit.Groups, ",")))
}

// auth.login: {ns, server, port, user, pass}: what a browser on a lab PC does with the portal, over real
// HTTP from that PC's namespace: GET the page, POST the credentials. Returns the exchange.
func authLogin(r req) (map[string]any, error) {
	ns, server := r.str("ns"), r.str("server")
	if err := checkNS(ns); err != nil {
		return nil, err
	}
	if net.ParseIP(server) == nil {
		return nil, fmt.Errorf("bad server address")
	}
	port := int(r.num("port", 1000))
	steps := []string{}
	do := func(method, path, body string) (int, string, error) {
		var conn net.Conn
		err := withNetns(ns, func() error {
			var err error
			conn, err = net.DialTimeout("tcp4", net.JoinHostPort(server, strconv.Itoa(port)), 4*time.Second)
			return err
		})
		if err != nil {
			return 0, "", err
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(6 * time.Second))
		req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\nConnection: close\r\n", method, path, server, port)
		if body != "" {
			req += fmt.Sprintf("Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n", len(body))
		}
		req += "\r\n" + body
		conn.Write([]byte(req))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			return 0, "", err
		}
		defer resp.Body.Close()
		buf := make([]byte, 4096)
		n, _ := resp.Body.Read(buf)
		return resp.StatusCode, string(buf[:n]), nil
	}
	code, page, err := do("GET", "/fgtauth?"+fmt.Sprintf("%x", time.Now().UnixNano()&0xffffffff), "")
	if err != nil {
		return map[string]any{"authed": false, "steps": append(steps, fmt.Sprintf("GET http://%s:%d/fgtauth -> %v", server, port, err)), "error": err.Error()}, nil
	}
	steps = append(steps, fmt.Sprintf("GET http://%s:%d/fgtauth -> %d %s", server, port, code, http.StatusText(code)))
	magic := ""
	if i := strings.Index(page, `name="magic" value="`); i >= 0 {
		rest := page[i+len(`name="magic" value="`):]
		magic = rest[:strings.Index(rest, `"`)]
	}
	form := url.Values{"magic": {magic}, "username": {r.str("user")}, "password": {r.str("pass")}}.Encode()
	code, page, err = do("POST", "/fgtauth", form)
	if err != nil {
		return map[string]any{"authed": false, "steps": append(steps, fmt.Sprintf("POST http://%s:%d/fgtauth -> %v", server, port, err)), "error": err.Error()}, nil
	}
	ok := strings.Contains(page, "Authentication Successful")
	steps = append(steps, fmt.Sprintf("POST http://%s:%d/fgtauth (username=%s) -> %d %s", server, port, r.str("user"), code, http.StatusText(code)))
	return map[string]any{"authed": ok, "steps": steps}, nil // "authed": the reply envelope has its own "ok"
}

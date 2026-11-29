package ftkos

// Debug reports: when FortiTatake OS fails (a boot that never answers, QEMU exiting, a build or test
// job failing, the lab VM dying mid-call) a plain-text report is written to <data>/debug/, with
// everything needed to diagnose it remotely: app and host details, the accelerators tried, the
// builds and their seals, the console log of every boot attempt and the recent engine events.
// The OS screen and the lab view offer the latest one to save or copy. No credentials go in.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

func (m *Manager) debugDir() string { return filepath.Join(m.Dir, "debug") }

// keepConsole saves one boot attempt's console log, so a later attempt doesn't overwrite it
func (m *Manager) keepConsole(accel, build string) {
	b, err := os.ReadFile(filepath.Join(m.Dir, "vm-console.log"))
	if err != nil {
		return
	}
	os.MkdirAll(m.debugDir(), 0o755)
	os.WriteFile(filepath.Join(m.debugDir(), fmt.Sprintf("console-%s-%s.log", filepath.Base(build), accel)), tail(b, 64<<10), 0o644)
}

func tail(b []byte, n int) []byte {
	if len(b) > n {
		return b[len(b)-n:]
	}
	return b
}

// DebugReport writes a report now and returns its path and text.
func (m *Manager) DebugReport(reason string) (string, string) {
	var sb strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&sb, f+"\n", a...) }
	section := func(t string) { w("\n===== %s =====", t) }
	w("FortiTatake OS debug report")
	w("time: %s", time.Now().Format(time.RFC3339))
	w("reason: %s", reason)
	w("app: %s", m.Version)
	w("host: %s/%s (FortiTatake OS arch %s), %d CPUs", runtime.GOOS, runtime.GOARCH, hostArch(), runtime.NumCPU())
	if fileExists("/dev/kvm") {
		if f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err == nil {
			f.Close()
			w("kvm: usable")
		} else {
			w("kvm: present but not usable: %v", err)
		}
	}
	w("qemu: %q", m.qemuPath())
	js := func(v any) string { b, _ := json.MarshalIndent(v, "", "  "); return string(b) }
	section("lab VM")
	// labInfo takes labMu, which the lab's own boot holds while it fails: don't wait for it
	if m.labMu.TryLock() {
		m.labMu.Unlock()
		w("%s", js(m.labInfo()))
	} else {
		w("(starting: the lab VM's boot is what failed)")
	}
	section("job")
	m.mu.Lock()
	if m.job != nil {
		w("%s: done=%v error=%q after %ds", m.job.kind, m.job.done, m.job.err, int(time.Since(m.job.started).Seconds()))
	} else {
		w("(none)")
	}
	evs := append([]Event(nil), m.events...)
	m.mu.Unlock()
	section("builds")
	w("%s", js(m.Builds()))
	for _, d := range []string{"x86_64-generic", "aarch64-generic", "aarch64-tuned"} {
		if b, err := os.ReadFile(filepath.Join(m.Dir, "builds", d, "boot-failed")); err == nil {
			w("%s boot-failed: %s", d, strings.TrimSpace(string(b)))
		}
	}
	section("console of each boot attempt (last 200 lines)")
	logs, _ := filepath.Glob(filepath.Join(m.debugDir(), "console-*.log"))
	if b, err := os.ReadFile(filepath.Join(m.Dir, "vm-console.log")); err == nil {
		w("--- vm-console.log (latest)\n%s", lastLines(string(tail(b, 64<<10)), 200))
	}
	for _, p := range logs {
		b, _ := os.ReadFile(p)
		w("--- %s\n%s", filepath.Base(p), lastLines(string(b), 200))
	}
	section("engine events (last 300)")
	if len(evs) > 300 {
		evs = evs[len(evs)-300:]
	}
	for _, e := range evs {
		t := time.UnixMilli(int64(e.T * 1000)).Format("15:04:05.000")
		if e.Ev == "log" {
			w("%s log  %s", t, e.Line)
		} else {
			b, _ := json.Marshal(e.Data)
			w("%s %-4s %s", t, e.Ev, b)
		}
	}
	if b, err := os.ReadFile(filepath.Join(m.Dir, "report.json")); err == nil {
		section("report.json")
		w("%s", tail(b, 32<<10))
	}
	text := sb.String()
	os.MkdirAll(m.debugDir(), 0o755)
	p := filepath.Join(m.debugDir(), "ftkos-debug-"+time.Now().Format("20060102-150405")+".txt")
	os.WriteFile(p, []byte(text), 0o644)
	// keep the last 10 reports
	old, _ := filepath.Glob(filepath.Join(m.debugDir(), "ftkos-debug-*.txt"))
	sort.Strings(old)
	for len(old) > 10 {
		os.Remove(old[0])
		old = old[1:]
	}
	m.emit("debug", map[string]any{"file": filepath.Base(p), "reason": reason})
	return p, text
}

// latestDebug: the newest report, if any
func (m *Manager) latestDebug() (string, []byte) {
	all, _ := filepath.Glob(filepath.Join(m.debugDir(), "ftkos-debug-*.txt"))
	if len(all) == 0 {
		return "", nil
	}
	sort.Strings(all)
	b, _ := os.ReadFile(all[len(all)-1])
	return filepath.Base(all[len(all)-1]), b
}

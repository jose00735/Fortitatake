package ftkos

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A boot that can't happen writes a debug report, even while the lab's lock is held (as labVM does).
func TestBootFailureWritesDebugReport(t *testing.T) {
	dir := t.TempDir()
	m := &Manager{Dir: dir, Version: "test"}
	m.labMu.Lock()
	done := make(chan struct{})
	go func() { m.Boot(t.Context(), 64); close(done) }()
	<-done
	m.labMu.Unlock()
	all, _ := filepath.Glob(filepath.Join(dir, "debug", "ftkos-debug-*.txt"))
	if len(all) != 1 {
		t.Fatalf("want 1 report, got %d", len(all))
	}
	b, _ := os.ReadFile(all[0])
	if !strings.Contains(string(b), "didn't boot") {
		t.Fatalf("report lacks the reason:\n%s", b)
	}
}

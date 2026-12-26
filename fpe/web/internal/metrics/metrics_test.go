// SPDX-License-Identifier: Apache-2.0
package metrics

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestReadStatusLegacyAndStale(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "enforcement.json")
	now := time.Now().Unix()

	// Fresh legacy status
	if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"updated":%d,"active":12,"limit":8192}`, now)), 0600); err != nil {
		t.Fatal(err)
	}
	r := Reader{StatusPath: path}
	got := r.ReadStatus()
	if got["available"] != true {
		t.Fatalf("expected available=true, got %+v", got)
	}

	// Stale status
	if err := os.WriteFile(path, []byte(fmt.Sprintf(`{"updated":%d,"active":12}`, now-60)), 0600); err != nil {
		t.Fatal(err)
	}
	got = r.ReadStatus()
	if got["available"] != false {
		t.Fatalf("expected available=false for stale status, got %+v", got)
	}
}

func TestReadStatusDemandDrivenWithFakeProc(t *testing.T) {
	dir := t.TempDir()
	proc := filepath.Join(dir, "proc")
	if err := os.MkdirAll(filepath.Join(proc, "4242"), 0755); err != nil {
		t.Fatal(err)
	}
	// /proc/<pid>/stat: pid (comm) state ppid ... field[19] (22nd overall) = starttime = 987654
	statLine := "4242 (fped) S 1 4242 4242 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 987654 0 0\n"
	if err := os.WriteFile(filepath.Join(proc, "4242", "stat"), []byte(statLine), 0600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "enforcement.json")
	now := time.Now().Unix()
	payload := fmt.Sprintf(`{"status_protocol":2,"detailed_trigger":"sigusr1","pid":4242,"pid_start_ticks":987654,"updated":%d,"detailed":true,"active":5}`, now)
	if err := os.WriteFile(path, []byte(payload), 0600); err != nil {
		t.Fatal(err)
	}

	r := Reader{StatusPath: path, ProcRoot: proc}
	got := r.ReadMetrics()
	if got["available"] != true {
		t.Fatalf("expected available=true for matching fped pid/ticks, got %+v", got)
	}

	// Non-detailed status with EPERM from kill (privilege-separated fpe-web -> fped) returns live status.
	staleDetail := fmt.Sprintf(`{"status_protocol":2,"detailed_trigger":"sigusr1","pid":4242,"pid_start_ticks":987654,"updated":%d,"detailed":false,"active":5}`, now-10)
	if err := os.WriteFile(path, []byte(staleDetail), 0600); err != nil {
		t.Fatal(err)
	}
	rEperm := Reader{
		StatusPath: path,
		ProcRoot:   proc,
		signalFn:   func(int, syscall.Signal) error { return syscall.EPERM },
	}
	got = rEperm.ReadMetrics()
	if got["available"] != true {
		t.Fatalf("expected available=true on EPERM for live fped, got %+v", got)
	}

	// ESRCH means daemon exited and must return available=false.
	rEsrch := Reader{
		StatusPath: path,
		ProcRoot:   proc,
		signalFn:   func(int, syscall.Signal) error { return syscall.ESRCH },
	}
	got = rEsrch.ReadMetrics()
	if got["available"] != false {
		t.Fatalf("expected available=false on ESRCH, got %+v", got)
	}

	// Malformed /proc/<pid>/stat ending immediately after ')' must not panic.
	if err := os.WriteFile(filepath.Join(proc, "4242", "stat"), []byte("4242 (fped)"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.procStartTicks(4242); ok {
		t.Fatal("expected malformed stat to return ok=false")
	}
}

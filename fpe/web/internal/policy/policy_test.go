// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStoreReadSaveAndRevisionConflict(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	store := &Store{Path: path}

	// Missing file returns empty starter revision
	got := store.Read()
	if got["error"] != nil {
		t.Fatalf("unexpected read error: %v", got["error"])
	}
	rev := got["revision"].(string)

	// Revision mismatch rejected
	bad := store.Save(`{"rules":[]}`, "wrong-rev")
	if bad["error"] == nil {
		t.Fatal("expected revision conflict error")
	}

	// Valid save succeeds and writes file atomically
	next := `{"rules":[{"name":"voice","priority":10,"dscp":"EF"}]}`
	ok := store.Save(next, rev)
	if ok["error"] != nil {
		t.Fatalf("unexpected save error: %v", ok["error"])
	}
	if ok["revision"] != next {
		t.Fatalf("unexpected revision: %v", ok["revision"])
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != next {
		t.Fatalf("saved file mismatch: err=%v data=%q", err, string(data))
	}
	if _, err := os.Stat(path + ".pre-priority"); err != nil {
		t.Fatalf("expected .pre-priority backup to be created: %v", err)
	}
}

func TestStoreValidatorRejectsInvalid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	store := &Store{Path: path, FpedBinary: "/bin/false"}

	rev := store.Read()["revision"].(string)
	res := store.Save(`{"rules":[]}`, rev)
	if res["error"] == nil {
		t.Fatal("expected validator failure to reject policy")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("policy file should not be created when validator fails")
	}
}

func TestSaveThreeStateActivation(t *testing.T) {
	dir := t.TempDir()
	polPath := filepath.Join(dir, "policy.json")
	validA := `{"version":2,"rules":[]}`
	validB := `{"version":2,"rules":[{"name":"r1","priority":10,"dscp":46,"match":"all","when":[{"path":"/category","op":"ieq","value":"VoIP"}]}]}`

	// 1. Successful reload when identity changes from previous instance
	calls := 0
	store := &Store{
		Path:          polPath,
		ReloadCmd:     "true",
		probeInterval: time.Millisecond,
		StatusProbe: func() (bool, string) {
			calls++
			if calls == 1 {
				return true, "100:500"
			}
			return true, "105:600"
		},
	}
	res := store.Save(validA, `{"rules":[]}`)
	if res["saved"] != true || res["activated"] != true || res["applied"] != true || res["running"] != true {
		t.Fatalf("unexpected success save response: %+v", res)
	}
	if res["activation_error"] != nil {
		t.Fatalf("unexpected activation_error: %+v", res)
	}

	// 2. Reload exits 0 but fped fails to report healthy status
	store.StatusProbe = func() (bool, string) { return false, "" }
	res = store.Save(validB, validA)
	if res["saved"] != true || res["activated"] != false || res["applied"] != false || res["running"] != false {
		t.Fatalf("unexpected unhealthy-after-reload response: %+v", res)
	}
	if errMsg, _ := res["activation_error"].(string); !strings.Contains(errMsg, "healthy status") {
		t.Fatalf("expected healthy status activation_error, got %#v", res["activation_error"])
	}

	// 3. Reload exits 0 but fped stays on the previous PID/start_ticks identity
	store.StatusProbe = func() (bool, string) { return true, "100:500" }
	res = store.Save(validA, validB)
	if res["saved"] != true || res["activated"] != false || res["applied"] != false || res["running"] != true {
		t.Fatalf("unexpected stale-identity response: %+v", res)
	}
	if errMsg, _ := res["activation_error"].(string); !strings.Contains(errMsg, "previous instance") {
		t.Fatalf("expected previous instance activation_error, got %#v", res["activation_error"])
	}

	// 4. Failed reload while daemon is still running
	store.ReloadCmd = "echo 'polkit denied' >&2; exit 1"
	res = store.Save(validB, validA)
	if res["saved"] != true || res["activated"] != false || res["applied"] != false || res["running"] != true {
		t.Fatalf("unexpected failed-reload (running) response: %+v", res)
	}
	if errMsg, _ := res["activation_error"].(string); !strings.Contains(errMsg, "polkit denied") {
		t.Fatalf("expected polkit denied activation_error, got %#v", res["activation_error"])
	}

	// 5. Failed reload while daemon is stopped
	store.StatusProbe = func() (bool, string) { return false, "" }
	res = store.Save(validA, validB)
	if res["saved"] != true || res["activated"] != false || res["running"] != false || res["activation_error"] == nil {
		t.Fatalf("unexpected failed-reload (stopped) response: %+v", res)
	}

	// 6. No reload command configured
	store.ReloadCmd = ""
	res = store.Save(validB, validA)
	if res["saved"] != true || res["activated"] != false || res["running"] != false {
		t.Fatalf("unexpected no-reload response: %+v", res)
	}
	if errMsg, _ := res["activation_error"].(string); !strings.Contains(errMsg, "restart fped") {
		t.Fatalf("expected restart guidance activation_error, got %#v", res["activation_error"])
	}

	// 7. Invalid JSON rejected without overwriting saved file
	before, err := os.ReadFile(polPath)
	if err != nil {
		t.Fatal(err)
	}
	bad := store.Save("{invalid", validB)
	if bad["error"] == nil {
		t.Fatalf("expected error on invalid JSON: %+v", bad)
	}
	after, _ := os.ReadFile(polPath)
	if string(before) != string(after) {
		t.Fatalf("policy file changed after invalid JSON save")
	}
}

func TestSaveBackupExclusiveTempCleanupAndCancel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.json")
	backup := path + ".pre-priority"
	noPrio := `{"rules":[{"name":"r1","dscp":46}]}`
	withPrio := `{"rules":[{"name":"r1","priority":10,"dscp":46}]}`

	if err := os.WriteFile(path, []byte(noPrio), 0644); err != nil {
		t.Fatal(err)
	}
	// Pre-existing backup symlink must not be overwritten or followed.
	target := filepath.Join(dir, "victim")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, backup); err != nil {
		t.Fatal(err)
	}
	store := &Store{Path: path}
	res := store.Save(withPrio, noPrio)
	if res["error"] != nil {
		t.Fatalf("expected save to succeed when backup already exists: %+v", res)
	}
	victim, err := os.ReadFile(target)
	if err != nil || string(victim) != "keep" {
		t.Fatalf("backup symlink target was modified: %q err=%v", victim, err)
	}
	// No leftover .policy.*.tmp files.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".policy.") {
			t.Fatalf("leftover temp file: %s", e.Name())
		}
	}

	// Failed validation cleans up temp file.
	badStore := &Store{Path: path, FpedBinary: "/bin/false"}
	if bad := badStore.Save(noPrio, withPrio); bad["error"] == nil {
		t.Fatal("expected validation error")
	}
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".policy.") {
			t.Fatalf("leftover temp file after validation failure: %s", e.Name())
		}
	}

	// Canceled context aborts SaveContext cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if cres := store.SaveContext(ctx, noPrio, withPrio); cres["error"] == nil {
		t.Fatalf("expected canceled SaveContext error, got %+v", cres)
	}
}

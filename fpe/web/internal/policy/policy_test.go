// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"os"
	"path/filepath"
	"testing"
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

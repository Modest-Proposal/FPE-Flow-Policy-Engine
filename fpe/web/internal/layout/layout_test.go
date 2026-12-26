// SPDX-License-Identifier: Apache-2.0
package layout

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStoreSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	store := Store{Dir: dir}
	res := store.Save("live", `{"columns":["app","dscp"]}`)
	if res["error"] != nil {
		t.Fatalf("unexpected error: %v", res["error"])
	}
	fi, err := os.Stat(filepath.Join(dir, "live.json"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("expected mode 0600, got %04o", fi.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected no leftover temp files, entries=%v err=%v", entries, err)
	}
	defs := store.Defaults()
	pages := defs["pages"].(map[string]any)
	if pages["live"] == nil {
		t.Fatal("expected saved live layout")
	}
	if errRes := store.Save("bogus", `{}`); errRes["error"] == nil {
		t.Fatal("expected error for invalid page")
	}
	if errRes := store.Save("live", `[1,2,3]`); errRes["error"] == nil {
		t.Fatal("expected error for non-object JSON")
	}
}

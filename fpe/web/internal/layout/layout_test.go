// SPDX-License-Identifier: Apache-2.0
package layout

import "testing"

func TestStoreSaveAndLoad(t *testing.T) {
	store := Store{Dir: t.TempDir()}
	res := store.Save("live", `{"columns":["app","dscp"]}`)
	if res["error"] != nil {
		t.Fatalf("unexpected error: %v", res["error"])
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

// SPDX-License-Identifier: Apache-2.0
package layout

import (
	"encoding/json"
	"os"
	"path/filepath"
)

const MaxBytes = 16384

var validPages = map[string]bool{
	"live":     true,
	"rules":    true,
	"device":   true,
	"review":   true,
	"settings": true,
	"help":     true,
}

type Store struct {
	Dir string
}

func (s Store) Defaults() map[string]any {
	pages := map[string]any{}
	if s.Dir == "" {
		return map[string]any{"pages": pages}
	}
	for page := range validPages {
		data, err := os.ReadFile(filepath.Join(s.Dir, page+".json"))
		if err != nil || len(data) == 0 || len(data) > MaxBytes {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(data, &obj); err == nil && obj != nil {
			pages[page] = obj
		}
	}
	return map[string]any{"pages": pages}
}

func (s Store) Save(page, rawLayout string) map[string]any {
	if !validPages[page] || len(rawLayout) == 0 || len(rawLayout) > MaxBytes {
		return map[string]any{"error": "Invalid page or layout. Layouts support up to 16 KiB."}
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(rawLayout), &obj); err != nil || obj == nil {
		return map[string]any{"error": "Expected a JSON object for the page layout."}
	}
	if s.Dir == "" {
		return map[string]any{"error": "Layout storage directory is not configured."}
	}
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return map[string]any{"error": "Could not create layout defaults directory."}
	}
	target := filepath.Join(s.Dir, page+".json")
	tmp, err := os.CreateTemp(s.Dir, "."+page+".*.tmp")
	if err != nil {
		return map[string]any{"error": "Could not save page defaults."}
	}
	pending := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(pending)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return map[string]any{"error": "Could not save page defaults."}
	}
	if _, err := tmp.Write([]byte(rawLayout)); err != nil {
		_ = tmp.Close()
		return map[string]any{"error": "Could not save page defaults."}
	}
	if err := tmp.Close(); err != nil {
		return map[string]any{"error": "Could not save page defaults."}
	}
	if err := os.Rename(pending, target); err != nil {
		return map[string]any{"error": "Could not save page defaults."}
	}
	cleanup = false
	return map[string]any{"layout": obj}
}

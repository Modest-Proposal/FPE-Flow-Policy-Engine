// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

const MaxPolicyBytes = 65536

// Store manages reading, validating, and atomically saving policy.json.
type Store struct {
	Path       string
	FpedBinary string
	ReloadCmd  string
	mu         sync.Mutex
}

func (s *Store) Read() map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readLocked()
}

func (s *Store) readLocked() map[string]any {
	if s.Path == "" {
		return map[string]any{"error": "Policy file path is not configured."}
	}
	data, err := os.ReadFile(s.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			empty := `{"rules":[]}`
			return map[string]any{"policy": empty, "revision": empty}
		}
		return map[string]any{"error": "Could not read the saved policy."}
	}
	if len(data) > MaxPolicyBytes {
		return map[string]any{"error": "Could not read the saved policy."}
	}
	text := string(data)
	return map[string]any{"policy": text, "revision": text}
}

func (s *Store) Save(newPolicy, revision string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()

	current := s.readLocked()
	if current["error"] != nil {
		return current
	}
	if revision != current["revision"] {
		return map[string]any{"error": "The policy changed on disk. Reload Rules before saving."}
	}
	if len(newPolicy) == 0 || len(newPolicy) > MaxPolicyBytes {
		return map[string]any{"error": "The policy must be between 1 and 65536 bytes."}
	}

	var prevDoc, nextDoc struct {
		Rules []struct {
			Priority any `json:"priority"`
		} `json:"rules"`
	}
	if err := json.Unmarshal([]byte(newPolicy), &nextDoc); err != nil {
		return map[string]any{"error": "The policy must be valid JSON."}
	}
	_ = json.Unmarshal([]byte(current["policy"].(string)), &prevDoc)

	dir := filepath.Dir(s.Path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return map[string]any{"error": "Could not create policy directory."}
	}
	pending := s.Path + ".next"
	if err := os.WriteFile(pending, []byte(newPolicy), 0644); err != nil {
		_ = os.Remove(pending)
		return map[string]any{"error": "Could not write candidate policy."}
	}

	if s.FpedBinary != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cmd := exec.CommandContext(ctx, s.FpedBinary, "--check-policy", pending)
		err := cmd.Run()
		cancel()
		if err != nil {
			_ = os.Remove(pending)
			return map[string]any{"error": "FPE rejected the policy. Check for duplicate names, empty conditions or excessive nesting."}
		}
	}

	hasPriority := func(rules []struct {
		Priority any `json:"priority"`
	}) bool {
		return len(rules) > 0 && rules[0].Priority != nil
	}
	backup := s.Path + ".pre-priority"
	if !hasPriority(prevDoc.Rules) && hasPriority(nextDoc.Rules) {
		if _, err := os.Stat(backup); errors.Is(err, os.ErrNotExist) {
			if err := os.WriteFile(backup, []byte(current["policy"].(string)), 0644); err != nil {
				_ = os.Remove(pending)
				_ = os.Remove(backup)
				return map[string]any{"error": "Could not back up the policy before adding priorities."}
			}
		}
	}

	if err := os.Rename(pending, s.Path); err != nil {
		_ = os.Remove(pending)
		return map[string]any{"error": "Could not save the policy."}
	}

	applied := false
	running := false
	if s.ReloadCmd != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		cmd := exec.CommandContext(ctx, "/bin/sh", "-c", s.ReloadCmd)
		if err := cmd.Run(); err == nil {
			applied = true
			running = true
		}
		cancel()
	}

	return map[string]any{
		"revision": newPolicy,
		"applied":  applied,
		"running":  running,
	}
}

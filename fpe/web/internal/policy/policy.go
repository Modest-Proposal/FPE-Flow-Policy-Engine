// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const MaxPolicyBytes = 65536

// Store manages reading, validating, and atomically saving policy.json.
type Store struct {
	Path          string
	FpedBinary    string
	ReloadCmd     string
	StatusProbe   func() (running bool, identity string)
	probeInterval time.Duration
	mu            sync.Mutex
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

func (s *Store) probeStatus() (bool, string) {
	if s.StatusProbe == nil {
		return false, ""
	}
	return s.StatusProbe()
}

func summarizeReloadError(out []byte, err error) string {
	msg := strings.TrimSpace(string(out))
	if msg == "" && err != nil {
		msg = err.Error()
	}
	if len(msg) > 240 {
		msg = msg[:240]
	}
	return msg
}

func (s *Store) Save(newPolicy, revision string) map[string]any {
	return s.SaveContext(context.Background(), newPolicy, revision)
}

func (s *Store) SaveContext(ctx context.Context, newPolicy, revision string) map[string]any {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return map[string]any{"error": "Policy save canceled."}
	}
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
	tmp, err := os.CreateTemp(dir, ".policy.*.tmp")
	if err != nil {
		return map[string]any{"error": "Could not write candidate policy."}
	}
	pending := tmp.Name()
	cleanupPending := true
	defer func() {
		if cleanupPending {
			_ = os.Remove(pending)
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return map[string]any{"error": "Could not write candidate policy."}
	}
	if _, err := tmp.Write([]byte(newPolicy)); err != nil {
		_ = tmp.Close()
		return map[string]any{"error": "Could not write candidate policy."}
	}
	if err := tmp.Close(); err != nil {
		return map[string]any{"error": "Could not write candidate policy."}
	}

	if s.FpedBinary != "" {
		checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		cmd := exec.CommandContext(checkCtx, s.FpedBinary, "--check-policy", pending)
		err := cmd.Run()
		checkErr := checkCtx.Err()
		cancel()
		if checkErr != nil && ctx.Err() != nil {
			return map[string]any{"error": "Policy validation canceled."}
		}
		if err != nil {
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
		bf, err := os.OpenFile(backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err == nil {
			_, werr := bf.Write([]byte(current["policy"].(string)))
			cerr := bf.Close()
			if werr != nil || cerr != nil {
				_ = os.Remove(backup)
				return map[string]any{"error": "Could not back up the policy before adding priorities."}
			}
		} else if !errors.Is(err, os.ErrExist) {
			return map[string]any{"error": "Could not back up the policy before adding priorities."}
		}
	}

	if err := os.Chmod(pending, 0664); err != nil {
		return map[string]any{"error": "Could not save the policy."}
	}
	if err := os.Rename(pending, s.Path); err != nil {
		return map[string]any{"error": "Could not save the policy."}
	}
	cleanupPending = false

	activated := false
	running := false
	activationError := ""
	prevRunning, prevID := s.probeStatus()
	if s.ReloadCmd != "" {
		reloadCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		cmd := exec.CommandContext(reloadCtx, "/bin/sh", "-c", s.ReloadCmd)
		out, err := cmd.CombinedOutput()
		cancel()
		if err == nil {
			if s.StatusProbe == nil {
				activated = true
				running = true
			} else {
				interval := s.probeInterval
				if interval <= 0 {
					interval = 100 * time.Millisecond
				}
				for attempt := 0; attempt < 25; attempt++ {
					if attempt > 0 {
						timer := time.NewTimer(interval)
						select {
						case <-timer.C:
						case <-ctx.Done():
							timer.Stop()
							activationError = "Policy saved, but reload verification was canceled."
							running, _ = s.probeStatus()
							attempt = 25
						}
						if activationError != "" {
							break
						}
					}
					curRunning, curID := s.probeStatus()
					if curRunning && (!prevRunning || prevID == "" || curID != prevID) {
						activated = true
						running = true
						break
					}
				}
				if !activated && activationError == "" {
					running, _ = s.probeStatus()
					if !running {
						activationError = "Reload command exited successfully, but fped did not report healthy status."
					} else {
						activationError = "Reload command exited successfully, but fped is still running the previous instance."
					}
				}
			}
		} else {
			activationError = summarizeReloadError(out, err)
			running, _ = s.probeStatus()
		}
	} else {
		activationError = "Live reload command is not configured; restart fped to activate the saved policy."
		running, _ = s.probeStatus()
	}

	resp := map[string]any{
		"revision":  newPolicy,
		"saved":     true,
		"activated": activated,
		"applied":   activated,
		"running":   running,
	}
	if activationError != "" {
		resp["activation_error"] = activationError
	}
	return resp
}

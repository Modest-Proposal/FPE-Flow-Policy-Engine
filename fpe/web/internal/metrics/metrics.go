// SPDX-License-Identifier: Apache-2.0
package metrics

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const MaxStatusBytes = 32768

// Reader reads fped's enforcement.json status file and triggers SIGUSR1 when needed.
type Reader struct {
	StatusPath string
	Fallback   string
	ProcRoot   string
	signalFn   func(int, syscall.Signal) error
}

func (r Reader) procRoot() string {
	if r.ProcRoot != "" {
		return r.ProcRoot
	}
	return "/proc"
}

func (r Reader) resolvePath() string {
	if r.StatusPath != "" {
		if _, err := os.Lstat(r.StatusPath); err == nil {
			return r.StatusPath
		}
	}
	if r.Fallback != "" {
		if _, err := os.Lstat(r.Fallback); err == nil {
			return r.Fallback
		}
	}
	return r.StatusPath
}

func (r Reader) parseFile(path string) map[string]any {
	if path == "" {
		return nil
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > MaxStatusBytes {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) > MaxStatusBytes {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		return nil
	}
	return obj
}

func intField(m map[string]any, key string) (int64, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	f, ok := v.(float64)
	if !ok {
		return 0, false
	}
	return int64(f), true
}

func isDemandDriven(status map[string]any) bool {
	proto, ok := intField(status, "status_protocol")
	if !ok || proto != 2 {
		return false
	}
	trig, _ := status["detailed_trigger"].(string)
	return trig == "sigusr1"
}

func (r Reader) procStartTicks(pid int64) (int64, bool) {
	if pid <= 0 {
		return 0, false
	}
	raw, err := os.ReadFile(fmt.Sprintf("%s/%d/stat", r.procRoot(), pid))
	if err != nil {
		return 0, false
	}
	s := string(raw)
	lparen := strings.IndexByte(s, '(')
	rparen := strings.LastIndexByte(s, ')')
	if lparen < 0 || rparen <= lparen || rparen+2 > len(s) || s[lparen+1:rparen] != "fped" {
		return 0, false
	}
	fields := strings.Fields(strings.TrimSpace(s[rparen+2:]))
	if len(fields) <= 19 || fields[0] == "Z" || fields[0] == "X" {
		return 0, false
	}
	ticks, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil || ticks <= 0 {
		return 0, false
	}
	return ticks, true
}

func (r Reader) liveIdentity(status map[string]any) bool {
	if !isDemandDriven(status) {
		return false
	}
	pid, ok1 := intField(status, "pid")
	ticks, ok2 := intField(status, "pid_start_ticks")
	if !ok1 || !ok2 || pid <= 0 || ticks <= 0 {
		return false
	}
	actual, ok := r.procStartTicks(pid)
	return ok && actual == ticks
}

func sameIdentity(a, b map[string]any) bool {
	if !isDemandDriven(a) || !isDemandDriven(b) {
		return false
	}
	p1, ok1 := intField(a, "pid")
	p2, ok2 := intField(b, "pid")
	t1, ok3 := intField(a, "pid_start_ticks")
	t2, ok4 := intField(b, "pid_start_ticks")
	return ok1 && ok2 && ok3 && ok4 && p1 == p2 && t1 == t2
}

// ReadStatus returns the current status without sending SIGUSR1.
func (r Reader) ReadStatus() map[string]any {
	path := r.resolvePath()
	status := r.parseFile(path)
	if status == nil {
		return map[string]any{"available": false}
	}
	updated, ok := intField(status, "updated")
	if !ok {
		return map[string]any{"available": false}
	}
	if isDemandDriven(status) {
		if r.liveIdentity(status) {
			return map[string]any{"available": true, "status": status}
		}
		return map[string]any{"available": false}
	}
	now := time.Now().Unix()
	if updated <= now && updated >= now-8 {
		return map[string]any{"available": true, "status": status}
	}
	return map[string]any{"available": false}
}

// ReadMetrics returns detailed enforcement metrics, triggering SIGUSR1 if needed.
func (r Reader) ReadMetrics() map[string]any {
	path := r.resolvePath()
	status := r.parseFile(path)
	if status == nil {
		return map[string]any{"available": false}
	}
	updated, ok := intField(status, "updated")
	if !ok {
		return map[string]any{"available": false}
	}
	now := time.Now().Unix()
	if !isDemandDriven(status) {
		if updated <= now && updated >= now-8 {
			return map[string]any{"available": true, "status": status}
		}
		return map[string]any{"available": false}
	}
	if !r.liveIdentity(status) {
		return map[string]any{"available": false}
	}
	wasDetailed, _ := status["detailed"].(bool)
	if wasDetailed && updated <= now && updated >= now-1 {
		return map[string]any{"available": true, "status": status}
	}

	pid, _ := intField(status, "pid")
	beforeInfo, _ := os.Stat(path)
	killFn := r.signalFn
	if killFn == nil {
		killFn = syscall.Kill
	}
	err := killFn(int(pid), syscall.SIGUSR1)
	if err == syscall.EPERM {
		// In privilege-separated deployments fpe-web cannot signal fped, so return the live verified status.
		return map[string]any{"available": true, "status": status}
	}
	if err == nil {
		for attempt := 0; attempt < 16; attempt++ {
			time.Sleep(25 * time.Millisecond)
			next := r.parseFile(path)
			nextInfo, _ := os.Stat(path)
			if next == nil || !sameIdentity(status, next) {
				continue
			}
			nextDetailed, _ := next["detailed"].(bool)
			nextUpdated, ok := intField(next, "updated")
			if !nextDetailed || !ok {
				continue
			}
			changed := nextUpdated != updated || !wasDetailed ||
				(beforeInfo != nil && nextInfo != nil && !os.SameFile(beforeInfo, nextInfo))
			if changed {
				now = time.Now().Unix()
				if nextUpdated <= now && nextUpdated >= now-8 && r.liveIdentity(next) {
					return map[string]any{"available": true, "status": next}
				}
			}
		}
	}
	return map[string]any{"available": false}
}

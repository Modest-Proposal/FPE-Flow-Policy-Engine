// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"fpe-web/internal/auth"
	"fpe-web/internal/flows"
	"fpe-web/internal/layout"
	"fpe-web/internal/metrics"
	"fpe-web/internal/policy"
	"fpe-web/internal/queues"
)

func postRPC(t *testing.T, h http.Handler, object, method string, params map[string]any) map[string]any {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"object": object,
		"method": method,
		"params": params,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/rpc", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-FPE-RPC", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("RPC %s:%s returned HTTP %d: %s", object, method, rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("RPC %s:%s invalid JSON: %v", object, method, err)
	}
	return out
}

func TestRoutesAndCoreRPCs(t *testing.T) {
	dir := t.TempDir()
	h := NewHandler(Config{
		Version: "0.2.2-test",
		Flows:   flows.Client{SocketPath: filepath.Join(dir, "missing.sock")},
		Policy:  &policy.Store{Path: filepath.Join(dir, "policy.json")},
		Metrics: metrics.Reader{StatusPath: filepath.Join(dir, "missing.json")},
		Queues:  queues.Reader{TcBinary: "/nonexistent/tc"},
		Layout:  layout.Store{Dir: filepath.Join(dir, "layouts")},
	})

	// SPA shell routes
	for _, route := range []string{"/", "/liveflows", "/rules", "/queues", "/settings"} {
		req := httptest.NewRequest(http.MethodGet, route, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "luci-shim.js") {
			t.Fatalf("route %s failed: code=%d", route, rec.Code)
		}
	}

	// Embedded static shim
	req := httptest.NewRequest(http.MethodGet, "/static/luci-shim.js", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "window.E") {
		t.Fatalf("expected luci-shim.js, got code=%d", rec.Code)
	}

	// Versions RPC
	vers := postRPC(t, h, "luci.fpe", "versions", nil)
	if vers["versions"].(map[string]any)["fpe-web"] != "0.2.2-test" {
		t.Fatalf("unexpected versions: %+v", vers)
	}

	// Policy read + save RPC
	pol := postRPC(t, h, "luci.fpe", "policy", nil)
	rev := pol["revision"].(string)
	saved := postRPC(t, h, "luci.fpe", "save_policy", map[string]any{
		"policy":   `{"rules":[{"name":"test","dscp":"EF"}]}`,
		"revision": rev,
	})
	if saved["error"] != nil {
		t.Fatalf("save_policy failed: %+v", saved)
	}

	// Layout defaults save + read
	if res := postRPC(t, h, "luci.fpe", "save_layout_default", map[string]any{
		"page":   "rules",
		"layout": `{"compact":true}`,
	}); res["error"] != nil {
		t.Fatalf("save_layout_default failed: %+v", res)
	}
	defs := postRPC(t, h, "luci.fpe", "layout_defaults", nil)
	if defs["pages"].(map[string]any)["rules"] == nil {
		t.Fatalf("expected saved rules layout: %+v", defs)
	}

	// Settings RPC
	settings := postRPC(t, h, "luci.fpe", "settings", nil)
	if settings["config"] == nil || settings["state"] == nil || settings["readiness"] == nil {
		t.Fatalf("expected settings config, state, and readiness: %+v", settings)
	}

	// Flows RPC (disabled when socket missing)
	fl := postRPC(t, h, "luci.fpe", "flows", map[string]any{"feed": "active"})
	if fl["state"] != "disabled" {
		t.Fatalf("expected disabled flows state, got %+v", fl)
	}
}

func TestStandaloneSettingsEffectiveAndUnavailable(t *testing.T) {
	dir := t.TempDir()
	statusPath := filepath.Join(dir, "enforcement.json")
	writeStatus := func(payload map[string]any) {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statusPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}

	makeHandler := func() http.Handler {
		return NewHandler(Config{
			Version: "0.2.5-test",
			Flows:   flows.Client{SocketPath: filepath.Join(dir, "flows.sock")},
			Policy:  &policy.Store{Path: filepath.Join(dir, "policy.json")},
			Metrics: metrics.Reader{StatusPath: statusPath, ProcRoot: filepath.Join(dir, "proc")},
			Queues:  queues.Reader{TcBinary: "/nonexistent/tc"},
			Layout:  layout.Store{Dir: filepath.Join(dir, "layouts")},
		})
	}

	// 1. Disconnected / missing status file: must not fabricate placeholder defaults.
	h := makeHandler()
	missing := postRPC(t, h, "luci.fpe", "settings", nil)
	cfgMissing := missing["config"].(map[string]any)["fpe"].(map[string]any)
	stateMissing := missing["state"].(map[string]any)["fpe"].(map[string]any)
	rtMissing := stateMissing["runtime"].(map[string]any)
	confMissing := rtMissing["configured"].(map[string]any)
	if stateMissing["standalone"] != true || rtMissing["standalone"] != true {
		t.Fatalf("expected standalone=true flags: %+v", stateMissing)
	}
	if stateMissing["running"] != false || rtMissing["running_source"] != "stopped" {
		t.Fatalf("expected stopped status when missing: %+v", stateMissing)
	}
	for _, k := range []string{"enabled", "wan", "zone", "flow_limit", "mark_ttl", "retention", "retention_seconds", "backend"} {
		if cfgMissing[k] != "" {
			t.Fatalf("expected empty placeholder-free config.fpe.%s, got %#v", k, cfgMissing[k])
		}
	}
	for _, k := range []string{"native_capture", "native_capture_side", "native_conntrack_mode", "early_marking", "strict_wash", "dscp_mirror", "native_workers", "native_flow_query", "native_evidence", "native_recent_flows", "native_recent_ttl"} {
		if confMissing[k] != "" {
			t.Fatalf("expected empty placeholder-free runtime.configured.%s, got %#v", k, confMissing[k])
		}
	}
	if rtMissing["marking"] != nil {
		t.Fatalf("expected nil marking when stopped, got %#v", rtMissing["marking"])
	}

	// 2. Live 4-worker daemon with mirror off, strict wash on, retention off, recent flows disabled.
	now := time.Now().Unix()
	writeStatus(map[string]any{
		"updated": now,
		"limit":   32768,
		"native_runtime": map[string]any{
			"effective_workers":        4,
			"configured_workers":       4,
			"ring_blocks":              64,
			"ring_retire_ms":           4,
			"conntrack_mode":           "standard",
			"conntrack_effective_mode": "standard",
			"query_enabled":            true,
			"evidence_enabled":         false,
			"recent_flows":             0,
			"recent_ttl":               120,
			"marking_mode":             "stock",
			"applied": map[string]any{
				"backend":           "tc-bpf",
				"capture_interface": "br-lan",
				"capture_side":      "lan",
				"wan_interface":     "enp1s0",
				"conntrack_zone":    7,
				"mark_ttl_seconds":  180,
				"retention_default": false,
				"retention_seconds": 45,
				"strict_wash":       true,
				"dscp_mirror":       false,
			},
		},
		"tc_bpf": map[string]any{
			"marking_mode": "stock",
			"strict_wash":  true,
			"dscp_mirror":  false,
			"early_reason": "disabled",
			"early_rules":  0,
		},
	})
	live := postRPC(t, h, "luci.fpe", "settings", nil)
	cfgLive := live["config"].(map[string]any)["fpe"].(map[string]any)
	stateLive := live["state"].(map[string]any)["fpe"].(map[string]any)
	rtLive := stateLive["runtime"].(map[string]any)
	confLive := rtLive["configured"].(map[string]any)
	markingLive := rtLive["marking"].(map[string]any)
	if stateLive["running"] != true || rtLive["running_source"] != "native" {
		t.Fatalf("expected running native state: %+v", stateLive)
	}
	checks := map[string]string{
		"enabled":           "1",
		"backend":           "tc-bpf",
		"wan":               "enp1s0",
		"zone":              "7",
		"flow_limit":        "32768",
		"mark_ttl":          "180",
		"retention":         "0",
		"retention_seconds": "45",
	}
	for k, want := range checks {
		if cfgLive[k] != want {
			t.Fatalf("config.fpe.%s = %#v, want %q", k, cfgLive[k], want)
		}
	}
	rtChecks := map[string]string{
		"native_capture":        "br-lan",
		"native_capture_side":   "lan",
		"native_conntrack_mode": "standard",
		"early_marking":         "0",
		"strict_wash":           "1",
		"dscp_mirror":           "0",
		"native_workers":        "4",
		"native_ring_blocks":    "64",
		"native_ring_retire_ms": "4",
		"native_flow_query":     "1",
		"native_evidence":       "0",
		"native_recent_flows":   "0",
		"native_recent_ttl":     "120",
	}
	for k, want := range rtChecks {
		if confLive[k] != want {
			t.Fatalf("runtime.configured.%s = %#v, want %q", k, confLive[k], want)
		}
	}
	if markingLive["strict_wash"] != true || markingLive["dscp_mirror"] != false || markingLive["mode"] != "stock" {
		t.Fatalf("unexpected marking summary: %+v", markingLive)
	}

	// 3. Stale/stopped daemon status (demand-driven protocol 2 with non-existent PID).
	writeStatus(map[string]any{
		"status_protocol":  2,
		"detailed_trigger": "sigusr1",
		"pid":              999999,
		"pid_start_ticks":  12345,
		"updated":          now,
		"limit":            32768,
		"native_runtime": map[string]any{
			"effective_workers": 4,
		},
	})
	stale := postRPC(t, h, "luci.fpe", "settings", nil)
	stateStale := stale["state"].(map[string]any)["fpe"].(map[string]any)
	rtStale := stateStale["runtime"].(map[string]any)
	confStale := rtStale["configured"].(map[string]any)
	if stateStale["running"] != false || rtStale["running_source"] != "stopped" {
		t.Fatalf("expected stopped state for dead PID status: %+v", stateStale)
	}
	if confStale["native_workers"] != "" || confStale["dscp_mirror"] != "" {
		t.Fatalf("expected empty fields for dead PID status: %+v", confStale)
	}

	// 4. Early marking configured but fell back to stock (e.g. no eligible rules).
	writeStatus(map[string]any{
		"updated": now,
		"limit":   8192,
		"native_runtime": map[string]any{
			"effective_workers": 2,
			"marking_mode":      "stock",
		},
		"tc_bpf": map[string]any{
			"marking_mode": "stock",
			"early_reason": "no_eligible_rules",
			"early_rules":  0,
		},
	})
	fb := postRPC(t, h, "luci.fpe", "settings", nil)
	rtFb := fb["state"].(map[string]any)["fpe"].(map[string]any)["runtime"].(map[string]any)
	confFb := rtFb["configured"].(map[string]any)
	markFb := rtFb["marking"].(map[string]any)
	if confFb["early_marking"] != "1" || markFb["mode"] != "stock" || markFb["early_reason"] != "no_eligible_rules" {
		t.Fatalf("unexpected early fallback readback: conf=%+v mark=%+v", confFb, markFb)
	}
}

func TestRPCBodyLimitResourcesAndContractFixes(t *testing.T) {
	dir := t.TempDir()
	resDir := filepath.Join(dir, "resources")
	subDir := filepath.Join(resDir, "fpe")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "ok.js"), []byte("// ok\n"), 0644); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(secret, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(subDir, "escape.txt")); err != nil {
		t.Fatal(err)
	}

	polPath := filepath.Join(dir, "policy.json")
	store := &policy.Store{Path: polPath}
	h := NewHandler(Config{
		Version:      "0.2.5-test",
		ResourcesDir: resDir,
		Flows:        flows.Client{SocketPath: filepath.Join(dir, "missing.sock")},
		Policy:       store,
		Metrics:      metrics.Reader{StatusPath: filepath.Join(dir, "missing.json")},
		Queues:       queues.Reader{TcBinary: "/nonexistent/tc"},
		Layout:       layout.Store{Dir: filepath.Join(dir, "layouts")},
	})

	// 1. Valid >128 KiB RPC body (large policy + matching revision) succeeds instead of HTTP 400.
	pad := strings.Repeat("a", 58000)
	largePol := `{"version":2,"rules":[{"name":"` + pad + `","priority":10,"dscp":46,"match":"all","when":[{"path":"/app","op":"eq","value":"DNS"}]}]}`
	if err := os.WriteFile(polPath, []byte(largePol), 0644); err != nil {
		t.Fatal(err)
	}
	saved := postRPC(t, h, "luci.fpe", "save_policy", map[string]any{
		"policy":   largePol,
		"revision": largePol,
	})
	if saved["error"] != nil {
		t.Fatalf("expected >128 KiB save_policy to succeed, got %+v", saved)
	}

	// 2. Directory listings disabled and escaping symlinks return 404; regular asset returns 200.
	for _, tc := range []struct {
		url  string
		want int
	}{
		{"/luci-static/resources/", http.StatusNotFound},
		{"/luci-static/resources/fpe/", http.StatusNotFound},
		{"/luci-static/resources/fpe/escape.txt", http.StatusNotFound},
		{"/luci-static/resources/fpe/ok.js", http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.url, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Fatalf("GET %s = %d, want %d", tc.url, rec.Code, tc.want)
		}
	}

	// 3. inspect_flow returns invalid_selection for non-object or missing port/protocol.
	badObj := postRPC(t, h, "luci.fpe", "inspect_flow", map[string]any{"native_key": "not-an-object"})
	if badObj["state"] != "invalid_selection" {
		t.Fatalf("expected invalid_selection for non-object native_key, got %+v", badObj)
	}
	missingPort := postRPC(t, h, "luci.fpe", "inspect_flow", map[string]any{
		"native_key": map[string]any{
			"instance":         "0123456789abcdef0123456789abcdef",
			"id":               "1",
			"source_ip":        "192.0.2.10",
			"destination_ip":   "198.51.100.20",
			"destination_port": 443,
			"ip_protocol":      6,
		},
	})
	if missingPort["state"] != "invalid_selection" {
		t.Fatalf("expected invalid_selection for missing source_port, got %+v", missingPort)
	}

	// 4. service error message references restart, not reload.
	svc := postRPC(t, h, "luci.fpe", "service", map[string]any{"action": "restart"})
	if msg, _ := svc["error"].(string); !strings.Contains(msg, "restart") || strings.Contains(msg, "reload") {
		t.Fatalf("unexpected service guidance: %q", msg)
	}

	// 5. 401 Unauthorized responses include security headers and CSP.
	authed := NewHandler(Config{
		Version: "0.2.5-test",
		Auth:    auth.Config{BearerToken: "secret-token"},
		Flows:   flows.Client{SocketPath: filepath.Join(dir, "missing.sock")},
		Policy:  store,
		Metrics: metrics.Reader{StatusPath: filepath.Join(dir, "missing.json")},
		Queues:  queues.Reader{TcBinary: "/nonexistent/tc"},
		Layout:  layout.Store{Dir: filepath.Join(dir, "layouts")},
	})
	unauthReq := httptest.NewRequest(http.MethodGet, "/", nil)
	unauthRec := httptest.NewRecorder()
	authed.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", unauthRec.Code)
	}
	if unauthRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options on 401: %+v", unauthRec.Header())
	}
	if csp := unauthRec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "script-src 'self' 'unsafe-eval'") {
		t.Fatalf("unexpected CSP on 401: %q", csp)
	}
}

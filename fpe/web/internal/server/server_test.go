// SPDX-License-Identifier: Apache-2.0
package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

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

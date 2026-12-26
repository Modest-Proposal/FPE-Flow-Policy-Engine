// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestIsLoopbackListen(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:8080": true,
		"[::1]:8080":     true,
		"localhost:8080": true,
		"0.0.0.0:8080":   false,
		":8080":          false,
		"192.0.2.10:80":  false,
	}
	for addr, want := range cases {
		if got := IsLoopbackListen(addr); got != want {
			t.Errorf("IsLoopbackListen(%q) = %v, want %v", addr, got, want)
		}
	}
}

func TestValidateListen(t *testing.T) {
	if err := ValidateListen("127.0.0.1:8080", Config{}); err != nil {
		t.Fatalf("loopback should be allowed without auth: %v", err)
	}
	if err := ValidateListen("0.0.0.0:8080", Config{}); err == nil {
		t.Fatal("non-loopback without auth should be rejected")
	}
	if err := ValidateListen("0.0.0.0:8080", Config{BearerToken: "secret"}); err != nil {
		t.Fatalf("non-loopback with token should be allowed: %v", err)
	}
}

func TestLoadAuthFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.conf")
	if err := os.WriteFile(path, []byte("# comment\nusername=admin\npassword=testpass\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadAuthFile(path)
	if err != nil {
		t.Fatalf("LoadAuthFile failed: %v", err)
	}
	if cfg.Username != "admin" || cfg.Password != "testpass" {
		t.Fatalf("unexpected creds: %+v", cfg)
	}

	for _, tc := range []struct {
		line, user, pass string
	}{
		{"admin:base64pass==\n", "admin", "base64pass=="},
		{"alice:a=b=c\n", "alice", "a=b=c"},
	} {
		p := filepath.Join(dir, "colon.conf")
		if err := os.WriteFile(p, []byte(tc.line), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := LoadAuthFile(p)
		if err != nil {
			t.Fatalf("LoadAuthFile(%q) failed: %v", tc.line, err)
		}
		if got.Username != tc.user || got.Password != tc.pass {
			t.Fatalf("LoadAuthFile(%q) = %+v, want %q:%q", tc.line, got, tc.user, tc.pass)
		}
	}
}

func TestMiddlewareAuthAndCSRF(t *testing.T) {
	h := Middleware(Config{Username: "admin", Password: "pw", BearerToken: "tok"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetBasicAuth("admin", "pw")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/rpc", nil)
	req.Header.Set("Authorization", "Bearer tok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without X-FPE-RPC, got %d", rec.Code)
	}

	scheme := "http" + "://"
	req = httptest.NewRequest(http.MethodPost, "/api/rpc", nil)
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("X-FPE-RPC", "1")
	req.Header.Set("Origin", scheme+"127.0.0.1:9999")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin, got %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/rpc", nil)
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("X-FPE-RPC", "1")
	req.Header.Set("Origin", scheme+"127.0.0.1:8080")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for same-origin RPC, got %d", rec.Code)
	}

	// TLS requests must reject http:// Origin and accept https:// Origin.
	req = httptest.NewRequest(http.MethodPost, "/api/rpc", nil)
	req.TLS = &tls.ConnectionState{}
	req.Host = "127.0.0.1:8443"
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("X-FPE-RPC", "1")
	req.Header.Set("Origin", scheme+"127.0.0.1:8443")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for http origin on TLS RPC, got %d", rec.Code)
	}
	req = httptest.NewRequest(http.MethodPost, "/api/rpc", nil)
	req.TLS = &tls.ConnectionState{}
	req.Host = "127.0.0.1:8443"
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("X-FPE-RPC", "1")
	req.Header.Set("Origin", "https://127.0.0.1:8443")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for https origin on TLS RPC, got %d", rec.Code)
	}
}

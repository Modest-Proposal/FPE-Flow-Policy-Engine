// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
)

// Config holds authentication and origin-checking rules for fpe-web.
type Config struct {
	Username               string
	Password               string
	BearerToken            string
	AllowUnauthRemote      bool
	Realm                  string
}

// Enabled reports whether either Basic Auth or Bearer token authentication is configured.
func (c Config) Enabled() bool {
	return (c.Username != "" && c.Password != "") || c.BearerToken != ""
}

// LoadAuthFile reads credentials from a key=value file (username, password, token)
// or a single "user:pass" line. Blank lines and # comments are ignored.
func LoadAuthFile(path string) (Config, error) {
	var cfg Config
	if path == "" {
		return cfg, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return cfg, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			key := strings.ToLower(strings.TrimSpace(k))
			switch key {
			case "user", "username":
				cfg.Username = strings.TrimSpace(v)
				continue
			case "pass", "password":
				cfg.Password = strings.TrimSpace(v)
				continue
			case "token", "bearer_token":
				cfg.BearerToken = strings.TrimSpace(v)
				continue
			}
		}
		if u, p, ok := strings.Cut(line, ":"); ok && cfg.Username == "" {
			cfg.Username = strings.TrimSpace(u)
			cfg.Password = strings.TrimSpace(p)
		}
	}
	if err := sc.Err(); err != nil {
		return cfg, err
	}
	if !cfg.Enabled() {
		return cfg, errors.New("auth file did not contain valid username/password or token")
	}
	return cfg, nil
}

// IsLoopbackListen returns true if listenAddr resolves exclusively to a loopback host.
func IsLoopbackListen(listenAddr string) bool {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return false
	}
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ValidateListen refuses non-loopback binds unless auth is enabled or explicitly overridden.
func ValidateListen(listenAddr string, cfg Config) error {
	if IsLoopbackListen(listenAddr) {
		return nil
	}
	if cfg.Enabled() || cfg.AllowUnauthRemote {
		return nil
	}
	return fmt.Errorf("refusing to bind non-loopback address %q without authentication (--auth-file, FPE_WEB_TOKEN, or FPE_WEB_AUTH_USER/FPE_WEB_AUTH_PASS)", listenAddr)
}

// Middleware wraps an http.Handler with optional Basic/Bearer auth and RPC CSRF protection.
func Middleware(cfg Config, next http.Handler) http.Handler {
	realm := cfg.Realm
	if realm == "" {
		realm = "FPE Web"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.Enabled() && !authorized(r, cfg) {
			if cfg.Username != "" && cfg.Password != "" {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Basic realm=%q, charset="UTF-8"`, realm))
			} else {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm=%q`, realm))
			}
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/api/rpc" {
			if err := verifySameOriginRPC(r); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func constantTimeEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func authorized(r *http.Request, cfg Config) bool {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if hdr == "" {
		return false
	}
	scheme, cred, ok := strings.Cut(hdr, " ")
	if !ok {
		return false
	}
	cred = strings.TrimSpace(cred)
	switch strings.ToLower(scheme) {
	case "bearer":
		if cfg.BearerToken == "" {
			return false
		}
		return constantTimeEqual(cred, cfg.BearerToken)
	case "basic":
		if cfg.Username == "" || cfg.Password == "" {
			return false
		}
		raw, err := base64.StdEncoding.DecodeString(cred)
		if err != nil {
			return false
		}
		u, p, ok := strings.Cut(string(raw), ":")
		if !ok {
			return false
		}
		uOK := constantTimeEqual(u, cfg.Username)
		pOK := constantTimeEqual(p, cfg.Password)
		return uOK && pOK
	default:
		return false
	}
}

func verifySameOriginRPC(r *http.Request) error {
	if r.Method != http.MethodPost {
		return errors.New("RPC endpoint requires POST")
	}
	if r.Header.Get("X-FPE-RPC") != "1" {
		return errors.New("missing X-FPE-RPC header")
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" {
			return errors.New("invalid Origin header")
		}
		if r.TLS != nil && !strings.EqualFold(u.Scheme, "https") {
			return errors.New("cross-origin RPC scheme mismatch")
		}
		if r.TLS == nil && !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
			return errors.New("invalid Origin scheme")
		}
		if !strings.EqualFold(u.Host, r.Host) {
			return errors.New("cross-origin RPC request rejected")
		}
	}
	return nil
}

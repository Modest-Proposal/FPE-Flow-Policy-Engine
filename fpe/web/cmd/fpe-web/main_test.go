// SPDX-License-Identifier: Apache-2.0
package main

import (
	"crypto/tls"
	"net/http"
	"testing"
	"time"
)

func TestNewHTTPServerHardening(t *testing.T) {
	srv := newHTTPServer("127.0.0.1:0", http.NewServeMux())
	if srv.TLSConfig == nil || srv.TLSConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected TLS MinVersion >= TLS 1.2, got %+v", srv.TLSConfig)
	}
	if srv.WriteTimeout != 45*time.Second {
		t.Fatalf("expected WriteTimeout 45s, got %v", srv.WriteTimeout)
	}
}

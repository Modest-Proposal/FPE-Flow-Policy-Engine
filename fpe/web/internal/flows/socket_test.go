// SPDX-License-Identifier: Apache-2.0
package flows

import (
	"net"
	"path/filepath"
	"testing"
)

func TestPageDisabledWhenMissing(t *testing.T) {
	c := Client{SocketPath: filepath.Join(t.TempDir(), "missing.sock")}
	res := c.Page("", "active", true)
	if res["state"] != "disabled" {
		t.Fatalf("expected disabled, got %v", res["state"])
	}
}

func TestPageAndDetailOverSeqpacket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "flows.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: sock, Net: "unixpacket"})
	if err != nil {
		t.Skipf("AF_UNIX SOCK_SEQPACKET not supported on this platform: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			buf := make([]byte, 1024)
			n, err := conn.Read(buf)
			if err == nil {
				cmd := string(buf[:n])
				switch cmd {
				case "project":
					_, _ = conn.Write([]byte(`{"version":1,"projection":1,"instance":"0123456789abcdef0123456789abcdef","device":"eth0","capture_side":"lan","cursor":null,"flows":[]}`))
				default:
					_, _ = conn.Write([]byte(`{"version":1,"flow":{"id":"1","application":"TLS"}}`))
				}
			}
			_ = conn.Close()
		}
	}()

	c := Client{SocketPath: sock}
	page := c.Page("", "active", true)
	if page["state"] != "ready" {
		t.Fatalf("expected ready, got %+v", page)
	}
	detail := c.Detail(DetailKey{
		Instance:        "0123456789abcdef0123456789abcdef",
		ID:              "1",
		SourceIP:        "192.0.2.10",
		DestinationIP:   "198.51.100.20",
		SourcePort:      54321,
		DestinationPort: 443,
		IPProtocol:      6,
	}, "active")
	if detail["state"] != "ready" {
		t.Fatalf("expected detail ready, got %+v", detail)
	}
}

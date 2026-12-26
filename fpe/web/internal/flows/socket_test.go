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

func intPtr(v int) *int { return &v }

func TestPageAndDetailOverSeqpacket(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "flows.sock")
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: sock, Net: "unixpacket"})
	if err != nil {
		t.Skipf("AF_UNIX SOCK_SEQPACKET not supported on this platform: %v", err)
	}
	defer ln.Close()

	const inst = "0123456789abcdef0123456789abcdef"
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
					_, _ = conn.Write([]byte(`{"version":1,"projection":1,"instance":"` + inst + `","device":"eth0","capture_side":"lan","cursor":null,"flows":[]}`))
				case "list":
					// Invalid: missing device/capture_side
					_, _ = conn.Write([]byte(`{"version":1,"instance":"` + inst + `","flows":[]}`))
				case "get " + inst + " 2 192.0.2.10 198.51.100.20 54321 443 6 -":
					_, _ = conn.Write([]byte(`{"version":1,"error":"flow_gone"}`))
				case "get " + inst + " 3 192.0.2.10 198.51.100.20 54321 443 6 -":
					_, _ = conn.Write([]byte(`{"version":1,"error":"bad_request"}`))
				case "get " + inst + " 4 192.0.2.10 198.51.100.20 54321 443 6 -":
					_, _ = conn.Write([]byte(`{"version":1,"instance":"ffffffffffffffffffffffffffffffff","flow":{"id":"4"}}`))
				case "get " + inst + " 5 192.0.2.10 198.51.100.20 54321 443 6 -":
					_, _ = conn.Write([]byte(`{"version":1,"instance":"` + inst + `","flow":{"id":"99"}}`))
				default:
					_, _ = conn.Write([]byte(`{"version":1,"instance":"` + inst + `","flow":{"id":"1","application":"TLS"}}`))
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
	badPage := c.Page("", "active", false)
	if badPage["state"] != "invalid_reply" {
		t.Fatalf("expected invalid_reply for malformed page, got %+v", badPage)
	}

	baseKey := DetailKey{
		Instance:        inst,
		ID:              "1",
		SourceIP:        "192.0.2.10",
		DestinationIP:   "198.51.100.20",
		SourcePort:      intPtr(54321),
		DestinationPort: intPtr(443),
		IPProtocol:      intPtr(6),
	}
	detail := c.Detail(baseKey, "active")
	if detail["state"] != "ready" {
		t.Fatalf("expected detail ready, got %+v", detail)
	}

	// Missing port or invalid protocol must return invalid_selection.
	missingPort := baseKey
	missingPort.SourcePort = nil
	if res := c.Detail(missingPort, "active"); res["state"] != "invalid_selection" {
		t.Fatalf("expected invalid_selection for nil SourcePort, got %+v", res)
	}
	missingProto := baseKey
	missingProto.IPProtocol = nil
	if res := c.Detail(missingProto, "active"); res["state"] != "invalid_selection" {
		t.Fatalf("expected invalid_selection for nil IPProtocol, got %+v", res)
	}
	badProto := baseKey
	badProto.IPProtocol = intPtr(1)
	if res := c.Detail(badProto, "active"); res["state"] != "invalid_selection" {
		t.Fatalf("expected invalid_selection for ICMP protocol, got %+v", res)
	}

	// Error mappings and reply integrity checks.
	gone := baseKey
	gone.ID = "2"
	if res := c.Detail(gone, "active"); res["state"] != "flow_gone" {
		t.Fatalf("expected flow_gone, got %+v", res)
	}
	badReq := baseKey
	badReq.ID = "3"
	if res := c.Detail(badReq, "active"); res["state"] != "unsupported" {
		t.Fatalf("expected unsupported for bad_request, got %+v", res)
	}
	badInst := baseKey
	badInst.ID = "4"
	if res := c.Detail(badInst, "active"); res["state"] != "invalid_reply" {
		t.Fatalf("expected invalid_reply for mismatched instance, got %+v", res)
	}
	badID := baseKey
	badID.ID = "5"
	if res := c.Detail(badID, "active"); res["state"] != "invalid_reply" {
		t.Fatalf("expected invalid_reply for mismatched flow id, got %+v", res)
	}
}

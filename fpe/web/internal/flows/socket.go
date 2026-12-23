// SPDX-License-Identifier: Apache-2.0
package flows

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	MaxReplyBytes = 65536
	ReadTimeout   = 600 * time.Millisecond
)

var (
	reInstance = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reCursor   = regexp.MustCompile(`^[0-9a-f]{32}-[0-9a-zA-Z_-]{1,64}$`)
	reFlowID   = regexp.MustCompile(`^(?:[0-7]:)?[0-9]{1,20}$`)
	reIP       = regexp.MustCompile(`^[0-9a-fA-F:.]{2,45}$`)
)

// Client queries fped's native AF_UNIX SOCK_SEQPACKET flow query socket.
type Client struct {
	SocketPath string
	Timeout    time.Duration
}

// DetailKey identifies a single flow for inspect_flow.
type DetailKey struct {
	Instance        string `json:"instance"`
	ID              string `json:"id"`
	SourceIP        string `json:"source_ip"`
	DestinationIP   string `json:"destination_ip"`
	SourcePort      int    `json:"source_port"`
	DestinationPort int    `json:"destination_port"`
	IPProtocol      int    `json:"ip_protocol"`
	VLAN            *int   `json:"vlan"`
}

func (c Client) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return ReadTimeout
}

func (c Client) request(cmd string) (map[string]any, string) {
	if c.SocketPath == "" {
		return nil, "disabled"
	}
	fi, err := os.Stat(c.SocketPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "disabled"
		}
		return nil, "unavailable"
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return nil, "unavailable"
	}

	conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: c.SocketPath, Net: "unixpacket"})
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
			return nil, "unavailable"
		}
		return nil, "unavailable"
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(c.timeout()))
	if _, err := conn.Write([]byte(cmd)); err != nil {
		return nil, "unavailable"
	}

	buf := make([]byte, MaxReplyBytes+1)
	n, err := conn.Read(buf)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return nil, "timeout"
		}
		return nil, "unavailable"
	}
	if n == 0 || n > MaxReplyBytes {
		return nil, "unavailable"
	}
	var payload map[string]any
	if err := json.Unmarshal(buf[:n], &payload); err != nil || payload == nil {
		return nil, "invalid_reply"
	}
	ver, ok := payload["version"].(float64)
	if !ok || int(ver) != 1 {
		return nil, "invalid_reply"
	}
	return payload, ""
}

// Page fetches one page of active or recent native flows.
func (c Client) Page(cursor, feed string, projection bool) map[string]any {
	if feed != "recent" {
		feed = "active"
	}
	var cmd string
	if cursor != "" {
		if !reCursor.MatchString(cursor) {
			return map[string]any{"source": "native", "state": "stale_cursor"}
		}
		cmd = "next " + cursor
	} else if feed == "recent" {
		if projection {
			cmd = "project_recent"
		} else {
			cmd = "list_recent"
		}
	} else {
		if projection {
			cmd = "project"
		} else {
			cmd = "list"
		}
	}

	reply, failState := c.request(cmd)
	if failState != "" {
		return map[string]any{"source": "native", "state": failState}
	}
	if errStr, ok := reply["error"].(string); ok && errStr != "" {
		return map[string]any{"source": "native", "state": mapErrorState(errStr)}
	}
	return map[string]any{"source": "native", "state": "ready", "page": reply}
}

// Detail fetches full inspection details for a single flow.
func (c Client) Detail(key DetailKey, feed string) map[string]any {
	if feed != "recent" {
		feed = "active"
	}
	if !reInstance.MatchString(key.Instance) ||
		!reFlowID.MatchString(key.ID) ||
		!reIP.MatchString(key.SourceIP) ||
		!reIP.MatchString(key.DestinationIP) ||
		key.SourcePort < 0 || key.SourcePort > 65535 ||
		key.DestinationPort < 0 || key.DestinationPort > 65535 ||
		key.IPProtocol < 0 || key.IPProtocol > 255 {
		return map[string]any{"source": "native", "state": "invalid_key"}
	}
	vlan := "-"
	if key.VLAN != nil {
		if *key.VLAN < 0 || *key.VLAN > 4095 {
			return map[string]any{"source": "native", "state": "invalid_key"}
		}
		vlan = strconv.Itoa(*key.VLAN)
	}
	verb := "get"
	if feed == "recent" {
		verb = "get_recent"
	}
	cmd := fmt.Sprintf("%s %s %s %s %s %d %d %d %s",
		verb, key.Instance, key.ID, key.SourceIP, key.DestinationIP,
		key.SourcePort, key.DestinationPort, key.IPProtocol, vlan)

	reply, failState := c.request(cmd)
	if failState != "" {
		return map[string]any{"source": "native", "state": failState}
	}
	if errStr, ok := reply["error"].(string); ok && errStr != "" {
		return map[string]any{"source": "native", "state": mapErrorState(errStr)}
	}
	if flow, ok := reply["flow"]; ok {
		return map[string]any{"source": "native", "state": "ready", "flow": flow}
	}
	return map[string]any{"source": "native", "state": "ready", "detail": reply}
}

func mapErrorState(errStr string) string {
	switch strings.ToLower(strings.TrimSpace(errStr)) {
	case "stale_cursor", "invalid_cursor", "expired_cursor":
		return "stale_cursor"
	case "stale_instance":
		return "stale_instance"
	case "not_found", "missing":
		return "not_found"
	case "disabled":
		return "disabled"
	case "unsupported", "unknown_command":
		return "unsupported"
	default:
		return "unavailable"
	}
}

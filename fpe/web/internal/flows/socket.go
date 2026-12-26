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
	reCursor   = regexp.MustCompile(`^[0-9a-f]{32}-[0-9]{1,20}$`)
	reFlowID   = regexp.MustCompile(`^(?:[0-7]:)?[1-9][0-9]{0,19}$`)
	reIP       = regexp.MustCompile(`^[0-9a-fA-F:.]{1,45}$`)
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
	SourcePort      *int   `json:"source_port"`
	DestinationPort *int   `json:"destination_port"`
	IPProtocol      *int   `json:"ip_protocol"`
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
		return map[string]any{"source": "native", "state": mapErrorState(errStr, false)}
	}
	if !validPageReply(reply, projection) {
		return map[string]any{"source": "native", "state": "invalid_reply"}
	}
	return map[string]any{"source": "native", "state": "ready", "page": reply}
}

func validCursorToken(token string) bool {
	return len(token) <= 53 && reCursor.MatchString(token)
}

func validPageReply(page map[string]any, projection bool) bool {
	proj, hasProj := page["projection"]
	if projection {
		pf, ok := proj.(float64)
		if !ok || pf != 1 {
			return false
		}
	} else if hasProj && proj != nil {
		return false
	}
	flowList, ok := page["flows"].([]any)
	maxFlows := 16
	if projection {
		maxFlows = 64
	}
	if !ok || len(flowList) > maxFlows {
		return false
	}
	if _, ok := page["device"].(string); !ok {
		return false
	}
	side, ok := page["capture_side"].(string)
	if !ok || (side != "lan" && side != "wan") {
		return false
	}
	inst, ok := page["instance"].(string)
	if !ok || !reInstance.MatchString(inst) {
		return false
	}
	if cursorVal, hasCursor := page["cursor"]; hasCursor && cursorVal != nil {
		cs, ok := cursorVal.(string)
		if !ok || !validCursorToken(cs) {
			return false
		}
	}
	return true
}

// Detail fetches full inspection details for a single flow.
func (c Client) Detail(key DetailKey, feed string) map[string]any {
	if feed != "recent" {
		feed = "active"
	}
	if !reInstance.MatchString(key.Instance) ||
		len(key.ID) > 22 || !reFlowID.MatchString(key.ID) ||
		!reIP.MatchString(key.SourceIP) ||
		!reIP.MatchString(key.DestinationIP) ||
		key.SourcePort == nil || *key.SourcePort < 0 || *key.SourcePort > 65535 ||
		key.DestinationPort == nil || *key.DestinationPort < 0 || *key.DestinationPort > 65535 ||
		key.IPProtocol == nil || (*key.IPProtocol != 6 && *key.IPProtocol != 17) {
		return map[string]any{"source": "native", "state": "invalid_selection"}
	}
	vlan := "-"
	if key.VLAN != nil {
		if *key.VLAN < 0 || *key.VLAN > 4095 {
			return map[string]any{"source": "native", "state": "invalid_selection"}
		}
		vlan = strconv.Itoa(*key.VLAN)
	}
	verb := "get"
	if feed == "recent" {
		verb = "get_recent"
	}
	cmd := fmt.Sprintf("%s %s %s %s %s %d %d %d %s",
		verb, key.Instance, key.ID, key.SourceIP, key.DestinationIP,
		*key.SourcePort, *key.DestinationPort, *key.IPProtocol, vlan)

	reply, failState := c.request(cmd)
	if failState != "" {
		return map[string]any{"source": "native", "state": failState}
	}
	if errStr, ok := reply["error"].(string); ok && errStr != "" {
		return map[string]any{"source": "native", "state": mapErrorState(errStr, true)}
	}
	inst, okInst := reply["instance"].(string)
	flow, okFlow := reply["flow"].(map[string]any)
	if !okInst || inst != key.Instance || !okFlow || flow == nil {
		return map[string]any{"source": "native", "state": "invalid_reply"}
	}
	flowID, okID := flow["id"].(string)
	if !okID || flowID != key.ID {
		return map[string]any{"source": "native", "state": "invalid_reply"}
	}
	return map[string]any{"source": "native", "state": "ready", "flow": flow}
}

func mapErrorState(errStr string, detail bool) string {
	switch strings.ToLower(strings.TrimSpace(errStr)) {
	case "stale_cursor", "invalid_cursor", "expired_cursor":
		if detail {
			return "unavailable"
		}
		return "stale_cursor"
	case "flow_gone":
		if detail {
			return "flow_gone"
		}
		return "unavailable"
	case "stale_instance":
		if detail {
			return "stale_instance"
		}
		return "unavailable"
	case "disabled":
		return "disabled"
	case "bad_request", "unsupported", "unknown_command":
		return "unsupported"
	default:
		return "unavailable"
	}
}

// SPDX-License-Identifier: Apache-2.0
package queues

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRunTCJSONLimit(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-tc")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '[{\"kind\":\"cake\"}]'\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if got := runTCJSON(script, nil, 64); len(got) != 1 {
		t.Fatalf("expected 1 parsed item, got %+v", got)
	}
	if got := runTCJSON(script, nil, 8); got != nil {
		t.Fatalf("expected nil for oversized stdout, got %+v", got)
	}

	// Oversized output exceeding pipe buffer must cancel promptly instead of waiting for tcTimeout.
	flood := filepath.Join(dir, "flood-tc")
	payload := strings.Repeat("x", 128*1024)
	if err := os.WriteFile(flood, []byte("#!/bin/sh\nprintf '%s' '"+payload+"'\n"), 0755); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if got := runTCJSON(flood, nil, 8); got != nil {
		t.Fatalf("expected nil for pipe-filling stdout, got %+v", got)
	}
	if elapsed := time.Since(start); elapsed >= tcTimeout/2 {
		t.Fatalf("oversized runTCJSON stalled for %v (limit %v)", elapsed, tcTimeout)
	}
}

func TestSummarizeCakeAndRedirect(t *testing.T) {
	rawQdiscs := `[
		{"kind":"cake","handle":"8001:","dev":"ifb4eth0","parent":"root","bytes":123456,"packets":100,"drops":2,"backlog":0,"options":{"diffserv":"diffserv4","wash":true},"tins":[{"sent_bytes":1000,"sent_packets":10,"drops":0,"ecn_mark":0,"backlog_bytes":0,"avg_delay_us":120,"peak_delay_us":200,"base_delay_us":50,"target_us":5000,"threshold_rate":1000000}]},
		{"kind":"ingress","handle":"ffff:","dev":"eth0","parent":"ffff:fff1"},
		{"kind":"fq_codel","handle":"0:","dev":"eth1","parent":"root"}
	]`
	rawFilters := `[
		{"options":{"actions":[{"kind":"mirred","mirred_action":"redirect","direction":"egress","to_dev":"ifb4eth0"}]}}
	]`
	var qdiscs, filters []map[string]any
	if err := json.Unmarshal([]byte(rawQdiscs), &qdiscs); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(rawFilters), &filters); err != nil {
		t.Fatal(err)
	}

	got := Summarize(qdiscs, func(dev string) []map[string]any {
		if dev == "eth0" {
			return filters
		}
		return nil
	}, 1000.5)

	qs := got["queues"].([]map[string]any)
	if len(qs) != 1 {
		t.Fatalf("expected 1 cake queue, got %d", len(qs))
	}
	if wash, _ := qs[0]["wash"].(bool); !wash {
		t.Fatalf("expected wash=true on cake queue, got %v", qs[0]["wash"])
	}
	ingress := qs[0]["ingress_from"].([]string)
	if len(ingress) != 1 || ingress[0] != "eth0" {
		t.Fatalf("expected ingress_from=[eth0], got %v", ingress)
	}
	others := got["other_qdiscs"].([]string)
	if len(others) != 1 || others[0] != "fq_codel" {
		t.Fatalf("expected other_qdiscs=[fq_codel], got %v", others)
	}
}

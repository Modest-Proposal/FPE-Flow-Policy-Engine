// SPDX-License-Identifier: Apache-2.0
package queues

import (
	"encoding/json"
	"testing"
)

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

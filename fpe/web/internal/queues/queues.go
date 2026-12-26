// SPDX-License-Identifier: Apache-2.0
package queues

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	statsLimit    = 128 * 1024
	filterLimit   = 32 * 1024
	queueLimit    = 16
	redirectLimit = 4
	tcTimeout     = 1000 * time.Millisecond
	maxSafeInt    = 9007199254740991
)

var (
	reSafeDev = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$`)
	tinFields = []string{
		"sent_bytes", "sent_packets", "drops", "ecn_mark", "backlog_bytes",
		"avg_delay_us", "peak_delay_us", "base_delay_us", "target_us", "threshold_rate",
	}
)

// Reader queries Linux tc JSON qdisc/filter stats matching queue-stats.uc.
type Reader struct {
	TcBinary string
}

func (r Reader) tcPath() string {
	if r.TcBinary != "" {
		return r.TcBinary
	}
	for _, p := range []string{"/sbin/tc", "/usr/sbin/tc"} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("tc"); err == nil {
		return p
	}
	return ""
}

func runTCJSON(tcBin string, args []string, limit int) []map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), tcTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, tcBin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil
	}
	if err := cmd.Start(); err != nil {
		return nil
	}
	data, readErr := io.ReadAll(io.LimitReader(stdout, int64(limit)+1))
	if len(data) > limit {
		_ = stdout.Close()
		cancel()
	}
	waitErr := cmd.Wait()
	if readErr != nil || waitErr != nil || len(data) == 0 || len(data) > limit {
		return nil
	}
	var parsed []map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil
	}
	return parsed
}

func safeInt(v any) any {
	f, ok := v.(float64)
	if !ok || f < 0 || f > maxSafeInt || f != float64(int64(f)) {
		return nil
	}
	return int64(f)
}

func readIfindex(dev string) any {
	raw, err := os.ReadFile("/sys/class/net/" + dev + "/ifindex")
	if err != nil {
		return nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || n <= 0 {
		return nil
	}
	return n
}

func redirectSources(qdiscs, selected []map[string]any, readFilter func(string) []map[string]any) (map[string]map[string]bool, bool) {
	sources := map[string]map[string]bool{}
	edges := map[string]bool{}
	candidates := map[string]bool{}
	partial := false

	for _, q := range selected {
		if dev, _ := q["dev"].(string); dev != "" {
			edges[dev] = true
		}
	}
	for _, q := range qdiscs {
		kind, _ := q["kind"].(string)
		dev, _ := q["dev"].(string)
		if (kind == "ingress" || kind == "clsact") && reSafeDev.MatchString(dev) {
			candidates[dev] = true
		}
	}
	devices := make([]string, 0, len(candidates))
	for d := range candidates {
		devices = append(devices, d)
	}
	sort.Strings(devices)
	if len(devices) > redirectLimit {
		partial = true
		devices = devices[:redirectLimit]
	}
	for _, dev := range devices {
		filters := readFilter(dev)
		if filters == nil {
			partial = true
			continue
		}
		for _, f := range filters {
			opts, _ := f["options"].(map[string]any)
			actions, _ := opts["actions"].([]any)
			for _, rawAct := range actions {
				act, _ := rawAct.(map[string]any)
				if act == nil {
					continue
				}
				target, _ := act["to_dev"].(string)
				if act["kind"] != "mirred" || act["mirred_action"] != "redirect" ||
					act["direction"] != "egress" || !reSafeDev.MatchString(target) ||
					target == dev || !edges[target] {
					continue
				}
				if sources[target] == nil {
					sources[target] = map[string]bool{}
				}
				sources[target][dev] = true
			}
		}
	}
	return sources, partial
}

// Summarize converts raw tc qdisc JSON into the exact queue_stats RPC payload.
func Summarize(qdiscs []map[string]any, readFilter func(string) []map[string]any, sampled float64) map[string]any {
	valid := make([]map[string]any, 0, len(qdiscs))
	mqSet := map[string]bool{}
	for _, q := range qdiscs {
		dev, _ := q["dev"].(string)
		if !reSafeDev.MatchString(dev) {
			continue
		}
		valid = append(valid, q)
		if kind, _ := q["kind"].(string); kind == "cake_mq" {
			mqSet[dev] = true
		}
	}

	cake := make([]map[string]any, 0)
	for _, q := range valid {
		dev, _ := q["dev"].(string)
		if kind, _ := q["kind"].(string); kind == "cake" && !mqSet[dev] {
			cake = append(cake, q)
		}
	}
	truncated := len(cake) > queueLimit
	selected := cake
	if truncated {
		selected = cake[:queueLimit]
	}

	var sources map[string]map[string]bool
	var partial bool
	if len(selected) > 0 {
		sources, partial = redirectSources(valid, selected, readFilter)
	}

	queuesOut := make([]map[string]any, 0, len(selected))
	for _, q := range selected {
		dev, _ := q["dev"].(string)
		parent := "root"
		if p, ok := q["parent"].(string); ok && p != "" {
			parent = p
		}
		var mode any
		wash := false
		if opts, ok := q["options"].(map[string]any); ok {
			if m, ok := opts["diffserv"].(string); ok {
				mode = m
			}
			if w, ok := opts["wash"].(bool); ok {
				wash = w
			}
		}
		ingressFrom := []string{}
		for src := range sources[dev] {
			ingressFrom = append(ingressFrom, src)
		}
		sort.Strings(ingressFrom)

		tinsOut := []map[string]any{}
		if rawTins, ok := q["tins"].([]any); ok && len(rawTins) <= 8 {
			for _, rawTin := range rawTins {
				tinMap, _ := rawTin.(map[string]any)
				vals := map[string]any{}
				for _, field := range tinFields {
					if tinMap != nil {
						vals[field] = safeInt(tinMap[field])
					} else {
						vals[field] = nil
					}
				}
				tinsOut = append(tinsOut, vals)
			}
		}

		queuesOut = append(queuesOut, map[string]any{
			"device":       dev,
			"ifindex":      readIfindex(dev),
			"kind":         q["kind"],
			"handle":       q["handle"],
			"parent":       parent,
			"mode":         mode,
			"wash":         wash,
			"ingress_from": ingressFrom,
			"bytes":        safeInt(q["bytes"]),
			"packets":      safeInt(q["packets"]),
			"drops":        safeInt(q["drops"]),
			"backlog":      safeInt(q["backlog"]),
			"tins":         tinsOut,
		})
	}

	otherSet := map[string]bool{}
	for _, q := range valid {
		kind, _ := q["kind"].(string)
		if kind != "" && kind != "cake" && kind != "ingress" && kind != "clsact" && kind != "noqueue" {
			otherSet[kind] = true
		}
	}
	mqList := make([]string, 0, len(mqSet))
	for d := range mqSet {
		mqList = append(mqList, d)
	}
	sort.Strings(mqList)

	otherList := make([]string, 0, len(otherSet))
	for k := range otherSet {
		otherList = append(otherList, k)
	}
	sort.Strings(otherList)

	return map[string]any{
		"sampled":          sampled,
		"queues":           queuesOut,
		"cake_mq":          mqList,
		"other_qdiscs":     otherList,
		"topology_partial": partial,
		"queues_truncated": truncated,
	}
}

// Snapshot reads live tc statistics from the host kernel.
func (r Reader) Snapshot() map[string]any {
	tcBin := r.tcPath()
	if tcBin == "" {
		return map[string]any{"error": "Traffic-control JSON statistics are unavailable."}
	}
	qdiscs := runTCJSON(tcBin, []string{"-s", "-j", "qdisc", "show"}, statsLimit)
	if qdiscs == nil {
		return map[string]any{"error": "Traffic-control statistics failed, timed out or exceeded the snapshot limit."}
	}
	now := float64(time.Now().UnixNano()) / 1e9
	return Summarize(qdiscs, func(dev string) []map[string]any {
		if !reSafeDev.MatchString(dev) {
			return nil
		}
		return runTCJSON(tcBin, []string{"-j", "filter", "show", "dev", dev, "ingress"}, filterLimit)
	}, now)
}

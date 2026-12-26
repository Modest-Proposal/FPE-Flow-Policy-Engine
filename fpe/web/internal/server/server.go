// SPDX-License-Identifier: Apache-2.0
package server

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"fpe-web/internal/auth"
	"fpe-web/internal/flows"
	"fpe-web/internal/hosthints"
	"fpe-web/internal/layout"
	"fpe-web/internal/metrics"
	"fpe-web/internal/policy"
	"fpe-web/internal/queues"
	"fpe-web/static"
)

const maxRPCBodyBytes = 512 * 1024

// Config wires all backend components for the standalone FPE web server.
type Config struct {
	Version      string
	ResourcesDir string
	LANIface     string
	Auth         auth.Config
	Flows        flows.Client
	Policy       *policy.Store
	Metrics      metrics.Reader
	Queues       queues.Reader
	Layout       layout.Store
}

type rpcRequest struct {
	Object string         `json:"object"`
	Method string         `json:"method"`
	Params map[string]any `json:"params"`
}

// NewHandler constructs the complete HTTP handler for fpe-web.
func NewHandler(cfg Config) http.Handler {
	mux := http.NewServeMux()

	// Embedded shell assets (/static/shell.css, /static/luci-shim.js)
	shellFS := http.FileServer(http.FS(static.FS))
	mux.Handle("/static/", http.StripPrefix("/static/", shellFS))

	// Shared unmodified LuCI JS/CSS resources (/luci-static/resources/...)
	if cfg.ResourcesDir != "" {
		mux.Handle("/luci-static/resources/", http.StripPrefix("/luci-static/resources/", safeResourcesHandler(cfg.ResourcesDir)))
	}

	// JSON RPC bridge
	mux.HandleFunc("/api/rpc", func(w http.ResponseWriter, r *http.Request) {
		handleRPC(w, r, cfg)
	})

	// Health check
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	})

	// SPA routes served by embedded index.html
	indexBytes, _ := fs.ReadFile(static.FS, "index.html")
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/liveflows", "/rules", "/queues", "/settings":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(indexBytes)
		default:
			http.NotFound(w, r)
		}
	})

	return securityHeaders(auth.Middleware(cfg.Auth, mux))
}

func safeResourcesHandler(root string) http.Handler {
	rootAbs, absErr := filepath.Abs(root)
	rootReal, realErr := filepath.EvalSymlinks(rootAbs)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if absErr != nil || realErr != nil {
			http.NotFound(w, r)
			return
		}
		clean := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if clean == "" || clean == "." {
			http.NotFound(w, r)
			return
		}
		candidate := filepath.Join(rootAbs, filepath.FromSlash(clean))
		rel, err := filepath.Rel(rootAbs, candidate)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			http.NotFound(w, r)
			return
		}
		realPath, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		relReal, err := filepath.Rel(rootReal, realPath)
		if err != nil || relReal == "." || relReal == ".." || strings.HasPrefix(relReal, ".."+string(filepath.Separator)) {
			http.NotFound(w, r)
			return
		}
		f, err := os.Open(realPath)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		http.ServeContent(w, r, fi.Name(), fi.ModTime(), f)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		// luci-shim.js dynamically loads LuCI view/module files via new Function(), which requires 'unsafe-eval'.
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func handleRPC(w http.ResponseWriter, r *http.Request, cfg Config) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "Method not allowed."})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRPCBodyBytes+1))
	if err != nil || len(body) > maxRPCBodyBytes {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "RPC request body invalid or too large."})
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid JSON RPC request."})
		return
	}
	if req.Params == nil {
		req.Params = map[string]any{}
	}
	res := dispatchRPC(r.Context(), req, cfg)
	writeJSON(w, http.StatusOK, res)
}

func dispatchRPC(ctx context.Context, req rpcRequest, cfg Config) any {
	switch req.Object {
	case "luci-rpc":
		if req.Method == "getHostHints" {
			return hosthints.ReadHostHints()
		}
	case "network.interface.lan":
		if req.Method == "status" {
			return hosthints.LANStatus(cfg.LANIface)
		}
	case "luci.fpe":
		return dispatchFPE(ctx, req.Method, req.Params, cfg)
	}
	return map[string]any{"error": "Unknown RPC method."}
}

func dispatchFPE(ctx context.Context, method string, params map[string]any, cfg Config) any {
	switch method {
	case "flows":
		if watch, ok := params["watch"].(bool); ok && !watch {
			return map[string]any{"source": "native"}
		}
		feed, _ := params["feed"].(string)
		cursor, _ := params["native_cursor"].(string)
		projection, _ := params["native_projection"].(bool)
		reply := cfg.Flows.Page(cursor, feed, projection)
		if feed == "recent" && cursor == "" && reply != nil {
			statusRes := cfg.Metrics.ReadStatus()
			if statusObj, ok := statusRes["status"].(map[string]any); ok {
				if rt, ok := statusObj["native_runtime"].(map[string]any); ok {
					if fb, ok := rt["recent_fallback"].(string); ok && fb != "" {
						reply["recent_fallback"] = fb
						if rf, ok := rt["recent_flows"]; ok && rf != nil {
							reply["recent_flows"] = rf
						}
					}
				}
			}
		}
		return reply

	case "inspect_flow":
		rawKey, ok := params["native_key"]
		if !ok || rawKey == nil {
			return map[string]any{"source": "native", "state": "unsupported"}
		}
		if _, isObj := rawKey.(map[string]any); !isObj {
			return map[string]any{"source": "native", "state": "invalid_selection"}
		}
		keyBytes, err := json.Marshal(rawKey)
		if err != nil {
			return map[string]any{"source": "native", "state": "invalid_selection"}
		}
		var key flows.DetailKey
		if err := json.Unmarshal(keyBytes, &key); err != nil {
			return map[string]any{"source": "native", "state": "invalid_selection"}
		}
		feed, _ := params["feed"].(string)
		return cfg.Flows.Detail(key, feed)

	case "policy":
		if cfg.Policy == nil {
			return map[string]any{"error": "Policy store is not configured."}
		}
		return cfg.Policy.Read()

	case "save_policy":
		if cfg.Policy == nil {
			return map[string]any{"error": "Policy store is not configured."}
		}
		pol, _ := params["policy"].(string)
		rev, _ := params["revision"].(string)
		return cfg.Policy.SaveContext(ctx, pol, rev)

	case "metrics":
		return cfg.Metrics.ReadMetrics()

	case "queue_stats":
		return cfg.Queues.Snapshot()

	case "versions":
		ver := cfg.Version
		if ver == "" {
			ver = "0.2.6"
		}
		return map[string]any{
			"versions": map[string]string{
				"fpe":     ver,
				"fpe-web": ver,
			},
			"sources": map[string]string{
				"fpe":     "standalone",
				"fpe-web": "standalone",
			},
		}

	case "layout_defaults":
		return cfg.Layout.Defaults()

	case "save_layout_default":
		page, _ := params["page"].(string)
		rawLayout, _ := params["layout"].(string)
		return cfg.Layout.Save(page, rawLayout)

	case "vendors":
		var macs []string
		if rawList, ok := params["macs"].([]any); ok {
			for _, item := range rawList {
				if s, ok := item.(string); ok {
					macs = append(macs, s)
				}
			}
		}
		return hosthints.LookupVendors(macs)

	case "settings":
		return buildStandaloneSettings(cfg)

	case "save_settings":
		return map[string]any{
			"error": "Standalone Linux builds configure fped via CLI flags, /etc/default/fped, or systemctl edit fped.service rather than OpenWrt UCI. Use Rules to edit policy.json.",
		}

	case "service":
		return map[string]any{
			"error": "Service start/stop is managed by systemd on standalone Linux (use systemctl start|stop|restart fped).",
		}

	case "evidence_status":
		return map[string]any{
			"state":              "idle",
			"supported":          false,
			"configured_enabled": false,
			"running":            false,
			"effective_enabled":  false,
			"active_capable":     false,
			"confirmed_stopped":  false,
			"legacy":             map[string]any{"state": "idle"},
		}

	case "evidence_control", "evidence_chunk":
		return map[string]any{"error": "Evidence recording control is not enabled in fpe-web."}

	case "performance_status":
		return map[string]any{
			"status":    "idle",
			"available": false,
		}

	case "performance_control", "performance_report":
		return map[string]any{"error": "Performance capture control is not enabled in fpe-web; run fpe-performance directly on the host."}

	default:
		return map[string]any{"error": "Unknown luci.fpe RPC method."}
	}
}

func sysctlState(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "unavailable"
	}
	switch strings.TrimSpace(string(raw)) {
	case "1":
		return "enabled"
	case "0":
		return "disabled"
	default:
		return "unavailable"
	}
}

func statusString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return s
	}
	return ""
}

func statusIntString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case float64:
		return strconv.FormatInt(int64(v), 10)
	case int:
		return strconv.Itoa(v)
	case int64:
		return strconv.FormatInt(v, 10)
	case json.Number:
		return v.String()
	default:
		return ""
	}
}

func statusBoolPtr(m map[string]any, key string) *bool {
	if m == nil {
		return nil
	}
	if b, ok := m[key].(bool); ok {
		return &b
	}
	return nil
}

func statusBoolString(m map[string]any, key string) string {
	if b := statusBoolPtr(m, key); b != nil {
		if *b {
			return "1"
		}
		return "0"
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func buildStandaloneSettings(cfg Config) map[string]any {
	statusRes := cfg.Metrics.ReadStatus()
	available, _ := statusRes["available"].(bool)
	statusObj, _ := statusRes["status"].(map[string]any)
	var effectiveMap map[string]any
	var appliedMap map[string]any
	var tcMap map[string]any
	var effective any
	var tc any
	var marking any
	if available && statusObj != nil {
		effective = statusObj["native_runtime"]
		effectiveMap, _ = effective.(map[string]any)
		if effectiveMap != nil {
			appliedMap, _ = effectiveMap["applied"].(map[string]any)
		}
		tc = statusObj["tc_bpf"]
		tcMap, _ = tc.(map[string]any)
	}
	tsState := sysctlState("/proc/sys/net/netfilter/nf_conntrack_timestamp")
	acctState := sysctlState("/proc/sys/net/netfilter/nf_conntrack_acct")
	runningSource := "stopped"
	if available {
		if effectiveMap != nil {
			runningSource = "native"
		} else {
			runningSource = "unknown"
		}
	}

	var strictWashVal any
	var dscpMirrorVal any
	if b := statusBoolPtr(tcMap, "strict_wash"); b != nil {
		strictWashVal = *b
	} else if b := statusBoolPtr(appliedMap, "strict_wash"); b != nil {
		strictWashVal = *b
	}
	if b := statusBoolPtr(tcMap, "dscp_mirror"); b != nil {
		dscpMirrorVal = *b
	} else if b := statusBoolPtr(appliedMap, "dscp_mirror"); b != nil {
		dscpMirrorVal = *b
	}
	if effectiveMap != nil || tcMap != nil {
		marking = map[string]any{
			"mode":         firstNonEmpty(statusString(effectiveMap, "marking_mode"), statusString(tcMap, "marking_mode")),
			"early_reason": tcMap["early_reason"],
			"strict_wash":  strictWashVal,
			"dscp_mirror":  dscpMirrorVal,
			"early_rules":  tcMap["early_rules"],
		}
		if marking.(map[string]any)["mode"] == "" {
			marking.(map[string]any)["mode"] = nil
		}
	}

	strictWashStr := statusBoolString(tcMap, "strict_wash")
	if strictWashStr == "" {
		strictWashStr = statusBoolString(appliedMap, "strict_wash")
	}
	dscpMirrorStr := statusBoolString(tcMap, "dscp_mirror")
	if dscpMirrorStr == "" {
		dscpMirrorStr = statusBoolString(appliedMap, "dscp_mirror")
	}
	earlyMarkingStr := ""
	if mode := firstNonEmpty(statusString(effectiveMap, "marking_mode"), statusString(tcMap, "marking_mode")); mode != "" {
		if mode == "early" {
			earlyMarkingStr = "1"
		} else if earlyReason := statusString(tcMap, "early_reason"); earlyReason == "disabled" {
			earlyMarkingStr = "0"
		} else if earlyReason != "" {
			earlyMarkingStr = "1"
		}
	}
	enabledStr := ""
	if available {
		enabledStr = "1"
	}
	backendStr := firstNonEmpty(statusString(appliedMap, "backend"))
	wanStr := statusString(appliedMap, "wan_interface")
	zoneStr := statusIntString(appliedMap, "conntrack_zone")
	flowLimitStr := statusIntString(statusObj, "limit")
	markTTLStr := statusIntString(appliedMap, "mark_ttl_seconds")
	retentionStr := statusBoolString(appliedMap, "retention_default")
	retentionSecStr := statusIntString(appliedMap, "retention_seconds")
	captureStr := statusString(appliedMap, "capture_interface")
	captureSideStr := statusString(appliedMap, "capture_side")
	ctModeStr := firstNonEmpty(statusString(effectiveMap, "conntrack_effective_mode"), statusString(effectiveMap, "conntrack_mode"))
	workersStr := firstNonEmpty(statusIntString(effectiveMap, "effective_workers"), statusIntString(effectiveMap, "configured_workers"))
	ringBlocksStr := statusIntString(effectiveMap, "ring_blocks")
	ringRetireStr := statusIntString(effectiveMap, "ring_retire_ms")
	queryStr := statusBoolString(effectiveMap, "query_enabled")
	evidenceStr := statusBoolString(effectiveMap, "evidence_enabled")
	recentFlowsStr := statusIntString(effectiveMap, "recent_flows")
	recentTTLStr := statusIntString(effectiveMap, "recent_ttl")

	policyAvailable := false
	policyPath := ""
	if cfg.Policy != nil && cfg.Policy.Path != "" {
		policyPath = cfg.Policy.Path
		if _, err := os.Stat(policyPath); err == nil {
			policyAvailable = true
		}
	}

	qsnap := cfg.Queues.Snapshot()
	cakeChecked := qsnap != nil && qsnap["error"] == nil
	cakePresent := false
	cakeWashDevices := []string{}
	if cakeChecked {
		if qs, ok := qsnap["queues"].([]map[string]any); ok {
			if len(qs) > 0 {
				cakePresent = true
			}
			for _, item := range qs {
				if w, _ := item["wash"].(bool); w {
					if dev, _ := item["device"].(string); dev != "" {
						cakeWashDevices = append(cakeWashDevices, dev)
					}
				}
			}
		}
		if mq, ok := qsnap["cake_mq"].([]string); ok && len(mq) > 0 {
			cakePresent = true
		}
	}

	return map[string]any{
		"config": map[string]any{
			"fpe": map[string]any{
				"enabled":           enabledStr,
				"wan":               wanStr,
				"wan_hint":          "",
				"zone":              zoneStr,
				"flow_limit":        flowLimitStr,
				"mark_ttl":          markTTLStr,
				"retention":         retentionStr,
				"retention_seconds": retentionSecStr,
				"backend":           backendStr,
			},
		},
		"state": map[string]any{
			"fpe": map[string]any{
				"standalone":    true,
				"installed":     true,
				"running":       available,
				"boot":          false,
				"limits":        flowLimitStr != "" || markTTLStr != "",
				"tc_interfaces": false,
				"runtime": map[string]any{
					"standalone": true,
					"configured": map[string]any{
						"dpi_source":            "native",
						"native_capture":        captureStr,
						"native_capture_side":   captureSideStr,
						"native_conntrack_mode": ctModeStr,
						"early_marking":         earlyMarkingStr,
						"strict_wash":           strictWashStr,
						"dscp_mirror":           dscpMirrorStr,
						"native_workers":        workersStr,
						"native_ring_blocks":    ringBlocksStr,
						"native_ring_retire_ms": ringRetireStr,
						"native_worker_cpus":    "",
						"native_writer_cpus":    "",
						"native_flow_query":     queryStr,
						"native_evidence":       evidenceStr,
						"native_recent_flows":   recentFlowsStr,
						"native_recent_ttl":     recentTTLStr,
						"live_source":           "native",
					},
					"supported":                 false,
					"single":                    true,
					"parallel":                  true,
					"evidence_supported":        false,
					"backend":                   backendStr,
					"profile":                   "",
					"running_source":            runningSource,
					"conntrack_timestamp_state": tsState,
					"conntrack_acct_state":      acctState,
					"timestamp_supported":       tsState == "enabled" && acctState == "enabled",
					"socket":                    cfg.Flows.SocketPath,
					"legacy_config":             []string{},
					"effective":                 effective,
					"tc_bpf":                    tc,
					"marking":                   marking,
				},
			},
		},
		"policy": map[string]any{
			"external":  false,
			"available": policyAvailable,
			"path":      policyPath,
		},
		"readiness": map[string]any{
			"flow_offloading":    false,
			"flow_offloading_hw": false,
			"cake_checked":       cakeChecked,
			"cake_present":       cakePresent,
			"cake_wash":          len(cakeWashDevices) > 0,
			"cake_wash_devices":  cakeWashDevices,
		},
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

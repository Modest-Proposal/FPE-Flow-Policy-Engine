// SPDX-License-Identifier: Apache-2.0
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"fpe-web/internal/auth"
	"fpe-web/internal/flows"
	"fpe-web/internal/layout"
	"fpe-web/internal/metrics"
	"fpe-web/internal/policy"
	"fpe-web/internal/queues"
	"fpe-web/internal/server"
)

var version = "0.2.6"

func defaultResourcesDir() string {
	candidates := []string{
		"/usr/share/fpe/web/resources",
		"fpe/luci/root/www/luci-static/resources",
		"../luci/root/www/luci-static/resources",
	}
	if exe, err := os.Executable(); err == nil {
		base := filepath.Dir(exe)
		candidates = append([]string{
			filepath.Join(base, "..", "share", "fpe", "web", "resources"),
		}, candidates...)
	}
	for _, dir := range candidates {
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			return dir
		}
	}
	return "/usr/share/fpe/web/resources"
}

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      45 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:8080", "Address to listen on (non-loopback requires auth)")
	flowSocket := flag.String("flow-socket", "/run/fpe-native/flows.sock", "Path to fped AF_UNIX SOCK_SEQPACKET flow query socket")
	statusFile := flag.String("status-file", "/run/fpe-native/enforcement.json", "Path to fped enforcement status JSON file")
	policyFile := flag.String("policy", "/etc/fpe/policy.json", "Path to FPE policy JSON file")
	layoutDir := flag.String("layout-dir", "/etc/fpe/web-defaults", "Directory for saved UI layout defaults")
	resourcesDir := flag.String("resources-dir", defaultResourcesDir(), "Directory containing shared FPE JS/CSS resources")
	fpedBin := flag.String("fped-bin", "/usr/sbin/fped", "Path to fped binary used for --check-policy validation (empty to disable)")
	reloadCmd := flag.String("reload-cmd", "", "Optional shell command run after saving policy.json (e.g. 'systemctl restart fped.service')")
	lanIface := flag.String("lan-iface", "", "Optional LAN interface name for prefix orientation (auto-detects private interfaces if empty)")
	authFile := flag.String("auth-file", "", "Optional credentials file (username=/password=/token= or user:pass)")
	allowUnauthRemote := flag.Bool("allow-unauthenticated-remote", false, "Allow binding non-loopback without auth (only behind a trusted authenticating reverse proxy)")
	tlsCert := flag.String("tls-cert", "", "Optional TLS certificate PEM path")
	tlsKey := flag.String("tls-key", "", "Optional TLS private key PEM path")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("fpe-web %s\n", version)
		return
	}

	var authCfg auth.Config
	if *authFile != "" {
		loaded, err := auth.LoadAuthFile(*authFile)
		if err != nil {
			log.Fatalf("failed to load --auth-file: %v", err)
		}
		authCfg = loaded
	}
	if u := os.Getenv("FPE_WEB_AUTH_USER"); u != "" {
		authCfg.Username = u
	}
	if p := os.Getenv("FPE_WEB_AUTH_PASS"); p != "" {
		authCfg.Password = p
	}
	if tok := os.Getenv("FPE_WEB_TOKEN"); tok != "" {
		authCfg.BearerToken = tok
	}
	authCfg.AllowUnauthRemote = *allowUnauthRemote

	if err := auth.ValidateListen(*listenAddr, authCfg); err != nil {
		log.Fatal(err)
	}

	fpedPath := *fpedBin
	if fpedPath != "" {
		if _, err := os.Stat(fpedPath); err != nil {
			log.Printf("warning: fped binary %q not found; policy pre-validation disabled", fpedPath)
			fpedPath = ""
		}
	}

	metricsReader := metrics.Reader{
		StatusPath: *statusFile,
		Fallback:   "/var/run/fpe-native/enforcement.json",
	}

	handler := server.NewHandler(server.Config{
		Version:      version,
		ResourcesDir: *resourcesDir,
		LANIface:     *lanIface,
		Auth:         authCfg,
		Flows:        flows.Client{SocketPath: *flowSocket},
		Policy: &policy.Store{
			Path:       *policyFile,
			FpedBinary: fpedPath,
			ReloadCmd:  *reloadCmd,
			StatusProbe: func() (bool, string) {
				res := metricsReader.ReadStatus()
				ok, _ := res["available"].(bool)
				if !ok {
					return false, ""
				}
				status, _ := res["status"].(map[string]any)
				if status == nil {
					return true, ""
				}
				pid, ok1 := status["pid"].(float64)
				ticks, ok2 := status["pid_start_ticks"].(float64)
				if ok1 && ok2 && pid > 0 && ticks > 0 {
					return true, fmt.Sprintf("%.0f:%.0f", pid, ticks)
				}
				return true, ""
			},
		},
		Metrics: metricsReader,
		Queues:  queues.Reader{},
		Layout:  layout.Store{Dir: *layoutDir},
	})

	srv := newHTTPServer(*listenAddr, handler)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("fpe-web %s listening on %s (resources=%s, socket=%s, policy=%s)",
		version, *listenAddr, *resourcesDir, *flowSocket, *policyFile)

	var err error
	if *tlsCert != "" || *tlsKey != "" {
		err = srv.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}

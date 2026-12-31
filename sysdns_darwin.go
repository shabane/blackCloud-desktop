//go:build darwin

package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	systemDNSListenAddr = "127.0.0.1:53"
	sinkholeUpstream    = "sinkhole"
	bridgeHealthTimeout = 6 * time.Second
	bridgePollInterval  = 150 * time.Millisecond
	bridgeForwardTO     = 10 * time.Second
	bridgeMaxConcurrent = 128
)

func defaultSystemDNSEnabled() bool {
	return true
}

// SystemDNSBridge manages a privileged macOS port-53 DNS bridge child process.
type SystemDNSBridge struct {
	mu           sync.Mutex
	controlAddr  string
	controlToken string
	services     []string
	active       bool
	firewall     bool
	sinkhole     bool
	httpClient   *http.Client
	stopOnce     sync.Once
}

type bridgeHealthResponse struct {
	OK       bool     `json:"ok"`
	Active   bool     `json:"active"`
	Firewall bool     `json:"firewall"`
	Sinkhole bool     `json:"sinkhole"`
	Services []string `json:"services"`
}

type bridgeActivateRequest struct {
	Upstream string `json:"upstream"`
}

type bridgeFirewallRequest struct {
	Enabled bool `json:"enabled"`
}

// StartSystemDNSBridge launches the elevated `--system-dns-bridge` helper via macOS native admin prompt,
// binds UDP+TCP 127.0.0.1:53 -> upstreamAddr (or "sinkhole"), sets macOS System DNS to 127.0.0.1, and verifies readiness.
func StartSystemDNSBridge(ctx context.Context, upstreamAddr string) (*SystemDNSBridge, error) {
	if upstreamAddr != sinkholeUpstream && !isLoopbackHostPort(upstreamAddr) {
		return nil, fmt.Errorf("upstream address %q must be a loopback host:port", upstreamAddr)
	}

	ctrlAddr, err := reserveLoopbackAddr()
	if err != nil {
		return nil, fmt.Errorf("allocate bridge control port: %w", err)
	}

	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return nil, fmt.Errorf("generate bridge control token: %w", err)
	}
	controlToken := hex.EncodeToString(tokenBytes[:])

	tokenFile, err := os.CreateTemp("", "blackcloud-sysdns-token-*")
	if err != nil {
		return nil, fmt.Errorf("create bridge token file: %w", err)
	}
	tokenPath := tokenFile.Name()
	cleanupTokenFile := func() {
		_ = os.Remove(tokenPath)
	}
	if err := tokenFile.Chmod(0o600); err != nil {
		_ = tokenFile.Close()
		cleanupTokenFile()
		return nil, fmt.Errorf("chmod bridge token file: %w", err)
	}
	if _, err := tokenFile.WriteString(controlToken); err != nil {
		_ = tokenFile.Close()
		cleanupTokenFile()
		return nil, fmt.Errorf("write bridge token file: %w", err)
	}
	if err := tokenFile.Close(); err != nil {
		cleanupTokenFile()
		return nil, fmt.Errorf("close bridge token file: %w", err)
	}

	exePath, err := os.Executable()
	if err != nil {
		cleanupTokenFile()
		return nil, fmt.Errorf("locate executable: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil && resolved != "" {
		exePath = resolved
	}

	shellCmd := fmt.Sprintf(
		"%s --system-dns-bridge --upstream %s --parent-pid %d --control-addr %s --control-token-file %s >/dev/null 2>&1 &",
		shellQuote(exePath),
		shellQuote(upstreamAddr),
		os.Getpid(),
		shellQuote(ctrlAddr),
		shellQuote(tokenPath),
	)
	appleScript := fmt.Sprintf(`do shell script "%s" with administrator privileges`, escapeAppleScriptString(shellCmd))

	osaCmd := exec.CommandContext(ctx, "/usr/bin/osascript", "-e", appleScript)
	if out, err := osaCmd.CombinedOutput(); err != nil {
		cleanupTokenFile()
		outStr := strings.TrimSpace(string(out))
		if strings.Contains(strings.ToLower(outStr), "user canceled") || strings.Contains(outStr, "-128") {
			return nil, errors.New("macOS administrator authorization was cancelled")
		}
		if outStr != "" {
			return nil, fmt.Errorf("failed to start System DNS bridge: %s", outStr)
		}
		return nil, fmt.Errorf("failed to start System DNS bridge: %w", err)
	}

	httpClient := &http.Client{
		Timeout: 1500 * time.Millisecond,
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}

	deadline := time.Now().Add(bridgeHealthTimeout)
	healthURL := "http://" + ctrlAddr + "/health"
	var lastErr error
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			cleanupTokenFile()
			return nil, ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
		if err == nil {
			req.Header.Set("Authorization", "Bearer "+controlToken)
			resp, err := httpClient.Do(req)
			if err == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					var h bridgeHealthResponse
					if err := json.Unmarshal(body, &h); err == nil && h.OK {
						cleanupTokenFile()
						return &SystemDNSBridge{
							controlAddr:  ctrlAddr,
							controlToken: controlToken,
							services:     h.Services,
							active:       h.Active,
							firewall:     h.Firewall,
							sinkhole:     h.Sinkhole,
							httpClient:   httpClient,
						}, nil
					}
				}
				lastErr = fmt.Errorf("bridge health returned HTTP %d", resp.StatusCode)
			} else {
				lastErr = err
			}
		}
		select {
		case <-ctx.Done():
			cleanupTokenFile()
			return nil, ctx.Err()
		case <-time.After(bridgePollInterval):
		}
	}

	cleanupTokenFile()
	if lastErr != nil {
		return nil, fmt.Errorf("System DNS bridge did not become ready on 127.0.0.1:53 (port 53 may be in use): %w", lastErr)
	}
	return nil, errors.New("System DNS bridge timed out starting on 127.0.0.1:53")
}

// Services returns the macOS network service names configured to use 127.0.0.1.
func (b *SystemDNSBridge) Services() []string {
	if b == nil {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.active {
		return nil
	}
	out := make([]string, len(b.services))
	copy(out, b.services)
	return out
}

// IsActive reports whether System DNS is currently active (true) or in standby (false).
func (b *SystemDNSBridge) IsActive() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.active
}

// FirewallActive reports whether Kill Switch / DNS leak firewall is active on this bridge.
func (b *SystemDNSBridge) FirewallActive() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.firewall
}

// SinkholeActive reports whether the bridge is currently sinkholing all domains to 127.0.0.1.
func (b *SystemDNSBridge) SinkholeActive() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sinkhole
}

// SetFirewall toggles the Kill Switch (OS DNS leak firewall + 127.0.0.1 sinkhole when disconnected).
func (b *SystemDNSBridge) SetFirewall(enabled bool) error {
	if b == nil {
		return errors.New("bridge is nil")
	}
	payload, err := json.Marshal(bridgeFirewallRequest{Enabled: enabled})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+b.controlAddr+"/firewall", strings.NewReader(string(payload)))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+b.controlToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("bridge firewall returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var h bridgeHealthResponse
	if err := json.Unmarshal(body, &h); err == nil && h.OK {
		b.mu.Lock()
		b.active = h.Active
		b.firewall = h.Firewall
		b.sinkhole = h.Sinkhole
		b.services = h.Services
		b.mu.Unlock()
	}
	return nil
}

// Deactivate restores macOS DNS and closes port 53 (or switches to 127.0.0.1 Sinkhole if Firewall is enabled),
// keeping the privileged helper in standby so reconnections require no password prompt.
func (b *SystemDNSBridge) Deactivate() error {
	if b == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+b.controlAddr+"/deactivate", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+b.controlToken)
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("bridge deactivate returned HTTP %d", resp.StatusCode)
	}

	var h bridgeHealthResponse
	b.mu.Lock()
	if err := json.Unmarshal(body, &h); err == nil && h.OK {
		b.active = h.Active
		b.firewall = h.Firewall
		b.sinkhole = h.Sinkhole
		b.services = h.Services
	} else {
		b.active = false
		b.sinkhole = false
		b.services = nil
	}
	b.mu.Unlock()
	return nil
}

// Activate re-enables port-53 forwarding and macOS System DNS on an existing standby helper
// without prompting for administrator credentials again.
func (b *SystemDNSBridge) Activate(ctx context.Context, upstreamAddr string) error {
	if b == nil {
		return errors.New("bridge is nil")
	}
	if !isLoopbackHostPort(upstreamAddr) {
		return fmt.Errorf("upstream address %q must be a loopback host:port", upstreamAddr)
	}

	payload, err := json.Marshal(bridgeActivateRequest{Upstream: upstreamAddr})
	if err != nil {
		return err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, "http://"+b.controlAddr+"/activate", strings.NewReader(string(payload)))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+b.controlToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(body))
		if msg != "" {
			return fmt.Errorf("bridge activate failed (%d): %s", resp.StatusCode, msg)
		}
		return fmt.Errorf("bridge activate returned HTTP %d", resp.StatusCode)
	}

	var h bridgeHealthResponse
	if err := json.Unmarshal(body, &h); err != nil || !h.OK {
		return errors.New("bridge activate returned invalid response")
	}

	b.mu.Lock()
	b.active = h.Active
	b.firewall = h.Firewall
	b.sinkhole = h.Sinkhole
	b.services = h.Services
	b.mu.Unlock()
	return nil
}

// Stop signals the privileged bridge over loopback HTTP to restore macOS DNS and exit cleanly.
func (b *SystemDNSBridge) Stop() error {
	if b == nil {
		return nil
	}
	var stopErr error
	b.stopOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+b.controlAddr+"/shutdown", nil)
		if err != nil {
			stopErr = err
			return
		}
		req.Header.Set("Authorization", "Bearer "+b.controlToken)
		resp, err := b.httpClient.Do(req)
		if err != nil {
			stopErr = err
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		b.mu.Lock()
		b.active = false
		b.services = nil
		b.mu.Unlock()
	})
	return stopErr
}

// runSystemDNSBridge is the privileged helper entry point invoked when `--system-dns-bridge` is passed.
// It NEVER receives or sees the user's DoH URL or account token.
func runSystemDNSBridge(args []string) int {
	fs := flag.NewFlagSet("system-dns-bridge", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	var (
		bridgeMode bool
		upstream   string
		parentPID  int
		ctrlAddr   string
		tokenFile  string
	)
	fs.BoolVar(&bridgeMode, "system-dns-bridge", false, "run privileged macOS System DNS bridge")
	fs.StringVar(&upstream, "upstream", "", "local loopback UDP/TCP DNS forwarder address")
	fs.IntVar(&parentPID, "parent-pid", 0, "parent GUI process PID for watchdog")
	fs.StringVar(&ctrlAddr, "control-addr", "", "loopback HTTP control server address")
	fs.StringVar(&tokenFile, "control-token-file", "", "path to 0600 file containing session control token")

	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(os.Stderr, "system-dns-bridge flag error: %v\n", err)
		return 2
	}
	if (upstream != sinkholeUpstream && !isLoopbackHostPort(upstream)) || !isLoopbackHostPort(ctrlAddr) || parentPID <= 0 || strings.TrimSpace(tokenFile) == "" {
		fmt.Fprintln(os.Stderr, "system-dns-bridge: missing or invalid required flags")
		return 2
	}

	rawToken, err := os.ReadFile(tokenFile)
	_ = os.Remove(tokenFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "system-dns-bridge: read control token: %v\n", err)
		return 1
	}
	controlToken := strings.TrimSpace(string(rawToken))
	if len(controlToken) < 16 {
		fmt.Fprintln(os.Stderr, "system-dns-bridge: control token too short")
		return 1
	}

	ctrlLn, err := net.Listen("tcp", ctrlAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "system-dns-bridge: bind control %s: %v\n", ctrlAddr, err)
		return 1
	}

	var (
		stateMu          sync.Mutex
		active           bool
		sinkholeMode     bool
		firewallEnabled  bool
		failClosedOnExit bool
		udpConn          net.PacketConn
		tcpLn            net.Listener
		fwdCancel        context.CancelFunc
		fwdWg            sync.WaitGroup
		savedDNS         map[string][]string
		modifiedServices []string
		ctrlSrv          *http.Server
		shutdownCh       = make(chan struct{})
		closeOnce        sync.Once
	)

	triggerShutdown := func() {
		closeOnce.Do(func() {
			close(shutdownCh)
		})
	}

	stopListenersLocked := func() {
		if fwdCancel != nil {
			fwdCancel()
			fwdCancel = nil
		}
		if udpConn != nil {
			_ = udpConn.Close()
			udpConn = nil
		}
		if tcpLn != nil {
			_ = tcpLn.Close()
			tcpLn = nil
		}
		fwdWg.Wait()
	}

	deactivateLocked := func(restoreDNS bool) {
		if !active && !sinkholeMode {
			return
		}
		if restoreDNS {
			for _, svc := range modifiedServices {
				orig := savedDNS[svc]
				if len(orig) == 0 {
					orig = []string{"Empty"}
				}
				cmdArgs := append([]string{"-setdnsservers", svc}, orig...)
				_ = exec.Command("/usr/sbin/networksetup", cmdArgs...).Run()
			}
			flushMacOSDNSCache()
			savedDNS = nil
			modifiedServices = nil
		}
		stopListenersLocked()
		active = false
		sinkholeMode = false
	}

	activateLocked := func(targetUpstream string) ([]string, error) {
		isSinkhole := targetUpstream == sinkholeUpstream
		if !isSinkhole && !isLoopbackHostPort(targetUpstream) {
			return nil, fmt.Errorf("upstream address %q must be a loopback host:port", targetUpstream)
		}
		// Keep savedDNS if we are transitioning directly between active <-> sinkhole.
		keepExistingDNS := len(modifiedServices) > 0
		if active || sinkholeMode {
			stopListenersLocked()
			active = false
			sinkholeMode = false
		}

		uConn, err := net.ListenPacket("udp", systemDNSListenAddr)
		if err != nil {
			return nil, fmt.Errorf("bind UDP %s: %w", systemDNSListenAddr, err)
		}
		tLn, err := net.Listen("tcp", systemDNSListenAddr)
		if err != nil {
			_ = uConn.Close()
			return nil, fmt.Errorf("bind TCP %s: %w", systemDNSListenAddr, err)
		}

		if !keepExistingDNS {
			services, err := detectActiveMacOSServices()
			if err != nil || len(services) == 0 {
				_ = uConn.Close()
				_ = tLn.Close()
				return nil, fmt.Errorf("detect network services: %v", err)
			}

			nextSaved := make(map[string][]string, len(services))
			var nextModified []string
			for _, svc := range services {
				orig, err := getMacOSServiceDNS(svc)
				if err != nil {
					continue
				}
				nextSaved[svc] = orig
				if err := exec.Command("/usr/sbin/networksetup", "-setdnsservers", svc, "127.0.0.1").Run(); err != nil {
					continue
				}
				nextModified = append(nextModified, svc)
			}
			if len(nextModified) == 0 {
				_ = uConn.Close()
				_ = tLn.Close()
				return nil, errors.New("failed to configure DNS on any macOS network service")
			}
			savedDNS = nextSaved
			modifiedServices = nextModified
		}
		flushMacOSDNSCache()

		fwdCtx, cancelFwd := context.WithCancel(context.Background())
		sem := make(chan struct{}, bridgeMaxConcurrent)
		fwdWg.Add(2)
		go func() {
			defer fwdWg.Done()
			serveBridgeUDP(fwdCtx, uConn, targetUpstream, sem)
		}()
		go func() {
			defer fwdWg.Done()
			serveBridgeTCP(fwdCtx, tLn, targetUpstream, sem)
		}()

		udpConn = uConn
		tcpLn = tLn
		fwdCancel = cancelFwd
		active = !isSinkhole
		sinkholeMode = isSinkhole

		out := make([]string, len(modifiedServices))
		copy(out, modifiedServices)
		return out, nil
	}

	stateMu.Lock()
	if upstream == sinkholeUpstream {
		if err := enableOSDNSFirewall(); err == nil {
			firewallEnabled = true
		}
	}
	if _, err := activateLocked(upstream); err != nil {
		if firewallEnabled {
			_ = disableOSDNSFirewall()
		}
		stateMu.Unlock()
		_ = ctrlLn.Close()
		fmt.Fprintf(os.Stderr, "system-dns-bridge: %v\n", err)
		return 1
	}
	stateMu.Unlock()

	// Control HTTP server (loopback only, Bearer token required).
	expectedAuth := "Bearer " + controlToken
	checkAuth := func(r *http.Request) bool {
		got := r.Header.Get("Authorization")
		return subtle.ConstantTimeCompare([]byte(got), []byte(expectedAuth)) == 1
	}

	writeStatus := func(w http.ResponseWriter) {
		stateMu.Lock()
		resp := bridgeHealthResponse{
			OK:       true,
			Active:   active,
			Firewall: firewallEnabled,
			Sinkhole: sinkholeMode,
			Services: append([]string(nil), modifiedServices...),
		}
		stateMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !checkAuth(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		writeStatus(w)
	})
	mux.HandleFunc("/firewall", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !checkAuth(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var reqBody bridgeFirewallRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&reqBody); err != nil {
			http.Error(w, "invalid json body", http.StatusBadRequest)
			return
		}
		stateMu.Lock()
		if reqBody.Enabled {
			if err := enableOSDNSFirewall(); err != nil {
				stateMu.Unlock()
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			firewallEnabled = true
			if !active && !sinkholeMode {
				if _, err := activateLocked(sinkholeUpstream); err != nil {
					stateMu.Unlock()
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
			}
		} else {
			_ = disableOSDNSFirewall()
			firewallEnabled = false
			if sinkholeMode {
				deactivateLocked(true)
			}
		}
		stateMu.Unlock()
		writeStatus(w)
	})
	mux.HandleFunc("/deactivate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !checkAuth(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		stateMu.Lock()
		if firewallEnabled {
			_, _ = activateLocked(sinkholeUpstream)
		} else {
			deactivateLocked(true)
		}
		stateMu.Unlock()
		writeStatus(w)
	})
	mux.HandleFunc("/activate", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !checkAuth(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var reqBody bridgeActivateRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&reqBody); err != nil {
			http.Error(w, "invalid json body", http.StatusBadRequest)
			return
		}
		stateMu.Lock()
		_, err := activateLocked(strings.TrimSpace(reqBody.Upstream))
		stateMu.Unlock()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeStatus(w)
	})
	mux.HandleFunc("/shutdown", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !checkAuth(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// Explicit quit: disable firewall and restore macOS DNS synchronously before replying.
		stateMu.Lock()
		_ = disableOSDNSFirewall()
		firewallEnabled = false
		failClosedOnExit = false
		deactivateLocked(true)
		stateMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
		triggerShutdown()
	})

	ctrlSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
	}
	go func() {
		_ = ctrlSrv.Serve(ctrlLn)
	}()

	// Crash-proof watchdog: monitor parent GUI PID every 1s.
	// If Firewall (Kill Switch) is enabled when the GUI crashes, stay fail-closed (keep 127.0.0.1 locked & pf active).
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-shutdownCh:
				return
			case <-ticker.C:
				err := syscall.Kill(parentPID, 0)
				if errors.Is(err, syscall.ESRCH) {
					stateMu.Lock()
					if firewallEnabled {
						failClosedOnExit = true
					}
					stateMu.Unlock()
					triggerShutdown()
					return
				}
			}
		}
	}()

	// Signal handler for SIGINT/SIGTERM.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case <-sigCh:
			triggerShutdown()
		case <-shutdownCh:
		}
	}()

	<-shutdownCh
	stateMu.Lock()
	if failClosedOnExit {
		// Kill Switch Fail-Closed: stop listeners but leave OS DNS locked to 127.0.0.1 & pf rules active.
		deactivateLocked(false)
	} else {
		_ = disableOSDNSFirewall()
		deactivateLocked(true)
	}
	stateMu.Unlock()
	if ctrlSrv != nil {
		shCtx, shCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_ = ctrlSrv.Shutdown(shCtx)
		shCancel()
	}
	return 0
}

func serveBridgeUDP(ctx context.Context, conn net.PacketConn, upstream string, sem chan struct{}) {
	buf := make([]byte, udpReadBufferSize)
	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		if n < 12 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		select {
		case sem <- struct{}{}:
			go func(query []byte, clientAddr net.Addr) {
				defer func() { <-sem }()
				forwardUDPOnce(ctx, conn, upstream, query, clientAddr)
			}(pkt, peer)
		default:
			if sf := buildServFailResponse(pkt); sf != nil {
				_, _ = conn.WriteTo(sf, peer)
			}
		}
	}
}

func forwardUDPOnce(ctx context.Context, listener net.PacketConn, upstream string, query []byte, clientAddr net.Addr) {
	if upstream == sinkholeUpstream {
		if resp := buildSinkholeResponse(query); resp != nil {
			_, _ = listener.WriteTo(resp, clientAddr)
		}
		return
	}
	var d net.Dialer
	reqCtx, cancel := context.WithTimeout(ctx, bridgeForwardTO)
	defer cancel()

	upConn, err := d.DialContext(reqCtx, "udp", upstream)
	if err != nil {
		if sf := buildServFailResponse(query); sf != nil {
			_, _ = listener.WriteTo(sf, clientAddr)
		}
		return
	}
	defer upConn.Close()

	_ = upConn.SetDeadline(time.Now().Add(bridgeForwardTO))
	if _, err := upConn.Write(query); err != nil {
		if sf := buildServFailResponse(query); sf != nil {
			_, _ = listener.WriteTo(sf, clientAddr)
		}
		return
	}

	respBuf := make([]byte, udpReadBufferSize)
	n, err := upConn.Read(respBuf)
	if err != nil || n < 12 {
		if sf := buildServFailResponse(query); sf != nil {
			_, _ = listener.WriteTo(sf, clientAddr)
		}
		return
	}
	_, _ = listener.WriteTo(respBuf[:n], clientAddr)
}

func serveBridgeTCP(ctx context.Context, ln net.Listener, upstream string, sem chan struct{}) {
	for {
		clientConn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}

		select {
		case sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-sem }()
				proxyTCPConn(ctx, c, upstream)
			}(clientConn)
		default:
			_ = clientConn.Close()
		}
	}
}

func proxyTCPConn(ctx context.Context, clientConn net.Conn, upstream string) {
	defer clientConn.Close()

	if upstream == sinkholeUpstream {
		_ = clientConn.SetDeadline(time.Now().Add(bridgeForwardTO))
		var lenBuf [2]byte
		if _, err := io.ReadFull(clientConn, lenBuf[:]); err != nil {
			return
		}
		qLen := int(lenBuf[0])<<8 | int(lenBuf[1])
		if qLen < 12 || qLen > 4096 {
			return
		}
		query := make([]byte, qLen)
		if _, err := io.ReadFull(clientConn, query); err != nil {
			return
		}
		if resp := buildSinkholeResponse(query); resp != nil && len(resp) <= 65535 {
			out := make([]byte, 2+len(resp))
			out[0] = byte(len(resp) >> 8)
			out[1] = byte(len(resp))
			copy(out[2:], resp)
			_, _ = clientConn.Write(out)
		}
		return
	}

	var d net.Dialer
	dialCtx, cancel := context.WithTimeout(ctx, bridgeForwardTO)
	upConn, err := d.DialContext(dialCtx, "tcp", upstream)
	cancel()
	if err != nil {
		return
	}
	defer upConn.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, clientConn)
		if tc, ok := upConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upConn)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func detectActiveMacOSServices() ([]string, error) {
	out, err := exec.Command("/usr/sbin/networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, err
	}

	lines := strings.Split(string(out), "\n")
	var enabled []string
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "*") || strings.HasPrefix(line, "An asterisk") {
			continue
		}
		enabled = append(enabled, line)
	}
	if len(enabled) == 0 {
		return nil, errors.New("no enabled macOS network services found")
	}

	var active []string
	for _, svc := range enabled {
		if macOSServiceHasIP(svc) {
			active = append(active, svc)
		}
	}
	if len(active) > 0 {
		return active, nil
	}

	for _, svc := range enabled {
		if strings.EqualFold(svc, "Wi-Fi") {
			return []string{svc}, nil
		}
	}

	var nonVirtual []string
	for _, svc := range enabled {
		lower := strings.ToLower(svc)
		if strings.Contains(lower, "bluetooth") || strings.Contains(lower, "thunderbolt bridge") {
			continue
		}
		nonVirtual = append(nonVirtual, svc)
	}
	if len(nonVirtual) > 0 {
		return nonVirtual, nil
	}
	return enabled, nil
}

func macOSServiceHasIP(service string) bool {
	out, err := exec.Command("/usr/sbin/networksetup", "-getinfo", service).Output()
	if err != nil {
		return false
	}
	for _, raw := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "IP address:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "IP address:"))
			if ip := net.ParseIP(val); ip != nil && !ip.IsUnspecified() {
				return true
			}
		}
	}
	return false
}

func getMacOSServiceDNS(service string) ([]string, error) {
	out, err := exec.Command("/usr/sbin/networksetup", "-getdnsservers", service).Output()
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(out))
	if text == "" || strings.Contains(text, "There aren't any DNS Servers") {
		return []string{"Empty"}, nil
	}
	var servers []string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line != "" {
			servers = append(servers, line)
		}
	}
	if len(servers) == 0 {
		return []string{"Empty"}, nil
	}
	return servers, nil
}

func flushMacOSDNSCache() {
	_ = exec.Command("/usr/bin/dscacheutil", "-flushcache").Run()
	_ = exec.Command("/usr/bin/killall", "-HUP", "mDNSResponder").Run()
}

func reserveLoopbackAddr() (string, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr, nil
}

func isLoopbackHostPort(addr string) bool {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func escapeAppleScriptString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

//go:build linux

package main

import (
	"bytes"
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
	bridgeHealthTimeout = 15 * time.Second
	bridgePollInterval  = 150 * time.Millisecond
	bridgeForwardTO     = 10 * time.Second
	bridgeMaxConcurrent = 128
	bridgeTokenHeader   = "X-Bridge-Token"
	linuxResolvConfPath = "/etc/resolv.conf"
	linuxStubResolvPath = "/run/systemd/resolve/stub-resolv.conf"
)

func defaultSystemDNSEnabled() bool {
	return true
}

// SystemDNSBridge manages a privileged Linux port-53 DNS bridge child process.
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

// StartSystemDNSBridge launches the elevated `--system-dns-bridge` helper (directly if root,
// otherwise via pkexec), binds UDP+TCP 127.0.0.1:53 -> upstreamAddr, configures Linux DNS,
// and verifies readiness via /healthz.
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

	bridgeArgs := []string{
		"--system-dns-bridge",
		"--upstream", upstreamAddr,
		"--control", ctrlAddr,
		"--token-file", tokenPath,
		"--parent-pid", strconv.Itoa(os.Getpid()),
	}

	var cmd *exec.Cmd
	if os.Geteuid() == 0 {
		cmd = exec.Command(exePath, bridgeArgs...)
	} else {
		pkexecPath, err := exec.LookPath("pkexec")
		if err != nil {
			cleanupTokenFile()
			return nil, errors.New("pkexec not found; install polkit (pkexec) or run as root to enable automatic System DNS")
		}
		pkArgs := append([]string{exePath}, bridgeArgs...)
		cmd = exec.Command(pkexecPath, pkArgs...)
	}

	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		cleanupTokenFile()
		return nil, fmt.Errorf("failed to start System DNS bridge: %w", err)
	}

	procDone := make(chan error, 1)
	go func() {
		procDone <- cmd.Wait()
	}()

	httpClient := &http.Client{
		Timeout: 1500 * time.Millisecond,
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}

	deadline := time.Now().Add(bridgeHealthTimeout)
	healthURL := "http://" + ctrlAddr + "/healthz"
	var lastErr error

	for time.Now().Before(deadline) {
		select {
		case waitErr := <-procDone:
			cleanupTokenFile()
			errOut := strings.TrimSpace(stderrBuf.String())
			if exitErr, ok := waitErr.(*exec.ExitError); ok {
				code := exitErr.ExitCode()
				if code == 126 || code == 127 {
					return nil, errors.New("Linux administrator authorization was cancelled")
				}
			}
			if errOut != "" {
				return nil, fmt.Errorf("System DNS bridge exited early: %s", errOut)
			}
			if waitErr != nil {
				return nil, fmt.Errorf("System DNS bridge exited early: %w", waitErr)
			}
			return nil, errors.New("System DNS bridge exited unexpectedly before becoming ready")
		default:
		}

		if ctx.Err() != nil {
			cleanupTokenFile()
			return nil, ctx.Err()
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
		if err == nil {
			req.Header.Set(bridgeTokenHeader, controlToken)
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
		case waitErr := <-procDone:
			cleanupTokenFile()
			errOut := strings.TrimSpace(stderrBuf.String())
			if exitErr, ok := waitErr.(*exec.ExitError); ok {
				code := exitErr.ExitCode()
				if code == 126 || code == 127 {
					return nil, errors.New("Linux administrator authorization was cancelled")
				}
			}
			if errOut != "" {
				return nil, fmt.Errorf("System DNS bridge exited early: %s", errOut)
			}
			if waitErr != nil {
				return nil, fmt.Errorf("System DNS bridge exited early: %w", waitErr)
			}
			return nil, errors.New("System DNS bridge exited unexpectedly before becoming ready")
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

// Services returns the Linux network interfaces or resolver targets configured to use 127.0.0.1.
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

// IsActive reports whether System DNS forwarding is currently active (false when in sinkhole/stopped state).
func (b *SystemDNSBridge) IsActive() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.active
}

// Deactivate disconnects forwarding. When the Kill Switch firewall is enabled, it keeps the
// privileged bridge running in 127.0.0.1 Sinkhole + Firewall mode instead of disabling kill-switch.
// Otherwise it stops the bridge and restores Linux DNS.
func (b *SystemDNSBridge) Deactivate() error {
	if b == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+b.controlAddr+"/deactivate", nil)
	if err != nil {
		return err
	}
	req.Header.Set(bridgeTokenHeader, b.controlToken)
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

// Activate switches an existing Linux bridge (e.g. running in Kill Switch sinkhole mode)
// back to forwarding to upstreamAddr without re-prompting for administrator credentials.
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
	req.Header.Set(bridgeTokenHeader, b.controlToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("bridge activate returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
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

// FirewallActive reports whether the OS DNS firewall is active on this Linux bridge.
func (b *SystemDNSBridge) FirewallActive() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.firewall
}

// SinkholeActive reports whether this Linux bridge is running in 127.0.0.1 sinkhole mode.
func (b *SystemDNSBridge) SinkholeActive() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sinkhole
}

// SetFirewall toggles nftables/iptables DNS leak protection on the Linux bridge.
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
	req.Header.Set(bridgeTokenHeader, b.controlToken)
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
		b.mu.Unlock()
	}
	return nil
}

// Stop signals the privileged bridge over loopback HTTP to restore Linux DNS and exit cleanly.
func (b *SystemDNSBridge) Stop() error {
	if b == nil {
		return nil
	}
	var stopErr error
	b.stopOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+b.controlAddr+"/shutdown", nil)
		if err != nil {
			stopErr = err
			return
		}
		req.Header.Set(bridgeTokenHeader, b.controlToken)
		resp, err := b.httpClient.Do(req)
		if err != nil {
			stopErr = err
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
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
	fs.BoolVar(&bridgeMode, "system-dns-bridge", false, "run privileged Linux System DNS bridge")
	fs.StringVar(&upstream, "upstream", "", "local loopback UDP/TCP DNS forwarder address")
	fs.IntVar(&parentPID, "parent-pid", 0, "parent GUI process PID for watchdog")
	fs.StringVar(&ctrlAddr, "control", "", "loopback HTTP control server address")
	fs.StringVar(&tokenFile, "token-file", "", "path to 0600 file containing session control token")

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

	udpConn, err := net.ListenPacket("udp", systemDNSListenAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "system-dns-bridge: bind UDP %s: %v\n", systemDNSListenAddr, err)
		return 1
	}
	tcpLn, err := net.Listen("tcp", systemDNSListenAddr)
	if err != nil {
		_ = udpConn.Close()
		fmt.Fprintf(os.Stderr, "system-dns-bridge: bind TCP %s: %v\n", systemDNSListenAddr, err)
		return 1
	}
	ctrlLn, err := net.Listen("tcp", ctrlAddr)
	if err != nil {
		_ = udpConn.Close()
		_ = tcpLn.Close()
		fmt.Fprintf(os.Stderr, "system-dns-bridge: bind control %s: %v\n", ctrlAddr, err)
		return 1
	}

	dnsState, err := configureLinuxSystemDNS()
	if err != nil {
		_ = udpConn.Close()
		_ = tcpLn.Close()
		_ = ctrlLn.Close()
		fmt.Fprintf(os.Stderr, "system-dns-bridge: configure Linux DNS: %v\n", err)
		return 1
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		wg          sync.WaitGroup
		restoreOnce sync.Once
		ctrlSrv     *http.Server
		shutdownCh  = make(chan struct{})
		closeOnce   sync.Once
	)

	triggerShutdown := func() {
		closeOnce.Do(func() {
			close(shutdownCh)
		})
	}

	var (
		fwMu            sync.Mutex
		firewallEnabled bool
		currentUpstream = upstream
	)
	getUpstream := func() string {
		fwMu.Lock()
		u := currentUpstream
		fwMu.Unlock()
		return u
	}
	if upstream == sinkholeUpstream {
		if err := enableOSDNSFirewall(); err == nil {
			firewallEnabled = true
		}
	}

	restore := func() {
		restoreOnce.Do(func() {
			_ = disableOSDNSFirewall()
			dnsState.Restore()
			cancel()
			_ = udpConn.Close()
			_ = tcpLn.Close()
			if ctrlSrv != nil {
				shCtx, shCancel := context.WithTimeout(context.Background(), 1*time.Second)
				_ = ctrlSrv.Shutdown(shCtx)
				shCancel()
			}
		})
	}
	defer restore()

	// Start UDP & TCP port-53 forwarding goroutines.
	sem := make(chan struct{}, bridgeMaxConcurrent)
	wg.Add(2)
	go func() {
		defer wg.Done()
		serveBridgeUDP(ctx, udpConn, getUpstream, sem)
	}()
	go func() {
		defer wg.Done()
		serveBridgeTCP(ctx, tcpLn, getUpstream, sem)
	}()

	// Control HTTP server (loopback only, X-Bridge-Token required).
	checkAuth := func(r *http.Request) bool {
		got := r.Header.Get(bridgeTokenHeader)
		return subtle.ConstantTimeCompare([]byte(got), []byte(controlToken)) == 1
	}

	writeStatus := func(w http.ResponseWriter) {
		fwMu.Lock()
		fw := firewallEnabled
		cur := currentUpstream
		fwMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(bridgeHealthResponse{
			OK:       true,
			Active:   cur != sinkholeUpstream,
			Firewall: fw,
			Sinkhole: cur == sinkholeUpstream,
			Services: dnsState.services,
		})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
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
		fwMu.Lock()
		if reqBody.Enabled {
			if err := enableOSDNSFirewall(); err != nil {
				fwMu.Unlock()
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			firewallEnabled = true
		} else {
			_ = disableOSDNSFirewall()
			firewallEnabled = false
		}
		fwMu.Unlock()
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
		fwMu.Lock()
		if firewallEnabled {
			currentUpstream = sinkholeUpstream
			fwMu.Unlock()
			writeStatus(w)
			return
		}
		fwMu.Unlock()
		// Firewall is disabled: restore Linux DNS synchronously and exit cleanly.
		restoreOnce.Do(func() {
			_ = disableOSDNSFirewall()
			dnsState.Restore()
			cancel()
			_ = udpConn.Close()
			_ = tcpLn.Close()
		})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(bridgeHealthResponse{
			OK:       true,
			Active:   false,
			Firewall: false,
			Sinkhole: false,
		})
		triggerShutdown()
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
		target := strings.TrimSpace(reqBody.Upstream)
		if target != sinkholeUpstream && !isLoopbackHostPort(target) {
			http.Error(w, "upstream must be a loopback host:port", http.StatusBadRequest)
			return
		}
		fwMu.Lock()
		currentUpstream = target
		fwMu.Unlock()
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
		// Restore Linux DNS synchronously before replying so DNS is back to normal immediately.
		restoreOnce.Do(func() {
			_ = disableOSDNSFirewall()
			dnsState.Restore()
			cancel()
			_ = udpConn.Close()
			_ = tcpLn.Close()
		})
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
	restore()
	if ctrlSrv != nil {
		shCtx, shCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_ = ctrlSrv.Shutdown(shCtx)
		shCancel()
	}
	wg.Wait()
	return 0
}

type linuxDNSState struct {
	useResolvectl  bool
	resolvectlPath string
	ifaces         []string
	services       []string

	resolvTargetPath string
	origResolvBytes  []byte
	origResolvMode   os.FileMode
	origResolvExisted bool
}

func (s *linuxDNSState) Restore() {
	if s == nil {
		return
	}
	if s.useResolvectl {
		for _, iface := range s.ifaces {
			_ = exec.Command(s.resolvectlPath, "revert", iface).Run()
		}
		_ = exec.Command(s.resolvectlPath, "flush-caches").Run()
		return
	}
	if s.resolvTargetPath != "" {
		if s.origResolvExisted {
			mode := s.origResolvMode
			if mode == 0 {
				mode = 0o644
			}
			_ = os.WriteFile(s.resolvTargetPath, s.origResolvBytes, mode)
		} else {
			_ = os.Remove(s.resolvTargetPath)
		}
	}
}

func configureLinuxSystemDNS() (*linuxDNSState, error) {
	if resolvectlPath, ok := detectSystemdResolved(); ok {
		ifaces, err := discoverLinuxActiveInterfaces()
		if err == nil && len(ifaces) > 0 {
			var modified []string
			for _, iface := range ifaces {
				if err := exec.Command(resolvectlPath, "dns", iface, "127.0.0.1").Run(); err != nil {
					continue
				}
				if err := exec.Command(resolvectlPath, "domain", iface, "~.").Run(); err != nil {
					_ = exec.Command(resolvectlPath, "revert", iface).Run()
					continue
				}
				modified = append(modified, iface)
			}
			if len(modified) > 0 {
				_ = exec.Command(resolvectlPath, "flush-caches").Run()
				return &linuxDNSState{
					useResolvectl:  true,
					resolvectlPath: resolvectlPath,
					ifaces:         modified,
					services:       modified,
				}, nil
			}
		}
	}

	// Fallback: direct /etc/resolv.conf backup & overwrite.
	targetPath := linuxResolvConfPath
	if resolved, err := filepath.EvalSymlinks(linuxResolvConfPath); err == nil && resolved != "" {
		targetPath = resolved
	}

	state := &linuxDNSState{
		useResolvectl:    false,
		resolvTargetPath: targetPath,
		origResolvMode:   0o644,
		services:         []string{linuxResolvConfPath},
	}

	if info, err := os.Stat(targetPath); err == nil {
		state.origResolvExisted = true
		state.origResolvMode = info.Mode().Perm()
		origBytes, readErr := os.ReadFile(targetPath)
		if readErr != nil {
			return nil, fmt.Errorf("backup %s: %w", targetPath, readErr)
		}
		state.origResolvBytes = origBytes
	}

	managedContent := "# Managed by blackCloud Desktop\nnameserver 127.0.0.1\n"
	if err := os.WriteFile(targetPath, []byte(managedContent), state.origResolvMode); err != nil {
		return nil, fmt.Errorf("write %s: %w", targetPath, err)
	}
	return state, nil
}

func detectSystemdResolved() (string, bool) {
	resolvectlPath, err := exec.LookPath("resolvectl")
	if err != nil {
		return "", false
	}
	if _, err := os.Stat(linuxStubResolvPath); err == nil {
		return resolvectlPath, true
	}
	if err := exec.Command(resolvectlPath, "status").Run(); err == nil {
		return resolvectlPath, true
	}
	return "", false
}

func discoverLinuxActiveInterfaces() ([]string, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var withAddr []string
	var upOnly []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		name := strings.TrimSpace(iface.Name)
		if name == "" {
			continue
		}
		upOnly = append(upOnly, name)
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() {
				withAddr = append(withAddr, name)
				break
			}
		}
	}
	if len(withAddr) > 0 {
		return withAddr, nil
	}
	if len(upOnly) > 0 {
		return upOnly, nil
	}
	return nil, errors.New("no active non-loopback network interfaces found")
}

func serveBridgeUDP(ctx context.Context, conn net.PacketConn, getUpstream func() string, sem chan struct{}) {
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
				forwardUDPOnce(ctx, conn, getUpstream(), query, clientAddr)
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

func serveBridgeTCP(ctx context.Context, ln net.Listener, getUpstream func() string, sem chan struct{}) {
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
				proxyTCPConn(ctx, c, getUpstream())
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

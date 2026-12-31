//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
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
	"unicode/utf16"
	"unsafe"
)

const (
	systemDNSListenAddr = "127.0.0.1:53"
	sinkholeUpstream    = "sinkhole"
	bridgeHealthTimeout = 15 * time.Second
	bridgePollInterval  = 150 * time.Millisecond
	bridgeForwardTO     = 10 * time.Second
	bridgeMaxConcurrent = 128
	bridgeTokenHeader   = "X-Bridge-Token"

	winProcessQueryLimitedInfo = 0x1000
	winStillActive             = 259
)

var (
	modShell32              = syscall.NewLazyDLL("shell32.dll")
	procIsUserAnAdmin       = modShell32.NewProc("IsUserAnAdmin")
	modKernel32             = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess         = modKernel32.NewProc("OpenProcess")
	procGetExitCodeProcess  = modKernel32.NewProc("GetExitCodeProcess")
)

func defaultSystemDNSEnabled() bool {
	return true
}

// SystemDNSBridge manages a privileged Windows port-53 DNS bridge child process.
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

// StartSystemDNSBridge launches the elevated `--system-dns-bridge` helper (directly if already
// elevated, otherwise via PowerShell Start-Process -Verb RunAs using -EncodedCommand), binds
// UDP+TCP 127.0.0.1:53 -> upstreamAddr, sets Windows DNS to 127.0.0.1, and verifies readiness.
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

	if isWindowsAdmin() {
		cmd := exec.Command(exePath, bridgeArgs...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if err := cmd.Start(); err != nil {
			cleanupTokenFile()
			return nil, fmt.Errorf("failed to start System DNS bridge: %w", err)
		}
		go func() {
			_ = cmd.Wait()
		}()
	} else {
		psScript := buildRunAsPowerShellScript(exePath, bridgeArgs)
		out, err := runPowerShellEncoded(ctx, psScript)
		if err != nil {
			cleanupTokenFile()
			outStr := strings.TrimSpace(string(out))
			lower := strings.ToLower(outStr)
			if strings.Contains(lower, "canceled by the user") || strings.Contains(lower, "cancelled by the user") {
				return nil, errors.New("Windows administrator authorization (UAC) was cancelled")
			}
			if outStr != "" {
				return nil, fmt.Errorf("failed to start System DNS bridge: %s", outStr)
			}
			return nil, fmt.Errorf("failed to start System DNS bridge: %w", err)
		}
	}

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

// Services returns the Windows network adapter names configured to use 127.0.0.1.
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
// Otherwise it stops the bridge and restores Windows DNS.
func (b *SystemDNSBridge) Deactivate() error {
	if b == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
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

// Activate switches an existing Windows bridge (e.g. running in Kill Switch sinkhole mode)
// back to forwarding to upstreamAddr without re-prompting for UAC.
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
	reqCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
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

// FirewallActive reports whether Windows DNS leak firewall rules are active on this bridge.
func (b *SystemDNSBridge) FirewallActive() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.firewall
}

// SinkholeActive reports whether this Windows bridge is running in 127.0.0.1 sinkhole mode.
func (b *SystemDNSBridge) SinkholeActive() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sinkhole
}

// SetFirewall toggles Windows Defender Firewall DNS leak protection on the bridge.
func (b *SystemDNSBridge) SetFirewall(enabled bool) error {
	if b == nil {
		return errors.New("bridge is nil")
	}
	payload, err := json.Marshal(bridgeFirewallRequest{Enabled: enabled})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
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

// Stop signals the privileged bridge over loopback HTTP to restore Windows DNS and exit cleanly.
func (b *SystemDNSBridge) Stop() error {
	if b == nil {
		return nil
	}
	var stopErr error
	b.stopOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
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
	fs.BoolVar(&bridgeMode, "system-dns-bridge", false, "run privileged Windows System DNS bridge")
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

	dnsState, err := configureWindowsSystemDNS()
	if err != nil {
		_ = udpConn.Close()
		_ = tcpLn.Close()
		_ = ctrlLn.Close()
		fmt.Fprintf(os.Stderr, "system-dns-bridge: configure Windows DNS: %v\n", err)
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
		// Firewall is disabled: restore Windows DNS synchronously and exit cleanly.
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
		// Restore Windows DNS synchronously before replying so DNS is back to normal immediately.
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
				if !isWindowsProcessAlive(parentPID) {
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

type windowsAdapterDNS struct {
	InterfaceIndex  int      `json:"InterfaceIndex"`
	Name            string   `json:"Name"`
	ServerAddresses []string `json:"ServerAddresses"`
}

type windowsDNSState struct {
	adapters []windowsAdapterDNS
	services []string
}

func (s *windowsDNSState) Restore() {
	if s == nil || len(s.adapters) == 0 {
		return
	}
	var sb strings.Builder
	sb.WriteString("$ErrorActionPreference = 'SilentlyContinue'\n")
	for _, a := range s.adapters {
		if a.InterfaceIndex <= 0 {
			continue
		}
		validIPs := filterValidIPv4Addresses(a.ServerAddresses)
		if len(validIPs) == 0 {
			fmt.Fprintf(&sb, "Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses\n", a.InterfaceIndex)
		} else {
			quoted := make([]string, len(validIPs))
			for i, ip := range validIPs {
				quoted[i] = "'" + ip + "'"
			}
			fmt.Fprintf(&sb, "Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses @(%s)\n", a.InterfaceIndex, strings.Join(quoted, ","))
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _ = runPowerShellEncoded(ctx, sb.String())
	flushWindowsDNSCache()
}

func configureWindowsSystemDNS() (*windowsDNSState, error) {
	discoverScript := `
$ErrorActionPreference = 'Stop'
$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' })
$result = @()
foreach ($a in $adapters) {
	$dns = Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
	$addrs = @()
	if ($dns -and $dns.ServerAddresses) { $addrs = @($dns.ServerAddresses) }
	$result += [PSCustomObject]@{
		InterfaceIndex = [int]$a.ifIndex
		Name = [string]$a.Name
		ServerAddresses = $addrs
	}
}
if ($result.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject $result -Depth 4 -Compress }
`
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	out, err := runPowerShellEncoded(ctx, discoverScript)
	if err != nil {
		return nil, fmt.Errorf("discover active Windows network adapters: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	adapters, err := parseWindowsAdapterDNSJSON(out)
	if err != nil {
		return nil, fmt.Errorf("parse Windows adapter DNS JSON: %w", err)
	}
	if len(adapters) == 0 {
		return nil, errors.New("no active Windows network adapters found")
	}

	var modified []windowsAdapterDNS
	var services []string
	for _, a := range adapters {
		if a.InterfaceIndex <= 0 {
			continue
		}
		setScript := fmt.Sprintf("$ErrorActionPreference = 'Stop'; Set-DnsClientServerAddress -InterfaceIndex %d -ServerAddresses @('127.0.0.1')", a.InterfaceIndex)
		setCtx, setCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, setErr := runPowerShellEncoded(setCtx, setScript)
		setCancel()
		if setErr != nil {
			continue
		}
		modified = append(modified, a)
		if strings.TrimSpace(a.Name) != "" {
			services = append(services, strings.TrimSpace(a.Name))
		} else {
			services = append(services, fmt.Sprintf("Interface %d", a.InterfaceIndex))
		}
	}
	if len(modified) == 0 {
		return nil, errors.New("failed to configure DNS on any active Windows network adapter")
	}

	flushWindowsDNSCache()
	return &windowsDNSState{
		adapters: modified,
		services: services,
	}, nil
}

func parseWindowsAdapterDNSJSON(raw []byte) ([]windowsAdapterDNS, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}

	type rawAdapter struct {
		InterfaceIndex  int             `json:"InterfaceIndex"`
		Name            string          `json:"Name"`
		ServerAddresses json.RawMessage `json:"ServerAddresses"`
	}

	parseOne := func(r rawAdapter) windowsAdapterDNS {
		var addrs []string
		addrRaw := strings.TrimSpace(string(r.ServerAddresses))
		if addrRaw != "" && addrRaw != "null" {
			if strings.HasPrefix(addrRaw, "[") {
				_ = json.Unmarshal(r.ServerAddresses, &addrs)
			} else if strings.HasPrefix(addrRaw, `"`) {
				var single string
				if err := json.Unmarshal(r.ServerAddresses, &single); err == nil && strings.TrimSpace(single) != "" {
					addrs = []string{strings.TrimSpace(single)}
				}
			}
		}
		return windowsAdapterDNS{
			InterfaceIndex:  r.InterfaceIndex,
			Name:            r.Name,
			ServerAddresses: addrs,
		}
	}

	if strings.HasPrefix(trimmed, "[") {
		var items []rawAdapter
		if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
			return nil, err
		}
		out := make([]windowsAdapterDNS, 0, len(items))
		for _, item := range items {
			out = append(out, parseOne(item))
		}
		return out, nil
	}

	var single rawAdapter
	if err := json.Unmarshal([]byte(trimmed), &single); err != nil {
		return nil, err
	}
	return []windowsAdapterDNS{parseOne(single)}, nil
}

func filterValidIPv4Addresses(addrs []string) []string {
	var valid []string
	for _, a := range addrs {
		trimmed := strings.TrimSpace(a)
		ip := net.ParseIP(trimmed)
		if ip != nil && ip.To4() != nil {
			valid = append(valid, ip.To4().String())
		}
	}
	return valid
}

func flushWindowsDNSCache() {
	cmd := exec.Command("ipconfig", "/flushdns")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}

func buildRunAsPowerShellScript(exePath string, args []string) string {
	quotedArgs := make([]string, len(args))
	for i, a := range args {
		quotedArgs[i] = psSingleQuote(a)
	}
	return fmt.Sprintf(
		"$ErrorActionPreference = 'Stop'; Start-Process -FilePath %s -ArgumentList @(%s) -Verb RunAs -WindowStyle Hidden",
		psSingleQuote(exePath),
		strings.Join(quotedArgs, ", "),
	)
}

func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func encodePowerShellCommand(script string) string {
	u16 := utf16.Encode([]rune(script))
	buf := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(buf[i*2:], v)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func runPowerShellEncoded(ctx context.Context, script string) ([]byte, error) {
	encoded := encodePowerShellCommand(script)
	cmd := exec.CommandContext(ctx,
		"powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-WindowStyle", "Hidden",
		"-EncodedCommand", encoded,
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.CombinedOutput()
}

func isWindowsAdmin() bool {
	if err := procIsUserAnAdmin.Find(); err != nil {
		return false
	}
	r, _, _ := procIsUserAnAdmin.Call()
	return r != 0
}

func isWindowsProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, _, _ := procOpenProcess.Call(
		uintptr(winProcessQueryLimitedInfo),
		0,
		uintptr(uint32(pid)),
	)
	if h == 0 {
		return false
	}
	defer syscall.CloseHandle(syscall.Handle(h))

	var exitCode uint32
	r, _, _ := procGetExitCodeProcess.Call(h, uintptr(unsafe.Pointer(&exitCode)))
	if r == 0 {
		return false
	}
	return exitCode == winStillActive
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

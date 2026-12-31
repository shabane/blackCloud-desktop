package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultProbeDomain         = "youtube.com"
	defaultAPITimeout          = 15 * time.Second
	defaultAllowHeartbeatEvery = 2 * time.Minute
	defaultNetChangeCheckEvery = 10 * time.Second
	maxAPIResponseSize         = 1 << 20 // 1 MiB
)

// ConnectionStatus describes the current local UDP/TCP-to-DoH forwarder state and counters.
type ConnectionStatus struct {
	Connected         bool     `json:"connected"`
	DoHURL            string   `json:"doh_url"`
	LocalDNSAddr      string   `json:"local_dns_addr"`
	SystemDNSActive   bool     `json:"system_dns_active"`
	SystemDNSServices []string `json:"system_dns_services,omitempty"`
	FirewallEnabled   bool     `json:"firewall_enabled"`
	FirewallActive    bool     `json:"firewall_active"`
	FirewallSinkhole  bool     `json:"firewall_sinkhole"`
	QueriesTotal      int64    `json:"queries_total"`
	QueriesFailed     int64    `json:"queries_failed"`
	BytesSent         int64    `json:"bytes_sent"`
	BytesReceived     int64    `json:"bytes_received"`
	LastLatencyMs     int64    `json:"last_latency_ms"`
	ConnectedSince    string   `json:"connected_since"`
	UptimeSeconds     int64    `json:"uptime_seconds"`
}

// CountryNode describes a country-specific DoH exit node returned by /api/v1/me.
type CountryNode struct {
	Slug        string `json:"slug"`
	Name        string `json:"name"`
	CountryCode string `json:"country_code"`
	Protocol    string `json:"protocol"`
	IsDefault   bool   `json:"is_default"`
	DoHURL      string `json:"doh_url"`
}

// AccountInfo holds user account, quota, and DoH details returned by /api/v1/me.
type AccountInfo struct {
	LoggedIn         bool          `json:"logged_in"`
	ServerURL        string        `json:"server_url"`
	Username         string        `json:"username"`
	Label            string        `json:"label"`
	Active           bool          `json:"active"`
	PlanMode         string        `json:"plan_mode"`
	DaysRemaining    int           `json:"days_remaining"`
	QuotaBytes       int64         `json:"quota_bytes"`
	UsedBytes        int64         `json:"used_bytes"`
	RemainingBytes   int64         `json:"remaining_bytes"`
	UsedPercent      float64       `json:"used_percent"`
	ExpiresAt        string        `json:"expires_at"`
	DoHURL           string        `json:"doh_url"`
	RelayAddr        string        `json:"relay_addr"`
	SelectedNodeSlug string        `json:"selected_node_slug"`
	Nodes            []CountryNode `json:"nodes"`
	LastUpdated      string        `json:"last_updated"`
}

// ProfileListState returns the saved DoH profiles and which one is active.
type ProfileListState struct {
	Profiles        []DoHProfile `json:"profiles"`
	ActiveProfileID string       `json:"active_profile_id"`
}

// AppState is the initial snapshot loaded by the frontend on startup.
type AppState struct {
	AppVersion      string           `json:"app_version"`
	ServerURL       string           `json:"server_url"`
	HasToken        bool             `json:"has_token"`
	MaskedToken     string           `json:"masked_token"`
	DoHURL          string           `json:"doh_url"`
	RelayAddr       string           `json:"relay_addr"`
	LocalDNSAddr    string           `json:"local_dns_addr"`
	SystemDNS       bool             `json:"system_dns"`
	FirewallEnabled bool             `json:"firewall_enabled"`
	Profiles        []DoHProfile     `json:"profiles"`
	ActiveProfileID string           `json:"active_profile_id"`
	Connection      ConnectionStatus `json:"connection"`
	Account         AccountInfo      `json:"account"`
}

type mePayload struct {
	Username         string        `json:"username"`
	Label            string        `json:"label"`
	Active           bool          `json:"active"`
	PlanMode         string        `json:"plan_mode"`
	DaysRemaining    int           `json:"days_remaining"`
	QuotaBytes       int64         `json:"quota_bytes"`
	UsedBytes        int64         `json:"used_bytes"`
	RemainingBytes   int64         `json:"remaining_bytes"`
	ExpiresAt        string        `json:"expires_at"`
	DoHURL           string        `json:"doh_url"`
	RelayAddr        string        `json:"relay_addr"`
	SelectedNodeSlug string        `json:"selected_node_slug"`
	Nodes            []CountryNode `json:"nodes"`
}

// App is the Wails v2 backend controller bound to the frontend.
type App struct {
	mu          sync.Mutex
	ctx         context.Context
	configPath  string
	cfg         DesktopConfig
	forwarder   *DoHForwarder
	sysBridge   *SystemDNSBridge
	statsStore  *StatsStore
	account     AccountInfo
	dohClient   *DoHClient
	apiClient   *http.Client
	probeDomain string

	allowCancel    context.CancelFunc
	allowDone      chan struct{}
	loopbackCancel context.CancelFunc
}

// NewApp creates a new App instance with default config path, SQLite stats store, and HTTP clients.
func NewApp() *App {
	cfgPath, _ := DefaultConfigPath()
	apiHTTP := &http.Client{
		Timeout: defaultAPITimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	a := &App{
		configPath: cfgPath,
		cfg: DesktopConfig{
			LocalDNSAddr: DefaultLocalDNSAddr,
			SystemDNS:    defaultSystemDNSEnabled(),
		},
		apiClient:   apiHTTP,
		probeDomain: defaultProbeDomain,
	}
	if cfgPath != "" {
		if loaded, err := LoadConfig(cfgPath); err == nil {
			a.cfg = loaded
		}
	}
	if statsPath, err := DefaultStatsDBPath(); err == nil && statsPath != "" {
		if store, err := OpenStatsStore(statsPath); err == nil {
			a.statsStore = store
		}
	}
	return a
}

func (a *App) startup(ctx context.Context) {
	a.mu.Lock()
	a.ctx = ctx
	cfgPath := a.configPath
	a.mu.Unlock()

	if cfgPath != "" {
		if loaded, err := LoadConfig(cfgPath); err == nil {
			a.mu.Lock()
			a.cfg = loaded
			a.mu.Unlock()
		}
	}
	startTray(a)
}

func (a *App) shutdown(_ context.Context) {
	a.Disconnect()

	a.mu.Lock()
	bridge := a.sysBridge
	a.sysBridge = nil
	store := a.statsStore
	a.statsStore = nil
	a.mu.Unlock()
	if bridge != nil {
		_ = bridge.Stop()
	}
	stopTray()
	if store != nil {
		_ = store.Close()
	}
}

// GetInitialState returns the persisted configuration (with masked token), connection status, and cached account info.
func (a *App) GetInitialState() AppState {
	a.mu.Lock()
	cfg := a.cfg
	fwd := a.forwarder
	bridge := a.sysBridge
	store := a.statsStore
	acc := a.account
	a.mu.Unlock()

	conn := buildConnectionStatus(fwd, bridge, cfg, store)

	profilesCopy := make([]DoHProfile, len(cfg.Profiles))
	copy(profilesCopy, cfg.Profiles)

	return AppState{
		AppVersion:      AppVersion,
		ServerURL:       cfg.ServerURL,
		HasToken:        strings.TrimSpace(cfg.Token) != "",
		MaskedToken:     RedactToken(cfg.Token),
		DoHURL:          cfg.DoHURL,
		RelayAddr:       cfg.RelayAddr,
		LocalDNSAddr:    cfg.LocalDNSAddr,
		SystemDNS:       cfg.SystemDNS,
		FirewallEnabled: cfg.Firewall,
		Profiles:        profilesCopy,
		ActiveProfileID: cfg.ActiveProfileID,
		Connection:      conn,
		Account:         acc,
	}
}

// AddProfile validates and saves a new DoH profile. If it is the first profile, it becomes active.
func (a *App) AddProfile(name, dohURL, localDNSAddr string, systemDNS bool) (ProfileListState, error) {
	validURL, err := ValidateDoHURL(dohURL)
	if err != nil {
		return ProfileListState{}, err
	}
	cleanLocal, err := normalizeLocalDNSAddr(localDNSAddr)
	if err != nil {
		return ProfileListState{}, err
	}
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		cleanName = profileNameFromURL(validURL)
	}

	a.mu.Lock()
	profile := DoHProfile{
		ID:           fmt.Sprintf("p-%d", time.Now().UnixNano()),
		Name:         cleanName,
		DoHURL:       validURL,
		LocalDNSAddr: cleanLocal,
		SystemDNS:    systemDNS,
	}
	a.cfg.Profiles = append(a.cfg.Profiles, profile)
	if len(a.cfg.Profiles) == 1 || strings.TrimSpace(a.cfg.ActiveProfileID) == "" {
		a.cfg.ActiveProfileID = profile.ID
	}
	a.cfg.normalizeProfiles()
	cfgCopy := a.cfg
	cfgPath := a.configPath
	out := profileListSnapshot(a.cfg)
	a.mu.Unlock()

	if cfgPath != "" {
		if err := SaveConfig(cfgPath, cfgCopy); err != nil {
			return out, err
		}
	}
	return out, nil
}

// SetActiveProfile selects which saved DoH profile Connect will use.
func (a *App) SetActiveProfile(id string) (ProfileListState, error) {
	cleanID := strings.TrimSpace(id)
	a.mu.Lock()
	found := false
	for i := range a.cfg.Profiles {
		if a.cfg.Profiles[i].ID == cleanID {
			a.cfg.ActiveProfileID = cleanID
			found = true
			break
		}
	}
	if !found {
		a.mu.Unlock()
		return ProfileListState{}, errors.New("profile not found")
	}
	a.cfg.normalizeProfiles()
	cfgCopy := a.cfg
	cfgPath := a.configPath
	out := profileListSnapshot(a.cfg)
	a.mu.Unlock()

	if cfgPath != "" {
		if err := SaveConfig(cfgPath, cfgCopy); err != nil {
			return out, err
		}
	}
	return out, nil
}

// DeleteProfile removes a saved DoH profile and updates the active profile if needed.
func (a *App) DeleteProfile(id string) (ProfileListState, error) {
	cleanID := strings.TrimSpace(id)
	a.mu.Lock()
	next := make([]DoHProfile, 0, len(a.cfg.Profiles))
	removed := false
	for _, p := range a.cfg.Profiles {
		if p.ID == cleanID {
			removed = true
			continue
		}
		next = append(next, p)
	}
	if !removed {
		a.mu.Unlock()
		return ProfileListState{}, errors.New("profile not found")
	}
	a.cfg.Profiles = next
	if a.cfg.ActiveProfileID == cleanID {
		a.cfg.ActiveProfileID = ""
		if len(next) == 0 {
			a.cfg.DoHURL = ""
		}
	}
	a.cfg.normalizeProfiles()
	cfgCopy := a.cfg
	cfgPath := a.configPath
	out := profileListSnapshot(a.cfg)
	a.mu.Unlock()

	if cfgPath != "" {
		if err := SaveConfig(cfgPath, cfgCopy); err != nil {
			return out, err
		}
	}
	return out, nil
}

// ToggleProfileSystemDNS updates the SystemDNS flag on a specific profile.
func (a *App) ToggleProfileSystemDNS(id string, enabled bool) (ProfileListState, error) {
	cleanID := strings.TrimSpace(id)
	a.mu.Lock()
	found := false
	for i := range a.cfg.Profiles {
		if a.cfg.Profiles[i].ID == cleanID {
			a.cfg.Profiles[i].SystemDNS = enabled
			found = true
			break
		}
	}
	if !found {
		a.mu.Unlock()
		return ProfileListState{}, errors.New("profile not found")
	}
	a.cfg.normalizeProfiles()
	cfgCopy := a.cfg
	cfgPath := a.configPath
	out := profileListSnapshot(a.cfg)
	a.mu.Unlock()

	if cfgPath != "" {
		if err := SaveConfig(cfgPath, cfgCopy); err != nil {
			return out, err
		}
	}
	return out, nil
}

func profileListSnapshot(cfg DesktopConfig) ProfileListState {
	profiles := make([]DoHProfile, len(cfg.Profiles))
	copy(profiles, cfg.Profiles)
	return ProfileListState{
		Profiles:        profiles,
		ActiveProfileID: cfg.ActiveProfileID,
	}
}

func normalizeLocalDNSAddr(addr string) (string, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return DefaultLocalDNSAddr, nil
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil || port == "" {
		return "", errors.New("local DNS address must be in host:port format (e.g. 127.0.0.1:15353)")
	}
	if host == "" {
		trimmed = "127.0.0.1:" + port
	}
	return trimmed, nil
}

// SetFirewallEnabled toggles the cross-platform Kill Switch (OS DNS leak firewall + 127.0.0.1 sinkhole when disconnected).
func (a *App) SetFirewallEnabled(enabled bool) (ConnectionStatus, error) {
	a.mu.Lock()
	a.cfg.Firewall = enabled
	bridge := a.sysBridge
	fwd := a.forwarder
	cfgCopy := a.cfg
	cfgPath := a.configPath
	store := a.statsStore
	a.mu.Unlock()

	if enabled {
		if bridge == nil {
			// Start privileged bridge directly in Sinkhole + Firewall mode so all domains resolve to 127.0.0.1 immediately.
			var err error
			bridge, err = StartSystemDNSBridge(a.baseContext(), sinkholeUpstream)
			if err != nil {
				a.mu.Lock()
				a.cfg.Firewall = false
				cfgCopy = a.cfg
				a.mu.Unlock()
				return buildConnectionStatus(fwd, nil, cfgCopy, store), err
			}
			a.mu.Lock()
			a.sysBridge = bridge
			a.mu.Unlock()
		} else {
			if err := bridge.SetFirewall(true); err != nil {
				a.mu.Lock()
				a.cfg.Firewall = false
				cfgCopy = a.cfg
				a.mu.Unlock()
				return buildConnectionStatus(fwd, bridge, cfgCopy, store), err
			}
		}
	} else if bridge != nil {
		if err := bridge.SetFirewall(false); err != nil {
			return buildConnectionStatus(fwd, bridge, cfgCopy, store), err
		}
		// If disconnected on Linux/Windows (where standby reuse isn't used), stop sinkhole bridge cleanly.
		if fwd == nil && !bridge.IsActive() && bridge.SinkholeActive() {
			_ = bridge.Stop()
			a.mu.Lock()
			if a.sysBridge == bridge {
				a.sysBridge = nil
				bridge = nil
			}
			a.mu.Unlock()
		}
	}

	if cfgPath != "" {
		_ = SaveConfig(cfgPath, cfgCopy)
	}
	updateTrayFirewall(enabled)
	return buildConnectionStatus(fwd, bridge, cfgCopy, store), nil
}

// SetSystemDNSEnabled toggles whether ConnectWithDoH activates the macOS System DNS port-53 bridge.
func (a *App) SetSystemDNSEnabled(enabled bool) error {
	a.mu.Lock()
	a.cfg.SystemDNS = enabled
	for i := range a.cfg.Profiles {
		if a.cfg.Profiles[i].ID == a.cfg.ActiveProfileID {
			a.cfg.Profiles[i].SystemDNS = enabled
			break
		}
	}
	cfgCopy := a.cfg
	cfgPath := a.configPath
	a.mu.Unlock()

	if cfgPath != "" {
		if err := SaveConfig(cfgPath, cfgCopy); err != nil {
			return err
		}
	}
	return nil
}

// SetLocalDNSAddr updates the preferred local UDP listen address (e.g. 127.0.0.1:15353).
func (a *App) SetLocalDNSAddr(addr string) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		trimmed = DefaultLocalDNSAddr
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil || port == "" {
		return errors.New("local DNS address must be in host:port format (e.g. 127.0.0.1:15353)")
	}
	if host == "" {
		trimmed = "127.0.0.1:" + port
	}

	a.mu.Lock()
	a.cfg.LocalDNSAddr = trimmed
	for i := range a.cfg.Profiles {
		if a.cfg.Profiles[i].ID == a.cfg.ActiveProfileID {
			a.cfg.Profiles[i].LocalDNSAddr = trimmed
			break
		}
	}
	cfgCopy := a.cfg
	cfgPath := a.configPath
	a.mu.Unlock()

	if cfgPath != "" {
		if err := SaveConfig(cfgPath, cfgCopy); err != nil {
			return err
		}
	}
	return nil
}

// ConnectWithDoH validates dohURL, pins bootstrap IPs before System DNS changes,
// starts the local UDP+TCP DoH forwarder, probes connectivity, and optionally activates System DNS.
func (a *App) ConnectWithDoH(dohURL string) (ConnectionStatus, error) {
	validURL, err := ValidateDoHURL(dohURL)
	if err != nil {
		return ConnectionStatus{}, err
	}

	a.mu.Lock()
	standbyBridge := a.sysBridge
	a.sysBridge = nil
	oldFwd := a.forwarder
	a.forwarder = nil
	preferredAddr := a.cfg.LocalDNSAddr
	injectedClient := a.dohClient
	probeDomain := a.probeDomain
	enableSystemDNS := a.cfg.SystemDNS
	enableFirewall := a.cfg.Firewall
	cachedBootstrap := make(map[string][]string, len(a.cfg.BootstrapIPs))
	for k, v := range a.cfg.BootstrapIPs {
		cachedBootstrap[k] = append([]string(nil), v...)
	}
	store := a.statsStore
	a.mu.Unlock()

	// Restore macOS System DNS first (leaving bridge in standby/sinkhole) so bootstrap resolution works.
	a.stopAllowHeartbeat()
	if standbyBridge != nil && standbyBridge.IsActive() {
		if err := standbyBridge.Deactivate(); err != nil {
			_ = standbyBridge.Stop()
			standbyBridge = nil
		}
	}
	if oldFwd != nil {
		oldFwd.Close()
	}

	restoreStandby := func() {
		if standbyBridge != nil {
			a.mu.Lock()
			if a.sysBridge == nil {
				a.sysBridge = standbyBridge
			}
			a.mu.Unlock()
		}
	}

	var resolvedHost string
	var resolvedIPs []string
	var parsedDoHURL *url.URL
	client := injectedClient
	if u, perr := url.Parse(validURL); perr == nil {
		parsedDoHURL = u
	}
	if client == nil {
		if parsedDoHURL == nil {
			restoreStandby()
			return ConnectionStatus{}, errors.New("parse DoH URL: invalid URL")
		}
		host := strings.ToLower(strings.TrimSpace(parsedDoHURL.Hostname()))
		// Always refresh bootstrap IPs on connect; fall back to cached IPs only if lookup fails.
		fwTemporarilyDisabled := false
		if standbyBridge != nil && (standbyBridge.FirewallActive() || standbyBridge.SinkholeActive()) {
			_ = standbyBridge.SetFirewall(false)
			fwTemporarilyDisabled = true
		}
		pinnedIPs, resolveErr := resolveBootstrapIPs(a.baseContext(), host)
		if fwTemporarilyDisabled && standbyBridge != nil && enableFirewall {
			_ = standbyBridge.SetFirewall(true)
		}
		if resolveErr != nil || len(pinnedIPs) == 0 {
			pinnedIPs = cachedBootstrap[host]
			if len(pinnedIPs) == 0 {
				restoreStandby()
				return ConnectionStatus{}, fmt.Errorf("bootstrap DNS resolution for %s failed: %w", host, resolveErr)
			}
		}
		resolvedHost = host
		resolvedIPs = pinnedIPs
		client = NewDoHClient(validURL, pinnedIPs)
	}

	// Best-effort /allow registration before probe so the user's current public IP
	// (e.g. after disabling a VPN or switching networks) is allowlisted immediately.
	allowEndpoint, allowToken, allowClient := a.resolveAllowTarget(parsedDoHURL, resolvedIPs, injectedClient != nil)
	if allowEndpoint != "" && allowToken != "" {
		_ = a.postAllow(a.baseContext(), allowEndpoint, allowToken, allowClient)
	}

	fwd, err := StartDoHForwarder(validURL, preferredAddr, client)
	if err != nil {
		restoreStandby()
		return ConnectionStatus{}, err
	}
	if store != nil {
		fwd.SetQueryRecorder(store.Record)
	}

	probeCtx, cancel := context.WithTimeout(a.baseContext(), defaultDoHTimeout)
	defer cancel()
	if _, err := fwd.Probe(probeCtx, probeDomain); err != nil {
		fwd.Close()
		restoreStandby()
		return ConnectionStatus{}, fmt.Errorf("DoH connectivity probe (%s) failed: %w", probeDomain, err)
	}

	var bridge *SystemDNSBridge
	if enableSystemDNS {
		if standbyBridge != nil {
			if err := standbyBridge.Activate(a.baseContext(), fwd.ListenAddr()); err == nil {
				bridge = standbyBridge
				standbyBridge = nil
			} else {
				_ = standbyBridge.Stop()
				standbyBridge = nil
			}
		}
		if bridge == nil {
			bridge, err = StartSystemDNSBridge(a.baseContext(), fwd.ListenAddr())
			if err != nil {
				fwd.Close()
				return ConnectionStatus{}, err
			}
		}
		if enableFirewall && !bridge.FirewallActive() {
			_ = bridge.SetFirewall(true)
		}
	} else if standbyBridge != nil {
		bridge = standbyBridge
		standbyBridge = nil
	}

	a.mu.Lock()
	a.forwarder = fwd
	a.sysBridge = bridge
	a.cfg.DoHURL = validURL
	if resolvedHost != "" && len(resolvedIPs) > 0 {
		if a.cfg.BootstrapIPs == nil {
			a.cfg.BootstrapIPs = make(map[string][]string)
		}
		a.cfg.BootstrapIPs[resolvedHost] = append([]string(nil), resolvedIPs...)
	}
	cfgCopy := a.cfg
	cfgPath := a.configPath
	a.mu.Unlock()

	if cfgPath != "" {
		_ = SaveConfig(cfgPath, cfgCopy)
	}

	if allowEndpoint != "" && allowToken != "" {
		a.startAllowHeartbeat(allowEndpoint, allowToken, allowClient)
	}

	updateTrayStatus(true)
	updateTrayFirewall(enableFirewall)
	return buildConnectionStatus(fwd, bridge, cfgCopy, store), nil
}

// Disconnect restores macOS System DNS (keeping the privileged bridge in standby so reconnecting
// within the same app session requires no password prompt) and stops the local UDP+TCP DoH forwarder.
func (a *App) Disconnect() ConnectionStatus {
	a.stopAllowHeartbeat()

	a.mu.Lock()
	bridge := a.sysBridge
	fwd := a.forwarder
	a.forwarder = nil
	cfg := a.cfg
	store := a.statsStore
	a.mu.Unlock()

	if bridge != nil && bridge.IsActive() {
		if err := bridge.Deactivate(); err != nil {
			_ = bridge.Stop()
			a.mu.Lock()
			if a.sysBridge == bridge {
				a.sysBridge = nil
			}
			a.mu.Unlock()
		}
	}
	if fwd != nil {
		fwd.Close()
	}

	updateTrayStatus(false)
	a.mu.Lock()
	curBridge := a.sysBridge
	a.mu.Unlock()
	return buildConnectionStatus(nil, curBridge, cfg, store)
}

// GetQueryLog returns up to limit recent DNS queries (newest first), preferring persisted SQLite stats.
func (a *App) GetQueryLog(limit int) []QueryLogEntry {
	a.mu.Lock()
	fwd := a.forwarder
	store := a.statsStore
	a.mu.Unlock()
	if store != nil {
		store.Flush()
		return store.QueryLog(limit)
	}
	if fwd == nil {
		return []QueryLogEntry{}
	}
	return fwd.QueryLog(limit)
}

// GetTopDomains returns up to limit most-queried domains with DNS byte totals and last resolved IP.
func (a *App) GetTopDomains(limit int) []DomainStat {
	a.mu.Lock()
	fwd := a.forwarder
	store := a.statsStore
	a.mu.Unlock()
	if store != nil {
		store.Flush()
		return store.TopDomains(limit)
	}
	if fwd == nil {
		return []DomainStat{}
	}
	return fwd.TopDomains(limit)
}

// ClearQueryLog clears the live in-memory and persisted SQLite DNS query log, top domains, and cumulative counters.
func (a *App) ClearQueryLog() {
	a.mu.Lock()
	fwd := a.forwarder
	store := a.statsStore
	a.mu.Unlock()
	if fwd != nil {
		fwd.ClearLog()
	}
	if store != nil {
		_ = store.Clear()
	}
}

// GetConnectionStatus returns the live status and counters of the local DoH forwarder.
func (a *App) GetConnectionStatus() ConnectionStatus {
	a.mu.Lock()
	fwd := a.forwarder
	bridge := a.sysBridge
	cfg := a.cfg
	store := a.statsStore
	a.mu.Unlock()

	return buildConnectionStatus(fwd, bridge, cfg, store)
}

func buildConnectionStatus(fwd *DoHForwarder, bridge *SystemDNSBridge, cfg DesktopConfig, store *StatsStore) ConnectionStatus {
	var st ConnectionStatus
	if fwd != nil {
		st = enrichConnectionStatus(fwd.Stats(), bridge, cfg)
	} else {
		st = enrichConnectionStatus(ConnectionStatus{
			Connected:    false,
			DoHURL:       cfg.DoHURL,
			LocalDNSAddr: cfg.LocalDNSAddr,
		}, bridge, cfg)
	}
	if store != nil {
		store.Flush()
		totals := store.Totals()
		st.QueriesTotal = totals.QueriesTotal
		st.QueriesFailed = totals.QueriesFailed
		st.BytesSent = totals.BytesSent
		st.BytesReceived = totals.BytesReceived
		st.LastLatencyMs = totals.LastLatencyMs
	}
	return st
}

func enrichConnectionStatus(st ConnectionStatus, bridge *SystemDNSBridge, cfg DesktopConfig) ConnectionStatus {
	st.FirewallEnabled = cfg.Firewall
	if bridge != nil {
		if bridge.IsActive() {
			st.SystemDNSActive = true
			st.SystemDNSServices = bridge.Services()
		}
		st.FirewallActive = bridge.FirewallActive()
		st.FirewallSinkhole = bridge.SinkholeActive()
	}
	return st
}

// TestDoHQuery resolves a domain (A record) over the active or configured DoH endpoint.
func (a *App) TestDoHQuery(domain string) (QueryResult, error) {
	target := strings.TrimSpace(domain)
	if target == "" {
		target = defaultProbeDomain
	}

	a.mu.Lock()
	fwd := a.forwarder
	dohURL := a.cfg.DoHURL
	client := a.dohClient
	a.mu.Unlock()

	ctx, cancel := context.WithTimeout(a.baseContext(), defaultDoHTimeout)
	defer cancel()

	if fwd != nil {
		return fwd.Probe(ctx, target)
	}
	if strings.TrimSpace(dohURL) == "" {
		return QueryResult{}, errors.New("not connected and no DoH URL configured")
	}
	if client == nil {
		client = NewDoHClient(dohURL, nil)
	}
	res, _, _, err := client.QueryDomain(ctx, dohURL, target)
	return res, err
}

// Login authenticates against GET <serverURL>/api/v1/me, retrieves DoH details & quota, and saves config.
func (a *App) Login(serverURL, token string) (AccountInfo, error) {
	cleanServer, err := validateServerURL(serverURL)
	if err != nil {
		return AccountInfo{}, err
	}
	cleanToken := strings.TrimSpace(token)
	if cleanToken == "" {
		return AccountInfo{}, errors.New("user token is required")
	}

	info, err := a.fetchMe(cleanServer, cleanToken)
	if err != nil {
		return AccountInfo{}, err
	}

	a.mu.Lock()
	a.cfg.ServerURL = cleanServer
	a.cfg.Token = cleanToken
	a.cfg.DoHURL = info.DoHURL
	a.cfg.RelayAddr = info.RelayAddr
	if strings.TrimSpace(a.cfg.LocalDNSAddr) == "" {
		a.cfg.LocalDNSAddr = DefaultLocalDNSAddr
	}
	cfgCopy := a.cfg
	cfgPath := a.configPath
	a.account = info
	a.mu.Unlock()

	if cfgPath != "" {
		if err := SaveConfig(cfgPath, cfgCopy); err != nil {
			return info, fmt.Errorf("account loaded, but failed to persist config: %w", err)
		}
	}

	return info, nil
}

// RefreshAccount re-fetches /api/v1/me using the stored server URL and token.
func (a *App) RefreshAccount() (AccountInfo, error) {
	a.mu.Lock()
	serverURL := a.cfg.ServerURL
	token := a.cfg.Token
	a.mu.Unlock()

	if strings.TrimSpace(serverURL) == "" || strings.TrimSpace(token) == "" {
		return AccountInfo{}, errors.New("not logged in")
	}

	info, err := a.fetchMe(serverURL, token)
	if err != nil {
		return AccountInfo{}, err
	}

	a.mu.Lock()
	a.account = info
	if info.DoHURL != "" {
		a.cfg.DoHURL = info.DoHURL
	}
	if info.RelayAddr != "" {
		a.cfg.RelayAddr = info.RelayAddr
	}
	cfgCopy := a.cfg
	cfgPath := a.configPath
	a.mu.Unlock()

	if cfgPath != "" {
		_ = SaveConfig(cfgPath, cfgCopy)
	}
	return info, nil
}

// SelectCountryNode switches the user's active country exit node via PUT /api/v1/me/node
// and updates the cached AccountInfo.
func (a *App) SelectCountryNode(slug string) (AccountInfo, error) {
	a.mu.Lock()
	serverURL := a.cfg.ServerURL
	token := a.cfg.Token
	a.mu.Unlock()

	if strings.TrimSpace(serverURL) == "" || strings.TrimSpace(token) == "" {
		return AccountInfo{}, errors.New("not logged in")
	}

	reqBody, err := json.Marshal(struct {
		NodeSlug string `json:"node_slug"`
	}{
		NodeSlug: strings.TrimSpace(slug),
	})
	if err != nil {
		return AccountInfo{}, fmt.Errorf("encode node selection: %w", err)
	}

	endpoint := strings.TrimRight(serverURL, "/") + "/api/v1/me/node"
	ctx, cancel := context.WithTimeout(a.baseContext(), defaultAPITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return AccountInfo{}, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := a.apiClient.Do(req)
	if err != nil {
		return AccountInfo{}, fmt.Errorf("request to control plane failed: %w", err)
	}
	defer resp.Body.Close()

	info, err := decodeMeResponse(serverURL, token, resp)
	if err != nil {
		return AccountInfo{}, err
	}

	a.mu.Lock()
	a.account = info
	if info.DoHURL != "" {
		a.cfg.DoHURL = info.DoHURL
	}
	if info.RelayAddr != "" {
		a.cfg.RelayAddr = info.RelayAddr
	}
	cfgCopy := a.cfg
	cfgPath := a.configPath
	a.mu.Unlock()

	if cfgPath != "" {
		_ = SaveConfig(cfgPath, cfgCopy)
	}
	return info, nil
}

// GetAccountInfo returns the cached AccountInfo.
func (a *App) GetAccountInfo() AccountInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.account
}

// Logout disconnects any active forwarder, removes the stored token, and clears cached account info.
func (a *App) Logout() error {
	a.Disconnect()

	a.mu.Lock()
	a.cfg.Token = ""
	a.cfg.DoHURL = ""
	a.cfg.RelayAddr = ""
	a.account = AccountInfo{}
	cfgCopy := a.cfg
	cfgPath := a.configPath
	a.mu.Unlock()

	if cfgPath != "" {
		if err := SaveConfig(cfgPath, cfgCopy); err != nil {
			return fmt.Errorf("clear stored credentials: %w", err)
		}
	}
	return nil
}

func (a *App) fetchMe(serverURL, token string) (AccountInfo, error) {
	endpoint := strings.TrimRight(serverURL, "/") + "/api/v1/me"
	ctx, cancel := context.WithTimeout(a.baseContext(), defaultAPITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return AccountInfo{}, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := a.apiClient.Do(req)
	if err != nil {
		return AccountInfo{}, fmt.Errorf("request to control plane failed: %w", err)
	}
	defer resp.Body.Close()

	return decodeMeResponse(serverURL, token, resp)
}

func decodeMeResponse(serverURL, token string, resp *http.Response) (AccountInfo, error) {
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return AccountInfo{}, errors.New("server attempted redirect; redirects are disabled to protect your token")
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return AccountInfo{}, errors.New("authentication failed: invalid, disabled, or revoked token")
	}
	if resp.StatusCode != http.StatusOK {
		return AccountInfo{}, fmt.Errorf("control plane returned HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseSize))
	if err != nil {
		return AccountInfo{}, fmt.Errorf("read response: %w", err)
	}

	var payload mePayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return AccountInfo{}, fmt.Errorf("decode /api/v1/me response: %w", err)
	}

	dohURL := strings.TrimSpace(payload.DoHURL)
	if dohURL == "" {
		dohURL = strings.TrimRight(serverURL, "/") + "/doh/" + token + "/dns-query"
	}

	remaining := payload.RemainingBytes
	if remaining == 0 && payload.QuotaBytes > 0 && payload.UsedBytes < payload.QuotaBytes {
		remaining = payload.QuotaBytes - payload.UsedBytes
	}
	if remaining < 0 {
		remaining = 0
	}

	var usedPct float64
	if payload.QuotaBytes > 0 {
		usedPct = (float64(payload.UsedBytes) / float64(payload.QuotaBytes)) * 100.0
		if usedPct < 0 {
			usedPct = 0
		}
		if usedPct > 100 {
			usedPct = 100
		}
		usedPct = math.Round(usedPct*10) / 10
	}

	nodes := payload.Nodes
	if nodes == nil {
		nodes = []CountryNode{}
	}

	return AccountInfo{
		LoggedIn:         true,
		ServerURL:        serverURL,
		Username:         payload.Username,
		Label:            payload.Label,
		Active:           payload.Active,
		PlanMode:         strings.TrimSpace(payload.PlanMode),
		DaysRemaining:    payload.DaysRemaining,
		QuotaBytes:       payload.QuotaBytes,
		UsedBytes:        payload.UsedBytes,
		RemainingBytes:   remaining,
		UsedPercent:      usedPct,
		ExpiresAt:        payload.ExpiresAt,
		DoHURL:           dohURL,
		RelayAddr:        strings.TrimSpace(payload.RelayAddr),
		SelectedNodeSlug: strings.TrimSpace(payload.SelectedNodeSlug),
		Nodes:            nodes,
		LastUpdated:      time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func (a *App) baseContext() context.Context {
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx != nil {
		return ctx
	}
	return context.Background()
}

func validateServerURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("server URL is required")
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return "", errors.New("server URL must not contain whitespace")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid server URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", errors.New("server URL must start with https://")
	}
	if u.Host == "" {
		return "", errors.New("server URL must include a host")
	}
	if scheme == "http" && !isLoopbackHostname(u.Hostname()) {
		return "", errors.New("server URL must use https:// (http:// is only allowed for loopback hosts)")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func (a *App) resolveAllowTarget(parsedDoHURL *url.URL, pinnedIPs []string, useInjectedClient bool) (string, string, *http.Client) {
	a.mu.Lock()
	serverURL := strings.TrimRight(strings.TrimSpace(a.cfg.ServerURL), "/")
	token := strings.TrimSpace(a.cfg.Token)
	apiClient := a.apiClient
	a.mu.Unlock()

	if parsedDoHURL != nil {
		if serverURL == "" && parsedDoHURL.Host != "" {
			serverURL = parsedDoHURL.Scheme + "://" + parsedDoHURL.Host
		}
		if pathToken := extractTokenFromDoHPath(parsedDoHURL.Path); pathToken != "" {
			token = pathToken
		}
	}
	if serverURL == "" || token == "" {
		return "", "", nil
	}

	endpoint := serverURL + "/allow"
	client := apiClient
	if !useInjectedClient && len(pinnedIPs) > 0 {
		client = newPinnedHTTPClient(endpoint, pinnedIPs, defaultAPITimeout)
	}
	if client == nil {
		client = &http.Client{Timeout: defaultAPITimeout}
	}
	return endpoint, token, client
}

func extractTokenFromDoHPath(path string) string {
	const prefix = "/doh/"
	const suffix = "/dns-query"
	if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, suffix) {
		return ""
	}
	middle := path[len(prefix) : len(path)-len(suffix)]
	tok, _, _ := strings.Cut(middle, "/")
	return strings.TrimSpace(tok)
}

func (a *App) postAllow(parentCtx context.Context, endpoint, token string, client *http.Client) error {
	if endpoint == "" || token == "" || client == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(parentCtx, defaultAPITimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("/allow returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (a *App) startAllowHeartbeat(endpoint, token string, client *http.Client) {
	a.stopAllowHeartbeat()

	hbCtx, cancel := context.WithCancel(a.baseContext())
	done := make(chan struct{})

	a.mu.Lock()
	a.allowCancel = cancel
	a.allowDone = done
	a.mu.Unlock()

	go func() {
		defer close(done)
		heartbeatTicker := time.NewTicker(defaultAllowHeartbeatEvery)
		netTicker := time.NewTicker(defaultNetChangeCheckEvery)
		defer heartbeatTicker.Stop()
		defer netTicker.Stop()

		lastSig := networkInterfaceSignature()
		for {
			select {
			case <-hbCtx.Done():
				return
			case <-heartbeatTicker.C:
				_ = a.postAllow(hbCtx, endpoint, token, client)
			case <-netTicker.C:
				sig := networkInterfaceSignature()
				if sig != "" && sig != lastSig {
					lastSig = sig
					_ = a.postAllow(hbCtx, endpoint, token, client)
				}
			}
		}
	}()
}

func (a *App) stopAllowHeartbeat() {
	a.mu.Lock()
	cancel := a.allowCancel
	done := a.allowDone
	a.allowCancel = nil
	a.allowDone = nil
	a.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func networkInterfaceSignature() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return ""
	}
	var parts []string
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil || ipNet.IP.IsLoopback() || ipNet.IP.IsLinkLocalUnicast() {
			continue
		}
		parts = append(parts, ipNet.IP.String())
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, ",")
}

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

const (
	// DefaultLocalDNSAddr is the preferred local UDP address for the DNS-to-DoH forwarder.
	DefaultLocalDNSAddr = "127.0.0.1:15353"
)

// DefaultServerURL is the optional default blackCloud server URL pre-filled in the Sign-In form.
// Override at build time with: -ldflags "-X main.DefaultServerURL=https://dns.example.com"
var DefaultServerURL = ""

// DoHProfile represents a saved DoH endpoint configuration that the user can activate.
type DoHProfile struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	DoHURL       string `json:"doh_url"`
	LocalDNSAddr string `json:"local_dns_addr"`
	SystemDNS    bool   `json:"system_dns"`
}

// DesktopConfig stores persisted blackCloud desktop settings.
type DesktopConfig struct {
	ServerURL       string              `json:"server_url"`
	Token           string              `json:"token"`
	DoHURL          string              `json:"doh_url"`
	RelayAddr       string              `json:"relay_addr"`
	LocalDNSAddr    string              `json:"local_dns_addr"`
	SystemDNS       bool                `json:"system_dns"`
	Firewall        bool                `json:"firewall_enabled"`
	BootstrapIPs    map[string][]string `json:"bootstrap_ips,omitempty"`
	Profiles        []DoHProfile        `json:"profiles,omitempty"`
	ActiveProfileID string              `json:"active_profile_id,omitempty"`
}

// normalizeProfiles ensures backward compatibility with legacy single-DoHURL configs
// and keeps top-level DoHURL/LocalDNSAddr/SystemDNS synced with the active profile.
func (cfg *DesktopConfig) normalizeProfiles() {
	if strings.TrimSpace(cfg.ServerURL) == "" {
		cfg.ServerURL = DefaultServerURL
	}
	if strings.TrimSpace(cfg.LocalDNSAddr) == "" {
		cfg.LocalDNSAddr = DefaultLocalDNSAddr
	}
	if len(cfg.Profiles) == 0 && strings.TrimSpace(cfg.DoHURL) != "" {
		name := profileNameFromURL(cfg.DoHURL)
		cfg.Profiles = []DoHProfile{
			{
				ID:           "default",
				Name:         name,
				DoHURL:       strings.TrimSpace(cfg.DoHURL),
				LocalDNSAddr: cfg.LocalDNSAddr,
				SystemDNS:    cfg.SystemDNS,
			},
		}
		cfg.ActiveProfileID = "default"
		return
	}
	for i := range cfg.Profiles {
		if strings.TrimSpace(cfg.Profiles[i].LocalDNSAddr) == "" {
			cfg.Profiles[i].LocalDNSAddr = DefaultLocalDNSAddr
		}
		if strings.TrimSpace(cfg.Profiles[i].Name) == "" {
			cfg.Profiles[i].Name = profileNameFromURL(cfg.Profiles[i].DoHURL)
		}
	}
	if len(cfg.Profiles) > 0 {
		idx := -1
		for i := range cfg.Profiles {
			if cfg.Profiles[i].ID == cfg.ActiveProfileID {
				idx = i
				break
			}
		}
		if idx == -1 {
			idx = 0
			cfg.ActiveProfileID = cfg.Profiles[0].ID
		}
		cfg.DoHURL = cfg.Profiles[idx].DoHURL
		cfg.LocalDNSAddr = cfg.Profiles[idx].LocalDNSAddr
		cfg.SystemDNS = cfg.Profiles[idx].SystemDNS
	}
}

func profileNameFromURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err == nil && u.Host != "" {
		return u.Host
	}
	return "DoH Profile"
}

// DefaultConfigPath returns os.UserConfigDir()/blackcloud/desktop.json.
func DefaultConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(dir, "blackcloud", "desktop.json"), nil
}

// LoadConfig reads DesktopConfig from path. Missing files return sensible defaults.
func LoadConfig(path string) (DesktopConfig, error) {
	cfg := DesktopConfig{
		ServerURL:    DefaultServerURL,
		LocalDNSAddr: DefaultLocalDNSAddr,
		SystemDNS:    defaultSystemDNSEnabled(),
	}
	if strings.TrimSpace(path) == "" {
		return cfg, errors.New("config path is empty")
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, fmt.Errorf("read config: %w", err)
	}

	if len(strings.TrimSpace(string(raw))) == 0 {
		return cfg, nil
	}

	if err := json.Unmarshal(raw, &cfg); err != nil {
		return DesktopConfig{
			LocalDNSAddr: DefaultLocalDNSAddr,
			SystemDNS:    defaultSystemDNSEnabled(),
		}, fmt.Errorf("parse config: %w", err)
	}
	if strings.TrimSpace(cfg.ServerURL) == "" {
		cfg.ServerURL = DefaultServerURL
	}
	if strings.TrimSpace(cfg.LocalDNSAddr) == "" {
		cfg.LocalDNSAddr = DefaultLocalDNSAddr
	}
	cfg.normalizeProfiles()
	return cfg, nil
}

// SaveConfig atomically writes DesktopConfig to path with 0700 directory and 0600 file permissions.
func SaveConfig(path string, cfg DesktopConfig) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("config path is empty")
	}
	if strings.TrimSpace(cfg.ServerURL) == "" {
		cfg.ServerURL = DefaultServerURL
	}
	if strings.TrimSpace(cfg.LocalDNSAddr) == "" {
		cfg.LocalDNSAddr = DefaultLocalDNSAddr
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("chmod config directory: %w", err)
	}

	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("encode config: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, "desktop-*.json.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename temp config: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("chmod config file: %w", err)
	}
	return nil
}

// RedactToken returns a safe masked representation of a secret token for UI or logs.
func RedactToken(token string) string {
	t := strings.TrimSpace(token)
	if t == "" {
		return ""
	}
	if len(t) <= 8 {
		return "••••••••"
	}
	return t[:4] + "••••" + t[len(t)-4:]
}

// RedactDoHURL masks any embedded token segment in /doh/<token>/dns-query URLs before logging.
func RedactDoHURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "<invalid-url>"
	}
	parts := strings.Split(u.Path, "/")
	for i := 0; i < len(parts)-1; i++ {
		if strings.EqualFold(parts[i], "doh") && parts[i+1] != "" && !strings.EqualFold(parts[i+1], "dns-query") {
			parts[i+1] = "REDACTED"
			break
		}
	}
	u.Path = strings.Join(parts, "/")
	u.RawQuery = ""
	u.User = nil
	return u.String()
}

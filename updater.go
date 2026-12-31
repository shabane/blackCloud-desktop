package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"time"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

// Build-time variables injected via -ldflags in release builds:
//
//	-ldflags "-X main.AppVersion=v0.1.2"
var (
	AppVersion       = "dev"
	UpdateRepo       = "shabane/blackCloud-desktop"
	updateAPIBaseURL = "https://api.github.com"
)

// UpdateInfo describes the latest GitHub Release check result for the desktop app.
type UpdateInfo struct {
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version"`
	UpdateAvailable bool   `json:"update_available"`
	ReleaseURL      string `json:"release_url"`
	DownloadURL     string `json:"download_url"`
	PublishedAt     string `json:"published_at"`
	Notes           string `json:"notes"`
	Error           string `json:"error,omitempty"`
}

type githubReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type githubLatestRelease struct {
	TagName     string               `json:"tag_name"`
	HTMLURL     string               `json:"html_url"`
	PublishedAt string               `json:"published_at"`
	Body        string               `json:"body"`
	Assets      []githubReleaseAsset `json:"assets"`
}

// CheckForUpdates queries the latest GitHub Release for UpdateRepo and compares it against AppVersion.
func (a *App) CheckForUpdates() UpdateInfo {
	return checkForUpdates(context.Background(), a.apiClient, updateAPIBaseURL, UpdateRepo, AppVersion, runtime.GOOS, runtime.GOARCH)
}

// OpenUpdateURL opens a validated GitHub release or asset URL in the user's default browser.
func (a *App) OpenUpdateURL(rawURL string) error {
	clean, err := validateUpdateURL(rawURL)
	if err != nil {
		return err
	}
	a.mu.Lock()
	ctx := a.ctx
	a.mu.Unlock()
	if ctx == nil {
		return errors.New("desktop runtime is not initialized")
	}
	wailsruntime.BrowserOpenURL(ctx, clean)
	return nil
}

func validateUpdateURL(rawURL string) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("update URL is empty")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return "", errors.New("update URL must be a valid https URL")
	}
	host := strings.ToLower(parsed.Hostname())
	if host != "github.com" && host != "objects.githubusercontent.com" && host != "release-assets.githubusercontent.com" {
		return "", fmt.Errorf("disallowed update host %q", host)
	}
	return parsed.String(), nil
}

func checkForUpdates(ctx context.Context, client *http.Client, apiBase, repo, currentVer, goos, goarch string) UpdateInfo {
	info := UpdateInfo{
		CurrentVersion: strings.TrimSpace(currentVer),
	}
	if info.CurrentVersion == "" {
		info.CurrentVersion = "dev"
	}
	cleanRepo := strings.Trim(strings.TrimSpace(repo), "/")
	if cleanRepo == "" {
		info.Error = "Update repository is not configured."
		return info
	}

	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	endpoint := strings.TrimRight(apiBase, "/") + "/repos/" + cleanRepo + "/releases/latest"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		info.Error = fmt.Sprintf("Failed to build update request: %v", err)
		return info
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "blackCloud-Desktop/"+info.CurrentVersion)

	resp, err := client.Do(req)
	if err != nil {
		info.Error = fmt.Sprintf("Unable to reach GitHub Releases: %v", err)
		return info
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseSize))
	if err != nil {
		info.Error = fmt.Sprintf("Failed to read release response: %v", err)
		return info
	}
	if resp.StatusCode == http.StatusNotFound {
		info.Error = "No public GitHub Release found yet."
		return info
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		info.Error = fmt.Sprintf("GitHub API returned HTTP %d.", resp.StatusCode)
		return info
	}

	var rel githubLatestRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		info.Error = fmt.Sprintf("Failed to parse release metadata: %v", err)
		return info
	}

	info.LatestVersion = strings.TrimSpace(rel.TagName)
	info.ReleaseURL = strings.TrimSpace(rel.HTMLURL)
	info.PublishedAt = strings.TrimSpace(rel.PublishedAt)
	info.Notes = trimReleaseNotes(rel.Body, 400)
	info.DownloadURL = selectPlatformAsset(rel.Assets, goos, goarch)
	if info.DownloadURL == "" {
		info.DownloadURL = info.ReleaseURL
	}
	info.UpdateAvailable = isNewerVersion(info.CurrentVersion, info.LatestVersion)
	return info
}

func selectPlatformAsset(assets []githubReleaseAsset, goos, goarch string) string {
	wantPrefix := fmt.Sprintf("blackcloud-desktop-%s-%s.", strings.ToLower(goos), strings.ToLower(goarch))
	for _, asset := range assets {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(asset.Name)), wantPrefix) &&
			strings.TrimSpace(asset.BrowserDownloadURL) != "" {
			return strings.TrimSpace(asset.BrowserDownloadURL)
		}
	}
	return ""
}

func trimReleaseNotes(raw string, maxLen int) string {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" || maxLen <= 0 || len(cleaned) <= maxLen {
		return cleaned
	}
	return strings.TrimSpace(cleaned[:maxLen]) + "..."
}

type semver struct {
	major int
	minor int
	patch int
	pre   string
}

func parseSemver(raw string) (semver, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" {
		return semver{}, false
	}
	// Drop build metadata (+...)
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return semver{}, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 0 {
		return semver{}, false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil || minor < 0 {
		return semver{}, false
	}
	patch := 0
	if len(parts) == 3 {
		patch, err = strconv.Atoi(parts[2])
		if err != nil || patch < 0 {
			return semver{}, false
		}
	}
	return semver{major: major, minor: minor, patch: patch, pre: pre}, true
}

// isNewerVersion returns true if latest is strictly newer than current.
// Local "dev" builds return false to avoid nagging during development.
func isNewerVersion(current, latest string) bool {
	lat, okLat := parseSemver(latest)
	if !okLat {
		return false
	}
	cur, okCur := parseSemver(current)
	if !okCur {
		return false
	}
	if lat.major != cur.major {
		return lat.major > cur.major
	}
	if lat.minor != cur.minor {
		return lat.minor > cur.minor
	}
	if lat.patch != cur.patch {
		return lat.patch > cur.patch
	}
	// Stable release is newer than a prerelease of the same version.
	if cur.pre != "" && lat.pre == "" {
		return true
	}
	if cur.pre == "" && lat.pre != "" {
		return false
	}
	return lat.pre > cur.pre
}

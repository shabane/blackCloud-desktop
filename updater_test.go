package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsNewerVersion(t *testing.T) {
	tests := []struct {
		current string
		latest  string
		want    bool
	}{
		{"v0.1.1", "v0.1.2", true},
		{"v0.1.1", "v0.2.0", true},
		{"v0.1.1", "v1.0.0", true},
		{"0.1.1", "v0.1.2", true},
		{"v0.1.2-rc1", "v0.1.2", true},
		{"v0.1.2", "v0.1.2", false},
		{"v0.2.0", "v0.1.9", false},
		{"v0.1.2", "v0.1.2-rc1", false},
		{"dev", "v0.1.2", false},
		{"v0.1.1", "not-a-version", false},
	}

	for _, tc := range tests {
		if got := isNewerVersion(tc.current, tc.latest); got != tc.want {
			t.Errorf("isNewerVersion(%q, %q) = %v, want %v", tc.current, tc.latest, got, tc.want)
		}
	}
}

func TestSelectPlatformAsset(t *testing.T) {
	assets := []githubReleaseAsset{
		{Name: "blackcloud-desktop-darwin-arm64.zip", BrowserDownloadURL: "https://github.com/shabane/blackCloud/releases/download/v0.1.2/blackcloud-desktop-darwin-arm64.zip"},
		{Name: "blackcloud-desktop-darwin-amd64.zip", BrowserDownloadURL: "https://github.com/shabane/blackCloud/releases/download/v0.1.2/blackcloud-desktop-darwin-amd64.zip"},
		{Name: "blackcloud-desktop-windows-amd64.zip", BrowserDownloadURL: "https://github.com/shabane/blackCloud/releases/download/v0.1.2/blackcloud-desktop-windows-amd64.zip"},
		{Name: "blackcloud-desktop-linux-amd64.tar.gz", BrowserDownloadURL: "https://github.com/shabane/blackCloud/releases/download/v0.1.2/blackcloud-desktop-linux-amd64.tar.gz"},
	}

	if got := selectPlatformAsset(assets, "darwin", "arm64"); got != assets[0].BrowserDownloadURL {
		t.Fatalf("darwin/arm64 got %q", got)
	}
	if got := selectPlatformAsset(assets, "windows", "amd64"); got != assets[2].BrowserDownloadURL {
		t.Fatalf("windows/amd64 got %q", got)
	}
	if got := selectPlatformAsset(assets, "linux", "amd64"); got != assets[3].BrowserDownloadURL {
		t.Fatalf("linux/amd64 got %q", got)
	}
	if got := selectPlatformAsset(assets, "freebsd", "amd64"); got != "" {
		t.Fatalf("freebsd/amd64 got %q, want empty", got)
	}
}

func TestCheckForUpdates(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/shabane/blackCloud/releases/latest" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(githubLatestRelease{
			TagName:     "v0.2.0",
			HTMLURL:     "https://github.com/shabane/blackCloud/releases/tag/v0.2.0",
			PublishedAt: "2026-12-24T00:00:00Z",
			Body:        "New update checker and fixes",
			Assets: []githubReleaseAsset{
				{
					Name:               "blackcloud-desktop-darwin-arm64.zip",
					BrowserDownloadURL: "https://github.com/shabane/blackCloud/releases/download/v0.2.0/blackcloud-desktop-darwin-arm64.zip",
				},
			},
		})
	}))
	defer srv.Close()

	info := checkForUpdates(context.Background(), srv.Client(), srv.URL, "shabane/blackCloud", "v0.1.1", "darwin", "arm64")
	if info.Error != "" {
		t.Fatalf("unexpected error: %s", info.Error)
	}
	if !info.UpdateAvailable || info.LatestVersion != "v0.2.0" {
		t.Fatalf("unexpected UpdateInfo: %+v", info)
	}
	wantDL := "https://github.com/shabane/blackCloud/releases/download/v0.2.0/blackcloud-desktop-darwin-arm64.zip"
	if info.DownloadURL != wantDL {
		t.Fatalf("DownloadURL = %q, want %q", info.DownloadURL, wantDL)
	}

	// Same version should not flag update_available.
	same := checkForUpdates(context.Background(), srv.Client(), srv.URL, "shabane/blackCloud", "v0.2.0", "darwin", "arm64")
	if same.UpdateAvailable {
		t.Fatalf("expected UpdateAvailable=false when already on latest, got %+v", same)
	}
}

func TestValidateUpdateURL(t *testing.T) {
	if _, err := validateUpdateURL("https://github.com/shabane/blackCloud/releases/tag/v0.2.0"); err != nil {
		t.Fatalf("expected valid github URL, got %v", err)
	}
	if _, err := validateUpdateURL("http://github.com/shabane/blackCloud"); err == nil {
		t.Fatalf("expected error for non-https URL")
	}
	if _, err := validateUpdateURL("https://evil.example.com/payload.zip"); err == nil {
		t.Fatalf("expected error for non-github host")
	}
}

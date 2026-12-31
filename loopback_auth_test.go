package main

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRunLoopbackAuthFlow(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var openedURL string
	token, err := runLoopbackAuthFlow(ctx, "https://dns.example.com", func(target string) error {
		openedURL = target
		parsed, err := url.Parse(target)
		if err != nil {
			return err
		}
		port := parsed.Query().Get("port")
		state := parsed.Query().Get("state")

		go func() {
			// 1. Wrong state must be rejected with 400.
			badResp, err := http.Get("http://127.0.0.1:" + port + "/callback?token=tok123&state=wrong-state")
			if err == nil {
				_ = badResp.Body.Close()
				if badResp.StatusCode != http.StatusBadRequest {
					t.Errorf("wrong state status=%d, want 400", badResp.StatusCode)
				}
			}
			// 2. Valid state delivers token and returns 200 with hardened headers and history cleanup script.
			okResp, err := http.Get("http://127.0.0.1:" + port + "/callback?token=valid-desktop-token&state=" + url.QueryEscape(state))
			if err == nil {
				bodyBytes, _ := io.ReadAll(okResp.Body)
				_ = okResp.Body.Close()
				if okResp.StatusCode != http.StatusOK {
					t.Errorf("valid state status=%d, want 200", okResp.StatusCode)
				}
				if got := okResp.Header.Get("Referrer-Policy"); got != "no-referrer" {
					t.Errorf("Referrer-Policy=%q, want no-referrer", got)
				}
				wantCSP := "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"
				if got := okResp.Header.Get("Content-Security-Policy"); got != wantCSP {
					t.Errorf("Content-Security-Policy=%q, want %q", got, wantCSP)
				}
				if !strings.Contains(string(bodyBytes), "window.history.replaceState(null,'','/callback')") {
					t.Errorf("expected history.replaceState script in success HTML")
				}
			}
		}()
		return nil
	})
	if err != nil {
		t.Fatalf("runLoopbackAuthFlow failed: %v", err)
	}
	if token != "valid-desktop-token" {
		t.Fatalf("token=%q, want valid-desktop-token", token)
	}
	if !strings.HasPrefix(openedURL, "https://dns.example.com/?desktop_callback=1&port=") {
		t.Fatalf("unexpected openedURL: %q", openedURL)
	}
}

func TestRunLoopbackAuthFlowCancel(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	_, err := runLoopbackAuthFlow(ctx, "https://dns.example.com", func(_ string) error {
		go func() {
			time.Sleep(30 * time.Millisecond)
			cancel()
		}()
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Fatalf("expected cancelled error, got %v", err)
	}
}

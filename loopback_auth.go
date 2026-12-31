package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

const (
	loopbackAuthTimeout = 3 * time.Minute
)

const loopbackSuccessHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BlackCloud — Signed In</title>
<style>
  body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
         background: #0b0f17; color: #e2e8f0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
  .card { max-width: 420px; padding: 32px; border-radius: 16px; background: #131a27;
          border: 1px solid rgba(148,163,184,0.18); text-align: center; box-shadow: 0 20px 50px rgba(0,0,0,0.45); }
  .badge { display: inline-block; padding: 6px 14px; border-radius: 999px; background: rgba(16,185,129,0.15);
           color: #34d399; font-weight: 600; font-size: 13px; margin-bottom: 16px; }
  h1 { margin: 0 0 10px; font-size: 22px; }
  p { margin: 0; color: #94a3b8; font-size: 14px; line-height: 1.6; }
</style>
</head>
<body>
  <div class="card">
    <div class="badge">✓ Authenticated</div>
    <h1>Signed in to BlackCloud</h1>
    <p>You can close this browser tab and return to the BlackCloud Desktop app.</p>
  </div>
  <script>if(window.history&&window.history.replaceState){window.history.replaceState(null,'','/callback');}</script>
</body>
</html>`

const loopbackErrorHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>BlackCloud — Sign-In Error</title>
<style>
  body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
         background: #0b0f17; color: #e2e8f0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
  .card { max-width: 420px; padding: 32px; border-radius: 16px; background: #131a27;
          border: 1px solid rgba(248,113,113,0.3); text-align: center; }
  h1 { margin: 0 0 10px; font-size: 20px; color: #f87171; }
  p { margin: 0; color: #94a3b8; font-size: 14px; }
</style>
</head>
<body>
  <div class="card">
    <h1>Sign-in failed</h1>
    <p>Invalid or expired sign-in callback. Please try again from BlackCloud Desktop.</p>
  </div>
</body>
</html>`

func generateLoopbackState() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func validateLoopbackServerURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" {
		return "", errors.New("server URL is required")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", errors.New("server URL must be a valid https:// URL")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "https" && scheme != "http") || parsed.Host == "" {
		return "", errors.New("server URL must be a valid https:// URL")
	}
	if scheme == "http" && !isLoopbackHostname(parsed.Hostname()) {
		return "", errors.New("server URL must use https:// (http:// is only allowed for loopback hosts)")
	}
	return parsed.String(), nil
}

// CancelBrowserLogin aborts any in-progress browser loopback login listener.
func (a *App) CancelBrowserLogin() {
	a.mu.Lock()
	cancel := a.loopbackCancel
	a.loopbackCancel = nil
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// OpenPortalURL opens the validated BlackCloud web portal URL in the user's browser.
func (a *App) OpenPortalURL(rawURL string) error {
	clean, err := validateLoopbackServerURL(rawURL)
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

// StartBrowserLogin launches a temporary one-shot localhost callback server,
// opens the BlackCloud Web Portal in the user's default browser so they can
// sign in with Email + Password, waits for the loopback callback with their
// personal DoH token, and completes Login automatically.
func (a *App) StartBrowserLogin(serverURL string) (AccountInfo, error) {
	cleanServer, err := validateLoopbackServerURL(serverURL)
	if err != nil {
		return AccountInfo{}, err
	}

	a.mu.Lock()
	if a.loopbackCancel != nil {
		a.loopbackCancel()
		a.loopbackCancel = nil
	}
	parentCtx := a.ctx
	a.mu.Unlock()

	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, loopbackAuthTimeout)

	a.mu.Lock()
	a.loopbackCancel = cancel
	a.mu.Unlock()
	defer func() {
		cancel()
		a.mu.Lock()
		a.loopbackCancel = nil
		a.mu.Unlock()
	}()

	openFn := func(target string) error {
		a.mu.Lock()
		wCtx := a.ctx
		a.mu.Unlock()
		if wCtx == nil {
			return errors.New("desktop runtime is not initialized")
		}
		wailsruntime.BrowserOpenURL(wCtx, target)
		return nil
	}

	token, err := runLoopbackAuthFlow(ctx, cleanServer, openFn)
	if err != nil {
		return AccountInfo{}, err
	}

	return a.Login(cleanServer, token)
}

func runLoopbackAuthFlow(ctx context.Context, cleanServerURL string, openBrowser func(string) error) (string, error) {
	state, err := generateLoopbackState()
	if err != nil {
		return "", fmt.Errorf("generate login state: %w", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("start local callback server: %w", err)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return "", errors.New("unexpected listener address type")
	}

	tokenCh := make(chan string, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")

		gotState := strings.TrimSpace(r.URL.Query().Get("state"))
		gotToken := strings.TrimSpace(r.URL.Query().Get("token"))
		if gotToken == "" || len(gotState) != len(state) || subtle.ConstantTimeCompare([]byte(gotState), []byte(state)) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(loopbackErrorHTML))
			return
		}

		select {
		case tokenCh <- gotToken:
		default:
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(loopbackSuccessHTML))
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	}()

	loginURL := fmt.Sprintf("%s/?desktop_callback=1&port=%d&state=%s",
		cleanServerURL,
		tcpAddr.Port,
		url.QueryEscape(state),
	)
	if err := openBrowser(loginURL); err != nil {
		return "", fmt.Errorf("open browser: %w", err)
	}

	select {
	case tok := <-tokenCh:
		return tok, nil
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return "", errors.New("browser sign-in timed out — please try again")
		}
		return "", errors.New("browser sign-in cancelled")
	}
}

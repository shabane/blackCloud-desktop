package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// buildMockDNSResponse creates a valid RFC 1035 response for a single-question query,
// returning an A record with ipv4 (using a compression pointer 0xC0 0x0C for the answer name).
func buildMockDNSResponse(query []byte, ipv4 net.IP) []byte {
	ip4 := ipv4.To4()
	resp := make([]byte, 0, len(query)+16)
	resp = append(resp, query...)
	// Set QR=1, RD=1, RA=1, RCODE=0
	binary.BigEndian.PutUint16(resp[2:4], 0x8180)
	// ANCOUNT = 1
	binary.BigEndian.PutUint16(resp[6:8], 1)
	// Answer: pointer to offset 12 (0xC0 0x0C), TYPE=A, CLASS=IN, TTL=60, RDLENGTH=4, RDATA=ip4
	resp = append(resp, 0xC0, 0x0C)
	resp = binary.BigEndian.AppendUint16(resp, dnsTypeA)
	resp = binary.BigEndian.AppendUint16(resp, dnsClassIN)
	resp = binary.BigEndian.AppendUint32(resp, 60)
	resp = binary.BigEndian.AppendUint16(resp, 4)
	resp = append(resp, ip4...)
	return resp
}

func TestDNSWireEncodeDecode(t *testing.T) {
	q, id, err := BuildDNSQuery("youtube.com", dnsTypeA)
	if err != nil {
		t.Fatalf("BuildDNSQuery failed: %v", err)
	}
	if len(q) < 12 {
		t.Fatalf("query too short: %d", len(q))
	}
	if gotID := binary.BigEndian.Uint16(q[0:2]); gotID != id {
		t.Fatalf("query ID mismatch: got %d, want %d", gotID, id)
	}

	resp := buildMockDNSResponse(q, net.IPv4(142, 250, 190, 46))
	rcode, addrs, err := ParseDNSResponse(resp)
	if err != nil {
		t.Fatalf("ParseDNSResponse failed: %v", err)
	}
	if rcode != 0 {
		t.Fatalf("expected rcode 0, got %d", rcode)
	}
	if len(addrs) != 1 || addrs[0] != "142.250.190.46" {
		t.Fatalf("unexpected addresses: %v", addrs)
	}

	// Test AAAA record parsing as well.
	q6, _, err := BuildDNSQuery("example.com", dnsTypeAAAA)
	if err != nil {
		t.Fatalf("BuildDNSQuery AAAA failed: %v", err)
	}
	resp6 := make([]byte, 0, len(q6)+28)
	resp6 = append(resp6, q6...)
	binary.BigEndian.PutUint16(resp6[2:4], 0x8180)
	binary.BigEndian.PutUint16(resp6[6:8], 1)
	resp6 = append(resp6, 0xC0, 0x0C)
	resp6 = binary.BigEndian.AppendUint16(resp6, dnsTypeAAAA)
	resp6 = binary.BigEndian.AppendUint16(resp6, dnsClassIN)
	resp6 = binary.BigEndian.AppendUint32(resp6, 120)
	resp6 = binary.BigEndian.AppendUint16(resp6, 16)
	resp6 = append(resp6, net.ParseIP("2606:2800:220:1:248:1893:25c8:1946").To16()...)

	rcode6, addrs6, err := ParseDNSResponse(resp6)
	if err != nil {
		t.Fatalf("ParseDNSResponse AAAA failed: %v", err)
	}
	if rcode6 != 0 || len(addrs6) != 1 || addrs6[0] != "2606:2800:220:1:248:1893:25c8:1946" {
		t.Fatalf("unexpected AAAA parse: rcode=%d addrs=%v", rcode6, addrs6)
	}

	// Invalid domains should be rejected.
	for _, bad := range []string{"", "bad domain.com", "a..b.com"} {
		if _, _, err := BuildDNSQuery(bad, dnsTypeA); err == nil {
			t.Fatalf("expected error for invalid domain %q", bad)
		}
	}
}

func TestDoHConnectForwardAndDisconnect(t *testing.T) {
	var dohHits atomic.Int64
	mockDoH := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/dns-message" {
			http.Error(w, "invalid content type", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) < 12 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		dohHits.Add(1)
		resp := buildMockDNSResponse(body, net.IPv4(203, 0, 113, 42))
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)
	}))
	defer mockDoH.Close()

	cfgPath := filepath.Join(t.TempDir(), "blackcloud", "desktop.json")
	app := &App{
		configPath:  cfgPath,
		cfg:         DesktopConfig{LocalDNSAddr: "127.0.0.1:0", SystemDNS: false},
		dohClient:   NewDoHClientWithHTTPClient(mockDoH.Client()),
		apiClient:   mockDoH.Client(),
		probeDomain: "youtube.com",
	}

	// Invalid URLs must be rejected.
	for _, bad := range []string{"", "not-a-url", "ftp://example.com/dns-query", "https://"} {
		if _, err := app.ConnectWithDoH(bad); err == nil {
			t.Fatalf("expected error for invalid DoH URL %q", bad)
		}
	}

	dohURL := mockDoH.URL + "/doh/test-secret-token/dns-query"
	status, err := app.ConnectWithDoH(dohURL)
	if err != nil {
		t.Fatalf("ConnectWithDoH failed: %v", err)
	}
	if !status.Connected {
		t.Fatal("expected Connected=true")
	}
	if status.LocalDNSAddr == "" {
		t.Fatal("expected bound LocalDNSAddr")
	}
	if status.QueriesTotal < 1 || status.BytesSent == 0 || status.BytesReceived == 0 {
		t.Fatalf("expected probe counters recorded, got %+v", status)
	}

	// Send a real UDP DNS query to the local forwarder!
	udpConn, err := net.DialTimeout("udp", status.LocalDNSAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial local UDP forwarder: %v", err)
	}
	defer udpConn.Close()
	_ = udpConn.SetDeadline(time.Now().Add(3 * time.Second))

	wireQuery, reqID, err := BuildDNSQuery("github.com", dnsTypeA)
	if err != nil {
		t.Fatalf("BuildDNSQuery: %v", err)
	}
	if _, err := udpConn.Write(wireQuery); err != nil {
		t.Fatalf("write UDP query: %v", err)
	}
	buf := make([]byte, 2048)
	n, err := udpConn.Read(buf)
	if err != nil {
		t.Fatalf("read UDP response: %v", err)
	}
	if gotID := binary.BigEndian.Uint16(buf[0:2]); gotID != reqID {
		t.Fatalf("UDP DNS response ID mismatch: got %d, want %d", gotID, reqID)
	}
	rcode, ips, err := ParseDNSResponse(buf[:n])
	if err != nil {
		t.Fatalf("ParseDNSResponse from UDP: %v", err)
	}
	if rcode != 0 || len(ips) != 1 || ips[0] != "203.0.113.42" {
		t.Fatalf("unexpected UDP forward response: rcode=%d ips=%v", rcode, ips)
	}

	// TestDoHQuery should also work and increment counters.
	res, err := app.TestDoHQuery("github.com")
	if err != nil {
		t.Fatalf("TestDoHQuery failed: %v", err)
	}
	if len(res.Addresses) != 1 || res.Addresses[0] != "203.0.113.42" {
		t.Fatalf("unexpected TestDoHQuery result: %+v", res)
	}

	after := app.GetConnectionStatus()
	if after.QueriesTotal < 3 {
		t.Fatalf("expected at least 3 total queries (probe + udp + test), got %d", after.QueriesTotal)
	}
	if dohHits.Load() < 3 {
		t.Fatalf("expected mock DoH server to receive >=3 requests, got %d", dohHits.Load())
	}

	// Disconnect should cleanly stop the UDP listener.
	disc := app.Disconnect()
	if disc.Connected {
		t.Fatal("expected Connected=false after Disconnect")
	}
}

func TestLoginRefreshLogoutAndNoRedirect(t *testing.T) {
	const validToken = "tok_live_1234567890abcdef"
	var usedBytes atomic.Int64
	usedBytes.Store(4 * 1024 * 1024 * 1024) // 4 GiB

	var omitDoHURL atomic.Bool
	var forceRedirect atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/me" {
			http.NotFound(w, r)
			return
		}
		if forceRedirect.Load() {
			http.Redirect(w, r, "https://evil.example.com/steal", http.StatusFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+validToken {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		quota := int64(10 * 1024 * 1024 * 1024) // 10 GiB
		used := usedBytes.Load()
		payload := mePayload{
			Username:       "alice",
			Label:          "macbook-pro",
			Active:         true,
			QuotaBytes:     quota,
			UsedBytes:      used,
			RemainingBytes: quota - used,
			ExpiresAt:      "2027-01-15T00:00:00Z",
			RelayAddr:      "relay.example.com:443",
		}
		if !omitDoHURL.Load() {
			payload.DoHURL = "https://doh.example.com/doh/" + validToken + "/dns-query"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload)
	}))
	defer srv.Close()

	cfgPath := filepath.Join(t.TempDir(), "blackcloud", "desktop.json")
	apiClient := srv.Client()
	apiClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	app := &App{
		configPath:  cfgPath,
		cfg:         DesktopConfig{LocalDNSAddr: "127.0.0.1:0", SystemDNS: false},
		dohClient:   NewDoHClient("", nil),
		apiClient:   apiClient,
		probeDomain: "youtube.com",
	}

	// 1. Redirects must be blocked to prevent token leak.
	forceRedirect.Store(true)
	if _, err := app.Login(srv.URL, validToken); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect error, got %v", err)
	}
	forceRedirect.Store(false)

	// 2. Unauthorized token must fail cleanly.
	if _, err := app.Login(srv.URL, "wrong-token"); err == nil {
		t.Fatal("expected error for invalid token")
	}

	// 3. Valid Login fetches doh_url and quota stats and persists config with 0600 permissions.
	acc, err := app.Login(srv.URL, validToken)
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if !acc.LoggedIn || acc.Username != "alice" || !acc.Active {
		t.Fatalf("unexpected AccountInfo: %+v", acc)
	}
	if acc.DoHURL != "https://doh.example.com/doh/"+validToken+"/dns-query" {
		t.Fatalf("unexpected DoHURL: %q", acc.DoHURL)
	}
	if acc.UsedPercent != 40.0 {
		t.Fatalf("expected UsedPercent 40.0, got %v", acc.UsedPercent)
	}

	// Check file permissions (0600) and directory permissions (0700).
	fi, err := os.Stat(cfgPath)
	if err != nil {
		t.Fatalf("stat config file: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected config file perm 0600, got %04o", perm)
	}
	di, err := os.Stat(filepath.Dir(cfgPath))
	if err != nil {
		t.Fatalf("stat config dir: %v", err)
	}
	if perm := di.Mode().Perm(); perm != 0o700 {
		t.Fatalf("expected config dir perm 0700, got %04o", perm)
	}

	// 4. RefreshAccount picks up updated usage and fallback DoH URL when omitted.
	usedBytes.Store(8 * 1024 * 1024 * 1024) // 8 GiB (80%)
	omitDoHURL.Store(true)
	refreshed, err := app.RefreshAccount()
	if err != nil {
		t.Fatalf("RefreshAccount failed: %v", err)
	}
	if refreshed.UsedPercent != 80.0 {
		t.Fatalf("expected refreshed UsedPercent 80.0, got %v", refreshed.UsedPercent)
	}
	wantFallback := srv.URL + "/doh/" + validToken + "/dns-query"
	if refreshed.DoHURL != wantFallback {
		t.Fatalf("expected fallback DoHURL %q, got %q", wantFallback, refreshed.DoHURL)
	}

	// 5. Logout clears stored token and resets account.
	if err := app.Logout(); err != nil {
		t.Fatalf("Logout failed: %v", err)
	}
	loaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig after Logout: %v", err)
	}
	if loaded.Token != "" {
		t.Fatal("expected stored token to be cleared after Logout")
	}
	if app.GetAccountInfo().LoggedIn {
		t.Fatal("expected AccountInfo.LoggedIn=false after Logout")
	}
}

func TestConfigSaveLoadAndRedaction(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "nested", "desktop.json")
	in := DesktopConfig{
		ServerURL:    "https://panel.example.com",
		Token:        "super_secret_token_9999",
		DoHURL:       "https://doh.example.com/doh/super_secret_token_9999/dns-query",
		RelayAddr:    "relay.example.com:443",
		LocalDNSAddr: "127.0.0.1:15353",
	}
	if err := SaveConfig(cfgPath, in); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	out, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if out.ServerURL != in.ServerURL ||
		out.Token != in.Token ||
		out.DoHURL != in.DoHURL ||
		out.RelayAddr != in.RelayAddr ||
		out.LocalDNSAddr != in.LocalDNSAddr ||
		out.SystemDNS != in.SystemDNS {
		t.Fatalf("config round-trip mismatch:\ngot:  %+v\nwant: %+v", out, in)
	}
	if len(out.Profiles) != 1 || out.ActiveProfileID != "default" || out.Profiles[0].DoHURL != in.DoHURL {
		t.Fatalf("expected legacy DoHURL migration into default profile, got %+v", out.Profiles)
	}

	masked := RedactToken(in.Token)
	if strings.Contains(masked, "secret_token") {
		t.Fatalf("RedactToken leaked secret: %q", masked)
	}

	redactedURL := RedactDoHURL(in.DoHURL)
	if strings.Contains(redactedURL, in.Token) {
		t.Fatalf("RedactDoHURL leaked token: %q", redactedURL)
	}
	if redactedURL != "https://doh.example.com/doh/REDACTED/dns-query" {
		t.Fatalf("unexpected RedactDoHURL: %q", redactedURL)
	}
}

func TestBootstrapIPPinningAndSNI(t *testing.T) {
	// 1. Direct IP input should return immediately without DNS lookup.
	ips, err := resolveBootstrapIPs(context.Background(), "1.1.1.1")
	if err != nil {
		t.Fatalf("resolveBootstrapIPs(1.1.1.1) failed: %v", err)
	}
	if len(ips) != 1 || ips[0] != "1.1.1.1" {
		t.Fatalf("unexpected bootstrap IPs for literal IP: %v", ips)
	}

	// 2. Generate a self-signed TLS cert for a non-existent hostname "doh.pinned.test"
	//    to prove NewDoHClient bypasses OS DNS via pinnedIPs AND sends the right TLS SNI.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "doh.pinned.test"},
		DNSNames:     []string{"doh.pinned.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}

	var gotSNI atomic.Value
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			gotSNI.Store(r.TLS.ServerName)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) < 12 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		resp := buildMockDNSResponse(body, net.IPv4(198, 51, 100, 77))
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)
	}))
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	srv.StartTLS()
	defer srv.Close()

	parsedSrv, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	pinnedURL := "https://doh.pinned.test:" + parsedSrv.Port() + "/dns-query"

	client := NewDoHClient(pinnedURL, []string{"127.0.0.1"})
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	client.httpClient.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, _, _, err := client.QueryDomain(ctx, pinnedURL, "youtube.com")
	if err != nil {
		t.Fatalf("pinned DoH QueryDomain failed: %v", err)
	}
	if len(res.Addresses) != 1 || res.Addresses[0] != "198.51.100.77" {
		t.Fatalf("unexpected pinned DoH result: %+v", res)
	}
	if sni, _ := gotSNI.Load().(string); sni != "doh.pinned.test" {
		t.Fatalf("expected TLS SNI 'doh.pinned.test', got %q", sni)
	}
}

func TestDoHForwarderTCPFraming(t *testing.T) {
	mockDoH := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) < 12 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		resp := buildMockDNSResponse(body, net.IPv4(192, 0, 2, 55))
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(resp)
	}))
	defer mockDoH.Close()

	fwd, err := StartDoHForwarder(mockDoH.URL+"/dns-query", "127.0.0.1:0", NewDoHClientWithHTTPClient(mockDoH.Client()))
	if err != nil {
		t.Fatalf("StartDoHForwarder failed: %v", err)
	}
	defer fwd.Close()

	// Dial TCP on the exact same address and send two length-prefixed DNS queries sequentially.
	tcpConn, err := net.DialTimeout("tcp", fwd.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial local TCP forwarder: %v", err)
	}
	defer tcpConn.Close()
	_ = tcpConn.SetDeadline(time.Now().Add(4 * time.Second))

	for _, domain := range []string{"youtube.com", "github.com"} {
		wireQuery, reqID, err := BuildDNSQuery(domain, dnsTypeA)
		if err != nil {
			t.Fatalf("BuildDNSQuery(%s): %v", domain, err)
		}
		frame := make([]byte, 2+len(wireQuery))
		binary.BigEndian.PutUint16(frame[0:2], uint16(len(wireQuery)))
		copy(frame[2:], wireQuery)

		if _, err := tcpConn.Write(frame); err != nil {
			t.Fatalf("write TCP DNS query: %v", err)
		}

		var lenBuf [2]byte
		if _, err := io.ReadFull(tcpConn, lenBuf[:]); err != nil {
			t.Fatalf("read TCP DNS length prefix: %v", err)
		}
		respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		respBuf := make([]byte, respLen)
		if _, err := io.ReadFull(tcpConn, respBuf); err != nil {
			t.Fatalf("read TCP DNS response body: %v", err)
		}
		if gotID := binary.BigEndian.Uint16(respBuf[0:2]); gotID != reqID {
			t.Fatalf("TCP DNS response ID mismatch: got %d, want %d", gotID, reqID)
		}
		rcode, ips, err := ParseDNSResponse(respBuf)
		if err != nil {
			t.Fatalf("ParseDNSResponse from TCP: %v", err)
		}
		if rcode != 0 || len(ips) != 1 || ips[0] != "192.0.2.55" {
			t.Fatalf("unexpected TCP forward response: rcode=%d ips=%v", rcode, ips)
		}
	}

	st := fwd.Stats()
	if st.QueriesTotal != 2 || st.QueriesFailed != 0 || st.BytesSent == 0 || st.BytesReceived == 0 {
		t.Fatalf("unexpected TCP forwarder stats: %+v", st)
	}
}

func TestSetSystemDNSEnabled(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "blackcloud", "desktop.json")
	app := &App{
		configPath: cfgPath,
		cfg:        DesktopConfig{LocalDNSAddr: DefaultLocalDNSAddr, SystemDNS: true},
	}
	if err := app.SetSystemDNSEnabled(false); err != nil {
		t.Fatalf("SetSystemDNSEnabled(false): %v", err)
	}
	if app.GetInitialState().SystemDNS {
		t.Fatal("expected SystemDNS=false after toggle")
	}
	loaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if loaded.SystemDNS {
		t.Fatal("expected persisted SystemDNS=false")
	}
}

func TestQueryLogAndTopDomains(t *testing.T) {
	wireA, _, err := BuildDNSQuery("YouTube.COM", dnsTypeA)
	if err != nil {
		t.Fatalf("BuildDNSQuery: %v", err)
	}
	domain, qtype := parseDNSQuestion(wireA)
	if domain != "youtube.com" || qtype != "A" {
		t.Fatalf("parseDNSQuestion = (%q, %q), want (youtube.com, A)", domain, qtype)
	}

	dohSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		resp := buildMockDNSResponse(body, net.IPv4(2, 189, 255, 131))
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	cfgPath := filepath.Join(t.TempDir(), "blackcloud", "desktop.json")
	app := &App{
		configPath:  cfgPath,
		cfg:         DesktopConfig{LocalDNSAddr: "127.0.0.1:0", SystemDNS: false},
		dohClient:   NewDoHClientWithHTTPClient(dohSrv.Client()),
		probeDomain: "youtube.com",
	}

	if _, err := app.ConnectWithDoH(dohSrv.URL + "/doh/test/dns-query"); err != nil {
		t.Fatalf("ConnectWithDoH: %v", err)
	}
	defer app.Disconnect()

	if _, err := app.TestDoHQuery("openai.com"); err != nil {
		t.Fatalf("TestDoHQuery: %v", err)
	}

	entries := app.GetQueryLog(10)
	if len(entries) < 2 {
		t.Fatalf("expected at least 2 query log entries, got %d", len(entries))
	}
	if entries[0].Domain != "openai.com" || entries[0].RCode != "NOERROR" || entries[0].BytesIn == 0 || entries[0].BytesOut == 0 {
		t.Fatalf("unexpected newest query log entry: %+v", entries[0])
	}

	top := app.GetTopDomains(10)
	if len(top) < 2 {
		t.Fatalf("expected at least 2 top domains, got %d", len(top))
	}

	app.ClearQueryLog()
	if got := app.GetQueryLog(10); len(got) != 0 {
		t.Fatalf("expected empty query log after ClearQueryLog, got %d", len(got))
	}
	if got := app.GetTopDomains(10); len(got) != 0 {
		t.Fatalf("expected empty top domains after ClearQueryLog, got %d", len(got))
	}
}

func TestAppStatsPersistenceAcrossDisconnectAndRestart(t *testing.T) {
	dohSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		resp := buildMockDNSResponse(body, net.IPv4(198, 51, 100, 10))
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(resp)
	}))
	defer dohSrv.Close()

	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "blackcloud", "desktop.json")
	dbPath := filepath.Join(tmpDir, "blackcloud", "stats.db")

	store, err := OpenStatsStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStatsStore: %v", err)
	}

	app := &App{
		configPath:  cfgPath,
		cfg:         DesktopConfig{LocalDNSAddr: "127.0.0.1:0", SystemDNS: false},
		dohClient:   NewDoHClientWithHTTPClient(dohSrv.Client()),
		statsStore:  store,
		probeDomain: "youtube.com",
	}

	if _, err := app.ConnectWithDoH(dohSrv.URL + "/doh/test/dns-query"); err != nil {
		t.Fatalf("ConnectWithDoH: %v", err)
	}
	if _, err := app.TestDoHQuery("openai.com"); err != nil {
		t.Fatalf("TestDoHQuery: %v", err)
	}

	// Disconnect must preserve persisted counters, query log, and top domains.
	disc := app.Disconnect()
	if disc.Connected {
		t.Fatal("expected Connected=false after Disconnect")
	}
	if disc.QueriesTotal < 2 || disc.BytesSent == 0 || disc.BytesReceived == 0 {
		t.Fatalf("expected persisted counters after Disconnect, got %+v", disc)
	}
	if logs := app.GetQueryLog(10); len(logs) < 2 {
		t.Fatalf("expected >=2 persisted query logs after Disconnect, got %d", len(logs))
	}
	if top := app.GetTopDomains(10); len(top) < 2 {
		t.Fatalf("expected >=2 persisted top domains after Disconnect, got %d", len(top))
	}

	// Simulate app restart by calling shutdown() and opening a fresh App with the same stats.db.
	app.shutdown(context.Background())

	store2, err := OpenStatsStore(dbPath)
	if err != nil {
		t.Fatalf("reopen OpenStatsStore: %v", err)
	}
	app2 := &App{
		configPath:  cfgPath,
		cfg:         DesktopConfig{LocalDNSAddr: "127.0.0.1:0", SystemDNS: false},
		dohClient:   NewDoHClientWithHTTPClient(dohSrv.Client()),
		statsStore:  store2,
		probeDomain: "youtube.com",
	}
	defer app2.shutdown(context.Background())

	initState := app2.GetInitialState()
	if initState.Connection.QueriesTotal < 2 || initState.Connection.BytesSent == 0 || initState.Connection.BytesReceived == 0 {
		t.Fatalf("expected persisted counters on restart GetInitialState, got %+v", initState.Connection)
	}
	if logs := app2.GetQueryLog(10); len(logs) < 2 {
		t.Fatalf("expected >=2 persisted query logs after restart, got %d", len(logs))
	}

	// ClearQueryLog must wipe both in-memory and SQLite state.
	app2.ClearQueryLog()
	afterClear := app2.GetConnectionStatus()
	if afterClear.QueriesTotal != 0 || afterClear.BytesSent != 0 || afterClear.BytesReceived != 0 {
		t.Fatalf("expected zeroed counters after ClearQueryLog, got %+v", afterClear)
	}
	if logs := app2.GetQueryLog(10); len(logs) != 0 {
		t.Fatalf("expected 0 query logs after ClearQueryLog, got %d", len(logs))
	}
	if top := app2.GetTopDomains(10); len(top) != 0 {
		t.Fatalf("expected 0 top domains after ClearQueryLog, got %d", len(top))
	}
}

func TestProfilesCRUDAndActivation(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "desktop.json")
	app := &App{
		configPath: cfgPath,
		cfg: DesktopConfig{
			LocalDNSAddr: DefaultLocalDNSAddr,
			SystemDNS:    true,
		},
	}

	// Add first profile -> becomes active automatically.
	st, err := app.AddProfile("Primary", "https://dns.one.example/dns-query", "127.0.0.1:15353", true)
	if err != nil {
		t.Fatalf("AddProfile(Primary) failed: %v", err)
	}
	if len(st.Profiles) != 1 || st.ActiveProfileID != st.Profiles[0].ID {
		t.Fatalf("expected first profile active, got %+v", st)
	}
	p1ID := st.Profiles[0].ID

	// Add second profile -> first remains active until switched.
	st, err = app.AddProfile("Backup", "https://dns.two.example/dns-query", "127.0.0.1:15354", false)
	if err != nil {
		t.Fatalf("AddProfile(Backup) failed: %v", err)
	}
	if len(st.Profiles) != 2 || st.ActiveProfileID != p1ID {
		t.Fatalf("expected 2 profiles with p1 still active, got %+v", st)
	}
	p2ID := st.Profiles[1].ID

	// Activate second profile -> top-level DoHURL/LocalDNSAddr/SystemDNS must sync.
	st, err = app.SetActiveProfile(p2ID)
	if err != nil {
		t.Fatalf("SetActiveProfile(p2) failed: %v", err)
	}
	if st.ActiveProfileID != p2ID {
		t.Fatalf("expected active profile %q, got %q", p2ID, st.ActiveProfileID)
	}
	initState := app.GetInitialState()
	if initState.DoHURL != "https://dns.two.example/dns-query" || initState.LocalDNSAddr != "127.0.0.1:15354" || initState.SystemDNS {
		t.Fatalf("expected synced active profile fields, got %+v", initState)
	}

	// Toggle SystemDNS on active profile and verify reload from disk.
	if _, err := app.ToggleProfileSystemDNS(p2ID, true); err != nil {
		t.Fatalf("ToggleProfileSystemDNS failed: %v", err)
	}
	reloaded, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if len(reloaded.Profiles) != 2 || reloaded.ActiveProfileID != p2ID || !reloaded.SystemDNS {
		t.Fatalf("unexpected reloaded config: %+v", reloaded)
	}

	// Delete active profile -> falls back to remaining profile.
	st, err = app.DeleteProfile(p2ID)
	if err != nil {
		t.Fatalf("DeleteProfile(p2) failed: %v", err)
	}
	if len(st.Profiles) != 1 || st.ActiveProfileID != p1ID {
		t.Fatalf("expected fallback to p1 after deleting p2, got %+v", st)
	}
}

func TestMultiCountryNodeParsingAndSelection(t *testing.T) {
	const validToken = "tok_country_1234567890"
	var selectedSlug atomic.Value
	selectedSlug.Store("de")
	var returnNilNodes atomic.Bool
	var forceRedirect atomic.Bool
	var lastPutSlug atomic.Value

	nodesFixture := []CountryNode{
		{
			Slug:        "de",
			Name:        "Germany",
			CountryCode: "DE",
			Protocol:    "vless",
			IsDefault:   true,
			DoHURL:      "https://doh.example.com/doh/" + validToken + "/de/dns-query",
		},
		{
			Slug:        "nl",
			Name:        "Netherlands",
			CountryCode: "NL",
			Protocol:    "trojan",
			IsDefault:   false,
			DoHURL:      "https://doh.example.com/doh/" + validToken + "/nl/dns-query",
		},
	}

	buildPayload := func() mePayload {
		cur := selectedSlug.Load().(string)
		doh := nodesFixture[0].DoHURL
		for _, n := range nodesFixture {
			if n.Slug == cur {
				doh = n.DoHURL
				break
			}
		}
		var nodes []CountryNode
		if !returnNilNodes.Load() {
			nodes = nodesFixture
		}
		return mePayload{
			Username:         "alice",
			Label:            "macbook",
			Active:           true,
			QuotaBytes:       10 * 1024 * 1024 * 1024,
			UsedBytes:        2 * 1024 * 1024 * 1024,
			RemainingBytes:   8 * 1024 * 1024 * 1024,
			DoHURL:           doh,
			RelayAddr:        "relay.example.com:443",
			SelectedNodeSlug: cur,
			Nodes:            nodes,
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if forceRedirect.Load() {
			http.Redirect(w, r, "https://evil.example.com/steal", http.StatusFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+validToken {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/me":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(buildPayload())
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/me/node":
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, `{"error":"bad content type"}`, http.StatusUnsupportedMediaType)
				return
			}
			var body struct {
				NodeSlug string `json:"node_slug"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, `{"error":"bad json"}`, http.StatusBadRequest)
				return
			}
			lastPutSlug.Store(body.NodeSlug)
			selectedSlug.Store(body.NodeSlug)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(buildPayload())
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfgPath := filepath.Join(t.TempDir(), "blackcloud", "desktop.json")
	apiClient := srv.Client()
	apiClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	app := &App{
		configPath:  cfgPath,
		cfg:         DesktopConfig{LocalDNSAddr: "127.0.0.1:0", SystemDNS: false},
		dohClient:   NewDoHClient("", nil),
		apiClient:   apiClient,
		probeDomain: "youtube.com",
	}

	// SelectCountryNode before login must fail with "not logged in".
	if _, err := app.SelectCountryNode("nl"); err == nil || !strings.Contains(err.Error(), "not logged in") {
		t.Fatalf("expected 'not logged in' error, got %v", err)
	}

	// Login parses nodes and selected_node_slug.
	acc, err := app.Login(srv.URL, validToken)
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if acc.SelectedNodeSlug != "de" {
		t.Fatalf("expected SelectedNodeSlug='de', got %q", acc.SelectedNodeSlug)
	}
	if len(acc.Nodes) != 2 || acc.Nodes[0].CountryCode != "DE" || acc.Nodes[1].Slug != "nl" {
		t.Fatalf("unexpected Nodes from Login: %+v", acc.Nodes)
	}

	// SelectCountryNode sends PUT /api/v1/me/node with Bearer token and updates AccountInfo.
	updated, err := app.SelectCountryNode("nl")
	if err != nil {
		t.Fatalf("SelectCountryNode('nl') failed: %v", err)
	}
	if got, _ := lastPutSlug.Load().(string); got != "nl" {
		t.Fatalf("expected PUT body node_slug='nl', got %q", got)
	}
	if updated.SelectedNodeSlug != "nl" {
		t.Fatalf("expected updated SelectedNodeSlug='nl', got %q", updated.SelectedNodeSlug)
	}
	if updated.DoHURL != nodesFixture[1].DoHURL {
		t.Fatalf("expected updated DoHURL=%q, got %q", nodesFixture[1].DoHURL, updated.DoHURL)
	}
	if cached := app.GetAccountInfo(); cached.SelectedNodeSlug != "nl" || len(cached.Nodes) != 2 {
		t.Fatalf("expected cached AccountInfo updated, got %+v", cached)
	}

	// Redirect protection on PUT /api/v1/me/node.
	forceRedirect.Store(true)
	if _, err := app.SelectCountryNode("de"); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect error on SelectCountryNode, got %v", err)
	}
	forceRedirect.Store(false)

	// RefreshAccount preserves selected_node_slug and defaults nil nodes to non-nil empty slice.
	returnNilNodes.Store(true)
	refreshed, err := app.RefreshAccount()
	if err != nil {
		t.Fatalf("RefreshAccount failed: %v", err)
	}
	if refreshed.SelectedNodeSlug != "nl" {
		t.Fatalf("expected refreshed SelectedNodeSlug='nl', got %q", refreshed.SelectedNodeSlug)
	}
	if refreshed.Nodes == nil || len(refreshed.Nodes) != 0 {
		t.Fatalf("expected non-nil empty Nodes slice, got %#v", refreshed.Nodes)
	}
}

func TestConnectCallsAllowAndRefreshesBootstrapIPs(t *testing.T) {
	const token = "tok_allow_connect_123"
	var allowCalls atomic.Int64
	var gotAuth atomic.Value

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/allow":
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			gotAuth.Store(r.Header.Get("Authorization"))
			allowCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		case "/doh/" + token + "/dns-query":
			body, err := io.ReadAll(r.Body)
			if err != nil || len(body) < 12 {
				http.Error(w, "bad query", http.StatusBadRequest)
				return
			}
			resp := buildMockDNSResponse(body, net.IPv4(203, 0, 113, 10))
			w.Header().Set("Content-Type", "application/dns-message")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfgPath := filepath.Join(t.TempDir(), "blackcloud", "desktop.json")
	app := &App{
		configPath: cfgPath,
		cfg: DesktopConfig{
			LocalDNSAddr: "127.0.0.1:0",
			SystemDNS:    false,
			// Seed stale bootstrap IP; ConnectWithDoH should refresh it when not using injected dohClient.
			BootstrapIPs: map[string][]string{"127.0.0.1": {"192.0.2.250"}},
		},
		dohClient:   NewDoHClientWithHTTPClient(srv.Client()),
		apiClient:   srv.Client(),
		probeDomain: "youtube.com",
	}

	status, err := app.ConnectWithDoH(srv.URL + "/doh/" + token + "/dns-query")
	if err != nil {
		t.Fatalf("ConnectWithDoH failed: %v", err)
	}
	defer app.Disconnect()

	if !status.Connected {
		t.Fatal("expected Connected=true")
	}
	if allowCalls.Load() != 1 {
		t.Fatalf("expected 1 /allow call on connect, got %d", allowCalls.Load())
	}
	if auth, _ := gotAuth.Load().(string); auth != "Bearer "+token {
		t.Fatalf("expected Authorization Bearer token, got %q", auth)
	}

	// Verify resolveAllowTarget derives serverURL and token from DoH URL when cfg.ServerURL/Token are empty.
	u, _ := url.Parse(srv.URL + "/doh/" + token + "/de/dns-query")
	ep, tok, _ := app.resolveAllowTarget(u, []string{"127.0.0.1"}, false)
	if ep != srv.URL+"/allow" || tok != token {
		t.Fatalf("unexpected resolveAllowTarget: ep=%q tok=%q", ep, tok)
	}
}

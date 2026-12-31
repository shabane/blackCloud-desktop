package main

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPSOnlyURLValidation(t *testing.T) {
	t.Parallel()

	allowed := []string{
		"https://dns.example.com/doh/tok/dns-query",
		"http://127.0.0.1:8080/doh/tok/dns-query",
		"http://localhost:8080/doh/tok/dns-query",
		"http://[::1]:8080/doh/tok/dns-query",
	}
	for _, raw := range allowed {
		if _, err := ValidateDoHURL(raw); err != nil {
			t.Errorf("ValidateDoHURL(%q) unexpected error: %v", raw, err)
		}
		if _, err := validateServerURL(raw); err != nil {
			t.Errorf("validateServerURL(%q) unexpected error: %v", raw, err)
		}
		if _, err := validateLoopbackServerURL(raw); err != nil {
			t.Errorf("validateLoopbackServerURL(%q) unexpected error: %v", raw, err)
		}
	}

	rejected := []string{
		"http://dns.example.com/doh/tok/dns-query",
		"http://192.168.1.10/dns-query",
		"http://10.0.0.1:8080",
		"ftp://dns.example.com",
	}
	for _, raw := range rejected {
		if _, err := ValidateDoHURL(raw); err == nil {
			t.Errorf("ValidateDoHURL(%q) expected error, got nil", raw)
		}
		if _, err := validateServerURL(raw); err == nil {
			t.Errorf("validateServerURL(%q) expected error, got nil", raw)
		}
		if _, err := validateLoopbackServerURL(raw); err == nil {
			t.Errorf("validateLoopbackServerURL(%q) expected error, got nil", raw)
		}
	}
}

func extractFirstAnswerTTL(t *testing.T, msg []byte) uint32 {
	t.Helper()
	if len(msg) < 12 {
		t.Fatalf("DNS message too short: %d", len(msg))
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if anCount < 1 {
		t.Fatalf("expected at least 1 answer RR, got %d", anCount)
	}
	off := 12
	for i := 0; i < qdCount; i++ {
		next, err := skipDNSName(msg, off)
		if err != nil {
			t.Fatalf("skip question name: %v", err)
		}
		off = next + 4
	}
	next, err := skipDNSName(msg, off)
	if err != nil {
		t.Fatalf("skip answer name: %v", err)
	}
	if next+10 > len(msg) {
		t.Fatalf("truncated answer header")
	}
	return binary.BigEndian.Uint32(msg[next+4 : next+8])
}

func TestDoHForwarderCacheHitIDRewriteAndServeStale(t *testing.T) {
	var upstreamHits atomic.Int64
	var failUpstream atomic.Bool

	mockDoH := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if failUpstream.Load() {
			http.Error(w, "upstream down", http.StatusBadGateway)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil || len(body) < 12 {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		resp := buildMockDNSResponse(body, net.IPv4(198, 51, 100, 7))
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

	// Control cache clock deterministically.
	baseNow := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var clockOffsetSec atomic.Int64
	fwd.cache.setNowFn(func() time.Time {
		return baseNow.Add(time.Duration(clockOffsetSec.Load()) * time.Second)
	})

	udpConn, err := net.DialTimeout("udp", fwd.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial local UDP forwarder: %v", err)
	}
	defer udpConn.Close()

	sendQuery := func(domain string, txid uint16) []byte {
		t.Helper()
		q, _, err := BuildDNSQuery(domain, dnsTypeA)
		if err != nil {
			t.Fatalf("BuildDNSQuery: %v", err)
		}
		binary.BigEndian.PutUint16(q[0:2], txid)
		_ = udpConn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := udpConn.Write(q); err != nil {
			t.Fatalf("write UDP query: %v", err)
		}
		buf := make([]byte, 2048)
		n, err := udpConn.Read(buf)
		if err != nil {
			t.Fatalf("read UDP response: %v", err)
		}
		return buf[:n]
	}

	// 1. First query -> cache miss -> hits upstream once.
	resp1 := sendQuery("CacheTest.Example.com", 0x1111)
	if gotID := binary.BigEndian.Uint16(resp1[0:2]); gotID != 0x1111 {
		t.Fatalf("resp1 txid=%#x, want 0x1111", gotID)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected 1 upstream hit after first query, got %d", upstreamHits.Load())
	}

	// 2. Second query with different case and different TXID -> cache hit, 0 extra upstream hits!
	resp2 := sendQuery("cachetest.example.com", 0x2222)
	if gotID := binary.BigEndian.Uint16(resp2[0:2]); gotID != 0x2222 {
		t.Fatalf("resp2 txid=%#x, want 0x2222", gotID)
	}
	rcode2, ips2, err := ParseDNSResponse(resp2)
	if err != nil || rcode2 != 0 || len(ips2) != 1 || ips2[0] != "198.51.100.7" {
		t.Fatalf("unexpected cached response: rcode=%d ips=%v err=%v", rcode2, ips2, err)
	}
	if upstreamHits.Load() != 1 {
		t.Fatalf("expected cache hit with still 1 upstream hit, got %d", upstreamHits.Load())
	}

	// 3. Advance clock past TTL (60s -> advance 120s) and make upstream fail -> serve-stale with TTL=5!
	clockOffsetSec.Store(120)
	failUpstream.Store(true)

	resp3 := sendQuery("cachetest.example.com", 0x3333)
	if gotID := binary.BigEndian.Uint16(resp3[0:2]); gotID != 0x3333 {
		t.Fatalf("resp3 txid=%#x, want 0x3333", gotID)
	}
	rcode3, ips3, err := ParseDNSResponse(resp3)
	if err != nil || rcode3 != 0 || len(ips3) != 1 || ips3[0] != "198.51.100.7" {
		t.Fatalf("expected serve-stale NOERROR with 198.51.100.7, got rcode=%d ips=%v err=%v", rcode3, ips3, err)
	}
	if ttl := extractFirstAnswerTTL(t, resp3); ttl != dnsCacheStaleTTL {
		t.Fatalf("expected serve-stale TTL=%d, got %d", dnsCacheStaleTTL, ttl)
	}
	if upstreamHits.Load() != 2 {
		t.Fatalf("expected upstream to be attempted once after expiry (total 2), got %d", upstreamHits.Load())
	}

	// 4. Advance clock past 10-minute stale window (60s TTL + 600s stale = 660s -> advance 700s) -> SERVFAIL.
	clockOffsetSec.Store(700)
	resp4 := sendQuery("cachetest.example.com", 0x4444)
	if gotID := binary.BigEndian.Uint16(resp4[0:2]); gotID != 0x4444 {
		t.Fatalf("resp4 txid=%#x, want 0x4444", gotID)
	}
	rcode4, _, err := ParseDNSResponse(resp4)
	if err != nil || rcode4 != 2 {
		t.Fatalf("expected SERVFAIL (2) after stale window expires, got rcode=%d err=%v", rcode4, err)
	}
}

func TestDNSCacheTTLClampingAndBounds(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	c := newDNSCache(2)
	c.nowFn = func() time.Time { return now }

	// Very low TTL (1s) should be clamped to 15s.
	qLow, _, _ := BuildDNSQuery("low.example.com", dnsTypeA)
	respLow := buildMockDNSResponse(qLow, net.IPv4(1, 2, 3, 4))
	rewriteResponseTTL(respLow, 1)
	kLow, ok := parseDNSQuestionKey(qLow)
	if !ok {
		t.Fatal("parseDNSQuestionKey failed")
	}
	c.put(kLow, respLow)
	if entry := c.entries[kLow]; entry.expiresAt.Sub(now) != dnsCacheMinTTL {
		t.Fatalf("low TTL clamp: got %v, want %v", entry.expiresAt.Sub(now), dnsCacheMinTTL)
	}

	// Very high TTL (86400s) should be clamped to 300s.
	now = now.Add(time.Second)
	qHigh, _, _ := BuildDNSQuery("high.example.com", dnsTypeA)
	respHigh := buildMockDNSResponse(qHigh, net.IPv4(5, 6, 7, 8))
	rewriteResponseTTL(respHigh, 86400)
	kHigh, _ := parseDNSQuestionKey(qHigh)
	c.put(kHigh, respHigh)
	if entry := c.entries[kHigh]; entry.expiresAt.Sub(now) != dnsCacheMaxTTL {
		t.Fatalf("high TTL clamp: got %v, want %v", entry.expiresAt.Sub(now), dnsCacheMaxTTL)
	}

	// Inserting a 3rd entry into maxEntries=2 cache must evict the oldest (kLow).
	now = now.Add(time.Second)
	qThird, _, _ := BuildDNSQuery("third.example.com", dnsTypeA)
	respThird := buildMockDNSResponse(qThird, net.IPv4(9, 10, 11, 12))
	kThird, _ := parseDNSQuestionKey(qThird)
	c.put(kThird, respThird)
	if len(c.entries) != 2 {
		t.Fatalf("expected bounded cache len 2, got %d", len(c.entries))
	}
	if _, exists := c.entries[kLow]; exists {
		t.Fatal("expected oldest entry kLow to be evicted")
	}
}

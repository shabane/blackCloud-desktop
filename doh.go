package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	dnsTypeA    uint16 = 1
	dnsTypeAAAA uint16 = 28
	dnsClassIN  uint16 = 1

	maxDNSMessageSize  = 65535
	udpReadBufferSize  = 4096
	maxConcurrentRelay = 64
	defaultDoHTimeout  = 10 * time.Second
	tcpIdleTimeout     = 10 * time.Second
	bootstrapTimeout   = 5 * time.Second

	maxQueryLogEntries = 250
	maxDomainStats     = 500

	dnsCacheMaxEntries = 2048
	dnsCacheMinTTL     = 15 * time.Second
	dnsCacheMaxTTL     = 300 * time.Second
	dnsCacheMaxStale   = 10 * time.Minute
	dnsCacheStaleTTL   = 5
)

var fallbackBootstrapResolvers = []string{
	"1.1.1.1:53",
	"8.8.8.8:53",
}

// QueryResult represents the outcome of a DoH resolution test.
type QueryResult struct {
	Domain    string   `json:"domain"`
	Addresses []string `json:"addresses"`
	LatencyMs int64    `json:"latency_ms"`
	RCode     int      `json:"rcode"`
	RCodeText string   `json:"rcode_text"`
}

// QueryLogEntry captures telemetry for a single forwarded DNS query.
type QueryLogEntry struct {
	ID        int64    `json:"id"`
	Timestamp string   `json:"timestamp"`
	Domain    string   `json:"domain"`
	QType     string   `json:"qtype"`
	Protocol  string   `json:"protocol"`
	RCode     string   `json:"rcode"`
	Answers   []string `json:"answers"`
	BytesIn   int      `json:"bytes_in"`
	BytesOut  int      `json:"bytes_out"`
	LatencyMs int64    `json:"latency_ms"`
	Status    string   `json:"status"`
}

// DomainStat aggregates live query counts and DNS transfer volume per domain.
type DomainStat struct {
	Domain        string `json:"domain"`
	Queries       int64  `json:"queries"`
	BytesTotal    int64  `json:"bytes_total"`
	BytesIn       int64  `json:"bytes_in"`
	BytesOut      int64  `json:"bytes_out"`
	LastIP        string `json:"last_ip"`
	LastLatencyMs int64  `json:"last_latency_ms"`
}

// isLoopbackHostname returns true only for explicit loopback hosts (127.0.0.1, localhost, ::1).
func isLoopbackHostname(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

// ValidateDoHURL checks that raw is a valid https:// DoH endpoint URL
// (permitting http:// only for loopback hosts: 127.0.0.1, localhost, ::1).
func ValidateDoHURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("DoH URL is required")
	}
	if strings.ContainsAny(trimmed, " \t\r\n") {
		return "", errors.New("DoH URL must not contain whitespace")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid DoH URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", errors.New("DoH URL must start with https://")
	}
	if u.Host == "" {
		return "", errors.New("DoH URL must include a host")
	}
	if scheme == "http" && !isLoopbackHostname(u.Hostname()) {
		return "", errors.New("DoH URL must use https:// (http:// is only allowed for loopback hosts)")
	}
	return u.String(), nil
}

// resolveBootstrapIPs resolves host to IP addresses before System DNS is switched to 127.0.0.1,
// preventing a DNS bootstrap loop. If host is already an IP, it is returned directly.
// If the OS resolver fails, it falls back to direct UDP DNS A-record queries to 1.1.1.1:53 and 8.8.8.8:53.
func resolveBootstrapIPs(ctx context.Context, host string) ([]string, error) {
	clean := strings.TrimSpace(host)
	clean = strings.TrimPrefix(clean, "[")
	clean = strings.TrimSuffix(clean, "]")
	if clean == "" {
		return nil, errors.New("bootstrap host is empty")
	}
	if ip := net.ParseIP(clean); ip != nil {
		return []string{ip.String()}, nil
	}

	lookupCtx, cancel := context.WithTimeout(ctx, bootstrapTimeout)
	defer cancel()

	if addrs, err := net.DefaultResolver.LookupHost(lookupCtx, clean); err == nil {
		ips := filterValidIPs(addrs)
		if len(ips) > 0 {
			return ips, nil
		}
	}

	var lastErr error
	for _, resolverAddr := range fallbackBootstrapResolvers {
		ips, err := directUDPLookupA(lookupCtx, resolverAddr, clean)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		lastErr = err
	}

	if lastErr != nil {
		return nil, fmt.Errorf("resolve bootstrap IPs for %s: %w", clean, lastErr)
	}
	return nil, fmt.Errorf("resolve bootstrap IPs for %s: no addresses found", clean)
}

func filterValidIPs(addrs []string) []string {
	seen := make(map[string]struct{}, len(addrs))
	var v4, v6 []string
	for _, a := range addrs {
		ip := net.ParseIP(strings.TrimSpace(a))
		if ip == nil {
			continue
		}
		s := ip.String()
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		if ip.To4() != nil {
			v4 = append(v4, s)
		} else {
			v6 = append(v6, s)
		}
	}
	return append(v4, v6...)
}

func directUDPLookupA(ctx context.Context, resolverAddr, domain string) ([]string, error) {
	query, _, err := BuildDNSQuery(domain, dnsTypeA)
	if err != nil {
		return nil, err
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "udp", resolverAddr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(bootstrapTimeout)
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, udpReadBufferSize)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	rcode, addrs, err := ParseDNSResponse(buf[:n])
	if err != nil {
		return nil, err
	}
	if rcode != 0 {
		return nil, fmt.Errorf("resolver %s returned %s", resolverAddr, rcodeToString(rcode))
	}
	ips := filterValidIPs(addrs)
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolver %s returned no A records", resolverAddr)
	}
	return ips, nil
}

// BuildDNSQuery builds an RFC 1035 wire-format DNS query for domain and qtype (A or AAAA).
func BuildDNSQuery(domain string, qtype uint16) ([]byte, uint16, error) {
	clean := strings.TrimSpace(domain)
	clean = strings.TrimSuffix(clean, ".")
	if clean == "" {
		return nil, 0, errors.New("domain is required")
	}
	if len(clean) > 253 {
		return nil, 0, errors.New("domain name exceeds 253 characters")
	}

	labels := strings.Split(clean, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, 0, fmt.Errorf("invalid DNS label %q", label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			valid := (c >= 'a' && c <= 'z') ||
				(c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') ||
				c == '-' || c == '_'
			if !valid {
				return nil, 0, fmt.Errorf("invalid character %q in domain", c)
			}
		}
	}

	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, 0, fmt.Errorf("generate query id: %w", err)
	}
	id := binary.BigEndian.Uint16(idBytes[:])

	buf := make([]byte, 12, 12+len(clean)+6)
	binary.BigEndian.PutUint16(buf[0:2], id)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // Standard query, RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1
	binary.BigEndian.PutUint16(buf[6:8], 0)      // ANCOUNT=0
	binary.BigEndian.PutUint16(buf[8:10], 0)     // NSCOUNT=0
	binary.BigEndian.PutUint16(buf[10:12], 0)    // ARCOUNT=0

	for _, label := range labels {
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0x00) // root terminator
	buf = binary.BigEndian.AppendUint16(buf, qtype)
	buf = binary.BigEndian.AppendUint16(buf, dnsClassIN)

	return buf, id, nil
}

// ParseDNSResponse parses an RFC 1035 wire-format DNS response and extracts RCODE and A/AAAA IPs.
func ParseDNSResponse(msg []byte) (int, []string, error) {
	if len(msg) < 12 {
		return 0, nil, errors.New("DNS response too short")
	}

	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return 0, nil, errors.New("DNS message is not a response")
	}
	rcode := int(flags & 0x000F)
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	offset := 12
	for i := 0; i < qdCount; i++ {
		next, err := skipDNSName(msg, offset)
		if err != nil {
			return rcode, nil, fmt.Errorf("parse question %d name: %w", i, err)
		}
		if next+4 > len(msg) {
			return rcode, nil, errors.New("truncated DNS question")
		}
		offset = next + 4
	}

	var addrs []string
	for i := 0; i < anCount; i++ {
		next, err := skipDNSName(msg, offset)
		if err != nil {
			return rcode, addrs, fmt.Errorf("parse answer %d name: %w", i, err)
		}
		if next+10 > len(msg) {
			return rcode, addrs, errors.New("truncated DNS answer header")
		}
		rrType := binary.BigEndian.Uint16(msg[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(msg) {
			return rcode, addrs, errors.New("truncated DNS answer rdata")
		}

		switch rrType {
		case dnsTypeA:
			if rdLen == net.IPv4len {
				ip := make(net.IP, net.IPv4len)
				copy(ip, msg[rdataStart:rdataEnd])
				addrs = append(addrs, ip.String())
			}
		case dnsTypeAAAA:
			if rdLen == net.IPv6len {
				ip := make(net.IP, net.IPv6len)
				copy(ip, msg[rdataStart:rdataEnd])
				addrs = append(addrs, ip.String())
			}
		}

		offset = rdataEnd
	}

	return rcode, addrs, nil
}

func skipDNSName(msg []byte, offset int) (int, error) {
	if offset < 0 || offset >= len(msg) {
		return 0, errors.New("DNS name offset out of bounds")
	}
	steps := 0
	for {
		if offset >= len(msg) {
			return 0, errors.New("truncated DNS name")
		}
		steps++
		if steps > 128 {
			return 0, errors.New("DNS name exceeds maximum label count")
		}
		length := msg[offset]
		if length == 0 {
			return offset + 1, nil
		}
		if length&0xC0 == 0xC0 {
			if offset+1 >= len(msg) {
				return 0, errors.New("truncated DNS compression pointer")
			}
			return offset + 2, nil
		}
		if length&0xC0 != 0 {
			return 0, errors.New("invalid DNS label type bits")
		}
		offset += 1 + int(length)
	}
}

func rcodeToString(rcode int) string {
	switch rcode {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE_%d", rcode)
	}
}

func qtypeToString(qt uint16) string {
	switch qt {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	case 255:
		return "ANY"
	default:
		return fmt.Sprintf("TYPE_%d", qt)
	}
}

// parseDNSQuestion extracts the first question's domain name and record type from a DNS wire message.
func parseDNSQuestion(wire []byte) (string, string) {
	if len(wire) < 12 {
		return "unknown", "UNKNOWN"
	}
	qdcount := binary.BigEndian.Uint16(wire[4:6])
	if qdcount == 0 {
		return "unknown", "UNKNOWN"
	}

	offset := 12
	var labels []string
	for {
		if offset >= len(wire) {
			return "unknown", "UNKNOWN"
		}
		length := int(wire[offset])
		if length == 0 {
			offset++
			break
		}
		if length&0xC0 != 0 {
			// Compression pointer in question is uncommon; stop cleanly.
			offset += 2
			break
		}
		offset++
		if offset+length > len(wire) {
			return "unknown", "UNKNOWN"
		}
		labels = append(labels, strings.ToLower(string(wire[offset:offset+length])))
		offset += length
	}

	domain := strings.Join(labels, ".")
	if domain == "" {
		domain = "."
	}
	if offset+2 > len(wire) {
		return domain, "UNKNOWN"
	}
	qtype := binary.BigEndian.Uint16(wire[offset : offset+2])
	return domain, qtypeToString(qtype)
}

func buildServFailResponse(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	resp := make([]byte, 12)
	copy(resp[0:2], query[0:2])
	reqFlags := binary.BigEndian.Uint16(query[2:4])
	// QR=1, preserve RD, RCODE=2 (SERVFAIL)
	respFlags := uint16(0x8000) | (reqFlags & 0x0100) | 0x0002
	binary.BigEndian.PutUint16(resp[2:4], respFlags)
	return resp
}

// DoHClient sends RFC 8484 DNS-over-HTTPS wire-format POST requests.
type DoHClient struct {
	httpClient *http.Client
}

// NewDoHClient constructs a DoHClient with HTTP/2, TLS 1.2+ SNI, and optional pinned bootstrap IPs
// so DoH requests never depend on the OS resolver once System DNS points to 127.0.0.1.
func newPinnedHTTPClient(targetURL string, pinnedIPs []string, timeout time.Duration) *http.Client {
	var serverName string
	defaultPort := "443"
	if parsedURL, err := url.Parse(strings.TrimSpace(targetURL)); err == nil && parsedURL != nil {
		serverName = parsedURL.Hostname()
		if p := parsedURL.Port(); p != "" {
			defaultPort = p
		} else if strings.EqualFold(parsedURL.Scheme, "http") {
			defaultPort = "80"
		}
	}

	pinned := filterValidIPs(pinnedIPs)
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}

	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
		},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if len(pinned) == 0 {
				return dialer.DialContext(ctx, network, addr)
			}
			_, port, err := net.SplitHostPort(addr)
			if err != nil || port == "" {
				port = defaultPort
			}
			var lastErr error
			for _, ip := range pinned {
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}

	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func NewDoHClient(dohURL string, pinnedIPs []string) *DoHClient {
	return &DoHClient{httpClient: newPinnedHTTPClient(dohURL, pinnedIPs, defaultDoHTimeout)}
}

// NewDoHClientWithHTTPClient wraps an existing *http.Client (primarily for testing).
func NewDoHClientWithHTTPClient(httpClient *http.Client) *DoHClient {
	if httpClient == nil {
		return NewDoHClient("", nil)
	}
	return &DoHClient{httpClient: httpClient}
}

// Exchange forwards a raw DNS wire query to dohURL via RFC 8484 POST.
func (c *DoHClient) Exchange(ctx context.Context, dohURL string, wireQuery []byte) ([]byte, int64, error) {
	if len(wireQuery) < 12 {
		return nil, 0, errors.New("DNS query too short")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dohURL, bytes.NewReader(wireQuery))
	if err != nil {
		return nil, 0, fmt.Errorf("build DoH request: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	start := time.Now()
	resp, err := c.httpClient.Do(req)
	latencyMs := time.Since(start).Milliseconds()
	if err != nil {
		return nil, latencyMs, fmt.Errorf("DoH request to %s failed: %w", RedactDoHURL(dohURL), err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, latencyMs, fmt.Errorf("DoH endpoint %s returned HTTP %d", RedactDoHURL(dohURL), resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSMessageSize+1))
	if err != nil {
		return nil, latencyMs, fmt.Errorf("read DoH response: %w", err)
	}
	if len(body) > maxDNSMessageSize {
		return nil, latencyMs, errors.New("DoH response exceeded maximum DNS message size")
	}
	if len(body) < 12 {
		return nil, latencyMs, errors.New("DoH response too short to be valid DNS message")
	}
	return body, latencyMs, nil
}

// QueryDomain resolves domain (A record) directly against dohURL.
func (c *DoHClient) QueryDomain(ctx context.Context, dohURL, domain string) (QueryResult, int, int, error) {
	wireQuery, _, err := BuildDNSQuery(domain, dnsTypeA)
	if err != nil {
		return QueryResult{}, 0, 0, err
	}
	wireResp, latencyMs, err := c.Exchange(ctx, dohURL, wireQuery)
	if err != nil {
		return QueryResult{
			Domain:    domain,
			LatencyMs: latencyMs,
		}, len(wireQuery), 0, err
	}
	rcode, addrs, err := ParseDNSResponse(wireResp)
	if err != nil {
		return QueryResult{
			Domain:    domain,
			LatencyMs: latencyMs,
			RCode:     rcode,
			RCodeText: rcodeToString(rcode),
		}, len(wireQuery), len(wireResp), err
	}
	return QueryResult{
		Domain:    domain,
		Addresses: addrs,
		LatencyMs: latencyMs,
		RCode:     rcode,
		RCodeText: rcodeToString(rcode),
	}, len(wireQuery), len(wireResp), nil
}

// DoHForwarder runs a local UDP + TCP DNS server that forwards queries to a DoH endpoint.
type DoHForwarder struct {
	dohURL         string
	client         *DoHClient
	conn           net.PacketConn
	tcpListener    net.Listener
	listenAddr     string
	connectedSince time.Time

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	sem    chan struct{}
	once   sync.Once

	queriesTotal  atomic.Int64
	queriesFailed atomic.Int64
	bytesSent     atomic.Int64
	bytesReceived atomic.Int64
	lastLatencyMs atomic.Int64

	logMu       sync.RWMutex
	nextLogID   int64
	queryLog    []QueryLogEntry
	domainStats map[string]*DomainStat
	onQuery     func(entry QueryLogEntry, failed bool)

	cache *dnsCache
}

type dnsCacheKey struct {
	qname  string
	qtype  uint16
	qclass uint16
}

type dnsCacheEntry struct {
	wire       []byte
	expiresAt  time.Time
	staleUntil time.Time
	insertedAt time.Time
}

type dnsCache struct {
	mu         sync.RWMutex
	maxEntries int
	entries    map[dnsCacheKey]dnsCacheEntry
	nowFn      func() time.Time
}

func newDNSCache(maxEntries int) *dnsCache {
	if maxEntries <= 0 {
		maxEntries = dnsCacheMaxEntries
	}
	return &dnsCache{
		maxEntries: maxEntries,
		entries:    make(map[dnsCacheKey]dnsCacheEntry),
		nowFn:      time.Now,
	}
}

func (c *dnsCache) setNowFn(fn func() time.Time) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.nowFn = fn
	c.mu.Unlock()
}

func (c *dnsCache) now() time.Time {
	if c == nil {
		return time.Now()
	}
	c.mu.RLock()
	fn := c.nowFn
	c.mu.RUnlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

func (c *dnsCache) getFresh(key dnsCacheKey) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	now := c.now()
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || !now.Before(entry.expiresAt) {
		return nil, false
	}
	return entry.wire, true
}

func (c *dnsCache) getStale(key dnsCacheKey) ([]byte, bool) {
	if c == nil {
		return nil, false
	}
	now := c.now()
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || now.After(entry.staleUntil) {
		return nil, false
	}
	return entry.wire, true
}

func (c *dnsCache) put(key dnsCacheKey, wire []byte) {
	if c == nil || len(wire) < 12 {
		return
	}
	rcode, minTTL, hasTTL, ok := extractDNSResponseMeta(wire)
	if !ok || (rcode != 0 && rcode != 3) {
		return
	}

	ttlDur := dnsCacheMinTTL
	if hasTTL {
		ttlDur = time.Duration(minTTL) * time.Second
		if ttlDur < dnsCacheMinTTL {
			ttlDur = dnsCacheMinTTL
		} else if ttlDur > dnsCacheMaxTTL {
			ttlDur = dnsCacheMaxTTL
		}
	}

	cp := make([]byte, len(wire))
	copy(cp, wire)

	now := c.now()
	expiresAt := now.Add(ttlDur)
	entry := dnsCacheEntry{
		wire:       cp,
		expiresAt:  expiresAt,
		staleUntil: expiresAt.Add(dnsCacheMaxStale),
		insertedAt: now,
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.maxEntries {
		// Evict expired stale entries first.
		for k, v := range c.entries {
			if now.After(v.staleUntil) {
				delete(c.entries, k)
			}
		}
		// If still full, evict the oldest inserted entry.
		if len(c.entries) >= c.maxEntries {
			var evictKey dnsCacheKey
			var oldest time.Time
			first := true
			for k, v := range c.entries {
				if first || v.insertedAt.Before(oldest) {
					oldest = v.insertedAt
					evictKey = k
					first = false
				}
			}
			if !first {
				delete(c.entries, evictKey)
			}
		}
	}
	c.entries[key] = entry
}

func parseDNSQuestionKey(wire []byte) (dnsCacheKey, bool) {
	if len(wire) < 12 {
		return dnsCacheKey{}, false
	}
	if binary.BigEndian.Uint16(wire[4:6]) != 1 {
		return dnsCacheKey{}, false
	}

	offset := 12
	var labels []string
	for {
		if offset >= len(wire) {
			return dnsCacheKey{}, false
		}
		length := int(wire[offset])
		if length == 0 {
			offset++
			break
		}
		if length&0xC0 != 0 {
			return dnsCacheKey{}, false
		}
		offset++
		if offset+length > len(wire) {
			return dnsCacheKey{}, false
		}
		labels = append(labels, strings.ToLower(string(wire[offset:offset+length])))
		offset += length
	}
	if offset+4 > len(wire) {
		return dnsCacheKey{}, false
	}

	qname := strings.Join(labels, ".")
	if qname == "" {
		qname = "."
	}
	return dnsCacheKey{
		qname:  qname,
		qtype:  binary.BigEndian.Uint16(wire[offset : offset+2]),
		qclass: binary.BigEndian.Uint16(wire[offset+2 : offset+4]),
	}, true
}

func extractDNSResponseMeta(msg []byte) (rcode int, minTTL uint32, hasTTL bool, ok bool) {
	if len(msg) < 12 {
		return 0, 0, false, false
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return 0, 0, false, false
	}
	// Do not cache truncated responses.
	if flags&0x0200 != 0 {
		return 0, 0, false, false
	}
	rcode = int(flags & 0x000F)
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	nsCount := int(binary.BigEndian.Uint16(msg[8:10]))

	offset := 12
	for i := 0; i < qdCount; i++ {
		next, err := skipDNSName(msg, offset)
		if err != nil || next+4 > len(msg) {
			return rcode, 0, false, false
		}
		offset = next + 4
	}

	rrTotal := anCount + nsCount
	for i := 0; i < rrTotal; i++ {
		next, err := skipDNSName(msg, offset)
		if err != nil || next+10 > len(msg) {
			return rcode, minTTL, hasTTL, false
		}
		rrType := binary.BigEndian.Uint16(msg[next : next+2])
		ttl := binary.BigEndian.Uint32(msg[next+4 : next+8])
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataEnd := next + 10 + rdLen
		if rdataEnd > len(msg) {
			return rcode, minTTL, hasTTL, false
		}
		if rrType != 41 { // skip OPT pseudo-RR
			if !hasTTL || ttl < minTTL {
				minTTL = ttl
				hasTTL = true
			}
		}
		offset = rdataEnd
	}
	return rcode, minTTL, hasTTL, true
}

func cloneWithTxID(wire, query []byte) []byte {
	out := make([]byte, len(wire))
	copy(out, wire)
	if len(out) >= 2 && len(query) >= 2 {
		copy(out[0:2], query[0:2])
	}
	return out
}

func rewriteResponseTTL(msg []byte, newTTL uint32) {
	if len(msg) < 12 {
		return
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	nsCount := int(binary.BigEndian.Uint16(msg[8:10]))
	arCount := int(binary.BigEndian.Uint16(msg[10:12]))

	offset := 12
	for i := 0; i < qdCount; i++ {
		next, err := skipDNSName(msg, offset)
		if err != nil || next+4 > len(msg) {
			return
		}
		offset = next + 4
	}

	rrTotal := anCount + nsCount + arCount
	for i := 0; i < rrTotal; i++ {
		next, err := skipDNSName(msg, offset)
		if err != nil || next+10 > len(msg) {
			return
		}
		rrType := binary.BigEndian.Uint16(msg[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataEnd := next + 10 + rdLen
		if rdataEnd > len(msg) {
			return
		}
		if rrType != 41 { // do not clobber OPT pseudo-RR flags
			binary.BigEndian.PutUint32(msg[next+4:next+8], newTTL)
		}
		offset = rdataEnd
	}
}

// SetQueryRecorder registers an optional callback invoked for every forwarded or probed DNS query.
func (f *DoHForwarder) SetQueryRecorder(fn func(entry QueryLogEntry, failed bool)) {
	f.logMu.Lock()
	f.onQuery = fn
	f.logMu.Unlock()
}

func bindUDPAndTCP(preferredAddr string) (net.PacketConn, net.Listener, error) {
	tryBind := func(addr string) (net.PacketConn, net.Listener, error) {
		udpConn, err := net.ListenPacket("udp", addr)
		if err != nil {
			return nil, nil, err
		}
		boundAddr := udpConn.LocalAddr().String()
		tcpLn, err := net.Listen("tcp", boundAddr)
		if err != nil {
			_ = udpConn.Close()
			return nil, nil, err
		}
		return udpConn, tcpLn, nil
	}

	udpConn, tcpLn, err := tryBind(preferredAddr)
	if err == nil {
		return udpConn, tcpLn, nil
	}

	if preferredAddr != "127.0.0.1:0" {
		for i := 0; i < 3; i++ {
			udpConn, tcpLn, err = tryBind("127.0.0.1:0")
			if err == nil {
				return udpConn, tcpLn, nil
			}
		}
	}
	return nil, nil, err
}

// StartDoHForwarder binds local UDP and TCP listeners on the same address and begins forwarding DNS queries to dohURL.
// If preferredAddr is busy, it falls back cleanly to an available 127.0.0.1:<port>.
func StartDoHForwarder(dohURL, preferredAddr string, client *DoHClient) (*DoHForwarder, error) {
	validURL, err := ValidateDoHURL(dohURL)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = NewDoHClient(validURL, nil)
	}

	addr := strings.TrimSpace(preferredAddr)
	if addr == "" {
		addr = DefaultLocalDNSAddr
	}

	udpConn, tcpLn, err := bindUDPAndTCP(addr)
	if err != nil {
		return nil, fmt.Errorf("bind local UDP/TCP DNS listener: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	fwd := &DoHForwarder{
		dohURL:         validURL,
		client:         client,
		conn:           udpConn,
		tcpListener:    tcpLn,
		listenAddr:     udpConn.LocalAddr().String(),
		connectedSince: time.Now().UTC(),
		ctx:            ctx,
		cancel:         cancel,
		sem:            make(chan struct{}, maxConcurrentRelay),
		queryLog:       make([]QueryLogEntry, 0, maxQueryLogEntries),
		domainStats:    make(map[string]*DomainStat),
		cache:          newDNSCache(dnsCacheMaxEntries),
	}

	fwd.wg.Add(2)
	go fwd.serveUDP()
	go fwd.serveTCP()
	return fwd, nil
}

func (f *DoHForwarder) serveUDP() {
	defer f.wg.Done()
	buf := make([]byte, udpReadBufferSize)

	for {
		n, peerAddr, err := f.conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-f.ctx.Done():
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}
		if n < 12 {
			f.queriesTotal.Add(1)
			f.queriesFailed.Add(1)
			continue
		}

		packet := make([]byte, n)
		copy(packet, buf[:n])

		select {
		case f.sem <- struct{}{}:
			f.wg.Add(1)
			go func(pkt []byte, peer net.Addr) {
				defer f.wg.Done()
				defer func() { <-f.sem }()
				f.handleUDPPacket(pkt, peer)
			}(packet, peerAddr)
		default:
			f.queriesTotal.Add(1)
			f.queriesFailed.Add(1)
			if sf := buildServFailResponse(packet); sf != nil {
				_, _ = f.conn.WriteTo(sf, peerAddr)
			}
		}
	}
}

func (f *DoHForwarder) resolveWithCache(reqCtx context.Context, query []byte) ([]byte, int64, error) {
	key, cacheable := parseDNSQuestionKey(query)
	if cacheable && f.cache != nil {
		if cached, ok := f.cache.getFresh(key); ok {
			return cloneWithTxID(cached, query), 0, nil
		}
	}

	resp, latencyMs, err := f.client.Exchange(reqCtx, f.dohURL, query)
	if err != nil {
		if cacheable && f.cache != nil {
			if stale, ok := f.cache.getStale(key); ok {
				out := cloneWithTxID(stale, query)
				rewriteResponseTTL(out, dnsCacheStaleTTL)
				return out, latencyMs, nil
			}
		}
		return nil, latencyMs, err
	}

	if cacheable && f.cache != nil {
		f.cache.put(key, resp)
	}
	return resp, latencyMs, nil
}

func (f *DoHForwarder) handleUDPPacket(packet []byte, peer net.Addr) {
	f.queriesTotal.Add(1)
	f.bytesSent.Add(int64(len(packet)))

	reqCtx, cancel := context.WithTimeout(f.ctx, defaultDoHTimeout)
	defer cancel()

	resp, latencyMs, err := f.resolveWithCache(reqCtx, packet)
	if err != nil {
		f.queriesFailed.Add(1)
		f.recordQuery("udp", packet, nil, latencyMs, err)
		if sf := buildServFailResponse(packet); sf != nil {
			_, _ = f.conn.WriteTo(sf, peer)
		}
		return
	}

	f.bytesReceived.Add(int64(len(resp)))
	f.lastLatencyMs.Store(latencyMs)
	f.recordQuery("udp", packet, resp, latencyMs, nil)
	_, _ = f.conn.WriteTo(resp, peer)
}

func (f *DoHForwarder) serveTCP() {
	defer f.wg.Done()

	for {
		conn, err := f.tcpListener.Accept()
		if err != nil {
			select {
			case <-f.ctx.Done():
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
		}

		select {
		case f.sem <- struct{}{}:
			f.wg.Add(1)
			go func(c net.Conn) {
				defer f.wg.Done()
				defer func() { <-f.sem }()
				f.handleTCPConn(c)
			}(conn)
		default:
			_ = conn.Close()
		}
	}
}

func (f *DoHForwarder) handleTCPConn(conn net.Conn) {
	defer conn.Close()

	var lenBuf [2]byte
	for {
		select {
		case <-f.ctx.Done():
			return
		default:
		}

		_ = conn.SetReadDeadline(time.Now().Add(tcpIdleTimeout))
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen < 12 || msgLen > maxDNSMessageSize {
			f.queriesTotal.Add(1)
			f.queriesFailed.Add(1)
			return
		}

		query := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, query); err != nil {
			return
		}

		f.queriesTotal.Add(1)
		f.bytesSent.Add(int64(len(query)))

		reqCtx, cancel := context.WithTimeout(f.ctx, defaultDoHTimeout)
		resp, latencyMs, err := f.resolveWithCache(reqCtx, query)
		cancel()

		if err != nil {
			f.queriesFailed.Add(1)
			f.recordQuery("tcp", query, nil, latencyMs, err)
			resp = buildServFailResponse(query)
			if resp == nil {
				return
			}
		} else {
			f.bytesReceived.Add(int64(len(resp)))
			f.lastLatencyMs.Store(latencyMs)
			f.recordQuery("tcp", query, resp, latencyMs, nil)
		}

		if len(resp) > maxDNSMessageSize {
			return
		}

		frame := make([]byte, 2+len(resp))
		binary.BigEndian.PutUint16(frame[0:2], uint16(len(resp)))
		copy(frame[2:], resp)

		_ = conn.SetWriteDeadline(time.Now().Add(tcpIdleTimeout))
		if _, err := conn.Write(frame); err != nil {
			return
		}
	}
}

// Probe runs a live DoH resolution for domain and records the result in the forwarder's counters.
func (f *DoHForwarder) Probe(ctx context.Context, domain string) (QueryResult, error) {
	f.queriesTotal.Add(1)
	res, sent, recvd, err := f.client.QueryDomain(ctx, f.dohURL, domain)
	if sent > 0 {
		f.bytesSent.Add(int64(sent))
	}
	if recvd > 0 {
		f.bytesReceived.Add(int64(recvd))
	}
	if err != nil {
		f.queriesFailed.Add(1)
		f.recordParsedQuery("doh", domain, "A", "ERROR", nil, sent, recvd, res.LatencyMs, err)
		return res, err
	}
	f.lastLatencyMs.Store(res.LatencyMs)
	f.recordParsedQuery("doh", domain, "A", res.RCodeText, res.Addresses, sent, recvd, res.LatencyMs, nil)
	return res, nil
}

func (f *DoHForwarder) recordQuery(protocol string, wireQuery, wireResp []byte, latencyMs int64, err error) {
	domain, qtype := parseDNSQuestion(wireQuery)
	rcodeText := "ERROR"
	var answers []string
	if err == nil && len(wireResp) >= 12 {
		rcode, addrs, parseErr := ParseDNSResponse(wireResp)
		if parseErr == nil {
			rcodeText = rcodeToString(rcode)
			answers = addrs
		} else {
			rcodeText = rcodeToString(int(binary.BigEndian.Uint16(wireResp[2:4]) & 0x000F))
		}
	}
	f.recordParsedQuery(protocol, domain, qtype, rcodeText, answers, len(wireQuery), len(wireResp), latencyMs, err)
}

func (f *DoHForwarder) recordParsedQuery(protocol, domain, qtype, rcode string, answers []string, bytesIn, bytesOut int, latencyMs int64, err error) {
	status := "ok"
	if err != nil {
		status = "error"
	}
	if answers == nil {
		answers = []string{}
	}

	f.logMu.Lock()

	f.nextLogID++
	entry := QueryLogEntry{
		ID:        f.nextLogID,
		Timestamp: time.Now().Format("15:04:05"),
		Domain:    domain,
		QType:     qtype,
		Protocol:  protocol,
		RCode:     rcode,
		Answers:   answers,
		BytesIn:   bytesIn,
		BytesOut:  bytesOut,
		LatencyMs: latencyMs,
		Status:    status,
	}

	if len(f.queryLog) >= maxQueryLogEntries {
		copy(f.queryLog, f.queryLog[1:])
		f.queryLog[len(f.queryLog)-1] = entry
	} else {
		f.queryLog = append(f.queryLog, entry)
	}

	if domain != "" && domain != "unknown" {
		st, ok := f.domainStats[domain]
		if !ok {
			if len(f.domainStats) >= maxDomainStats {
				// Evict domain with lowest query count to keep memory bounded.
				var evictKey string
				var minQueries int64 = -1
				for k, v := range f.domainStats {
					if minQueries == -1 || v.Queries < minQueries {
						minQueries = v.Queries
						evictKey = k
					}
				}
				if evictKey != "" {
					delete(f.domainStats, evictKey)
				}
			}
			st = &DomainStat{Domain: domain}
			f.domainStats[domain] = st
		}
		st.Queries++
		st.BytesIn += int64(bytesIn)
		st.BytesOut += int64(bytesOut)
		st.BytesTotal += int64(bytesIn + bytesOut)
		st.LastLatencyMs = latencyMs
		if len(answers) > 0 {
			st.LastIP = answers[0]
		}
	}
	recorder := f.onQuery
	f.logMu.Unlock()

	if recorder != nil {
		recorder(entry, err != nil)
	}
}

// QueryLog returns up to limit recent DNS queries, newest first.
func (f *DoHForwarder) QueryLog(limit int) []QueryLogEntry {
	if limit <= 0 || limit > maxQueryLogEntries {
		limit = maxQueryLogEntries
	}
	f.logMu.RLock()
	defer f.logMu.RUnlock()

	n := len(f.queryLog)
	if n == 0 {
		return []QueryLogEntry{}
	}
	if limit > n {
		limit = n
	}
	out := make([]QueryLogEntry, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		e := f.queryLog[i]
		if len(e.Answers) > 0 {
			cp := make([]string, len(e.Answers))
			copy(cp, e.Answers)
			e.Answers = cp
		}
		out = append(out, e)
	}
	return out
}

// TopDomains returns up to limit domains sorted by query count and total DNS bytes.
func (f *DoHForwarder) TopDomains(limit int) []DomainStat {
	if limit <= 0 || limit > maxDomainStats {
		limit = 20
	}
	f.logMu.RLock()
	defer f.logMu.RUnlock()

	if len(f.domainStats) == 0 {
		return []DomainStat{}
	}
	list := make([]DomainStat, 0, len(f.domainStats))
	for _, st := range f.domainStats {
		list = append(list, *st)
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].Queries != list[j].Queries {
			return list[i].Queries > list[j].Queries
		}
		if list[i].BytesTotal != list[j].BytesTotal {
			return list[i].BytesTotal > list[j].BytesTotal
		}
		return list[i].Domain < list[j].Domain
	})
	if len(list) > limit {
		list = list[:limit]
	}
	return list
}

// ClearLog empties the in-memory query log and top-domains breakdown.
func (f *DoHForwarder) ClearLog() {
	f.logMu.Lock()
	defer f.logMu.Unlock()
	f.queryLog = f.queryLog[:0]
	f.domainStats = make(map[string]*DomainStat)
}

// ListenAddr returns the bound local UDP/TCP address (e.g. 127.0.0.1:15353).
func (f *DoHForwarder) ListenAddr() string {
	return f.listenAddr
}

// Close stops the UDP and TCP listeners and waits for in-flight handlers to finish.
func (f *DoHForwarder) Close() {
	f.once.Do(func() {
		f.cancel()
		_ = f.conn.Close()
		if f.tcpListener != nil {
			_ = f.tcpListener.Close()
		}
		f.wg.Wait()
	})
}

// Stats returns a live snapshot of connection and traffic counters.
func (f *DoHForwarder) Stats() ConnectionStatus {
	uptime := int64(time.Since(f.connectedSince).Seconds())
	if uptime < 0 {
		uptime = 0
	}
	return ConnectionStatus{
		Connected:      true,
		DoHURL:         f.dohURL,
		LocalDNSAddr:   f.listenAddr,
		QueriesTotal:   f.queriesTotal.Load(),
		QueriesFailed:  f.queriesFailed.Load(),
		BytesSent:      f.bytesSent.Load(),
		BytesReceived:  f.bytesReceived.Load(),
		LastLatencyMs:  f.lastLatencyMs.Load(),
		ConnectedSince: f.connectedSince.Format(time.RFC3339),
		UptimeSeconds:  uptime,
	}
}

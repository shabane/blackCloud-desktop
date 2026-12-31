package main

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

func buildTestDNSQuery(domain string, qtype uint16) []byte {
	var msg []byte
	// Header: ID=0x1234, RD=1, QDCOUNT=1
	msg = append(msg, 0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, []byte(label)...)
	}
	msg = append(msg, 0x00) // root
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], dnsClassIN)
	msg = append(msg, tail[:]...)
	return msg
}

func TestBuildSinkholeResponse_A(t *testing.T) {
	q := buildTestDNSQuery("openai.com", dnsTypeA)
	resp := buildSinkholeResponse(q)
	if resp == nil {
		t.Fatal("expected non-nil sinkhole response for A query")
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x1234 {
		t.Fatalf("unexpected txid: %x", resp[0:2])
	}
	rcode := resp[3] & 0x0F
	if rcode != 0 {
		t.Fatalf("expected NOERROR (0), got %d", rcode)
	}
	ancount := binary.BigEndian.Uint16(resp[6:8])
	if ancount != 1 {
		t.Fatalf("expected 1 answer, got %d", ancount)
	}
	ip := net.IP(resp[len(resp)-4:])
	if !ip.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("expected 127.0.0.1, got %s", ip.String())
	}
}

func TestBuildSinkholeResponse_AAAA_NODATA(t *testing.T) {
	q := buildTestDNSQuery("openai.com", dnsTypeAAAA)
	resp := buildSinkholeResponse(q)
	if resp == nil {
		t.Fatal("expected non-nil sinkhole response for AAAA query")
	}
	if rcode := resp[3] & 0x0F; rcode != 0 {
		t.Fatalf("expected NOERROR (0) for AAAA NODATA, got %d", rcode)
	}
	if ancount := binary.BigEndian.Uint16(resp[6:8]); ancount != 0 {
		t.Fatalf("expected 0 answers for AAAA NODATA, got %d", ancount)
	}
}

func TestBuildSinkholeResponse_OtherRefused(t *testing.T) {
	q := buildTestDNSQuery("openai.com", 16) // TXT
	resp := buildSinkholeResponse(q)
	if resp == nil {
		t.Fatal("expected non-nil sinkhole response for TXT query")
	}
	if rcode := resp[3] & 0x0F; rcode != 5 {
		t.Fatalf("expected REFUSED (5), got %d", rcode)
	}
}

func TestBuildSinkholeResponse_Malformed(t *testing.T) {
	if buildSinkholeResponse([]byte{1, 2, 3}) != nil {
		t.Fatal("expected nil for short packet")
	}
}

func TestFirewallRuleBuilders(t *testing.T) {
	pf := buildDarwinPFRules()
	if !strings.Contains(pf, "port { 53, 853 }") || !strings.Contains(pf, "1.1.1.1") || !strings.Contains(pf, "8.8.8.8") {
		t.Fatalf("unexpected darwin pf rules:\n%s", pf)
	}
	nft := buildLinuxNftRules()
	if !strings.Contains(nft, "table inet blackcloud_fw") || !strings.Contains(nft, "udp dport { 53, 853 } reject") || !strings.Contains(nft, "1.1.1.1") {
		t.Fatalf("unexpected linux nft rules:\n%s", nft)
	}
}

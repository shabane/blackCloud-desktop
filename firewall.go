package main

import (
	"encoding/binary"
	"net"
)

// Well-known public DoH resolver IPv4 addresses blocked on port 443 when Firewall is active
// so browsers (e.g. Chrome Secure DNS) cannot silently bypass blackCloud.
var publicDoHBlockIPv4 = []string{
	"1.1.1.1",
	"1.0.0.1",
	"8.8.8.8",
	"8.8.4.4",
	"9.9.9.9",
	"149.112.112.112",
	"208.67.222.222",
	"208.67.220.220",
}

// Well-known public DoH resolver IPv6 addresses blocked on port 443 when Firewall is active.
var publicDoHBlockIPv6 = []string{
	"2606:4700:4700::1111",
	"2606:4700:4700::1001",
	"2001:4860:4860::8888",
	"2001:4860:4860::8844",
	"2620:fe::fe",
	"2620:fe::9",
}

const (
	dnsTypeSVCB  uint16 = 64
	dnsTypeHTTPS uint16 = 65
	sinkholeTTL  uint32 = 5
)

// buildSinkholeResponse builds a minimal RFC 1035 DNS response for Kill Switch Sinkhole mode:
//   - A queries (IN) -> NOERROR with 127.0.0.1 (TTL 5s)
//   - AAAA / HTTPS / SVCB queries -> NOERROR with 0 answers (NODATA, prevents IPv6/QUIC leak)
//   - Any other qtype -> REFUSED
//
// Returns nil if query is too short or malformed.
func buildSinkholeResponse(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	qdCount := binary.BigEndian.Uint16(query[4:6])
	if qdCount == 0 {
		return nil
	}

	// Walk QNAME labels starting at offset 12.
	off := 12
	for {
		if off >= len(query) {
			return nil
		}
		l := int(query[off])
		off++
		if l == 0 {
			break
		}
		if l&0xC0 != 0 {
			// Compression pointer in question section is invalid/unusual; bail safely.
			return nil
		}
		off += l
		if off > len(query) {
			return nil
		}
	}
	if off+4 > len(query) {
		return nil
	}
	qtype := binary.BigEndian.Uint16(query[off : off+2])
	qclass := binary.BigEndian.Uint16(query[off+2 : off+4])
	questionEnd := off + 4

	// Base response = 12-byte header + original Question section.
	rd := query[2] & 0x01
	resp := make([]byte, 0, questionEnd+16)
	resp = append(resp, query[:questionEnd]...)

	// QR=1, Opcode=0, AA=1, TC=0, RD=copied
	resp[2] = 0x84 | rd
	// QDCOUNT=1, NSCOUNT=0, ARCOUNT=0
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)

	if qclass == dnsClassIN && qtype == dnsTypeA {
		// RA=1, RCODE=0 (NOERROR), ANCOUNT=1
		resp[3] = 0x80
		binary.BigEndian.PutUint16(resp[6:8], 1)
		// Answer RR: pointer to QNAME at offset 12 (0xC00C)
		var ans [16]byte
		binary.BigEndian.PutUint16(ans[0:2], 0xC00C)
		binary.BigEndian.PutUint16(ans[2:4], dnsTypeA)
		binary.BigEndian.PutUint16(ans[4:6], dnsClassIN)
		binary.BigEndian.PutUint32(ans[6:10], sinkholeTTL)
		binary.BigEndian.PutUint16(ans[10:12], 4)
		copy(ans[12:16], net.IPv4(127, 0, 0, 1).To4())
		resp = append(resp, ans[:]...)
		return resp
	}

	if qclass == dnsClassIN && (qtype == dnsTypeAAAA || qtype == dnsTypeHTTPS || qtype == dnsTypeSVCB) {
		// RA=1, RCODE=0 (NOERROR), ANCOUNT=0 (NODATA)
		resp[3] = 0x80
		binary.BigEndian.PutUint16(resp[6:8], 0)
		return resp
	}

	// RA=1, RCODE=5 (REFUSED), ANCOUNT=0
	resp[3] = 0x85
	binary.BigEndian.PutUint16(resp[6:8], 0)
	return resp
}

// buildDarwinPFRules renders the isolated macOS pf anchor rules for DNS leak protection.
func buildDarwinPFRules() string {
	var b []byte
	b = append(b, "# blackCloud DNS Leak Protection (isolated pf anchor)\n"...)
	b = append(b, "pass quick on lo0 all\n"...)
	b = append(b, "block drop out quick proto { udp, tcp } from any to !127.0.0.1 port { 53, 853 }\n"...)
	b = append(b, "block drop out quick inet6 proto { udp, tcp } from any to !::1 port { 53, 853 }\n"...)
	for _, ip := range publicDoHBlockIPv4 {
		b = append(b, "block drop out quick inet proto { tcp, udp } from any to "+ip+" port 443\n"...)
	}
	for _, ip := range publicDoHBlockIPv6 {
		b = append(b, "block drop out quick inet6 proto { tcp, udp } from any to "+ip+" port 443\n"...)
	}
	return string(b)
}

// buildLinuxNftRules renders an atomic nftables script for the dedicated inet blackcloud_fw table.
func buildLinuxNftRules() string {
	var b []byte
	b = append(b, "table inet blackcloud_fw\n"...)
	b = append(b, "delete table inet blackcloud_fw\n"...)
	b = append(b, "table inet blackcloud_fw {\n"...)
	b = append(b, "  chain output {\n"...)
	b = append(b, "    type filter hook output priority 0; policy accept;\n"...)
	b = append(b, "    oifname \"lo\" accept\n"...)
	b = append(b, "    udp dport { 53, 853 } reject\n"...)
	b = append(b, "    tcp dport { 53, 853 } reject\n"...)
	for _, ip := range publicDoHBlockIPv4 {
		b = append(b, "    ip daddr "+ip+" tcp dport 443 reject\n"...)
		b = append(b, "    ip daddr "+ip+" udp dport 443 reject\n"...)
	}
	for _, ip := range publicDoHBlockIPv6 {
		b = append(b, "    ip6 daddr "+ip+" tcp dport 443 reject\n"...)
		b = append(b, "    ip6 daddr "+ip+" udp dport 443 reject\n"...)
	}
	b = append(b, "  }\n"...)
	b = append(b, "}\n"...)
	return string(b)
}

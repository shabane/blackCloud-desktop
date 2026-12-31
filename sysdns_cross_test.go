package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func TestSysDNSCross_DefaultSystemDNSEnabled(t *testing.T) {
	want := runtime.GOOS == "darwin" || runtime.GOOS == "linux" || runtime.GOOS == "windows"
	if got := defaultSystemDNSEnabled(); got != want {
		t.Fatalf("defaultSystemDNSEnabled() on %s = %v, want %v", runtime.GOOS, got, want)
	}
}

func TestSysDNSCross_LoopbackValidation(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("loopback helper only compiled on darwin/linux/windows")
	}

	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:15353", true},
		{"127.0.0.1:53", true},
		{"[::1]:15353", true},
		{"127.0.0.53:53", true},
		{"0.0.0.0:53", false},
		{"8.8.8.8:53", false},
		{"192.168.1.1:53", false},
		{"localhost:53", false},
		{"127.0.0.1:0", false},
		{"127.0.0.1:70000", false},
		{"127.0.0.1", false},
		{"", false},
	}

	for _, tc := range cases {
		if got := isLoopbackHostPort(tc.addr); got != tc.want {
			t.Errorf("isLoopbackHostPort(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestSysDNSCross_ReserveLoopbackAddr(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("reserveLoopbackAddr only compiled on darwin/linux/windows")
	}

	addr, err := reserveLoopbackAddr()
	if err != nil {
		t.Fatalf("reserveLoopbackAddr() error: %v", err)
	}
	if !isLoopbackHostPort(addr) {
		t.Fatalf("reserveLoopbackAddr() returned non-loopback %q", addr)
	}
}

func TestSysDNSCross_StartRejectsNonLoopback(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("bridge start validation only on supported platforms")
	}

	badAddrs := []string{"8.8.8.8:53", "0.0.0.0:15353", "example.com:53", "invalid"}
	for _, addr := range badAddrs {
		bridge, err := StartSystemDNSBridge(context.Background(), addr)
		if err == nil {
			_ = bridge.Stop()
			t.Fatalf("StartSystemDNSBridge(%q) unexpectedly succeeded", addr)
		}
		if !strings.Contains(err.Error(), "loopback") {
			t.Errorf("StartSystemDNSBridge(%q) error = %q, want mention of loopback", addr, err.Error())
		}
	}
}

func TestSysDNSCross_NilBridgeMethods(t *testing.T) {
	var b *SystemDNSBridge
	if svcs := b.Services(); svcs != nil {
		t.Fatalf("nil bridge Services() = %v, want nil", svcs)
	}
	if err := b.Stop(); err != nil {
		t.Fatalf("nil bridge Stop() error = %v, want nil", err)
	}
}

func TestSysDNSCross_UDPAndTCPForwarding(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" && runtime.GOOS != "windows" {
		t.Skip("bridge forwarders only compiled on darwin/linux/windows")
	}

	// Mock upstream UDP echo server (returns 12+ byte DNS-like reply).
	upUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream UDP: %v", err)
	}
	defer upUDP.Close()

	go func() {
		buf := make([]byte, 512)
		for {
			n, peer, err := upUDP.ReadFrom(buf)
			if err != nil {
				return
			}
			resp := make([]byte, n)
			copy(resp, buf[:n])
			// Flip QR bit to indicate response
			if len(resp) >= 3 {
				resp[2] |= 0x80
			}
			_, _ = upUDP.WriteTo(resp, peer)
		}
	}()

	// Mock upstream TCP echo server.
	upTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream TCP: %v", err)
	}
	defer upTCP.Close()

	go func() {
		for {
			c, err := upTCP.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				_, _ = conn.Write(buf[:n])
			}(c)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Start bridge UDP listener.
	brUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen bridge UDP: %v", err)
	}
	defer brUDP.Close()

	sem := make(chan struct{}, 16)
	go serveBridgeUDP(ctx, brUDP, upUDP.LocalAddr().String(), sem)

	clientUDP, err := net.DialTimeout("udp", brUDP.LocalAddr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial bridge UDP: %v", err)
	}
	defer clientUDP.Close()
	_ = clientUDP.SetDeadline(time.Now().Add(2 * time.Second))

	query := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	if _, err := clientUDP.Write(query); err != nil {
		t.Fatalf("write UDP query: %v", err)
	}
	reply := make([]byte, 64)
	n, err := clientUDP.Read(reply)
	if err != nil {
		t.Fatalf("read UDP reply: %v", err)
	}
	if n != len(query) || reply[0] != 0x12 || reply[1] != 0x34 || (reply[2]&0x80) == 0 {
		t.Fatalf("unexpected UDP reply: %x", reply[:n])
	}

	// Start bridge TCP listener.
	brTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen bridge TCP: %v", err)
	}
	defer brTCP.Close()
	go serveBridgeTCP(ctx, brTCP, upTCP.Addr().String(), sem)

	clientTCP, err := net.DialTimeout("tcp", brTCP.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial bridge TCP: %v", err)
	}
	defer clientTCP.Close()
	_ = clientTCP.SetDeadline(time.Now().Add(2 * time.Second))

	payload := []byte("hello-dns-tcp-bridge")
	if _, err := clientTCP.Write(payload); err != nil {
		t.Fatalf("write TCP payload: %v", err)
	}
	if tc, ok := clientTCP.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	gotTCP := make([]byte, len(payload))
	if _, err := clientTCP.Read(gotTCP); err != nil {
		t.Fatalf("read TCP reply: %v", err)
	}
	if !bytes.Equal(gotTCP, payload) {
		t.Fatalf("TCP reply = %q, want %q", gotTCP, payload)
	}
}

func TestSysDNSCross_PowerShellUTF16LEEncoding(t *testing.T) {
	script := `Start-Process -FilePath 'C:\Program Files\blackCloud\blackcloud.exe' -Verb RunAs`
	u16 := utf16.Encode([]rune(script))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(raw[i*2:], v)
	}
	encoded := base64.StdEncoding.EncodeToString(raw)

	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("base64 decode failed: %v", err)
	}
	if len(decoded)%2 != 0 {
		t.Fatalf("decoded UTF-16LE byte length %d is odd", len(decoded))
	}
	u16Back := make([]uint16, len(decoded)/2)
	for i := range u16Back {
		u16Back[i] = binary.LittleEndian.Uint16(decoded[i*2:])
	}
	got := string(utf16.Decode(u16Back))
	if got != script {
		t.Fatalf("UTF-16LE round-trip = %q, want %q", got, script)
	}
}

func TestSysDNSCross_IndexHTMLSystemDNSCopy(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("frontend", "dist", "index.html"))
	if err != nil {
		t.Fatalf("read frontend/dist/index.html: %v", err)
	}
	html := string(data)

	if !strings.Contains(html, "Enable System DNS (127.0.0.1:53)") {
		t.Errorf("index.html missing expected label 'Enable System DNS (127.0.0.1:53)'")
	}
	for _, platform := range []string{"macOS", "Linux", "Windows"} {
		if !strings.Contains(html, platform) {
			t.Errorf("index.html missing platform name %q in System DNS description", platform)
		}
	}
	if strings.Contains(html, "macOS port 53") || strings.Contains(html, "macOS administrator password") {
		t.Errorf("index.html still contains macOS-only System DNS copy")
	}
}

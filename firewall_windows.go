//go:build windows

package main

import (
	"fmt"
	"os/exec"
	"strings"
)

var windowsFirewallRuleNames = []string{
	"blackCloud-Firewall-DNS-UDP",
	"blackCloud-Firewall-DNS-TCP",
	"blackCloud-Firewall-DoT-TCP",
	"blackCloud-Firewall-DoT-UDP",
	"blackCloud-Firewall-DNS-UDP-v6",
	"blackCloud-Firewall-DNS-TCP-v6",
	"blackCloud-Firewall-DoT-TCP-v6",
	"blackCloud-Firewall-DoT-UDP-v6",
	"blackCloud-Firewall-PublicDoH-TCP",
	"blackCloud-Firewall-PublicDoH-UDP",
}

// enableOSDNSFirewall adds dedicated Windows Defender Firewall outbound block rules
// for non-loopback IPv4 and IPv6 DNS (53/853) and well-known public DoH resolvers (443).
func enableOSDNSFirewall() error {
	_ = disableOSDNSFirewall()

	nonLoopbackV4 := "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255"
	nonLoopbackV6 := "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
	publicDoHIPs := strings.Join(append(append([]string{}, publicDoHBlockIPv4...), publicDoHBlockIPv6...), ",")

	rules := [][]string{
		{"advfirewall", "firewall", "add", "rule", "name=blackCloud-Firewall-DNS-UDP", "dir=out", "action=block", "protocol=UDP", "remoteport=53", "remoteip=" + nonLoopbackV4},
		{"advfirewall", "firewall", "add", "rule", "name=blackCloud-Firewall-DNS-TCP", "dir=out", "action=block", "protocol=TCP", "remoteport=53", "remoteip=" + nonLoopbackV4},
		{"advfirewall", "firewall", "add", "rule", "name=blackCloud-Firewall-DoT-TCP", "dir=out", "action=block", "protocol=TCP", "remoteport=853", "remoteip=" + nonLoopbackV4},
		{"advfirewall", "firewall", "add", "rule", "name=blackCloud-Firewall-DoT-UDP", "dir=out", "action=block", "protocol=UDP", "remoteport=853", "remoteip=" + nonLoopbackV4},
		{"advfirewall", "firewall", "add", "rule", "name=blackCloud-Firewall-DNS-UDP-v6", "dir=out", "action=block", "protocol=UDP", "remoteport=53", "remoteip=" + nonLoopbackV6},
		{"advfirewall", "firewall", "add", "rule", "name=blackCloud-Firewall-DNS-TCP-v6", "dir=out", "action=block", "protocol=TCP", "remoteport=53", "remoteip=" + nonLoopbackV6},
		{"advfirewall", "firewall", "add", "rule", "name=blackCloud-Firewall-DoT-TCP-v6", "dir=out", "action=block", "protocol=TCP", "remoteport=853", "remoteip=" + nonLoopbackV6},
		{"advfirewall", "firewall", "add", "rule", "name=blackCloud-Firewall-DoT-UDP-v6", "dir=out", "action=block", "protocol=UDP", "remoteport=853", "remoteip=" + nonLoopbackV6},
		{"advfirewall", "firewall", "add", "rule", "name=blackCloud-Firewall-PublicDoH-TCP", "dir=out", "action=block", "protocol=TCP", "remoteport=443", "remoteip=" + publicDoHIPs},
		{"advfirewall", "firewall", "add", "rule", "name=blackCloud-Firewall-PublicDoH-UDP", "dir=out", "action=block", "protocol=UDP", "remoteport=443", "remoteip=" + publicDoHIPs},
	}

	for _, args := range rules {
		if out, err := exec.Command("netsh", args...).CombinedOutput(); err != nil {
			_ = disableOSDNSFirewall()
			return fmt.Errorf("netsh %v: %w (%s)", args, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// disableOSDNSFirewall deletes only blackCloud's dedicated Windows Firewall rules.
func disableOSDNSFirewall() error {
	for _, name := range windowsFirewallRuleNames {
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+name).Run()
	}
	return nil
}

//go:build linux

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const linuxIptablesChain = "BLACKCLOUD_FW"

func linuxIPv6Enabled() bool {
	if data, err := os.ReadFile("/proc/sys/net/ipv6/conf/all/disable_ipv6"); err == nil {
		if strings.TrimSpace(string(data)) == "1" {
			return false
		}
	}
	_, err := os.Stat("/proc/net/if_inet6")
	return err == nil
}

// enableOSDNSFirewall installs blackCloud's DNS leak protection using nftables (preferred)
// with an automatic fallback to iptables/ip6tables.
func enableOSDNSFirewall() error {
	if nftPath, err := exec.LookPath("nft"); err == nil && nftPath != "" {
		cmd := exec.Command(nftPath, "-f", "-")
		cmd.Stdin = strings.NewReader(buildLinuxNftRules())
		if out, err := cmd.CombinedOutput(); err == nil {
			return nil
		} else {
			// Fall back to iptables if nftables kernel module is unavailable.
			_ = out
		}
	}

	ipt, err := exec.LookPath("iptables")
	if err != nil {
		return fmt.Errorf("neither nft nor iptables found: %w", err)
	}
	_ = disableLinuxIptables(ipt)

	cmds := [][]string{
		{"-N", linuxIptablesChain},
		{"-A", linuxIptablesChain, "-o", "lo", "-j", "RETURN"},
		{"-A", linuxIptablesChain, "-p", "udp", "--dport", "53", "-j", "REJECT"},
		{"-A", linuxIptablesChain, "-p", "tcp", "--dport", "53", "-j", "REJECT"},
		{"-A", linuxIptablesChain, "-p", "udp", "--dport", "853", "-j", "REJECT"},
		{"-A", linuxIptablesChain, "-p", "tcp", "--dport", "853", "-j", "REJECT"},
	}
	for _, ip := range publicDoHBlockIPv4 {
		cmds = append(cmds,
			[]string{"-A", linuxIptablesChain, "-d", ip, "-p", "tcp", "--dport", "443", "-j", "REJECT"},
			[]string{"-A", linuxIptablesChain, "-d", ip, "-p", "udp", "--dport", "443", "-j", "REJECT"},
		)
	}
	cmds = append(cmds, []string{"-I", "OUTPUT", "1", "-j", linuxIptablesChain})

	for _, args := range cmds {
		if out, err := exec.Command(ipt, args...).CombinedOutput(); err != nil {
			_ = disableLinuxIptables(ipt)
			return fmt.Errorf("iptables %v: %w (%s)", args, err, strings.TrimSpace(string(out)))
		}
	}

	ipv6Present := linuxIPv6Enabled()
	if ip6t, err := exec.LookPath("ip6tables"); err == nil && ip6t != "" {
		_ = disableLinuxIptables(ip6t)
		v6Cmds := [][]string{
			{"-N", linuxIptablesChain},
			{"-A", linuxIptablesChain, "-o", "lo", "-j", "RETURN"},
			{"-A", linuxIptablesChain, "-p", "udp", "--dport", "53", "-j", "REJECT"},
			{"-A", linuxIptablesChain, "-p", "tcp", "--dport", "53", "-j", "REJECT"},
			{"-A", linuxIptablesChain, "-p", "udp", "--dport", "853", "-j", "REJECT"},
			{"-A", linuxIptablesChain, "-p", "tcp", "--dport", "853", "-j", "REJECT"},
		}
		for _, ip := range publicDoHBlockIPv6 {
			v6Cmds = append(v6Cmds,
				[]string{"-A", linuxIptablesChain, "-d", ip, "-p", "tcp", "--dport", "443", "-j", "REJECT"},
				[]string{"-A", linuxIptablesChain, "-d", ip, "-p", "udp", "--dport", "443", "-j", "REJECT"},
			)
		}
		v6Cmds = append(v6Cmds, []string{"-I", "OUTPUT", "1", "-j", linuxIptablesChain})
		for _, args := range v6Cmds {
			if out, err := exec.Command(ip6t, args...).CombinedOutput(); err != nil {
				_ = disableLinuxIptables(ip6t)
				if ipv6Present {
					_ = disableLinuxIptables(ipt)
					return fmt.Errorf("ip6tables %v: %w (%s)", args, err, strings.TrimSpace(string(out)))
				}
				fmt.Fprintf(os.Stderr, "firewall: ip6tables %v skipped (IPv6 unavailable): %v (%s)\n", args, err, strings.TrimSpace(string(out)))
				break
			}
		}
	} else if ipv6Present {
		fmt.Fprintf(os.Stderr, "firewall: warning: IPv6 is enabled but ip6tables was not found: %v\n", err)
	}
	return nil
}

func disableOSDNSFirewall() error {
	if nftPath, err := exec.LookPath("nft"); err == nil && nftPath != "" {
		_ = exec.Command(nftPath, "delete", "table", "inet", "blackcloud_fw").Run()
	}
	if ipt, err := exec.LookPath("iptables"); err == nil && ipt != "" {
		_ = disableLinuxIptables(ipt)
	}
	if ip6t, err := exec.LookPath("ip6tables"); err == nil && ip6t != "" {
		_ = disableLinuxIptables(ip6t)
	}
	return nil
}

func disableLinuxIptables(bin string) error {
	_ = exec.Command(bin, "-D", "OUTPUT", "-j", linuxIptablesChain).Run()
	_ = exec.Command(bin, "-F", linuxIptablesChain).Run()
	_ = exec.Command(bin, "-X", linuxIptablesChain).Run()
	return nil
}

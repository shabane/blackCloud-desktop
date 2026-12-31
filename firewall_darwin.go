//go:build darwin

package main

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

const darwinPFAnchor = "com.blackcloud.firewall"

// enableOSDNSFirewall loads blackCloud's isolated pf anchor on macOS to block
// direct outbound DNS (53/853) and public DoH bypass IPs (443) without modifying /etc/pf.conf.
func enableOSDNSFirewall() error {
	rules := buildDarwinPFRules()

	// Ensure our anchor is referenced in the active pf ruleset if not already present.
	srOut, _ := exec.Command("/sbin/pfctl", "-sr").CombinedOutput()
	if !strings.Contains(string(srOut), `anchor "`+darwinPFAnchor+`"`) {
		// Load main pf.conf + append our anchor reference non-destructively.
		confBytes, err := exec.Command("/bin/cat", "/etc/pf.conf").Output()
		if err == nil {
			combined := string(confBytes)
			if !strings.HasSuffix(combined, "\n") {
				combined += "\n"
			}
			combined += fmt.Sprintf("anchor %q\n", darwinPFAnchor)
			loadMain := exec.Command("/sbin/pfctl", "-f", "-")
			loadMain.Stdin = strings.NewReader(combined)
			_ = loadMain.Run()
		}
	}

	cmd := exec.Command("/sbin/pfctl", "-a", darwinPFAnchor, "-f", "-")
	cmd.Stdin = bytes.NewBufferString(rules)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pfctl load anchor %s: %w (%s)", darwinPFAnchor, err, strings.TrimSpace(string(out)))
	}

	// Enable pf if it isn't already enabled (ignore "pf already enabled" exit status).
	_ = exec.Command("/sbin/pfctl", "-e").Run()
	return nil
}

// disableOSDNSFirewall flushes only blackCloud's isolated pf anchor.
func disableOSDNSFirewall() error {
	_ = exec.Command("/sbin/pfctl", "-a", darwinPFAnchor, "-F", "all").Run()
	return nil
}

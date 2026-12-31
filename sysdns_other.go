//go:build !darwin && !linux && !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
)

func defaultSystemDNSEnabled() bool {
	return false
}

// SystemDNSBridge is a no-op stub on unsupported platforms.
type SystemDNSBridge struct{}

// StartSystemDNSBridge returns an unsupported-OS error on unsupported platforms.
func StartSystemDNSBridge(_ context.Context, _ string) (*SystemDNSBridge, error) {
	return nil, errors.New("automatic System DNS (port 53) is supported on macOS, Linux, and Windows; configure your OS DNS to the local listener or disable System DNS")
}

// Services returns nil on unsupported platforms.
func (b *SystemDNSBridge) Services() []string {
	return nil
}

// IsActive returns false on unsupported platforms.
func (b *SystemDNSBridge) IsActive() bool {
	return false
}

// Deactivate is a no-op on unsupported platforms.
func (b *SystemDNSBridge) Deactivate() error {
	return nil
}

// Activate returns an error on unsupported platforms.
func (b *SystemDNSBridge) Activate(_ context.Context, _ string) error {
	return errors.New("unsupported platform")
}

// FirewallActive returns false on unsupported platforms.
func (b *SystemDNSBridge) FirewallActive() bool {
	return false
}

// SinkholeActive returns false on unsupported platforms.
func (b *SystemDNSBridge) SinkholeActive() bool {
	return false
}

// SetFirewall is a no-op on unsupported platforms.
func (b *SystemDNSBridge) SetFirewall(_ bool) error {
	return errors.New("unsupported platform")
}

// Stop is a no-op on unsupported platforms.
func (b *SystemDNSBridge) Stop() error {
	return nil
}

func runSystemDNSBridge(_ []string) int {
	fmt.Fprintln(os.Stderr, "system-dns-bridge is supported on macOS, Linux, and Windows")
	return 1
}

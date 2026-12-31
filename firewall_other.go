//go:build !darwin && !linux && !windows

package main

func enableOSDNSFirewall() error  { return nil }
func disableOSDNSFirewall() error { return nil }

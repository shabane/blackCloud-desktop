//go:build !darwin

package main

func startTray(_ *App)          {}
func updateTrayStatus(_ bool)   {}
func updateTrayFirewall(_ bool) {}
func stopTray()                 {}

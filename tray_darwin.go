//go:build darwin

package main

/*
#cgo LDFLAGS: -framework Cocoa

extern void bcTrayStart(void);
extern void bcTrayUpdate(int connected);
extern void bcTrayUpdateFirewall(int enabled);
extern void bcTrayStop(void);
*/
import "C"

import (
	"sync"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

var (
	trayMu  sync.RWMutex
	trayApp *App
)

func startTray(a *App) {
	trayMu.Lock()
	trayApp = a
	trayMu.Unlock()
	C.bcTrayStart()
}

func updateTrayStatus(connected bool) {
	trayMu.RLock()
	active := trayApp != nil
	trayMu.RUnlock()
	if !active {
		return
	}
	if connected {
		C.bcTrayUpdate(1)
	} else {
		C.bcTrayUpdate(0)
	}
}

func updateTrayFirewall(enabled bool) {
	trayMu.RLock()
	active := trayApp != nil
	trayMu.RUnlock()
	if !active {
		return
	}
	if enabled {
		C.bcTrayUpdateFirewall(1)
	} else {
		C.bcTrayUpdateFirewall(0)
	}
}

func stopTray() {
	trayMu.Lock()
	trayApp = nil
	trayMu.Unlock()
	C.bcTrayStop()
}

//export goTrayShow
func goTrayShow() {
	trayMu.RLock()
	a := trayApp
	trayMu.RUnlock()
	if a == nil {
		return
	}
	go func() {
		a.mu.Lock()
		ctx := a.ctx
		a.mu.Unlock()
		if ctx != nil {
			runtime.WindowUnminimise(ctx)
			runtime.WindowShow(ctx)
		}
	}()
}

//export goTrayHide
func goTrayHide() {
	trayMu.RLock()
	a := trayApp
	trayMu.RUnlock()
	if a == nil {
		return
	}
	go func() {
		a.mu.Lock()
		ctx := a.ctx
		a.mu.Unlock()
		if ctx != nil {
			runtime.WindowHide(ctx)
		}
	}()
}

//export goTrayToggleFirewall
func goTrayToggleFirewall() {
	trayMu.RLock()
	a := trayApp
	trayMu.RUnlock()
	if a == nil {
		return
	}
	go func() {
		a.mu.Lock()
		next := !a.cfg.Firewall
		a.mu.Unlock()
		_, _ = a.SetFirewallEnabled(next)
	}()
}

//export goTrayDisconnect
func goTrayDisconnect() {
	trayMu.RLock()
	a := trayApp
	trayMu.RUnlock()
	if a == nil {
		return
	}
	go func() {
		a.Disconnect()
	}()
}

//export goTrayQuit
func goTrayQuit() {
	trayMu.RLock()
	a := trayApp
	trayMu.RUnlock()
	if a == nil {
		return
	}
	go func() {
		a.Disconnect()
		a.mu.Lock()
		ctx := a.ctx
		a.mu.Unlock()
		if ctx != nil {
			runtime.Quit(ctx)
		}
	}()
}

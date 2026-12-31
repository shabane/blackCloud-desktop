package main

import (
	"embed"
	"log"
	"os"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	for _, arg := range os.Args[1:] {
		if arg == "--system-dns-bridge" {
			os.Exit(runSystemDNSBridge(os.Args[1:]))
		}
	}

	app := NewApp()

	err := wails.Run(&options.App{
		Title:         "blackCloud Desktop",
		Width:         520,
		Height:        710,
		MinWidth:      520,
		MinHeight:     710,
		MaxWidth:          520,
		MaxHeight:         710,
		DisableResize:     true,
		HideWindowOnClose: true,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		BackgroundColour: &options.RGBA{R: 11, G: 17, B: 32, A: 1},
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,
		Bind: []any{
			app,
		},
	})
	if err != nil {
		log.Fatalf("wails run error: %v", err)
	}
}

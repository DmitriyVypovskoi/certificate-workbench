package main

import (
	"embed"
	"log"
	"os"
	"path/filepath"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

//go:embed all:frontend/dist
var assets embed.FS

const workbenchWindowClass = "CertificateWorkbench.MainWindow"

func main() {
	if err := preflightDesktop(); err != nil {
		showStartupError(err.Error())
		log.Print(err)
		os.Exit(1)
	}
	app := &App{sources: []Source{}, warnings: []string{}}
	win := &windows.Options{
		Theme: windows.Dark, WindowClassName: workbenchWindowClass,
		DLLSearchPaths: windows.DLLSearchApplicationDir | windows.DLLSearchSystem32,
	}
	if cache, e := os.UserCacheDir(); e == nil {
		win.WebviewUserDataPath = filepath.Join(cache, "Certificate Workbench", "WebView2")
	}
	err := wails.Run(&options.App{Title: "Certificate Workbench", Width: 1280, Height: 840, MinWidth: 960, MinHeight: 640, BackgroundColour: &options.RGBA{R: 16, G: 19, B: 23, A: 255}, AssetServer: &assetserver.Options{Assets: assets}, OnStartup: app.startup, OnShutdown: app.shutdown, OnBeforeClose: app.beforeClose, Bind: []interface{}{app}, EnableDefaultContextMenu: false, EnableFraudulentWebsiteDetection: false, DragAndDrop: &options.DragAndDrop{DisableWebViewDrop: true}, Mac: &mac.Options{Appearance: mac.NSAppearanceNameDarkAqua}, Windows: win})
	if err != nil {
		showStartupError(err.Error())
		log.Fatal(err)
	}
}

package main

import (
	"errors"
	"fmt"
	"github.com/wailsapp/go-webview2/webviewloader"
	"golang.org/x/sys/windows"
	"unsafe"
)

func preflightDesktop() error {
	const minimum = "94.0.992.31" // Minimum used by the pinned Wails 2.15 runtime.
	version, e := webviewloader.GetAvailableCoreWebView2BrowserVersionString("")
	if e != nil || version == "" {
		return errors.New("Microsoft Edge WebView2 Runtime (x64) is required. Install it using your organization's approved method, then start Certificate Workbench again. See START-HERE.txt. No installer has been downloaded or run")
	}
	comparison, e := webviewloader.CompareBrowserVersions(version, minimum)
	if e != nil {
		return fmt.Errorf("Cannot check WebView2 Runtime: %w", e)
	}
	if comparison < 0 {
		return errors.New("Microsoft Edge WebView2 Runtime needs an update. Use your organization's approved method. No installer has been downloaded or run")
	}
	return nil
}
func showStartupError(message string) {
	text, e := windows.UTF16PtrFromString(message)
	if e != nil {
		return
	}
	title, _ := windows.UTF16PtrFromString("Certificate Workbench")
	windows.NewLazySystemDLL("user32.dll").NewProc("MessageBoxW").Call(0, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), 0x10)
}

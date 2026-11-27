//go:build windows

package proxy

import (
	"certificateworkbench/internal/network"
	"context"
	"errors"
	"golang.org/x/sys/windows"
	"net/url"
	"unsafe"
)

var winhttp = windows.NewLazySystemDLL("winhttp.dll")
var getIE = winhttp.NewProc("WinHttpGetIEProxyConfigForCurrentUser")
var globalFree = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalFree")

type ieConfig struct {
	AutoDetect uint32
	AutoURL    *uint16
	Proxy      *uint16
	Bypass     *uint16
}

func Resolve(ctx context.Context, u *url.URL) (network.Route, error) {
	if e := ctx.Err(); e != nil {
		return network.Route{}, e
	}
	var c ieConfig
	r, _, _ := getIE.Call(uintptr(unsafe.Pointer(&c)))
	if r == 0 {
		return network.Route{}, errors.New("cannot read Windows current-user proxy configuration")
	}
	for _, p := range []*uint16{c.AutoURL, c.Proxy, c.Bypass} {
		if p != nil {
			defer globalFree.Call(uintptr(unsafe.Pointer(p)))
		}
	}
	return StaticWindows(u, windows.UTF16PtrToString(c.Proxy), windows.UTF16PtrToString(c.Bypass), c.AutoDetect != 0 || c.AutoURL != nil && windows.UTF16PtrToString(c.AutoURL) != "")
}

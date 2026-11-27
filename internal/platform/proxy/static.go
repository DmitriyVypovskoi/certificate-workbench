package proxy

import (
	"certificateworkbench/internal/network"
	"errors"
	"net"
	"net/url"
	"path"
	"strings"
)

// StaticWindows maps WinHTTP's current-user IE static settings. Unsupported
// bypass expressions fail closed rather than silently changing the route.
func StaticWindows(u *url.URL, server, bypass string, automatic bool) (network.Route, error) {
	if automatic {
		return network.Route{}, errors.New("PAC/WPAD auto proxy is configured; unsupported without an explicit approved PAC flow (no direct fallback)")
	}
	direct := network.Route{Detail: "Direct · Windows current-user proxy settings / exceptions"}
	if server == "" {
		return direct, nil
	}
	for _, entry := range strings.Split(bypass, ";") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			continue
		}
		h := strings.ToLower(u.Hostname())
		if entry == "<local>" {
			if !strings.Contains(h, ".") && net.ParseIP(h) == nil {
				return direct, nil
			}
			continue
		}
		if strings.ContainsAny(entry, "/[]") {
			return network.Route{}, errors.New("unsupported Windows proxy bypass expression")
		}
		match, e := path.Match(entry, h)
		if e != nil {
			return network.Route{}, errors.New("invalid proxy bypass expression")
		}
		if match {
			return direct, nil
		}
	}
	selected := ""
	for _, entry := range strings.FieldsFunc(server, func(r rune) bool { return r == ';' || r == ' ' }) {
		if parts := strings.SplitN(entry, "=", 2); len(parts) == 2 {
			if parts[0] == u.Scheme {
				selected = parts[1]
				break
			}
		} else {
			selected = entry
		}
	}
	if selected == "" {
		return direct, nil
	}
	if !strings.Contains(selected, "://") {
		selected = "http://" + selected
	}
	p, e := url.Parse(selected)
	if e != nil || p.Hostname() == "" || p.User != nil || (p.Scheme != "http" && p.Scheme != "https") {
		return network.Route{}, errors.New("invalid or authenticated static proxy")
	}
	return network.Route{Proxy: p, Detail: "System proxy " + p.Host + " · destination DNS/IP is handled by the proxy"}, nil
}

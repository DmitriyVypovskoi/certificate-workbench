package proxy

import (
	"net/url"
	"testing"
)

func TestWindowsStaticProxyAndNoAutomaticFallback(t *testing.T) {
	u, _ := url.Parse("https://ocsp.example.test/a")
	r, e := StaticWindows(u, "http=http-proxy:8080;https=secure-proxy:8081", "*.internal;<local>", false)
	if e != nil || r.Proxy == nil || r.Proxy.Host != "secure-proxy:8081" {
		t.Fatal(r, e)
	}
	u, _ = url.Parse("http://ca.internal/a")
	r, e = StaticWindows(u, "proxy:8080", "*.internal;<local>", false)
	if e != nil || r.Proxy != nil {
		t.Fatal(r, e)
	}
	u, _ = url.Parse("http://ca/a")
	r, e = StaticWindows(u, "proxy:8080", "<local>", false)
	if e != nil || r.Proxy != nil {
		t.Fatal(r, e)
	}
	if _, e = StaticWindows(u, "proxy:8080", "", true); e == nil {
		t.Fatal("PAC silently bypassed")
	}
}

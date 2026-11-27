package network

import (
	"bufio"
	"certificateworkbench/internal/tlsprobe"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func probePlan(t *testing.T, override string) tlsprobe.Plan {
	t.Helper()
	o := tlsprobe.Defaults()
	o.Host = "service.example.test"
	o.SNIMode = tlsprobe.SNICustom
	o.ServerName = "other.example.test"
	o.EnableIPOverride = override != ""
	o.IPOverride = override
	p, e := tlsprobe.NewPlan(o)
	if e != nil {
		t.Fatal(e)
	}
	return p
}

type tlsResolver func(context.Context, string, string) ([]netip.Addr, error)

func (r tlsResolver) LookupNetIP(c context.Context, n, h string) ([]netip.Addr, error) {
	return r(c, n, h)
}
func TestTLSDirectPinsCheckedDNSAndOverride(t *testing.T) {
	for _, override := range []string{"", "2001:db8::8"} {
		t.Run(override, func(t *testing.T) {
			dns := 0
			client := &Client{Resolver: tlsResolver(func(context.Context, string, string) ([]netip.Addr, error) {
				dns++
				return []netip.Addr{netip.MustParseAddr("192.0.2.8")}, nil
			}), Dial: func(_ context.Context, _, address string) (net.Conn, error) {
				want := "192.0.2.8:443"
				if override != "" {
					want = "[2001:db8::8]:443"
				}
				if address != want {
					t.Error(address)
				}
				a, b := net.Pipe()
				b.Close()
				return a, nil
			}}
			connector := &TLSConnector{Client: client}
			conn, e := connector.Connect(context.Background(), probePlan(t, override))
			if e != nil {
				t.Fatal(e)
			}
			conn.Close()
			if (dns == 0) != (override != "") {
				t.Fatal("override caused target DNS")
			}
			if connector.Peer == "" || connector.ProxyPeer != "" {
				t.Fatal("incorrect route metadata")
			}
		})
	}
}
func TestTLSBlocksSpecialDNSBeforeAnyDial(t *testing.T) {
	calls := 0
	client := &Client{Resolver: tlsResolver(func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("127.0.0.1")}, nil
	}), Dial: func(context.Context, string, string) (net.Conn, error) { calls++; return nil, errors.New("unexpected") }}
	if _, e := (&TLSConnector{Client: client}).Connect(context.Background(), probePlan(t, "")); e == nil || calls != 0 {
		t.Fatal(e, calls)
	}
}
func TestTLSConnectProxyPreservesTargetAndBufferedBytes(t *testing.T) {
	done := make(chan error, 1)
	keepTunnelOpen := make(chan struct{})
	defer close(keepTunnelOpen)
	proxyURL, _ := url.Parse("http://127.0.0.1:3128")
	client := &Client{Proxy: func(_ context.Context, u *url.URL) (Route, error) {
		if u.Hostname() != "service.example.test" {
			t.Error("proxy selection lost logical Host")
		}
		return Route{Proxy: proxyURL, Detail: "Test proxy"}, nil
	}, Dial: func(_ context.Context, _, address string) (net.Conn, error) {
		if address != "127.0.0.1:3128" {
			t.Error(address)
		}
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			r, e := http.ReadRequest(bufio.NewReader(b))
			if e == nil && (r.Method != "CONNECT" || r.RequestURI != "192.0.2.25:443" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("Authorization") != "") {
				e = errors.New("unexpected CONNECT request")
			}
			if e == nil {
				_, e = io.WriteString(b, "HTTP/1.1 200 Connection established\r\n\r\npayload")
			}
			done <- e
			if e == nil {
				// A working proxy keeps CONNECT open for the subsequent TLS handshake.
				<-keepTunnelOpen
			}
		}()
		return a, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	connector := &TLSConnector{Client: client}
	conn, e := connector.Connect(ctx, probePlan(t, "192.0.2.25"))
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	b := make([]byte, 7)
	if _, e = io.ReadFull(conn, b); e != nil || string(b) != "payload" {
		t.Fatal(string(b), e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
	if connector.Peer != "" || connector.ProxyPeer == "" {
		t.Fatal("proxy peer presented as target IP")
	}
}
func TestTLSProxyFailuresAreBoundedAndNeverFallBack(t *testing.T) {
	for _, response := range []string{"HTTP/1.1 407 Authentication required\r\n\r\n", "HTTP/1.1 302 Redirect\r\nLocation: http://other.test\r\n\r\n", "HTTP/1.1 200 OK\r\nX: " + strings.Repeat("a", 70<<10) + "\r\n\r\n"} {
		t.Run(response[:12], func(t *testing.T) {
			proxyURL, _ := url.Parse("http://192.0.2.7:3128")
			calls := 0
			client := &Client{Proxy: func(context.Context, *url.URL) (Route, error) { return Route{Proxy: proxyURL}, nil }, Dial: func(context.Context, string, string) (net.Conn, error) {
				calls++
				a, b := net.Pipe()
				go func() { defer b.Close(); http.ReadRequest(bufio.NewReader(b)); io.WriteString(b, response) }()
				return a, nil
			}}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if _, e := (&TLSConnector{Client: client}).Connect(ctx, probePlan(t, "")); e == nil || calls != 1 {
				t.Fatal(e, calls)
			}
		})
	}
}
func TestTLSProxyCancellationClosesStream(t *testing.T) {
	proxyURL, _ := url.Parse("http://192.0.2.7:3128")
	started := make(chan struct{})
	closed := make(chan struct{})
	client := &Client{Proxy: func(context.Context, *url.URL) (Route, error) { return Route{Proxy: proxyURL}, nil }, Dial: func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			http.ReadRequest(bufio.NewReader(b))
			close(started)
			io.Copy(io.Discard, b)
			close(closed)
		}()
		return a, nil
	}}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-started; cancel() }()
	if _, e := (&TLSConnector{Client: client}).Connect(ctx, probePlan(t, "")); e == nil {
		t.Fatal("cancel accepted")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("stream remains open")
	}
}

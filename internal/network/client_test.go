package network

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type resolverFunc func(context.Context, string, string) ([]netip.Addr, error)

func (f resolverFunc) LookupNetIP(c context.Context, n, h string) ([]netip.Addr, error) {
	return f(c, n, h)
}
func accept(context.Context, []View) (bool, error) { return true, nil }
func pipeReply(t *testing.T, handler func(*http.Request) (int, map[string]string, []byte)) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			stop := context.AfterFunc(ctx, func() { server.Close() })
			defer stop()
			r, e := http.ReadRequest(bufio.NewReader(server))
			if e != nil {
				return
			}
			status, headers, data := handler(r)
			fmt.Fprintf(server, "HTTP/1.1 %d Status\r\nContent-Length: %d\r\nConnection: close\r\n", status, len(data))
			for k, v := range headers {
				fmt.Fprintf(server, "%s: %s\r\n", k, v)
			}
			fmt.Fprint(server, "\r\n")
			server.Write(data)
		}()
		return client, nil
	}
}
func TestURLPolicyAndMethodLimits(t *testing.T) {
	for _, raw := range []string{"http://2130706433/", "http://127.1/", "http://0x7f000001/", "http://0177.0.0.1/", "http://0.1.2.3/", "file:///etc/passwd", "ftp://example.test/a", "http://user:password@example.test", "http://localhost/", "http://127.0.0.1/", "http://[::ffff:127.0.0.1]/", "http://169.254.169.254/", "http://[fe80::1]/", "http://0.0.0.0/", "http://example.test/#fragment", "http://example.test:0/", "http://example.test/%0d%0aHeader", "http://exam\u202eple.test/"} {
		if _, e := NewPlan("aia", raw, "GET", "", nil); e == nil {
			t.Error("accepted", raw)
		}
	}
	for _, raw := range []string{"http://10.0.0.5:8080/issuer.crt", "https://[fd00::1]/crl", "https://example.test/a?b=c"} {
		if _, e := NewPlan("aia", raw, "GET", "", nil); e != nil {
			t.Error(raw, e)
		}
	}
	if _, e := NewPlan("crl", "https://example.test/", "POST", "", nil); e == nil {
		t.Fatal("POST outside OCSP")
	}
}
func TestApprovalPrecedesProxyDNSAndDial(t *testing.T) {
	var calls atomic.Int32
	c := Client{Proxy: func(context.Context, *url.URL) (Route, error) { calls.Add(1); return Route{}, nil }, Resolver: resolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
		calls.Add(1)
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}), Dial: func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		return nil, errors.New("unexpected dial")
	}}
	p, _ := NewPlan("aia", "http://issuer.test/a", "GET", "", nil)
	_, e := c.Fetch(context.Background(), p, func(context.Context, []View) (bool, error) { return false, nil })
	if !errors.Is(e, ErrDeclined) || calls.Load() != 0 {
		t.Fatal(e, calls.Load())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, e = c.Fetch(ctx, p, accept)
	if !errors.Is(e, context.Canceled) || calls.Load() != 0 {
		t.Fatal(e, calls.Load())
	}
}
func TestPinnedDNSAndRedirectApproval(t *testing.T) {
	var resolves, dials atomic.Int32
	var approved []string
	var host string
	c := Client{Resolver: resolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
		resolves.Add(1)
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})}
	base := pipeReply(t, func(r *http.Request) (int, map[string]string, []byte) {
		host = r.Host
		if r.URL.Path == "/first" {
			return 302, map[string]string{"Location": "http://next.test/final", "Set-Cookie": "secret=private"}, nil
		}
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Error("credentials leaked")
		}
		return 200, nil, []byte("issuer")
	})
	c.Dial = func(ctx context.Context, n, a string) (net.Conn, error) {
		dials.Add(1)
		if a != "93.184.216.34:80" {
			t.Error("DNS was not pinned", a)
		}
		return base(ctx, n, a)
	}
	p, _ := NewPlan("aia", "http://issuer.test/first", "GET", "", nil)
	r, e := c.Fetch(context.Background(), p, func(_ context.Context, v []View) (bool, error) {
		approved = append(approved, v[0].URL)
		return true, nil
	})
	if e != nil || string(r.Data) != "issuer" || len(approved) != 2 || resolves.Load() != 2 || dials.Load() != 2 || host != "next.test" {
		t.Fatal(r, e, approved, resolves.Load(), host)
	}
	approved = nil
	_, e = c.Fetch(context.Background(), p, func(_ context.Context, v []View) (bool, error) {
		approved = append(approved, v[0].URL)
		return len(approved) == 1, nil
	})
	if !errors.Is(e, ErrDeclined) {
		t.Fatal(e)
	}
}
func TestDNSRebindingSpecialAddressesBlocked(t *testing.T) {
	for _, ip := range []string{"127.0.0.1", "::1", "169.254.1.2", "fe80::1"} {
		t.Run(ip, func(t *testing.T) {
			dialed := false
			c := Client{Resolver: resolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr(ip)}, nil
			}), Dial: func(context.Context, string, string) (net.Conn, error) {
				dialed = true
				return nil, errors.New("should not connect")
			}}
			p, _ := NewPlan("crl", "http://crl.test/a", "GET", "", nil)
			if _, e := c.Fetch(context.Background(), p, accept); e == nil || dialed {
				t.Fatal("unsafe DNS accepted")
			}
		})
	}
}
func TestResponseLimitsCancellationAndPostRedirect(t *testing.T) {
	p, _ := NewPlan("ocsp", "http://ocsp.test/status", "POST", "CertID", []byte{1, 2, 3})
	original := p.body
	p.body = append([]byte(nil), original...)
	resolver := resolverFunc(func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	})
	for _, testCase := range []string{"oversized", "compressed", "redirect", "HTTP-error"} {
		t.Run(testCase, func(t *testing.T) {
			c := Client{Resolver: resolver, Dial: pipeReply(t, func(r *http.Request) (int, map[string]string, []byte) {
				body, _ := io.ReadAll(r.Body)
				if string(body) != string(original) || r.Method != "POST" || r.Header.Get("Content-Type") != "application/ocsp-request" {
					t.Error("body or method changed")
				}
				switch testCase {
				case "oversized":
					return 200, nil, []byte(strings.Repeat("a", (1<<20)+1))
				case "compressed":
					return 200, map[string]string{"Content-Encoding": "gzip"}, []byte("compressed")
				case "redirect":
					return 302, map[string]string{"Location": "http://other.test/"}, nil
				default:
					return 407, nil, nil
				}
			})}
			if _, e := c.Fetch(context.Background(), p, accept); e == nil {
				t.Fatal("expected failure")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	c := Client{Resolver: resolver, Dial: func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() { defer server.Close(); close(started); <-ctx.Done() }()
		return client, nil
	}}
	done := make(chan error, 1)
	go func() { _, e := c.Fetch(ctx, p, accept); done <- e }()
	<-started
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("cancellation lost")
		}
	case <-time.After(time.Second):
		t.Fatal("request did not stop")
	}
}

// Package network owns outbound certificate HTTP traffic. Plans are immutable;
// URL approval precedes proxy resolution, DNS and socket creation.
package network

import (
	"bytes"
	"certificateworkbench/internal/platform/httpsverify"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/net/idna"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var ErrDeclined = errors.New("network request declined")

type View struct {
	ID        string `json:"id"`
	URL       string `json:"url"`
	Method    string `json:"method"`
	Purpose   string `json:"purpose"`
	Data      string `json:"data"`
	Host      string `json:"host"`
	Port      string `json:"port"`
	Address   string `json:"address"`
	BodyHash  string `json:"bodyHash"`
	BodyBytes int    `json:"bodyBytes"`
}
type Plan struct {
	view  View
	body  []byte
	limit int
}

func (p Plan) View() View { return p.view }
func URL(raw string) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > 4096 {
		return nil, errors.New("URL must be 1–4096 bytes")
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return nil, errors.New("URL contains whitespace, control or invisible characters")
		}
	}
	u, e := url.Parse(raw)
	if e != nil {
		return nil, errors.New("malformed URL")
	}
	if (u.Scheme != "http" && u.Scheme != "https") || u.Opaque != "" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("only HTTP(S), without credentials or fragments, is supported")
	}
	decoded, e := url.QueryUnescape(u.EscapedPath() + "?" + u.RawQuery)
	if e != nil {
		return nil, errors.New("invalid URL escaping")
	}
	for _, r := range decoded {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return nil, errors.New("encoded controls in URL")
		}
	}
	h := u.Hostname()
	if strings.Contains(h, "%") || strings.Contains(h, "\\") {
		return nil, errors.New("IPv6 zones and backslashes are not allowed")
	}
	if ip, e := netip.ParseAddr(h); e == nil {
		if e = AllowedIP(ip, false); e != nil {
			return nil, e
		}
		h = ip.Unmap().String()
	} else {
		h, e = idna.Lookup.ToASCII(h)
		if e != nil || len(h) > 253 {
			return nil, errors.New("invalid hostname")
		}
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		numeric := true
		for _, label := range strings.Split(h, ".") {
			v := label
			if strings.HasPrefix(v, "0x") {
				v = v[2:]
				if v == "" {
					numeric = false
					break
				}
				for _, r := range v {
					if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
						numeric = false
					}
				}
			} else {
				for _, r := range v {
					if r < '0' || r > '9' {
						numeric = false
					}
				}
			}
		}
		if numeric {
			return nil, errors.New("ambiguous numeric hostname; use canonical IPv4 or IPv6")
		}

		if h == "localhost" || strings.HasSuffix(h, ".localhost") {
			return nil, errors.New("loopback destinations are blocked")
		}
		for _, label := range strings.Split(h, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, errors.New("invalid hostname label")
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return nil, errors.New("invalid hostname character")
				}
			}
		}
	}
	port := u.Port()
	if strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("empty port")
	}
	if port != "" {
		n, e := strconv.Atoi(port)
		if e != nil || n < 1 || n > 65535 {
			return nil, errors.New("invalid port")
		}
		u.Host = net.JoinHostPort(h, port)
	} else if strings.Contains(h, ":") {
		u.Host = "[" + h + "]"
	} else {
		u.Host = h
	}
	return u, nil
}
func AllowedIP(ip netip.Addr, proxy bool) error {
	ip = ip.Unmap()
	if ip.Is4() {
		v := ip.As4()
		if v[0] == 0 || v[0] >= 240 {
			return errors.New("reserved IPv4 destination is blocked")
		}
	}
	if !ip.IsValid() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || (!proxy && ip.IsLoopback()) || (!ip.IsGlobalUnicast() && !(proxy && ip.IsLoopback())) {
		return fmt.Errorf("blocked loopback/link-local/special destination: %s", ip)
	}
	return nil
}
func NewPlan(kind, raw, method, description string, body []byte) (Plan, error) {
	var p Plan
	u, e := URL(raw)
	if e != nil {
		return p, e
	}
	limit := 4 << 20
	switch kind {
	case "aia":
	case "crl":
		limit = 16 << 20
	case "ocsp":
		limit = 1 << 20
	default:
		return p, errors.New("unknown network operation")
	}
	if method != "GET" && (kind != "ocsp" || method != "POST") {
		return p, errors.New("POST is allowed only for OCSP")
	}
	if (method == "GET" && len(body) != 0) || len(body) > 8192 {
		return p, errors.New("invalid request body")
	}
	h := sha256.Sum256(body)
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	address := "DNS resolved only after approval; private corporate IPs allowed"
	if ip, e := netip.ParseAddr(u.Hostname()); e == nil {
		address = "Public IP"
		if ip.IsPrivate() {
			address = "Private corporate IP"
		}
	}
	bh := hex.EncodeToString(h[:])
	identity := sha256.Sum256([]byte(kind + "\x00" + method + "\x00" + u.String() + "\x00" + bh))
	p.view = View{hex.EncodeToString(identity[:]), u.String(), method, kind, description, u.Hostname(), port, address, bh, len(body)}
	p.body = append([]byte(nil), body...)
	p.limit = limit
	return p, nil
}

type Route struct {
	Proxy  *url.URL
	Detail string
}
type ProxyResolver func(context.Context, *url.URL) (Route, error)
type Resolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}
type Approval func(context.Context, []View) (bool, error)
type Client struct {
	Proxy    ProxyResolver
	Resolver Resolver
	Dial     func(context.Context, string, string) (net.Conn, error)
}
type Response struct {
	Data      []byte
	URL       string
	Route     string
	FetchedAt time.Time
}

func (c *Client) Fetch(ctx context.Context, p Plan, approve Approval) (Response, error) {
	var result Response
	if p.view.ID == "" || approve == nil {
		return result, errors.New("request plan and approval policy required")
	}
	for hop := 0; hop < 4; hop++ {
		if e := ctx.Err(); e != nil {
			return result, e
		}
		yes, e := approve(ctx, []View{p.View()})
		if e != nil {
			return result, e
		}
		if !yes {
			return result, ErrDeclined
		}
		if e = ctx.Err(); e != nil {
			return result, e
		}
		u, _ := url.Parse(p.view.URL)
		route := Route{Detail: "Direct connection"}
		if c.Proxy != nil {
			route, e = c.Proxy(ctx, u)
			if e != nil {
				return result, e
			}
		}
		proxyHost := ""
		if route.Proxy != nil {
			pu := route.Proxy
			if (pu.Scheme != "http" && pu.Scheme != "https") || pu.User != nil || pu.Hostname() == "" || pu.RawQuery != "" || pu.Fragment != "" || (pu.Path != "" && pu.Path != "/") {
				return result, errors.New("unsupported proxy URL or embedded credentials")
			}
			proxyHost = pu.Hostname()
		}
		resolver := c.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		dial := c.Dial
		if dial == nil {
			dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
		}
		transport := &http.Transport{Proxy: http.ProxyURL(route.Proxy), DisableKeepAlives: true, DisableCompression: true, TLSClientConfig: httpsverify.Config(), TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 15 * time.Second, MaxResponseHeaderBytes: 64 << 10}
		transport.DialContext = func(dc context.Context, network, address string) (net.Conn, error) {
			host, port, e := net.SplitHostPort(address)
			if e != nil {
				return nil, e
			}
			var ips []netip.Addr
			if ip, e := netip.ParseAddr(host); e == nil {
				ips = []netip.Addr{ip}
			} else {
				ips, e = resolver.LookupNetIP(dc, "ip", host)
				if e != nil {
					return nil, e
				}
			}
			if len(ips) == 0 || len(ips) > 32 {
				return nil, errors.New("no addresses or too many DNS answers")
			}
			for _, ip := range ips {
				if e := AllowedIP(ip, proxyHost != "" && strings.EqualFold(host, proxyHost)); e != nil {
					return nil, e
				}
			}
			var last error
			for _, ip := range ips {
				conn, e := dial(dc, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
				if e == nil {
					return conn, nil
				}
				last = e
			}
			return nil, last
		}
		hc := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		deadline, cancel := context.WithTimeout(ctx, 25*time.Second)
		req, e := http.NewRequestWithContext(deadline, p.view.Method, p.view.URL, bytes.NewReader(p.body))
		if e != nil {
			cancel()
			transport.CloseIdleConnections()
			return result, e
		}
		req.Header.Set("User-Agent", "Certificate-Workbench/0.7")
		if p.view.Purpose == "ocsp" {
			req.Header.Set("Accept", "application/ocsp-response")
			if p.view.Method == "POST" {
				req.Header.Set("Content-Type", "application/ocsp-request")
			}
		}
		resp, e := hc.Do(req)
		if e != nil {
			cancel()
			transport.CloseIdleConnections()
			return result, e
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			loc, e := resp.Location()
			resp.Body.Close()
			cancel()
			transport.CloseIdleConnections()
			if e != nil {
				return result, errors.New("redirect lacks a valid Location")
			}
			if p.view.Method == "POST" && resp.StatusCode != 307 && resp.StatusCode != 308 {
				return result, errors.New("OCSP POST redirect would change the method; only 307/308 are supported")
			}
			if u.Scheme == "https" && loc.Scheme != "https" {
				return result, errors.New("HTTPS downgrade redirect blocked")
			}
			p, e = NewPlan(p.view.Purpose, loc.String(), p.view.Method, p.view.Data, p.body)
			if e != nil {
				return result, e
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			cancel()
			transport.CloseIdleConnections()
			return result, fmt.Errorf("HTTP %d (authentication is not sent automatically)", resp.StatusCode)
		}
		if enc := resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
			resp.Body.Close()
			cancel()
			transport.CloseIdleConnections()
			return result, errors.New("compressed responses are not supported")
		}
		data, e := io.ReadAll(io.LimitReader(resp.Body, int64(p.limit)+1))
		resp.Body.Close()
		cancel()
		transport.CloseIdleConnections()
		if e != nil {
			return result, e
		}
		if len(data) == 0 || len(data) > p.limit {
			return result, errors.New("empty response or download size limit exceeded")
		}
		return Response{data, p.view.URL, route.Detail, time.Now().UTC()}, nil
	}
	return result, errors.New("redirect limit exceeded")
}

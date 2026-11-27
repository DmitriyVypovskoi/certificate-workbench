package network

import (
	"bufio"
	"bytes"
	"certificateworkbench/internal/platform/httpsverify"
	"certificateworkbench/internal/tlsprobe"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TLSConnector opens only the stream approved by tlsprobe.Service. It never
// performs TLS to the target itself or sends application data through the tunnel.
type TLSConnector struct {
	Client    *Client
	Route     string
	Peer      string
	ProxyPeer string
}

func (c *Client) dialChecked(ctx context.Context, address string, isProxy bool) (net.Conn, error) {
	host, port, e := net.SplitHostPort(address)
	if e != nil {
		return nil, e
	}
	resolver := c.Resolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	var ips []netip.Addr
	if ip, e := netip.ParseAddr(host); e == nil {
		ips = []netip.Addr{ip}
	} else {
		ips, e = resolver.LookupNetIP(ctx, "ip", host)
		if e != nil {
			return nil, e
		}
	}
	if len(ips) == 0 || len(ips) > 32 {
		return nil, errors.New("no addresses or too many DNS answers")
	}
	for _, ip := range ips {
		if e = AllowedIP(ip, isProxy); e != nil {
			return nil, e
		}
	}
	dial := c.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	var last error
	for _, ip := range ips {
		conn, e := dial(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
		if e == nil {
			return conn, nil
		}
		last = e
	}
	return nil, last
}
func (t *TLSConnector) Connect(ctx context.Context, p tlsprobe.Plan) (conn net.Conn, err error) {
	if p.ID() == "" {
		return nil, errors.New("TLS plan required")
	}
	client := t.Client
	if client == nil {
		client = &Client{}
	}
	o := p.Options()
	logical, e := URL("https://" + net.JoinHostPort(o.Host, strconv.Itoa(o.Port)))
	if e != nil {
		return nil, e
	}
	// Validate the override independently even when a proxy resolves the target.
	if _, e = URL("https://" + p.Address()); e != nil {
		return nil, e
	}
	route := Route{Detail: "Direct connection"}
	if client.Proxy != nil {
		route, e = client.Proxy(ctx, logical)
		if e != nil {
			return nil, e
		}
	}
	t.Route = route.Detail
	if route.Proxy == nil {
		conn, e = client.dialChecked(ctx, p.Address(), false)
		if e == nil {
			t.Peer = conn.RemoteAddr().String()
		}
		return conn, e
	}
	proxy := route.Proxy
	if (proxy.Scheme != "http" && proxy.Scheme != "https") || proxy.User != nil || proxy.Hostname() == "" || proxy.Opaque != "" || proxy.RawQuery != "" || proxy.Fragment != "" || (proxy.Path != "" && proxy.Path != "/") {
		return nil, errors.New("unsupported proxy URL or embedded credentials")
	}
	port := proxy.Port()
	if port == "" {
		port = "80"
		if proxy.Scheme == "https" {
			port = "443"
		}
	}
	n, e := strconv.Atoi(port)
	if e != nil || n < 1 || n > 65535 {
		return nil, errors.New("invalid proxy port")
	}
	conn, e = client.dialChecked(ctx, net.JoinHostPort(proxy.Hostname(), port), true)
	if e != nil {
		return nil, e
	}
	t.ProxyPeer = conn.RemoteAddr().String()
	// Destination peer IP is intentionally unknown through CONNECT.
	opened := conn
	defer func() {
		if err != nil {
			opened.Close()
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		if e = conn.SetDeadline(deadline); e != nil {
			return nil, e
		}
	}
	stop := context.AfterFunc(ctx, func() { opened.Close() })
	defer stop()
	if proxy.Scheme == "https" {
		config := httpsverify.Config()
		config.ServerName = proxy.Hostname()
		secure := tls.Client(conn, config)
		if e = secure.HandshakeContext(ctx); e != nil {
			return nil, e
		}
		conn = secure
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: p.Address()}, Host: p.Address(), Header: make(http.Header)}
	req.Header.Set("User-Agent", "Certificate-Workbench/0.8")
	if e = req.Write(conn); e != nil {
		return nil, e
	}
	reader := bufio.NewReaderSize(conn, 4096)
	var header []byte
	for {
		line, e := reader.ReadSlice('\n')
		header = append(header, line...)
		if len(header) > 64<<10 {
			return nil, errors.New("proxy response headers exceed 64 KiB")
		}
		if e != nil && e != bufio.ErrBufferFull {
			return nil, e
		}
		if e == nil && bytes.Equal(line, []byte("\r\n")) {
			break
		}
	}
	response, e := http.ReadResponse(bufio.NewReader(bytes.NewReader(header)), req)
	if e != nil {
		return nil, e
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("proxy CONNECT returned HTTP %d; no automatic authentication or direct fallback", response.StatusCode)
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	if e = conn.SetDeadline(time.Time{}); e != nil {
		return nil, e
	}
	t.Route = strings.TrimSpace(t.Route + " · CONNECT " + p.Address())
	return &bufferedStream{Conn: conn, reader: reader}, nil
}

// Preserve bytes already read after the CONNECT header boundary.
type bufferedStream struct {
	net.Conn
	reader io.Reader
}

func (c *bufferedStream) Read(b []byte) (int, error) { return c.reader.Read(b) }

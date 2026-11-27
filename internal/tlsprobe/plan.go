// Package tlsprobe owns diagnostic TLS plans. Capturing a certificate never
// establishes its trust; validation is a separate operation.
package tlsprobe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/net/idna"
	"net"
	"net/netip"
	"strings"
	"time"
)

type SNIMode string

const (
	SNIAuto   SNIMode = "auto"
	SNICustom SNIMode = "custom"
	SNIOff    SNIMode = "off"
)

type Options struct {
	Host                string
	Port                int
	EnableIPOverride    bool
	IPOverride          string
	SNIMode             SNIMode
	ServerName          string
	VerifyName          string
	TLSVersion          string
	ALPN                []string
	RequestOCSPStapling bool
	ConnectTimeout      time.Duration
	HandshakeTimeout    time.Duration
	TotalTimeout        time.Duration
}

func Defaults() Options {
	return Options{Port: 443, SNIMode: SNIAuto, TLSVersion: "auto",
		RequestOCSPStapling: true, ConnectTimeout: 10 * time.Second,
		HandshakeTimeout: 15 * time.Second, TotalTimeout: 30 * time.Second}
}

// Plan is immutable outside this package. ID binds approval to all effective
// options. Repeated executions still require separate approval decisions.
type Plan struct {
	options Options
	address string
	sni     string
	id      string
}

func NewPlan(o Options) (Plan, error) {
	var err error
	if o.Host, err = name(o.Host); err != nil {
		return Plan{}, fmt.Errorf("host: %w", err)
	}
	if o.Port < 1 || o.Port > 65535 {
		return Plan{}, errors.New("port must be between 1 and 65535")
	}
	target := o.Host
	if o.EnableIPOverride {
		ip, err := netip.ParseAddr(o.IPOverride)
		if err != nil || ip.Zone() != "" {
			return Plan{}, errors.New("override must be an IPv4 or IPv6 address without a zone")
		}
		o.IPOverride = ip.Unmap().String()
		target = o.IPOverride
	} else {
		o.IPOverride = "" // A hidden stale value cannot affect execution or approval.
	}
	var sni string
	switch o.SNIMode {
	case SNIAuto:
		if _, err := netip.ParseAddr(o.Host); err != nil {
			sni = o.Host
		}
		o.ServerName = ""
	case SNICustom:
		sni, err = name(o.ServerName)
		if err != nil {
			return Plan{}, fmt.Errorf("SNI: %w", err)
		}
		if _, err := netip.ParseAddr(sni); err == nil {
			return Plan{}, errors.New("custom SNI must be a DNS name")
		}
		o.ServerName = sni
	case SNIOff:
		o.ServerName = ""
	default:
		return Plan{}, errors.New("unknown SNI mode")
	}
	if o.VerifyName == "" {
		o.VerifyName = o.Host
	}
	if o.VerifyName, err = name(o.VerifyName); err != nil {
		return Plan{}, fmt.Errorf("verification name: %w", err)
	}
	if o.TLSVersion != "auto" && o.TLSVersion != "1.2" && o.TLSVersion != "1.3" {
		return Plan{}, errors.New("unsupported TLS version")
	}
	if o.ConnectTimeout < time.Millisecond || o.HandshakeTimeout < time.Millisecond || o.TotalTimeout < time.Millisecond || o.ConnectTimeout > 2*time.Minute || o.HandshakeTimeout > 2*time.Minute || o.TotalTimeout > 5*time.Minute {
		return Plan{}, errors.New("timeouts must be positive and within limits")
	}
	if o.TotalTimeout < o.ConnectTimeout || o.TotalTimeout < o.HandshakeTimeout {
		return Plan{}, errors.New("total timeout must cover each individual timeout")
	}
	if len(o.ALPN) > 16 {
		return Plan{}, errors.New("at most 16 ALPN protocols are supported")
	}
	seen := map[string]bool{}
	for _, p := range o.ALPN {
		if len(p) == 0 || len(p) > 255 || seen[p] {
			return Plan{}, errors.New("ALPN identifiers must be unique and contain 1–255 bytes")
		}
		for _, c := range []byte(p) {
			if c < 33 || c > 126 {
				return Plan{}, errors.New("this prototype accepts printable ASCII ALPN identifiers only")
			}
		}
		seen[p] = true
	}
	o.ALPN = append([]string(nil), o.ALPN...)
	b, err := json.Marshal(o)
	if err != nil {
		return Plan{}, err
	}
	h := sha256.Sum256(b)
	return Plan{options: o, address: net.JoinHostPort(target, fmt.Sprint(o.Port)), sni: sni, id: hex.EncodeToString(h[:])}, nil
}

func (p Plan) ID() string         { return p.id }
func (p Plan) Address() string    { return p.address }
func (p Plan) ServerName() string { return p.sni }
func (p Plan) Options() Options {
	o := p.options
	o.ALPN = append([]string(nil), o.ALPN...)
	return o
}

func name(s string) (string, error) {
	if s == "" || s != strings.TrimSpace(s) {
		return "", errors.New("a non-empty name without surrounding whitespace is required")
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		if ip.Zone() != "" {
			return "", errors.New("scoped IP addresses are not yet supported")
		}
		return ip.Unmap().String(), nil
	}
	ascii, err := idna.Lookup.ToASCII(s)
	if err != nil {
		return "", errors.New("invalid DNS name")
	}
	s = strings.ToLower(strings.TrimSuffix(ascii, "."))
	if len(s) == 0 || len(s) > 253 {
		return "", errors.New("invalid DNS name length")
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid DNS label")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("use a DNS name or IP only")
			}
		}
	}
	return s, nil
}

package main

import (
	"bytes"
	"certificateworkbench/internal/certificates"
	"certificateworkbench/internal/network"
	"certificateworkbench/internal/platform/proxy"
	"certificateworkbench/internal/revocation"
	"certificateworkbench/internal/tlsprobe"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"io"
	"net/netip"
	"sort"
	"strings"
	"time"
)

type TLSInput struct {
	Host                string   `json:"host"`
	Port                int      `json:"port"`
	EnableIPOverride    bool     `json:"enableIPOverride"`
	IPOverride          string   `json:"ipOverride"`
	SNIMode             string   `json:"sniMode"`
	ServerName          string   `json:"serverName"`
	VerifyName          string   `json:"verifyName"`
	TLSVersion          string   `json:"tlsVersion"`
	ALPN                []string `json:"alpn"`
	RequestOCSPStapling bool     `json:"requestOCSPStapling"`
	ConnectTimeout      int      `json:"connectTimeout"`
	HandshakeTimeout    int      `json:"handshakeTimeout"`
	TotalTimeout        int      `json:"totalTimeout"`
}
type TLSPreview struct {
	ID      string   `json:"id"`
	Address string   `json:"address"`
	SNI     string   `json:"sni"`
	Input   TLSInput `json:"input"`
}

func tlsPlan(in TLSInput) (tlsprobe.Plan, error) {
	if in.ConnectTimeout < 1 || in.ConnectTimeout > 120 || in.HandshakeTimeout < 1 || in.HandshakeTimeout > 120 || in.TotalTimeout < 1 || in.TotalTimeout > 300 {
		return tlsprobe.Plan{}, errors.New("timeouts must be 1–120 seconds (total 1–300)")
	}
	p, e := tlsprobe.NewPlan(tlsprobe.Options{Host: in.Host, Port: in.Port, EnableIPOverride: in.EnableIPOverride, IPOverride: in.IPOverride, SNIMode: tlsprobe.SNIMode(in.SNIMode), ServerName: in.ServerName, VerifyName: in.VerifyName, TLSVersion: in.TLSVersion, ALPN: in.ALPN, RequestOCSPStapling: in.RequestOCSPStapling, ConnectTimeout: time.Duration(in.ConnectTimeout) * time.Second, HandshakeTimeout: time.Duration(in.HandshakeTimeout) * time.Second, TotalTimeout: time.Duration(in.TotalTimeout) * time.Second})
	if e != nil {
		return p, e
	}
	if _, e = network.URL("https://" + p.Address()); e != nil {
		return p, e
	}
	// Logical host also governs static proxy bypass, so validate it even when an
	// IP override is active. This performs no proxy lookup, DNS or socket I/O.
	logical := p.Options()
	logical.EnableIPOverride = false
	q, e := tlsprobe.NewPlan(logical)
	if e != nil {
		return p, e
	}
	_, e = network.URL("https://" + q.Address())
	return p, e
}
func tlsPreview(p tlsprobe.Plan) TLSPreview {
	o := p.Options()
	if o.ALPN == nil {
		o.ALPN = []string{}
	}
	return TLSPreview{p.ID(), p.Address(), p.ServerName(), TLSInput{o.Host, o.Port, o.EnableIPOverride, o.IPOverride, string(o.SNIMode), o.ServerName, o.VerifyName, o.TLSVersion, o.ALPN, o.RequestOCSPStapling, int(o.ConnectTimeout / time.Second), int(o.HandshakeTimeout / time.Second), int(o.TotalTimeout / time.Second)}}
}
func (a *App) PreviewTLS(in TLSInput) (TLSPreview, error) {
	p, e := tlsPlan(in)
	if e != nil {
		return TLSPreview{}, e
	}
	return tlsPreview(p), nil
}

type TLSView struct {
	ID                string                     `json:"id"`
	Plan              TLSPreview                 `json:"plan"`
	CapturedAt        string                     `json:"capturedAt"`
	Status            string                     `json:"status"`
	HandshakeComplete bool                       `json:"handshakeComplete"`
	Route             string                     `json:"route"`
	Peer              string                     `json:"peer"`
	ProxyPeer         string                     `json:"proxyPeer"`
	TLSVersion        string                     `json:"tlsVersion"`
	Cipher            string                     `json:"cipher"`
	ALPN              string                     `json:"alpn"`
	Engine            string                     `json:"engine"`
	Diagnostic        string                     `json:"diagnostic"`
	Certificates      []certificates.Certificate `json:"certificates"`
	SourceID          string                     `json:"sourceID"`
	StapleBytes       int                        `json:"stapleBytes"`
	StapleHash        string                     `json:"stapleHash"`
	NameStatus        string                     `json:"nameStatus"`
	NameDetail        string                     `json:"nameDetail"`
	Saved             bool                       `json:"saved"`
	Loaded            bool                       `json:"loaded"`
}
type tlsSession struct {
	View   TLSView
	PEM    []byte
	Staple []byte
}
type TLSResult struct {
	View  TLSView `json:"view"`
	State State   `json:"state"`
}

func (a *App) tlsApproval(ctx context.Context, p tlsprobe.Plan) (bool, error) {
	if e := ctx.Err(); e != nil {
		return false, e
	}
	a.mu.Lock()
	disabled := a.netDisabled
	a.mu.Unlock()
	if disabled {
		return true, nil
	}
	o := p.Options()
	sni := p.ServerName()
	if sni == "" {
		sni = "Disabled"
	}
	address := "DNS occurs only after approval. Private corporate addresses are allowed; loopback/link-local/special addresses are blocked."
	if ip, e := netip.ParseAddr(o.IPOverride); o.EnableIPOverride && e == nil {
		address = "Explicit connection IP: " + ip.String()
	}
	message := fmt.Sprintf("Make one diagnostic TLS connection?\n\nHost: %s\nConnect to: %s\nSNI: %s\nVerify certificate for: %s\nTLS: %s\nALPN: %s\nRequest OCSP stapling: %t\nTimeouts: connect %ds / handshake %ds / total %ds\n\n%s\nSystem proxy settings apply; CONNECT may reveal the destination to the proxy, and its final peer IP may be unknown. SNI is sent in the TLS handshake.\n\nNo website request, client certificate, private key or application data is sent. Certificates are captured for diagnosis even when expired or untrusted. Trust and revocation require separate checks.", o.Host, p.Address(), sni, o.VerifyName, o.TLSVersion, strings.Join(o.ALPN, ", "), o.RequestOCSPStapling, int(o.ConnectTimeout/time.Second), int(o.HandshakeTimeout/time.Second), int(o.TotalTimeout/time.Second), address)
	choice, e := a.ask(runtime.MessageDialogOptions{Title: "Review TLS destination", Type: runtime.QuestionDialog, Message: message, Buttons: []string{"Connect", "Cancel"}, DefaultButton: "Cancel", CancelButton: "Cancel"})
	if e != nil {
		return false, e
	}
	if e = ctx.Err(); e != nil {
		return false, e
	}
	return choice == "Connect", nil
}
func (a *App) FetchTLS(in TLSInput) (TLSResult, error) {
	p, e := tlsPlan(in)
	if e != nil {
		return TLSResult{}, e
	}
	a.mu.Lock()
	if a.store == nil || a.netJob != "" {
		a.mu.Unlock()
		return TLSResult{}, errors.New("choose a workspace and finish the current network operation")
	}
	total := 0
	for _, s := range a.tlsSessions {
		total += len(s.PEM) + len(s.Staple)
	}
	if len(a.tlsSessions) >= 16 || total >= 32<<20 {
		a.mu.Unlock()
		return TLSResult{}, errors.New("close a TLS snapshot before capturing another (16 per session)")
	}
	engine, e := a.engine()
	if e != nil {
		a.mu.Unlock()
		return TLSResult{}, e
	}
	client := a.netClient
	if client == nil {
		client = &network.Client{Proxy: proxy.Resolve}
	}
	ctx, cancel := context.WithCancel(a.operationContext())
	job := token()
	a.netJob = job
	a.netCancel = cancel
	a.mu.Unlock()
	defer func() {
		cancel()
		a.mu.Lock()
		if a.netJob == job {
			a.netJob = ""
			a.netCancel = nil
		}
		a.mu.Unlock()
	}()
	connector := &network.TLSConnector{Client: client}
	service, e := tlsprobe.NewService(connector, engine, a.tlsApproval)
	if e != nil {
		return TLSResult{}, e
	}
	result, runErr := service.Run(ctx, p)
	view := TLSView{ID: token(), Plan: tlsPreview(p), CapturedAt: time.Now().UTC().Format(time.RFC3339Nano), Status: result.Status, HandshakeComplete: result.LocalHandshakeComplete, Route: connector.Route, Peer: connector.Peer, ProxyPeer: connector.ProxyPeer, TLSVersion: result.TLSVersion, Cipher: result.Cipher, ALPN: result.ALPN, Engine: result.EngineVersion, Certificates: []certificates.Certificate{}, NameStatus: "not-checked", NameDetail: "No certificate available", StapleBytes: len(result.StapledOCSP)}
	if len(result.StapledOCSP) > 0 {
		view.StapleHash = hashData(result.StapledOCSP)
	}
	if runErr != nil {
		view.Diagnostic = runErr.Error()
		if errors.Is(runErr, tlsprobe.ErrDeclined) {
			view.Status = "declined"
		} else if errors.Is(runErr, context.Canceled) {
			view.Status = "cancelled"
		}
	}
	combined := []byte{}
	for _, der := range result.CertificatesDER {
		combined = append(combined, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.netJob != job || a.store == nil {
		return TLSResult{}, context.Canceled
	}
	retained := len(combined) + len(result.StapledOCSP)
	for _, s := range a.tlsSessions {
		retained += len(s.PEM) + len(s.Staple)
	}
	if len(combined) > 4<<20 || retained > 32<<20 {
		return TLSResult{}, errors.New("capture exceeds the 4 MiB certificate or 32 MiB TLS session limit; close snapshots and retry")
	}
	if len(combined) > 0 {
		cs, err := certificates.Parse(combined, time.Now().UTC())
		if err != nil {
			view.Diagnostic += "; certificate parsing: " + err.Error()
		} else {
			view.Certificates = cs
			checkTLSName(&view)
			if err = a.add("tls-"+view.ID[:12]+".pem", combined, false); err != nil {
				view.Diagnostic += "; import: " + err.Error()
			} else {
				view.SourceID = a.sources[len(a.sources)-1].ID
			}
		}
	}
	if a.tlsSessions == nil {
		a.tlsSessions = map[string]*tlsSession{}
	}
	a.tlsSessions[view.ID] = &tlsSession{view, combined, append([]byte(nil), result.StapledOCSP...)}
	a.record("tls-captured", p.Address()+" · "+view.Status+fmt.Sprintf(" · %d server certificates", len(view.Certificates)))
	return TLSResult{view, a.snapshot()}, nil
}
func checkTLSName(view *TLSView) {
	view.NameStatus = "not-checked"
	view.NameDetail = "No certificate available"
	if len(view.Certificates) == 0 {
		return
	}
	block, _ := pem.Decode([]byte(view.Certificates[0].PEM))
	if block == nil {
		return
	}
	c, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		return
	}
	if e = c.VerifyHostname(view.Plan.Input.VerifyName); e != nil {
		view.NameStatus = "mismatch"
		view.NameDetail = e.Error()
	} else {
		view.NameStatus = "match"
		view.NameDetail = "Leaf DNS/IP name matches; this does not establish chain trust or date validity"
	}
}
func (a *App) CloseTLS(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.tlsSessions, id)
	return nil
}

// Staple verification is local, bound to a captured leaf and an explicitly
// selected issuer. An OCSP response's presence never establishes good status.
func (a *App) CheckTLSStaple(id string, issuer CertRef) (revocation.Evidence, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.tlsSessions[id]
	if s == nil || len(s.View.Certificates) == 0 {
		return revocation.Evidence{}, errors.New("TLS snapshot unavailable")
	}
	if len(s.Staple) == 0 {
		return revocation.Evidence{}, errors.New("server did not provide a stapled OCSP response")
	}
	b, _ := pem.Decode([]byte(s.View.Certificates[0].PEM))
	leaf, e := x509.ParseCertificate(b.Bytes)
	if e != nil {
		return revocation.Evidence{}, e
	}
	der, e := a.certificateDER(issuer)
	if e != nil {
		return revocation.Evidence{}, e
	}
	parent, e := x509.ParseCertificate(der)
	if e != nil {
		return revocation.Evidence{}, e
	}
	return revocation.OCSP(s.Staple, leaf, parent, time.Now().UTC())
}

type tlsReport struct {
	Version         int     `json:"version"`
	View            TLSView `json:"view"`
	CertificateFile string  `json:"certificateFile"`
	CertificateHash string  `json:"certificateHash"`
	Staple          []byte  `json:"staple"`
}

func (a *App) SaveTLS(id, stem string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.tlsSessions[id]
	if s == nil {
		return "", errors.New("TLS snapshot unavailable")
	}
	view := s.View
	view.Certificates = nil
	view.SourceID = ""
	view.Saved = true
	view.Loaded = false
	report := tlsReport{1, view, stem + ".pem", hashData(s.PEM), s.Staple}
	data, e := json.MarshalIndent(report, "", "  ")
	if e != nil {
		return "", e
	}
	files := []areaFile{{"reports/tls", NamedData{stem + ".json", data}}}
	if len(s.PEM) > 0 {
		files = append([]areaFile{{"imported/certificates", NamedData{stem + ".pem", s.PEM}}}, files...)
	} else {
		report.CertificateFile = ""
		report.CertificateHash = ""
		data, _ = json.MarshalIndent(report, "", "  ")
		files[0].Data = data
	}
	action, e := a.saveAreas(files)
	if e == nil && action == "saved" {
		s.View.Saved = true
		for i := range a.sources {
			if a.sources[i].ID == s.View.SourceID {
				a.sources[i].Saved = true
				a.sources[i].Name = stem + ".pem"
			}
		}
		a.record("tls-saved", stem+".json")
	}
	return action, e
}
func (a *App) ListTLS() ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []string{}
	if a.store == nil {
		return out, nil
	}
	area, e := a.store.Area("reports/tls")
	if e != nil {
		return out, e
	}
	defer area.Close()
	names, e := area.Names()
	if e != nil {
		return out, e
	}
	for _, n := range names {
		if strings.HasSuffix(n, ".json") {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}
func (a *App) LoadTLS(name string) (TLSResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil || a.netJob != "" || len(a.tlsSessions) >= 16 {
		return TLSResult{}, errors.New("choose a workspace, finish any network operation, and keep fewer than 16 snapshots")
	}
	area, e := a.store.Area("reports/tls")
	if e != nil {
		return TLSResult{}, e
	}
	defer area.Close()
	data, e := area.Read(name)
	if e != nil {
		return TLSResult{}, e
	}
	var report tlsReport
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if e = decoder.Decode(&report); e != nil {
		return TLSResult{}, e
	}
	if decoder.Decode(new(any)) != io.EOF || report.Version != 1 {
		return TLSResult{}, errors.New("invalid TLS snapshot")
	}
	p, e := tlsPlan(report.View.Plan.Input)
	if e != nil {
		return TLSResult{}, e
	}
	if p.ID() != report.View.Plan.ID {
		return TLSResult{}, errors.New("snapshot parameters have changed")
	}
	if len(report.Staple) > 1<<20 {
		return TLSResult{}, errors.New("staple exceeds limit")
	}
	view := report.View
	view.ID = token()
	view.Plan = tlsPreview(p)
	view.Certificates = []certificates.Certificate{}
	view.SourceID = ""
	view.Saved = true
	view.Loaded = true
	view.StapleBytes = len(report.Staple)
	view.StapleHash = ""
	if len(report.Staple) > 0 {
		view.StapleHash = hashData(report.Staple)
	}
	combined := []byte{}
	if report.CertificateFile != "" {
		combined, e = a.store.Read(report.CertificateFile)
		if e != nil {
			return TLSResult{}, e
		}
		if hashData(combined) != report.CertificateHash {
			return TLSResult{}, errors.New("saved certificate file has changed; snapshot was not loaded")
		}
		cs, e := certificates.Parse(combined, time.Now().UTC())
		if e != nil {
			return TLSResult{}, e
		}
		view.Certificates = cs
		total := len(combined) + len(report.Staple)
		for _, s := range a.tlsSessions {
			total += len(s.PEM) + len(s.Staple)
		}
		if total > 32<<20 {
			return TLSResult{}, errors.New("TLS session memory limit reached; close snapshots")
		}
		if e = a.add(report.CertificateFile, combined, true); e != nil {
			return TLSResult{}, e
		}
		view.SourceID = a.sources[len(a.sources)-1].ID
	}
	checkTLSName(&view)
	if a.tlsSessions == nil {
		a.tlsSessions = map[string]*tlsSession{}
	}
	a.tlsSessions[view.ID] = &tlsSession{view, combined, report.Staple}
	return TLSResult{view, a.snapshot()}, nil
}

func (a *App) SaveTLSCertificates(id, name string, indices []int) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.tlsSessions[id]
	if s == nil {
		return "", errors.New("TLS snapshot unavailable")
	}
	if len(indices) == 0 || len(indices) > 32 {
		return "", errors.New("select 1–32 certificates")
	}
	selected := map[int]bool{}
	for _, i := range indices {
		if i < 0 || i >= len(s.View.Certificates) || selected[i] {
			return "", errors.New("invalid certificate selection")
		}
		selected[i] = true
	}
	// Preserve server order independently of checkbox click order.
	data := []byte{}
	for i, c := range s.View.Certificates {
		if selected[i] {
			data = append(data, []byte(c.PEM)...)
		}
	}
	return a.saveFiles("imported/certificates", []NamedData{{name, data}})
}

func (a *App) OpenTLSCertificates(id string) (TLSResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.tlsSessions[id]
	if s == nil || a.store == nil {
		return TLSResult{}, errors.New("TLS snapshot unavailable")
	}
	for _, source := range a.sources {
		if source.ID == s.View.SourceID {
			return TLSResult{s.View, a.snapshot()}, nil
		}
	}
	if len(s.PEM) == 0 {
		return TLSResult{}, errors.New("no server certificates available")
	}
	if e := a.add("tls-"+s.View.ID[:12]+".pem", s.PEM, false); e != nil {
		return TLSResult{}, e
	}
	s.View.SourceID = a.sources[len(a.sources)-1].ID
	return TLSResult{s.View, a.snapshot()}, nil
}

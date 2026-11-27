package main

import (
	"bufio"
	"certificateworkbench/internal/network"
	"certificateworkbench/internal/testcert"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/crypto/ocsp"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type netResolver func(context.Context, string, string) ([]netip.Addr, error)

func (f netResolver) LookupNetIP(c context.Context, n, h string) ([]netip.Addr, error) {
	return f(c, n, h)
}
func testNetwork(t *testing.T, data []byte, calls *atomic.Int32) *network.Client {
	t.Helper()
	return &network.Client{Resolver: netResolver(func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}), Dial: func(ctx context.Context, n, address string) (net.Conn, error) {
		calls.Add(1)
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			r, e := http.ReadRequest(bufio.NewReader(server))
			if e != nil {
				return
			}
			io.Copy(io.Discard, r.Body)
			fmt.Fprintf(server, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", len(data))
			server.Write(data)
		}()
		return client, nil
	}}
}
func networkFixture(t *testing.T) (*App, testcert.Certificate, testcert.Certificate, NetworkInput) {
	a := iterationApp(t)
	root := testcert.Issue(t, "Network issuer", true, nil, nil, nil)
	leaf := testcert.Issue(t, "network.test", false, &root, nil, func(c *x509.Certificate) {
		c.OCSPServer = []string{"http://ocsp.test/status"}
		c.CRLDistributionPoints = []string{"http://crl.test/full.crl"}
		c.IssuingCertificateURL = []string{"http://aia.test/issuer.crt"}
	})
	s, e := a.ImportPEM(certText(leaf) + certText(root))
	if e != nil {
		t.Fatal(e)
	}
	return a, root, leaf, NetworkInput{Certificate: CertRef{s.Sources[0].ID, 0}, Issuer: CertRef{s.Sources[0].ID, 1}, Kind: "ocsp", Method: "POST", Selected: []int{0}}
}
func TestNetworkPreviewApprovalCacheAndTampering(t *testing.T) {
	a, root, leaf, in := networkFixture(t)
	now := time.Now().UTC()
	data, e := ocsp.CreateResponse(root.Parsed, root.Parsed, ocsp.Response{SerialNumber: leaf.Parsed.SerialNumber, Status: ocsp.Good, ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour)}, root.Key)
	if e != nil {
		t.Fatal(e)
	}
	var calls atomic.Int32
	a.netClient = testNetwork(t, data, &calls)
	decisions := 0
	answer := "Cancel"
	a.confirm = func(o runtime.MessageDialogOptions) (string, error) {
		decisions++
		if !strings.Contains(o.Message, "http://ocsp.test/status") || !strings.Contains(o.Message, "CertID") || o.DefaultButton != "Cancel" {
			t.Fatal("incomplete or unsafe approval", o)
		}
		return answer, nil
	}
	p, e := a.PreviewNetwork(in)
	if e != nil || len(p.Endpoints) != 1 || p.Endpoints[0].Plan.BodyBytes == 0 || calls.Load() != 0 {
		t.Fatal(p, e)
	}
	r, e := a.RunNetwork(in)
	if e != nil || r.Items[0].Status != "not-checked" || calls.Load() != 0 || decisions != 1 {
		t.Fatal(r, e, calls.Load())
	}
	answer = "Send requests"
	r, e = a.RunNetwork(in)
	if e != nil || r.Items[0].Status != "good" || r.Items[0].FromCache || calls.Load() != 1 {
		t.Fatal(r, e)
	}
	r, e = a.RunNetwork(in)
	if e != nil || !r.Items[0].FromCache || r.Items[0].Status != "good" || calls.Load() != 1 || decisions != 2 {
		t.Fatal("cache did not avoid network", r, e)
	}
	names, e := os.ReadDir(filepath.Join(a.store.Path, "cache/ocsp"))
	if e != nil || len(names) != 1 {
		t.Fatal(names, e)
	}
	file := filepath.Join(a.store.Path, "cache/ocsp", names[0].Name())
	raw, _ := os.ReadFile(file)
	var record cacheRecord
	if e = json.Unmarshal(raw, &record); e != nil {
		t.Fatal(e)
	}
	record.Data[len(record.Data)-1] ^= 1
	raw, _ = json.Marshal(record)
	if e = os.WriteFile(file, raw, 0600); e != nil {
		t.Fatal(e)
	}
	answer = "Cancel"
	r, e = a.RunNetwork(in)
	if e != nil || r.Items[0].Status != "not-checked" || r.Items[0].FromCache || calls.Load() != 1 {
		t.Fatal("forged cache was trusted", r, e)
	}
	in.Method = "GET"
	p, e = a.PreviewNetwork(in)
	if e != nil || p.Endpoints[0].Plan.Method != "GET" || p.Endpoints[0].Plan.BodyBytes != 0 || p.Endpoints[0].Plan.URL == "http://ocsp.test/status" {
		t.Fatal("OCSP GET did not encode CertID", p, e)
	}
}
func TestAIAAddsOnlyIssuerAndNeverAnchor(t *testing.T) {
	a, root, leaf, in := networkFixture(t)
	other := testcert.Issue(t, "unrelated", true, nil, nil, nil)
	var calls atomic.Int32
	a.netClient = testNetwork(t, []byte(certText(root)+certText(other)), &calls)
	a.confirm = func(runtime.MessageDialogOptions) (string, error) { return "Send requests", nil }
	in.Kind = "aia"
	r, e := a.RunNetwork(in)
	if e != nil || r.Items[0].Status != "issuer-found" || r.Items[0].Added != 1 || len(r.State.Sources) != 2 {
		t.Fatal(r, e)
	}
	last := r.State.Sources[1]
	if last.Saved || len(last.Certificates) != 1 || last.Certificates[0].CommonName != root.Parsed.Subject.CommonName || a.systemTrust != nil {
		t.Fatal("AIA promoted or imported unrelated certificates")
	}
	if r.CertificateID != hashData(leaf.DER) {
		t.Fatal("identity missing")
	}
	if files, e := os.ReadDir(filepath.Join(a.store.Path, "trust-profiles")); e != nil || len(files) != 0 {
		t.Fatal("AIA changed trust profiles")
	}
}
func TestNetworkSettingsRequireNativeDecisionAndAreSessionOnly(t *testing.T) {
	a, _, _, _ := networkFixture(t)
	if !a.NetworkPreferences().Ask {
		t.Fatal("confirmations default off")
	}
	a.confirm = func(o runtime.MessageDialogOptions) (string, error) {
		if o.DefaultButton != "Keep asking" {
			t.Fatal(o)
		}
		return "Keep asking", nil
	}
	s, e := a.SetNetworkConfirmations(false)
	if e != nil || !s.Ask {
		t.Fatal(s, e)
	}
	a.confirm = func(runtime.MessageDialogOptions) (string, error) { return "Disable for this session", nil }
	s, e = a.SetNetworkConfirmations(false)
	if e != nil || s.Ask {
		t.Fatal(s, e)
	}
	fresh := &App{}
	if !fresh.NetworkPreferences().Ask {
		t.Fatal("new session inherited disabling")
	}
	s, e = a.SetNetworkConfirmations(true)
	if e != nil || !s.Ask {
		t.Fatal(s, e)
	}
}
func TestCancelNetworkKeepsWorkspaceAndStopsRequest(t *testing.T) {
	a, _, _, in := networkFixture(t)
	a.netDisabled = true
	started := make(chan struct{})
	a.netClient = &network.Client{Resolver: netResolver(func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}), Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() { defer s.Close(); close(started); io.Copy(io.Discard, s) }()
		return c, nil
	}}
	done := make(chan error, 1)
	go func() {
		r, e := a.RunNetwork(in)
		if e == nil && (len(r.Items) != 1 || r.Items[0].Status != "not-checked") {
			e = errors.New("cancelled request has wrong verdict")
		}
		done <- e
	}()
	<-started
	if _, e := a.OpenWorkspace(); e == nil {
		t.Fatal("workspace changed during download")
	}
	a.CancelNetwork()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("network cancellation stuck")
	}
	if a.NetworkPreferences().Running {
		t.Fatal("job state not released")
	}
}

func TestClearNetworkCacheIsReviewedAndLeavesOtherFiles(t *testing.T) {
	a, root, _, in := networkFixture(t)
	var calls atomic.Int32
	a.netClient = testNetwork(t, root.DER, &calls)
	a.netDisabled = true
	in.Kind = "aia"
	if _, e := a.RunNetwork(in); e != nil {
		t.Fatal(e)
	}
	custom := filepath.Join(a.store.Path, "cache/aia/notes.txt")
	if e := os.WriteFile(custom, []byte("user notes"), 0600); e != nil {
		t.Fatal(e)
	}
	a.confirm = func(o runtime.MessageDialogOptions) (string, error) {
		if o.DefaultButton != "Cancel" {
			t.Fatal(o)
		}
		return "Cancel", nil
	}
	if _, e := a.ClearNetworkCache(); e != nil {
		t.Fatal(e)
	}
	files, _ := os.ReadDir(filepath.Dir(custom))
	if len(files) != 2 {
		t.Fatal("cache deleted without approval")
	}
	a.confirm = func(runtime.MessageDialogOptions) (string, error) { return "Clear cache", nil }
	message, e := a.ClearNetworkCache()
	if e != nil || !strings.Contains(message, "Removed 1") {
		t.Fatal(message, e)
	}
	if b, e := os.ReadFile(custom); e != nil || string(b) != "user notes" {
		t.Fatal("unmanaged file removed")
	}
}

func TestChainAIAUsesPublicCertificateAndKeepsNativeApproval(t *testing.T) {
	a, root, leaf, _ := networkFixture(t)
	var calls atomic.Int32
	a.netClient = testNetwork(t, root.DER, &calls)
	in := NetworkInput{ChainCertificate: certText(leaf), Kind: "aia", Method: "GET", Selected: []int{0}}
	a.confirm = func(o runtime.MessageDialogOptions) (string, error) {
		if !strings.Contains(o.Message, "http://aia.test/issuer.crt") {
			t.Fatal("missing destination")
		}
		return "Cancel", nil
	}
	preview, e := a.PreviewNetwork(in)
	if e != nil || len(preview.Endpoints) != 1 || calls.Load() != 0 {
		t.Fatal(preview, e)
	}
	r, e := a.RunNetwork(in)
	if e != nil || r.Items[0].Status != "not-checked" || calls.Load() != 0 {
		t.Fatal(r, e)
	}
	a.confirm = func(runtime.MessageDialogOptions) (string, error) { return "Send requests", nil }
	r, e = a.RunNetwork(in)
	if e != nil || r.Items[0].Status != "issuer-found" || calls.Load() != 1 || a.systemTrust != nil {
		t.Fatal(r, e)
	}
	in.Kind = "ocsp"
	if _, e = a.PreviewNetwork(in); e == nil {
		t.Fatal("public chain shortcut accepted outside AIA")
	}
	in.Kind = "aia"
	in.ChainCertificate = certText(leaf) + certText(root)
	if _, e = a.PreviewNetwork(in); e == nil {
		t.Fatal("multiple chain certificates accepted")
	}
}

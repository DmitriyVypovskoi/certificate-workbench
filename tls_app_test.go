package main

import (
	"certificateworkbench/internal/network"
	"certificateworkbench/internal/testcert"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testTLSInput() TLSInput {
	return TLSInput{Host: "service.test", Port: 443, SNIMode: "custom", ServerName: "other.test", VerifyName: "service.test", TLSVersion: "1.3", ALPN: []string{"h2"}, RequestOCSPStapling: true, ConnectTimeout: 2, HandshakeTimeout: 3, TotalTimeout: 5, IPOverride: "192.0.2.10", EnableIPOverride: true}
}
func tlsAppFixture(t *testing.T) (*App, *atomic.Int32) {
	a := iterationApp(t)
	root := testcert.Issue(t, "Test root", true, nil, nil, nil)
	leaf := testcert.Issue(t, "other.test", false, &root, nil, func(c *x509.Certificate) {
		c.DNSNames = []string{"other.test"}
		c.NotAfter = time.Now().Add(-time.Hour)
	})
	calls := &atomic.Int32{}
	a.netClient = &network.Client{Dial: func(_ context.Context, _, address string) (net.Conn, error) {
		calls.Add(1)
		if address != "192.0.2.10:443" {
			t.Error(address)
		}
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			server.SetDeadline(time.Now().Add(5 * time.Second))
			s := tls.Server(server, &tls.Config{MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true, NextProtos: []string{"h2"}, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if hello.ServerName != "other.test" {
					t.Error("SNI override lost")
				}
				return &tls.Certificate{Certificate: [][]byte{leaf.DER, root.DER}, PrivateKey: leaf.Key, OCSPStaple: []byte{0x30, 3, 10, 1, 6}}, nil
			}})
			if e := s.Handshake(); e == nil {
				b := make([]byte, 1)
				n, _ := s.Read(b)
				if n != 0 {
					t.Error("application data sent")
				}
			}
		}()
		return client, nil
	}}
	a.confirm = func(o runtime.MessageDialogOptions) (string, error) {
		if o.Title == "Review TLS destination" {
			if !strings.Contains(o.Message, "other.test") || !strings.Contains(o.Message, "192.0.2.10:443") || o.DefaultButton != "Cancel" {
				t.Error(o)
			}
			return "Connect", nil
		}
		return "Rename", nil
	}
	return a, calls
}
func TestTLSCaptureSaveLoadNameAndStaple(t *testing.T) {
	a, calls := tlsAppFixture(t)
	input := testTLSInput()
	preview, e := a.PreviewTLS(input)
	if e != nil || preview.Address != "192.0.2.10:443" || calls.Load() != 0 {
		t.Fatal(preview, e)
	}
	r, e := a.FetchTLS(input)
	if e != nil || r.View.Status != "completed" || len(r.View.Certificates) != 2 || r.View.NameStatus != "mismatch" || r.View.TLSVersion != "TLSv1.3" || r.View.ALPN != "h2" {
		t.Fatal(r.View, e)
	}
	if r.View.SourceID == "" || r.View.Certificates[0].CommonName != "other.test" || r.View.StapleBytes == 0 || !r.View.HandshakeComplete {
		t.Fatal(r.View)
	}
	if _, e = a.CheckTLSStaple(r.View.ID, CertRef{r.View.SourceID, 1}); e == nil {
		t.Fatal("unauthorized OCSP staple shown as good")
	}
	if action, e := a.SaveTLS(r.View.ID, "capture"); e != nil || action != "saved" {
		t.Fatal(action, e)
	}
	if !a.snapshot().Sources[0].Saved {
		t.Fatal("saved TLS import still unsaved")
	}
	names, e := a.ListTLS()
	if e != nil || len(names) != 1 {
		t.Fatal(names, e)
	}
	loaded, e := a.LoadTLS(names[0])
	if e != nil || !loaded.View.Loaded || loaded.View.NameStatus != "mismatch" || len(loaded.View.Certificates) != 2 || calls.Load() != 1 {
		t.Fatal(loaded, e)
	}
	if action, e := a.SaveTLS(r.View.ID, "capture"); e != nil || action != "rename" {
		t.Fatal("overwrite not reviewed", action, e)
	}
	if action, e := a.SaveTLSCertificates(r.View.ID, "selected.pem", []int{1, 0}); e != nil || action != "saved" {
		t.Fatal(action, e)
	}
	exported, e := a.store.Read("selected.pem")
	if e != nil || !strings.HasPrefix(string(exported), r.View.Certificates[0].PEM) {
		t.Fatal("server order changed", e)
	}
	file := filepath.Join(a.store.Path, "imported/certificates/capture.pem")
	if e = os.WriteFile(file, []byte("changed"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = a.LoadTLS(names[0]); e == nil {
		t.Fatal("changed certificate file loaded silently")
	}
}
func TestTLSDeclinePrecedesNetworkAndAllowsSavingFailure(t *testing.T) {
	a, calls := tlsAppFixture(t)
	a.confirm = func(runtime.MessageDialogOptions) (string, error) { return "Cancel", nil }
	r, e := a.FetchTLS(testTLSInput())
	if e != nil || r.View.Status != "declined" || calls.Load() != 0 || len(r.View.Certificates) != 0 {
		t.Fatal(r, e)
	}
	if action, e := a.SaveTLS(r.View.ID, "declined"); e != nil || action != "saved" {
		t.Fatal(action, e)
	}
	loaded, e := a.LoadTLS("declined.json")
	if e != nil || loaded.View.NameStatus != "not-checked" || calls.Load() != 0 {
		t.Fatal(loaded, e)
	}
}
func TestTLSPlanIPAndNameIndependence(t *testing.T) {
	a := &App{}
	in := testTLSInput()
	in.EnableIPOverride = false
	in.IPOverride = "not an IP"
	in.SNIMode = "off"
	p, e := a.PreviewTLS(in)
	if e != nil || p.Address != "service.test:443" || p.SNI != "" || p.Input.IPOverride != "" || p.Input.VerifyName != "service.test" {
		t.Fatal(p, e)
	}
	in.Host = "bücher.example"
	in.SNIMode = "auto"
	p, e = a.PreviewTLS(in)
	if e != nil || p.Input.Host != "xn--bcher-kva.example" || p.SNI != p.Input.Host {
		t.Fatal(p, e)
	}
	for _, host := range []string{"localhost", "127.0.0.1", "127.1", "2130706433", "169.254.169.254", "https://service.test/path"} {
		in.Host = host
		if _, e = a.PreviewTLS(in); e == nil {
			t.Fatal("unsafe host", host)
		}
	}
}
func TestTLSCancellationLocksWorkspaceAndReleasesJob(t *testing.T) {
	a := iterationApp(t)
	a.netDisabled = true
	started := make(chan struct{})
	a.netClient = &network.Client{Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	done := make(chan error, 1)
	go func() {
		r, e := a.FetchTLS(testTLSInput())
		if e == nil && r.View.Status != "cancelled" {
			e = errors.New("incorrect cancellation status")
		}
		done <- e
	}()
	<-started
	if _, e := a.OpenWorkspace(); e == nil {
		t.Fatal("workspace changed during capture")
	}
	a.CancelNetwork()
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("cancel stuck")
	}
	if a.NetworkPreferences().Running {
		t.Fatal("job not released")
	}
}
func TestTLSSavePreflightsBothAreas(t *testing.T) {
	a, _ := tlsAppFixture(t)
	r, e := a.FetchTLS(testTLSInput())
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(a.store.Path, "reports/tls/conflict.json"), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = a.SaveTLS(r.View.ID, "conflict"); e == nil {
		t.Fatal("invalid destination accepted")
	}
	if _, e = os.Stat(filepath.Join(a.store.Path, "imported/certificates/conflict.pem")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("certificate written before all destinations reviewed")
	}
}

func TestTLSReopensClosedCertificateSourceBeforeNavigation(t *testing.T) {
	a, _ := tlsAppFixture(t)
	r, e := a.FetchTLS(testTLSInput())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = a.CloseSource(r.View.SourceID); e != nil {
		t.Fatal(e)
	}
	opened, e := a.OpenTLSCertificates(r.View.ID)
	if e != nil || opened.View.SourceID == r.View.SourceID || len(opened.State.Sources) != 1 || opened.State.Sources[0].Certificates[0].ID != r.View.Certificates[0].ID {
		t.Fatal(opened, e)
	}
}
func TestMultiAreaSaveRollsBackEarlierFileOnExternalChange(t *testing.T) {
	a := iterationApp(t)
	files := []areaFile{{"imported/certificates", NamedData{"rollback.pem", []byte("old cert")}}, {"reports/tls", NamedData{"rollback.json", []byte("old report")}}}
	if _, e := a.saveAreas(files); e != nil {
		t.Fatal(e)
	}
	reportPath := filepath.Join(a.store.Path, "reports/tls/rollback.json")
	a.confirm = func(runtime.MessageDialogOptions) (string, error) {
		if e := os.WriteFile(reportPath, []byte("external report"), 0600); e != nil {
			t.Fatal(e)
		}
		return "Overwrite", nil
	}
	files[0].Data = []byte("new cert")
	files[1].Data = []byte("new report")
	if _, e := a.saveAreas(files); e == nil {
		t.Fatal("external change not detected")
	}
	cert, e := a.store.Read("rollback.pem")
	if e != nil || string(cert) != "old cert" {
		t.Fatal("first file not rolled back", string(cert), e)
	}
	report, e := os.ReadFile(reportPath)
	if e != nil || string(report) != "external report" {
		t.Fatal("external edit overwritten", string(report), e)
	}
}

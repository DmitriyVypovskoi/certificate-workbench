package main

import (
	"bufio"
	"certificateworkbench/internal/network"
	"certificateworkbench/internal/testcert"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"math/big"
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

func crlASN(v any) []byte {
	b, e := asn1.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}
func crlTag(tag int, compound bool, b []byte) []byte {
	return crlASN(asn1.RawValue{Class: 2, Tag: tag, IsCompound: compound, Bytes: b})
}
func crlSeq(b []byte) []byte { return crlASN(asn1.RawValue{Tag: 16, IsCompound: true, Bytes: b}) }
func crlURL(url string) []byte {
	return crlTag(0, true, crlTag(0, true, crlTag(6, false, []byte(url))))
}
func freshestCRL(url string) pkix.Extension {
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 46}, Value: crlSeq(crlSeq(crlURL(url)))}
}
func appCRL(t *testing.T, issuer testcert.Certificate, number int64, exts []pkix.Extension, entries []x509.RevocationListEntry) []byte {
	t.Helper()
	b, e := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(number), ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: time.Now().Add(time.Hour), ExtraExtensions: exts, RevokedCertificateEntries: entries}, issuer.Parsed, issuer.Key)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func crlRoutes(routes map[string][]byte, calls *atomic.Int32) *network.Client {
	return &network.Client{Resolver: netResolver(func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}), Dial: func(context.Context, string, string) (net.Conn, error) {
		calls.Add(1)
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			r, e := http.ReadRequest(bufio.NewReader(server))
			if e != nil {
				return
			}
			r.Body.Close()
			data, ok := routes[r.URL.Path]
			code := 200
			if !ok {
				code = 404
			}
			fmt.Fprintf(server, "HTTP/1.1 %d Result\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", code, len(data))
			server.Write(data)
		}()
		return client, nil
	}}
}
func TestCRLDownloadDeltaApprovalCacheAndTampering(t *testing.T) {
	a, root, leaf, in := networkFixture(t)
	in.Kind = "crl"
	base := appCRL(t, root, 1, []pkix.Extension{freshestCRL("http://crl.test/delta.crl")}, nil)
	delta := appCRL(t, root, 2, []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: crlASN(big.NewInt(1))}}, []x509.RevocationListEntry{{SerialNumber: leaf.Parsed.SerialNumber, ReasonCode: 1, RevocationTime: time.Now().Add(-time.Hour)}})
	var calls atomic.Int32
	a.netClient = crlRoutes(map[string][]byte{"/full.crl": base, "/delta.crl": delta}, &calls)
	decisions := []string{}
	allowDelta := false
	a.confirm = func(o runtime.MessageDialogOptions) (string, error) {
		decisions = append(decisions, o.Message)
		if strings.Contains(o.Message, "/delta.crl") && !allowDelta {
			return "Cancel", nil
		}
		return "Send requests", nil
	}
	p, e := a.PreviewNetwork(in)
	if e != nil || len(p.Endpoints) != 1 || calls.Load() != 0 {
		t.Fatal(p, e)
	}
	r, e := a.RunNetwork(in)
	if e != nil || r.CRL == nil || r.CRL.Status != "unknown" || calls.Load() != 1 || len(decisions) != 2 || len(r.Items) != 2 {
		t.Fatal(r, e, calls.Load(), decisions)
	}
	if r.Items[0].Status != "component" || r.Items[1].Status != "not-checked" {
		t.Fatal(r.Items)
	}
	allowDelta = true
	r, e = a.RunNetwork(in)
	if e != nil || r.CRL.Status != "revoked" || calls.Load() != 2 || !r.Items[0].FromCache {
		t.Fatal(r, e, calls.Load())
	}
	r, e = a.RunNetwork(in)
	if e != nil || r.CRL.Status != "revoked" || calls.Load() != 2 || !r.Items[1].FromCache {
		t.Fatal("cache not reassembled", r, e)
	}
	// A tampered cached delta is never sufficient. The base remains a component.
	files, _ := os.ReadDir(filepath.Join(a.store.Path, "cache/crl"))
	for _, f := range files {
		path := filepath.Join(a.store.Path, "cache/crl", f.Name())
		b, _ := os.ReadFile(path)
		var record cacheRecord
		json.Unmarshal(b, &record)
		if strings.HasSuffix(record.URL, "/delta.crl") {
			record.Data[len(record.Data)-1] ^= 1
			b, _ = json.Marshal(record)
			if e := os.WriteFile(path, b, 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	allowDelta = false
	r, e = a.RunNetwork(in)
	if e != nil || r.CRL.Status != "unknown" || calls.Load() != 2 {
		t.Fatal("tampered delta accepted", r, e)
	}
}
func TestCRLDiscoveredURLsBlockedAndDeselectionRespected(t *testing.T) {
	for _, tc := range []struct {
		name, url string
		onCert    bool
	}{{"blocked", "http://127.0.0.1/delta.crl", false}, {"deselected", "http://crl.test/delta.crl", true}} {
		t.Run(tc.name, func(t *testing.T) {
			a := iterationApp(t)
			root := testcert.Issue(t, "issuer", true, nil, nil, nil)
			leaf := testcert.Issue(t, "leaf", false, &root, nil, func(c *x509.Certificate) {
				c.CRLDistributionPoints = []string{"http://crl.test/full.crl"}
				if tc.onCert {
					c.ExtraExtensions = []pkix.Extension{freshestCRL(tc.url)}
				}
			})
			state, e := a.ImportPEM(certText(leaf) + certText(root))
			if e != nil {
				t.Fatal(e)
			}
			in := NetworkInput{Kind: "crl", Certificate: CertRef{state.Sources[0].ID, 0}, Issuer: CertRef{state.Sources[0].ID, 1}, Selected: []int{0}}
			base := appCRL(t, root, 1, []pkix.Extension{freshestCRL(tc.url)}, nil)
			var calls atomic.Int32
			a.netClient = crlRoutes(map[string][]byte{"/full.crl": base}, &calls)
			approvals := 0
			a.confirm = func(runtime.MessageDialogOptions) (string, error) { approvals++; return "Send requests", nil }
			r, e := a.RunNetwork(in)
			if e != nil || r.CRL.Status != "unknown" || calls.Load() != 1 || approvals != 1 || len(r.Warnings) == 0 {
				t.Fatal(r, e, calls.Load(), approvals)
			}
		})
	}
}
func TestCRLIndirectSignerDependenciesDownloaded(t *testing.T) {
	a := iterationApp(t)
	root := testcert.Issue(t, "issuer", true, nil, nil, nil)
	signer := testcert.Issue(t, "signer", false, &root, nil, func(c *x509.Certificate) {
		c.KeyUsage = x509.KeyUsageCRLSign
		c.SubjectKeyId = []byte{9, 8, 7}
		c.CRLDistributionPoints = []string{"http://crl.test/signers.crl"}
	})
	dp := crlSeq(crlSeq(append(crlURL("http://crl.test/indirect.crl"), crlTag(2, true, crlTag(4, true, signer.Parsed.RawSubject))...)))
	leaf := testcert.Issue(t, "leaf", false, &root, nil, func(c *x509.Certificate) {
		c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 31}, Value: dp}}
	})
	state, e := a.ImportPEM(certText(leaf) + certText(root) + certText(signer))
	if e != nil {
		t.Fatal(e)
	}
	idp := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: crlSeq(append(crlURL("http://crl.test/indirect.crl"), crlTag(4, false, []byte{255})...))}
	indirect := appCRL(t, signer, 1, []pkix.Extension{idp}, nil)
	signerStatus := appCRL(t, root, 1, nil, nil)
	var calls atomic.Int32
	a.netClient = crlRoutes(map[string][]byte{"/indirect.crl": indirect, "/signers.crl": signerStatus}, &calls)
	decisions := 0
	a.confirm = func(runtime.MessageDialogOptions) (string, error) { decisions++; return "Send requests", nil }
	in := NetworkInput{Kind: "crl", Certificate: CertRef{state.Sources[0].ID, 0}, Issuer: CertRef{state.Sources[0].ID, 1}, Selected: []int{0}}
	r, e := a.RunNetwork(in)
	if e != nil || r.CRL.Status != "good" || calls.Load() != 2 || decisions != 2 || len(r.Items) != 2 {
		t.Fatal(r, e, calls.Load(), decisions)
	}
}
func TestCRLCancellationNeverPublishesCombinedGood(t *testing.T) {
	a, root, _, in := networkFixture(t)
	in.Kind = "crl"
	var calls atomic.Int32
	a.netClient = crlRoutes(map[string][]byte{"/full.crl": appCRL(t, root, 1, nil, nil)}, &calls)
	a.confirm = func(runtime.MessageDialogOptions) (string, error) { a.CancelNetwork(); return "Send requests", nil }
	r, e := a.RunNetwork(in)
	if e != nil || r.CRL == nil || r.CRL.Status != "unknown" || calls.Load() != 0 || a.NetworkPreferences().Running {
		t.Fatal(r, e)
	}
}

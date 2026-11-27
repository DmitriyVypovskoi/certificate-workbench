package openssl

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net"
	"testing"
	"time"

	"certificateworkbench/internal/chains"
	"certificateworkbench/internal/testcert"
)

func selection(t *testing.T, path [][]byte, anchors [][]byte, excluded []string, purpose chains.Purpose, name string, at time.Time) chains.Selection {
	t.Helper()
	p, err := chains.NewProfile(anchors, excluded)
	if err != nil {
		t.Fatal(err)
	}
	s, err := chains.NewSelection(path, p, purpose, name, at)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestExactCrossSignedPaths(t *testing.T) {
	e := helper(t)
	a := testcert.Issue(t, "Root A", true, nil, nil, nil)
	b := testcert.Issue(t, "Root B", true, nil, nil, nil)
	cross := testcert.Issue(t, "Root A", true, &b, a.Key, nil)
	leaf := testcert.Issue(t, "portal.example.test", false, &a, nil, nil)
	for _, tc := range []struct {
		name   string
		path   [][]byte
		anchor []byte
		pass   bool
		reason string
	}{
		{"direct root A", [][]byte{leaf.DER, a.DER}, a.DER, true, "SelectedPathVerified"},
		{"cross to root B", [][]byte{leaf.DER, cross.DER, b.DER}, b.DER, true, "SelectedPathVerified"},
		{"shortened path rejected", [][]byte{leaf.DER, cross.DER, a.DER}, a.DER, false, "SelectedPathNotUsed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := selection(t, tc.path, [][]byte{tc.anchor}, nil, chains.TLSServer, "portal.example.test", time.Now())
			r, err := e.VerifySelectedPath(context.Background(), s)
			if err != nil {
				t.Fatal(err)
			}
			if r.Passed() != tc.pass || r.Reason != tc.reason {
				t.Fatalf("pass=%v reason=%s native=%d actual=%d", r.Passed(), r.Reason, r.OpenSSLError, len(r.ActualPath))
			}
			if r.NameStatus != "pass" || r.RevocationStatus != "not-performed" {
				t.Fatalf("incorrect separate checks: name=%s revocation=%s", r.NameStatus, r.RevocationStatus)
			}
			if !tc.pass && len(r.ActualPath) != 2 {
				t.Fatalf("expected shorter actual path, got %d", len(r.ActualPath))
			}
		})
	}
}

func TestReorderedIntermediatesRejected(t *testing.T) {
	e := helper(t)
	root := testcert.Issue(t, "root", true, nil, nil, nil)
	upper := testcert.Issue(t, "upper", true, &root, nil, nil)
	lower := testcert.Issue(t, "lower", true, &upper, nil, nil)
	leaf := testcert.Issue(t, "example.test", false, &lower, nil, nil)
	for _, reorder := range []bool{false, true} {
		path := [][]byte{leaf.DER, lower.DER, upper.DER, root.DER}
		if reorder {
			path[1], path[2] = path[2], path[1]
		}
		s := selection(t, path, [][]byte{root.DER}, nil, chains.TLSServer, "example.test", time.Now())
		r, err := e.VerifySelectedPath(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		if r.Passed() == reorder {
			t.Fatalf("reorder=%v reason=%s", reorder, r.Reason)
		}
		if reorder && r.Reason != "SelectedPathNotUsed" {
			t.Fatalf("expected actual-path mismatch: %s", r.Reason)
		}
	}
}

func TestTrustProfileExclusionsAndNoImplicitTrust(t *testing.T) {
	e := helper(t)
	root := testcert.Issue(t, "root", true, nil, nil, nil)
	issuer := testcert.Issue(t, "issuer", true, &root, nil, nil)
	leaf := testcert.Issue(t, "example.test", false, &issuer, nil, nil)
	for _, tc := range []struct {
		name     string
		anchors  [][]byte
		excluded []string
		reason   string
	}{
		{"imported root is not trusted", nil, nil, "AnchorNotTrusted"},
		{"excluded root", [][]byte{root.DER}, []string{chains.Fingerprint(root.DER)}, "CertificateExcluded"},
		{"excluded intermediate", [][]byte{root.DER}, []string{chains.Fingerprint(issuer.DER)}, "CertificateExcluded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := selection(t, [][]byte{leaf.DER, issuer.DER, root.DER}, tc.anchors, tc.excluded, chains.TLSServer, "example.test", time.Now())
			r, err := e.VerifySelectedPath(context.Background(), s)
			if err != nil || r.Passed() || r.Reason != tc.reason || r.EngineVersion != "" {
				t.Fatalf("trust gate failed: %+v %v", r, err)
			}
		})
	}
}

func TestCertificateConstraintsAndNameAreNotIgnored(t *testing.T) {
	e := helper(t)
	root := testcert.Issue(t, "root", true, nil, nil, nil)
	for _, tc := range []struct {
		name       string
		mutate     func(*x509.Certificate)
		verifyName string
		purpose    chains.Purpose
		pathPass   bool
		nameStatus string
	}{
		{"valid", nil, "example.test", chains.TLSServer, true, "pass"},
		{"wrong DNS", nil, "other.test", chains.TLSServer, true, "fail"},
		{"CN without SAN", func(c *x509.Certificate) { c.DNSNames = nil }, "example.test", chains.TLSServer, true, "fail"},
		{"expired", func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Hour) }, "example.test", chains.TLSServer, false, "pass"},
		{"future", func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) }, "example.test", chains.TLSServer, false, "pass"},
		{"unknown critical", func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 99}, Critical: true, Value: []byte{5, 0}}}
		}, "example.test", chains.TLSServer, false, "pass"},
		{"wrong EKU", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }, "example.test", chains.TLSServer, false, "pass"},
		{"client purpose", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }, "", chains.TLSClient, true, "not-performed"},
		{"general skips EKU", func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }, "", chains.General, true, "not-performed"},
		{"IP SAN", func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP("192.0.2.7")} }, "192.0.2.7", chains.TLSServer, true, "pass"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := testcert.Issue(t, "example.test", false, &root, nil, tc.mutate)
			s := selection(t, [][]byte{leaf.DER, root.DER}, [][]byte{root.DER}, nil, tc.purpose, tc.verifyName, time.Now())
			r, err := e.VerifySelectedPath(context.Background(), s)
			if err != nil {
				t.Fatal(err)
			}
			if (r.PathStatus == "pass") != tc.pathPass || r.NameStatus != tc.nameStatus {
				t.Fatalf("path=%s name=%s reason=%s", r.PathStatus, r.NameStatus, r.Reason)
			}
			if tc.nameStatus == "fail" && r.Passed() {
				t.Fatal("name mismatch gave success")
			}
			if tc.purpose == chains.General && r.PurposeStatus != "not-performed" {
				t.Fatal("general claimed purpose validation")
			}
		})
	}
}

func TestPathConstraintsAndSignature(t *testing.T) {
	e := helper(t)
	root := testcert.Issue(t, "root", true, nil, nil, nil)
	for _, tc := range []struct {
		name         string
		issuerMutate func(*x509.Certificate)
		extraCA      bool
		corrupt      bool
	}{
		{"name constraints", func(c *x509.Certificate) {
			c.PermittedDNSDomainsCritical = true
			c.PermittedDNSDomains = []string{"allowed.test"}
		}, false, false},
		{"path length", func(c *x509.Certificate) { c.MaxPathLen = 0; c.MaxPathLenZero = true }, true, false},
		{"not a CA", func(c *x509.Certificate) { c.IsCA = false; c.KeyUsage = x509.KeyUsageDigitalSignature }, false, false},
		{"bad signature", nil, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer := testcert.Issue(t, "issuer", true, &root, nil, tc.issuerMutate)
			signer := issuer
			if tc.extraCA {
				signer = testcert.Issue(t, "extra", true, &issuer, nil, nil)
			}
			leaf := testcert.Issue(t, "example.test", false, &signer, nil, nil)
			if tc.corrupt {
				leaf.DER[len(leaf.DER)-1] ^= 1
			}
			path := [][]byte{leaf.DER}
			if tc.extraCA {
				path = append(path, signer.DER)
			}
			path = append(path, issuer.DER, root.DER)
			s := selection(t, path, [][]byte{root.DER}, nil, chains.TLSServer, "example.test", time.Now())
			r, err := e.VerifySelectedPath(context.Background(), s)
			if err != nil {
				t.Fatal(err)
			}
			if r.Passed() || r.OpenSSLError == 0 {
				t.Fatalf("invalid chain passed: %s", r.Reason)
			}
		})
	}
}

func TestVerifyMalformedAndCancelled(t *testing.T) {
	e := helper(t)
	root := testcert.Issue(t, "root", true, nil, nil, nil)
	s := selection(t, [][]byte{[]byte("not DER"), root.DER}, [][]byte{root.DER}, nil, chains.General, "", time.Now())
	r, err := e.VerifySelectedPath(context.Background(), s)
	if err == nil || r.Passed() {
		t.Fatal("malformed DER accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = e.VerifySelectedPath(ctx, s)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestExplicitIntermediateAnchorAndHistoricalTime(t *testing.T) {
	e := helper(t)
	root := testcert.Issue(t, "root", true, nil, nil, nil)
	issuer := testcert.Issue(t, "issuer", true, &root, nil, nil)
	leaf := testcert.Issue(t, "example.test", false, &issuer, nil, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Hour) })
	for _, historical := range []bool{false, true} {
		at := time.Now()
		if historical {
			at = at.Add(-2 * time.Hour)
		}
		s := selection(t, [][]byte{leaf.DER, issuer.DER}, [][]byte{issuer.DER}, nil, chains.TLSServer, "example.test", at)
		r, err := e.VerifySelectedPath(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		if r.Passed() != historical {
			t.Fatalf("historical=%v status=%s reason=%s", historical, r.PathStatus, r.Reason)
		}
		if r.RevocationStatus != "not-performed" {
			t.Fatal("historical time invented revocation evidence")
		}
	}
}

func TestUnsupportedTrustPolicyIsUnknown(t *testing.T) {
	e := helper(t)
	root := testcert.Issue(t, "root", true, nil, nil, nil)
	p, _ := chains.NewProfile([][]byte{root.DER}, nil)
	p, err := p.WithUnsupported([]string{chains.Fingerprint(root.DER)})
	if err != nil {
		t.Fatal(err)
	}
	s, err := chains.NewSelection([][]byte{root.DER}, p, chains.General, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.VerifySelectedPath(context.Background(), s)
	if err != nil || r.PathStatus != "unknown" || r.Passed() || r.Reason != "TrustConstraintsUnsupported" {
		t.Fatalf("unsupported policy lost: status=%s reason=%s err=%v", r.PathStatus, r.Reason, err)
	}
}

package revocation

import (
	"certificateworkbench/internal/testcert"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"golang.org/x/crypto/ocsp"
	"math/big"
	"testing"
	"time"
)

func TestOCSPEvidenceIdentitySignatureAndFreshness(t *testing.T) {
	root := testcert.Issue(t, "issuer", true, nil, nil, nil)
	leaf := testcert.Issue(t, "leaf", false, &root, nil, nil)
	other := testcert.Issue(t, "other", true, nil, nil, nil)
	now := time.Now().UTC()
	template := ocsp.Response{SerialNumber: leaf.Parsed.SerialNumber, Status: ocsp.Good, ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour)}
	for _, status := range []int{ocsp.Good, ocsp.Revoked, ocsp.Unknown} {
		v := template
		v.Status = status
		v.RevokedAt = now.Add(-2 * time.Hour)
		data, e := ocsp.CreateResponse(root.Parsed, root.Parsed, v, root.Key)
		if e != nil {
			t.Fatal(e)
		}
		result, e := OCSP(data, leaf.Parsed, root.Parsed, now)
		want := map[int]string{ocsp.Good: "good", ocsp.Revoked: "revoked", ocsp.Unknown: "unknown"}[status]
		if e != nil || result.Status != want {
			t.Fatal(result, e)
		}
	}
	cases := []struct {
		name              string
		issuer, responder testcert.Certificate
		template          ocsp.Response
		mutate            bool
	}{
		{"wrong-certid", other, root, template, false}, {"wrong-signer", root, other, template, false}, {"tampered", root, root, template, true},
	}
	v := template
	v.SerialNumber = big.NewInt(999)
	cases = append(cases, struct {
		name              string
		issuer, responder testcert.Certificate
		template          ocsp.Response
		mutate            bool
	}{"wrong-serial", root, root, v, false})
	v = template
	v.ThisUpdate = now.Add(-48 * time.Hour)
	v.NextUpdate = now.Add(-time.Hour)
	cases = append(cases, struct {
		name              string
		issuer, responder testcert.Certificate
		template          ocsp.Response
		mutate            bool
	}{"expired", root, root, v, false})
	v = template
	v.ThisUpdate = now.Add(time.Hour)
	v.NextUpdate = now.Add(2 * time.Hour)
	cases = append(cases, struct {
		name              string
		issuer, responder testcert.Certificate
		template          ocsp.Response
		mutate            bool
	}{"future", root, root, v, false})
	v = template
	v.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}}
	cases = append(cases, struct {
		name              string
		issuer, responder testcert.Certificate
		template          ocsp.Response
		mutate            bool
	}{"critical-extension", root, root, v, false})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data, e := ocsp.CreateResponse(tc.issuer.Parsed, tc.responder.Parsed, tc.template, tc.responder.Key)
			if e != nil {
				t.Fatal(e)
			}
			if tc.mutate {
				data[len(data)-1] ^= 1
			}
			result, e := OCSP(data, leaf.Parsed, root.Parsed, now)
			if e == nil || result.Status == "good" {
				t.Fatalf("accepted %s: %+v %v", tc.name, result, e)
			}
		})
	}
	v = template
	v.NextUpdate = time.Time{}
	data, _ := ocsp.CreateResponse(root.Parsed, root.Parsed, v, root.Key)
	if r, e := OCSP(data, leaf.Parsed, root.Parsed, now); e != nil || !r.ExpiresAt.Equal(v.ThisUpdate.Truncate(time.Second).Add(24*time.Hour)) {
		t.Fatal(r, e)
	}
	if r, e := OCSP(data, leaf.Parsed, root.Parsed, now.Add(25*time.Hour)); e == nil || r.Status == "good" {
		t.Fatal("missing nextUpdate accepted forever")
	}
}
func TestDelegatedOCSPResponderPolicy(t *testing.T) {
	root := testcert.Issue(t, "issuer", true, nil, nil, nil)
	leaf := testcert.Issue(t, "leaf", false, &root, nil, nil)
	now := time.Now().UTC()
	for _, tc := range []struct {
		name                string
		eku, nochk, expired bool
		pass                bool
	}{{"authorized", true, true, false, true}, {"no-signing-EKU", false, true, false, false}, {"missing-nocheck", true, false, false, false}, {"expired-signer", true, true, true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			responder := testcert.Issue(t, "responder", false, &root, nil, func(c *x509.Certificate) {
				if tc.eku {
					c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
				}
				if tc.nochk {
					c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 5}, Value: []byte{5, 0}}}
				}
				if tc.expired {
					c.NotAfter = now.Add(-time.Hour)
				}
			})
			data, e := ocsp.CreateResponse(root.Parsed, responder.Parsed, ocsp.Response{Certificate: responder.Parsed, Status: ocsp.Good, SerialNumber: leaf.Parsed.SerialNumber, ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour)}, responder.Key)
			if e != nil {
				t.Fatal(e)
			}
			r, e := OCSP(data, leaf.Parsed, root.Parsed, now)
			if tc.pass && (e != nil || r.Status != "good") {
				t.Fatal(r, e)
			}
			if !tc.pass && (e == nil || r.Status == "good") {
				t.Fatal("unsafe delegated responder accepted", r, e)
			}
		})
	}
}
func TestCRLSignatureScopeAndFreshness(t *testing.T) {
	root := testcert.Issue(t, "issuer", true, nil, nil, nil)
	leaf := testcert.Issue(t, "leaf", false, &root, nil, nil)
	now := time.Now().UTC()
	base := x509.RevocationList{Number: big.NewInt(1), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour)}
	for _, tc := range []struct {
		name   string
		change func(*x509.RevocationList)
		want   string
	}{{"good", func(*x509.RevocationList) {}, "good"}, {"revoked", func(r *x509.RevocationList) {
		r.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: leaf.Parsed.SerialNumber, RevocationTime: now.Add(-2 * time.Hour), ReasonCode: 1}}
	}, "revoked"}, {"stale", func(r *x509.RevocationList) {
		r.ThisUpdate = now.Add(-48 * time.Hour)
		r.NextUpdate = now.Add(-time.Hour)
	}, ""}, {"delta", func(r *x509.RevocationList) {
		r.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: []byte{2, 1, 1}}}
	}, ""}, {"scoped", func(r *x509.RevocationList) {
		r.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Value: []byte{0x30, 0}}}
	}, ""}, {"critical", func(r *x509.RevocationList) {
		r.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}}
	}, ""}, {"indirect-entry", func(r *x509.RevocationList) {
		r.RevokedCertificateEntries = []x509.RevocationListEntry{{SerialNumber: big.NewInt(99), RevocationTime: now.Add(-time.Hour), ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 29}, Value: []byte{0x30, 0}}}}}
	}, ""}} {
		t.Run(tc.name, func(t *testing.T) {
			v := base
			tc.change(&v)
			data, e := x509.CreateRevocationList(rand.Reader, &v, root.Parsed, root.Key)
			if e != nil {
				t.Fatal(e)
			}
			r, e := CRL(data, leaf.Parsed, root.Parsed, now)
			if tc.want == "" {
				if e == nil || r.Status == "good" {
					t.Fatal("invalid CRL accepted", r, e)
				}
			} else if e != nil || r.Status != tc.want {
				t.Fatal(r, e)
			}
			data[len(data)-1] ^= 1
			if _, e = CRL(data, leaf.Parsed, root.Parsed, now); e == nil {
				t.Fatal("bad signature accepted")
			}
		})
	}
}

func TestOCSPEmbeddedIntermediateAndResponderIdentity(t *testing.T) {
	root := testcert.Issue(t, "root", true, nil, nil, nil)
	issuer := testcert.Issue(t, "intermediate", true, &root, nil, nil)
	leaf := testcert.Issue(t, "leaf", false, &issuer, nil, nil)
	other := testcert.Issue(t, "other", true, nil, nil, nil)
	now := time.Now().UTC()
	v := ocsp.Response{Certificate: issuer.Parsed, SerialNumber: leaf.Parsed.SerialNumber, Status: ocsp.Good, ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour)}
	data, e := ocsp.CreateResponse(issuer.Parsed, issuer.Parsed, v, issuer.Key)
	if e != nil {
		t.Fatal(e)
	}
	if r, e := OCSP(data, leaf.Parsed, issuer.Parsed, now); e != nil || r.Status != "good" {
		t.Fatal("embedded intermediate rejected", r, e)
	}
	v.Certificate = nil
	data, e = ocsp.CreateResponse(issuer.Parsed, other.Parsed, v, issuer.Key)
	if e != nil {
		t.Fatal(e)
	}
	if r, e := OCSP(data, leaf.Parsed, issuer.Parsed, now); e == nil || r.Status == "good" {
		t.Fatal("wrong ResponderID accepted", r, e)
	}
}

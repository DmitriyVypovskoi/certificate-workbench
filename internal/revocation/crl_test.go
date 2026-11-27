package revocation

import (
	"certificateworkbench/internal/testcert"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"
)

func der(v any) []byte {
	b, e := asn1.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}
func tagged(tag int, compound bool, b []byte) []byte {
	return der(asn1.RawValue{Class: 2, Tag: tag, IsCompound: compound, Bytes: b})
}
func seq(parts ...[]byte) []byte {
	b := []byte{}
	for _, p := range parts {
		b = append(b, p...)
	}
	return der(asn1.RawValue{Tag: 16, IsCompound: true, Bytes: b})
}
func uriName(url string) []byte {
	return tagged(0, true, tagged(0, true, tagged(6, false, []byte(url))))
}
func ext(oid string, critical bool, value []byte) pkix.Extension {
	ids := map[string]asn1.ObjectIdentifier{"idp": {2, 5, 29, 28}, "dp": {2, 5, 29, 31}, "delta": {2, 5, 29, 27}, "freshest": {2, 5, 29, 46}, "issuer": {2, 5, 29, 29}}
	return pkix.Extension{Id: ids[oid], Critical: critical, Value: value}
}
func makeCRL(t *testing.T, signer testcert.Certificate, num int64, extensions []pkix.Extension, entries []x509.RevocationListEntry, age time.Duration) []byte {
	t.Helper()
	now := time.Now().UTC()
	r := x509.RevocationList{Number: big.NewInt(num), ThisUpdate: now.Add(-2 * time.Hour), NextUpdate: now.Add(age), ExtraExtensions: extensions, RevokedCertificateEntries: entries}
	b, e := x509.CreateRevocationList(rand.Reader, &r, signer.Parsed, signer.Key)
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func doc(t *testing.T, b []byte, issuer testcert.Certificate, signers ...*x509.Certificate) *CRLDocument {
	t.Helper()
	d, e := AuthenticateCRL(b, issuer.Parsed, signers, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	return d
}
func verdict(t *testing.T, want string, cert, issuer testcert.Certificate, docs ...*CRLDocument) Evidence {
	t.Helper()
	v := EvaluateCRLs(docs, cert.Parsed, issuer.Parsed, time.Now().UTC())
	if v.Status != want {
		t.Fatalf("want %s, got %+v", want, v)
	}
	return v
}
func revokedEntry(c testcert.Certificate, reason int) x509.RevocationListEntry {
	return x509.RevocationListEntry{SerialNumber: c.Parsed.SerialNumber, RevocationTime: time.Now().Add(-time.Hour), ReasonCode: reason}
}

func TestCRLNamedAndTypedScope(t *testing.T) {
	issuer := testcert.Issue(t, "issuer", true, nil, nil, nil)
	leaf := testcert.Issue(t, "leaf", false, &issuer, nil, func(c *x509.Certificate) { c.CRLDistributionPoints = []string{"http://ca.test/full.crl"} })
	for _, tc := range []struct {
		name, url string
		flag      int
		want      string
	}{{"matching", "http://ca.test/full.crl", 1, "good"}, {"wrong-name", "http://ca.test/other.crl", 1, "unknown"}, {"ca-only", "http://ca.test/full.crl", 2, "unknown"}, {"attributes", "http://ca.test/full.crl", 5, "unknown"}} {
		t.Run(tc.name, func(t *testing.T) {
			d := doc(t, makeCRL(t, issuer, 1, []pkix.Extension{ext("idp", true, seq(uriName(tc.url), tagged(tc.flag, false, []byte{255})))}, nil, time.Hour), issuer)
			verdict(t, tc.want, leaf, issuer, d)
		})
	}
	// A relative IDP name and an identically expanded full directoryName match.
	rdn := pkix.RelativeDistinguishedNameSET{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "partition"}}
	rdnDER := der(rdn)
	var raw asn1.RawValue
	asn1.Unmarshal(rdnDER, &raw)
	body, _ := sequence(issuer.Parsed.RawSubject)
	full := seq(body, rdnDER)
	relative := tagged(0, true, tagged(1, true, raw.Bytes))
	leaf = testcert.Issue(t, "leaf", false, &issuer, nil, func(c *x509.Certificate) {
		c.ExtraExtensions = []pkix.Extension{ext("dp", false, seq(seq(tagged(0, true, tagged(0, true, tagged(4, true, full))))))}
	})
	d := doc(t, makeCRL(t, issuer, 1, []pkix.Extension{ext("idp", true, seq(relative))}, nil, time.Hour), issuer)
	verdict(t, "good", leaf, issuer, d)
}
func TestCRLReasonCoverage(t *testing.T) {
	issuer := testcert.Issue(t, "issuer", true, nil, nil, nil)
	leaf := testcert.Issue(t, "leaf", false, &issuer, nil, nil)
	// Two partitions cover bits 1..4 and 5..8 respectively.
	a := ext("idp", true, seq(tagged(3, false, []byte{3, 0x78})))
	b := ext("idp", true, seq(tagged(3, false, []byte{7, 0x07, 0x80})))
	da := doc(t, makeCRL(t, issuer, 1, []pkix.Extension{a}, nil, time.Hour), issuer)
	db := doc(t, makeCRL(t, issuer, 2, []pkix.Extension{b}, nil, time.Hour), issuer)
	verdict(t, "unknown", leaf, issuer, da)
	verdict(t, "good", leaf, issuer, da, db)
	dr := doc(t, makeCRL(t, issuer, 2, []pkix.Extension{a}, []x509.RevocationListEntry{revokedEntry(leaf, 1)}, time.Hour), issuer)
	verdict(t, "revoked", leaf, issuer, dr)
	limited := testcert.Issue(t, "limited", false, &issuer, nil, func(c *x509.Certificate) {
		c.ExtraExtensions = []pkix.Extension{ext("dp", false, seq(seq(uriName("http://ca.test/limited"), tagged(1, false, []byte{6, 0x40}))))}
	})
	verdict(t, "unknown", limited, issuer, da, db)
}
func TestCRLDeltaMergingAndDependencies(t *testing.T) {
	issuer := testcert.Issue(t, "issuer", true, nil, nil, nil)
	leaf := testcert.Issue(t, "leaf", false, &issuer, nil, nil)
	fresh := ext("freshest", false, seq(seq(uriName("http://ca.test/delta.crl"))))
	base := doc(t, makeCRL(t, issuer, 10, []pkix.Extension{fresh}, nil, -time.Hour), issuer)
	deltaExt := ext("delta", true, der(big.NewInt(10)))
	delta := doc(t, makeCRL(t, issuer, 11, []pkix.Extension{deltaExt}, nil, time.Hour), issuer)
	verdict(t, "unknown", leaf, issuer, base)
	verdict(t, "unknown", leaf, issuer, delta)
	verdict(t, "good", leaf, issuer, base, delta)
	urls, e := base.Downloads(issuer.Parsed)
	if e != nil || len(urls) != 1 || urls[0] != "http://ca.test/delta.crl" {
		t.Fatal(urls, e)
	}
	revoked := doc(t, makeCRL(t, issuer, 12, []pkix.Extension{deltaExt}, []x509.RevocationListEntry{revokedEntry(leaf, 1)}, time.Hour), issuer)
	verdict(t, "revoked", leaf, issuer, base, delta, revoked)
	hold := doc(t, makeCRL(t, issuer, 10, []pkix.Extension{fresh}, []x509.RevocationListEntry{revokedEntry(leaf, 6)}, time.Hour), issuer)
	remove := doc(t, makeCRL(t, issuer, 12, []pkix.Extension{deltaExt}, []x509.RevocationListEntry{revokedEntry(leaf, 8)}, time.Hour), issuer)
	verdict(t, "good", leaf, issuer, hold, remove)
	permanent := doc(t, makeCRL(t, issuer, 10, []pkix.Extension{fresh}, []x509.RevocationListEntry{revokedEntry(leaf, 1)}, time.Hour), issuer)
	verdict(t, "unknown", leaf, issuer, permanent, remove)
	wrongBase := doc(t, makeCRL(t, issuer, 13, []pkix.Extension{ext("delta", true, der(big.NewInt(12)))}, nil, time.Hour), issuer)
	verdict(t, "unknown", leaf, issuer, base, wrongBase)
	wrongScope := doc(t, makeCRL(t, issuer, 13, []pkix.Extension{deltaExt, ext("idp", true, seq(tagged(1, false, []byte{255})))}, nil, time.Hour), issuer)
	verdict(t, "unknown", leaf, issuer, base, wrongScope)
	stale := doc(t, makeCRL(t, issuer, 13, []pkix.Extension{deltaExt}, nil, -time.Hour), issuer)
	verdict(t, "unknown", leaf, issuer, base, stale)
	// Freshest on the certificate is also mandatory when delta processing is enabled.
	leaf = testcert.Issue(t, "leaf", false, &issuer, nil, func(c *x509.Certificate) { c.ExtraExtensions = []pkix.Extension{fresh} })
	plain := doc(t, makeCRL(t, issuer, 10, nil, nil, time.Hour), issuer)
	verdict(t, "unknown", leaf, issuer, plain)
	verdict(t, "good", leaf, issuer, plain, delta)
}
func TestCRLIndirectIssuerInheritanceAndSignerRevocation(t *testing.T) {
	issuer := testcert.Issue(t, "issuer", true, nil, nil, nil)
	signer := testcert.Issue(t, "CRL signer", false, &issuer, nil, func(c *x509.Certificate) {
		c.KeyUsage = x509.KeyUsageCRLSign
		c.SubjectKeyId = []byte{1, 2, 3}
		c.CRLDistributionPoints = []string{"http://ca.test/signers.crl"}
	})
	dp := ext("dp", false, seq(seq(uriName("http://ca.test/indirect.crl"), tagged(2, true, tagged(4, true, signer.Parsed.RawSubject)))))
	leaf := testcert.Issue(t, "leaf", false, &issuer, nil, func(c *x509.Certificate) { c.ExtraExtensions = []pkix.Extension{dp} })
	idp := ext("idp", true, seq(uriName("http://ca.test/indirect.crl"), tagged(4, false, []byte{255})))
	indirect := doc(t, makeCRL(t, signer, 1, []pkix.Extension{idp}, nil, time.Hour), issuer, signer.Parsed)
	signerStatus := doc(t, makeCRL(t, issuer, 1, nil, nil, time.Hour), issuer)
	verdict(t, "unknown", leaf, issuer, indirect)
	verdict(t, "good", leaf, issuer, indirect, signerStatus)
	// Same serial under another issuer must not revoke the target. The following
	// entry sets certificateIssuer; the target entry inherits that issuer.
	otherEntry := revokedEntry(leaf, 1)
	switchIssuer := x509.RevocationListEntry{SerialNumber: big.NewInt(1), RevocationTime: time.Now().Add(-time.Hour), ExtraExtensions: []pkix.Extension{ext("issuer", true, seq(tagged(4, true, issuer.Parsed.RawSubject)))}}
	actual := revokedEntry(leaf, 1)
	d := doc(t, makeCRL(t, signer, 2, []pkix.Extension{idp}, []x509.RevocationListEntry{otherEntry, switchIssuer, actual}, time.Hour), issuer, signer.Parsed)
	verdict(t, "revoked", leaf, issuer, d, signerStatus)
	wrongIssuer := doc(t, makeCRL(t, signer, 2, []pkix.Extension{idp}, []x509.RevocationListEntry{otherEntry}, time.Hour), issuer, signer.Parsed)
	verdict(t, "good", leaf, issuer, wrongIssuer, signerStatus)
	revokedSigner := doc(t, makeCRL(t, issuer, 2, nil, []x509.RevocationListEntry{revokedEntry(signer, 1)}, time.Hour), issuer)
	v := verdict(t, "unknown", leaf, issuer, indirect, revokedSigner)
	if !strings.Contains(v.Detail, "signer revocation") {
		t.Fatal(v)
	}
	if _, e := AuthenticateCRL(makeCRL(t, signer, 1, []pkix.Extension{idp}, nil, time.Hour), issuer.Parsed, nil, time.Now()); e == nil {
		t.Fatal("missing signer accepted")
	}
	// Delta entries inherit certificateIssuer independently from the base.
	change := revokedEntry(leaf, 1)
	change.ExtraExtensions = []pkix.Extension{ext("issuer", true, seq(tagged(4, true, issuer.Parsed.RawSubject)))}
	delta := doc(t, makeCRL(t, signer, 3, []pkix.Extension{idp, ext("delta", true, der(big.NewInt(1)))}, []x509.RevocationListEntry{change}, time.Hour), issuer, signer.Parsed)
	verdict(t, "revoked", leaf, issuer, indirect, delta, signerStatus)
}
func TestCRLRejectsMalformedOrAmbiguousEvidence(t *testing.T) {
	issuer := testcert.Issue(t, "issuer", true, nil, nil, nil)
	leaf := testcert.Issue(t, "leaf", false, &issuer, nil, nil)
	for _, extensions := range [][]pkix.Extension{
		{ext("idp", true, seq())}, {ext("idp", false, seq(tagged(1, false, []byte{255})))},
		{ext("idp", true, seq(tagged(1, false, []byte{255}), tagged(2, false, []byte{255})))},
		{ext("idp", true, seq(tagged(3, false, []byte{7, 0x80})))},
		{ext("delta", false, der(big.NewInt(1)))},
		{ext("delta", true, der(big.NewInt(1))), ext("freshest", false, seq(seq(uriName("http://ca.test/delta"))))},
	} {
		if _, e := AuthenticateCRL(makeCRL(t, issuer, 2, extensions, nil, time.Hour), issuer.Parsed, nil, time.Now()); e == nil {
			t.Fatal("malformed CRL accepted", extensions)
		}
	}
	a := doc(t, makeCRL(t, issuer, 1, nil, nil, time.Hour), issuer)
	b := doc(t, makeCRL(t, issuer, 1, nil, []x509.RevocationListEntry{revokedEntry(leaf, 1)}, time.Hour), issuer)
	verdict(t, "unknown", leaf, issuer, a, b)
	newer := doc(t, makeCRL(t, issuer, 2, nil, nil, time.Hour), issuer)
	verdict(t, "good", leaf, issuer, b, newer)
	dup := revokedEntry(leaf, 1)
	if _, e := AuthenticateCRL(makeCRL(t, issuer, 2, nil, []x509.RevocationListEntry{dup, dup}, time.Hour), issuer.Parsed, nil, time.Now()); e == nil {
		t.Fatal("duplicate identity accepted")
	}
}
func FuzzCRLScopeParsing(f *testing.F) {
	f.Add(seq(seq(uriName("http://ca.test/crl"))))
	f.Add(seq(tagged(1, false, []byte{255})))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4096 {
			return
		}
		parsePoints(b, false)
		parseIDP(b)
	})
}

func TestCRLRejectsOversizedIdentifiers(t *testing.T) {
	issuer := testcert.Issue(t, "issuer", true, nil, nil, nil)
	huge := new(big.Int).Lsh(big.NewInt(1), 160)
	cases := []struct {
		exts    []pkix.Extension
		entries []x509.RevocationListEntry
	}{
		{[]pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 20}, Value: der(huge)}}, nil},
		{nil, []x509.RevocationListEntry{{SerialNumber: huge, RevocationTime: time.Now().Add(-time.Hour)}}},
	}
	for _, tc := range cases {
		if _, e := AuthenticateCRL(makeCRL(t, issuer, 1, tc.exts, tc.entries, time.Hour), issuer.Parsed, nil, time.Now()); e == nil {
			t.Fatal("oversized identifier accepted")
		}
	}
}

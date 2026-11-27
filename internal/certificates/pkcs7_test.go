package certificates

import (
	"bytes"
	"certificateworkbench/internal/testcert"
	"encoding/asn1"
	"encoding/pem"
	"testing"
	"time"
)

func bundleDER(t *testing.T, certs []byte) []byte {
	t.Helper()
	inner, e := asn1.Marshal(struct {
		Version      int
		Algorithms   asn1.RawValue
		Content      struct{ OID asn1.ObjectIdentifier }
		Certificates asn1.RawValue
		Signers      asn1.RawValue
	}{1, asn1.RawValue{Tag: 17, IsCompound: true}, struct{ OID asn1.ObjectIdentifier }{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}}, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: certs}, asn1.RawValue{Tag: 17, IsCompound: true}})
	if e != nil {
		t.Fatal(e)
	}
	outer, e := asn1.Marshal(struct {
		OID     asn1.ObjectIdentifier
		Content asn1.RawValue
	}{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: inner}})
	if e != nil {
		t.Fatal(e)
	}
	return outer
}
func TestPKCS7CertificateExtraction(t *testing.T) {
	a := testcert.Issue(t, "first", true, nil, nil, nil)
	b := testcert.Issue(t, "second", false, &a, nil, nil)
	der := bundleDER(t, append(append([]byte{}, a.DER...), b.DER...))
	for _, data := range [][]byte{der, pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CMS", Bytes: der})} {
		cs, e := Parse(data, time.Now())
		if e != nil || len(cs) != 2 {
			t.Fatalf("parse: %v %d", e, len(cs))
		}
		if cs[1].CommonName != "second" {
			t.Fatal("wrong cert")
		}
	}
	for _, data := range [][]byte{append(append([]byte{}, der...), 0), bundleDER(t, nil), bundleDER(t, []byte{0x81, 0}), append(pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: der}), []byte("trailing")...), bundleDER(t, bytes.Repeat(a.DER, 257))} {
		if cs, e := Parse(data, time.Now()); e == nil || cs != nil {
			t.Fatal("malformed bundle yielded result")
		}
	}
}

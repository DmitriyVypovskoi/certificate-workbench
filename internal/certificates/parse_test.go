package certificates

import (
	"bytes"
	"certificateworkbench/internal/testcert"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"net"
	"net/url"
	"testing"
	"time"
)

func TestParseCertificates(t *testing.T) {
	uri, _ := url.Parse("spiffe://example.test/client")
	c := testcert.Issue(t, "<script>alert(1)</script>", false, nil, nil, func(c *x509.Certificate) {
		c.DNSNames = []string{"a.test", "b.test"}
		c.IPAddresses = []net.IP{net.ParseIP("192.0.2.1")}
		c.EmailAddresses = []string{"a@example.test"}
		c.URIs = []*url.URL{uri}
		c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Critical: true, Value: []byte{5, 0}}}
	})
	text := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.DER})
	for name, data := range map[string][]byte{"DER": c.DER, "PEM": text, "multiple": append(append([]byte{}, text...), text...)} {
		t.Run(name, func(t *testing.T) {
			out, e := Parse(data, time.Now())
			if e != nil {
				t.Fatal(e)
			}
			if len(out[0].SAN) != 5 || out[0].CommonName != c.Parsed.Subject.CommonName || out[0].Validity != "Within validity period" {
				t.Fatalf("bad fields: %+v", out[0])
			}
			if name == "multiple" && len(out) != 2 {
				t.Fatal("lost certificate")
			}
			found := false
			for _, e := range out[0].Extensions {
				if e.OID == "1.2.3.4.5" && e.Hex == "0500" && e.Critical {
					found = true
				}
			}
			if !found {
				t.Fatal("unknown extension lost")
			}
		})
	}
	for name, data := range map[string][]byte{"junk": append([]byte("junk"), text...), "trailing": append(append([]byte{}, text...), []byte("junk")...), "key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2}}), "mixed": append(append([]byte{}, text...), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}})...), "empty": {}, "too large": make([]byte, MaxInput+1), "DER suffix": append(append([]byte{}, c.DER...), 0), "headers": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.DER, Headers: map[string]string{"X": "y"}}), "nested malformed": append([]byte("-----BEGIN CERTIFICATE-----\ninvalid\n"), text...), "too many": bytes.Repeat(text, MaxCertificates+1)} {
		t.Run(name, func(t *testing.T) {
			if _, e := Parse(data, time.Now()); e == nil {
				t.Fatal("accepted invalid input")
			}
		})
	}
	out, _ := Parse(c.DER, c.Parsed.NotAfter.Add(time.Second))
	if out[0].Validity != "Expired" {
		t.Fatal("expiry")
	}
	out, _ = Parse(c.DER, c.Parsed.NotBefore.Add(-time.Second))
	if out[0].Validity != "Not yet valid" {
		t.Fatal("future")
	}
}
func TestUPN(t *testing.T) {
	oid, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3})
	value, _ := asn1.MarshalWithParams("alice@example.test", "utf8")
	explicit, _ := asn1.Marshal(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: value})
	other, _ := asn1.Marshal(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: append(oid, explicit...)})
	seq, _ := asn1.Marshal(asn1.RawValue{Tag: 16, IsCompound: true, Bytes: other})
	fields := otherSAN(seq)
	if len(fields) != 1 || fields[0].Name != "UPN" || fields[0].Value != "alice@example.test" {
		t.Fatalf("%+v", fields)
	}
}

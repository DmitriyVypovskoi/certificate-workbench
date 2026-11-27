package requests_test

import (
	"bytes"
	"certificateworkbench/internal/requests"
	"certificateworkbench/internal/testcert"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"strings"
	"testing"
)

func TestDecodeCSRFormats(t *testing.T) {
	in := makeInput("ECC", 384)
	in.KeyUsage = []string{"digitalSignature"}
	in.ExtendedKeyUsage = []string{"clientAuth"}
	generated, e := requests.Generate(context.Background(), in, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer generated.Private.Destroy()
	block, _ := pem.Decode([]byte(generated.PEM))
	legacy := pem.EncodeToMemory(&pem.Block{Type: "NEW CERTIFICATE REQUEST", Bytes: block.Bytes})
	for name, b := range map[string][]byte{"PEM": []byte(generated.PEM), "DER": block.Bytes, "legacy": legacy} {
		t.Run(name, func(t *testing.T) {
			out, e := requests.Decode(b)
			if e != nil {
				t.Fatal(e)
			}
			if out.SignatureStatus != "Valid" || out.SPKI != generated.SPKI || !strings.Contains(out.Key, "P-384") || len(out.SAN) != 5 || len(out.Usage) != 2 || len(out.Extensions) != 3 || len(out.Attributes) != 1 || out.Attributes[0].OID != "1.2.840.113549.1.9.14" {
				t.Fatalf("lost CSR content: %+v", out)
			}
			found := false
			for _, s := range out.SAN {
				if s.Name == "UPN" && s.Value == "alice@example.test" {
					found = true
				}
			}
			if !found {
				t.Fatal("UPN absent")
			}
		})
	}
	bad := append([]byte{}, block.Bytes...)
	bad[len(bad)-1] ^= 1
	out, e := requests.Decode(bad)
	if e != nil || out.SignatureStatus != "Invalid" || out.Subject == "" {
		t.Fatal("invalid signature must remain inspectable", e, out.SignatureStatus)
	}
}
func TestDecodeCSRRejectsMixedAndMalformedInputs(t *testing.T) {
	g, e := requests.Generate(context.Background(), makeInput("ECC", 256), nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Private.Destroy()
	b, _ := pem.Decode([]byte(g.PEM))
	cert := testcert.Issue(t, "example.test", false, nil, nil, nil)
	cases := map[string][]byte{"empty": {}, "oversize": make([]byte, requests.MaxCSRInput+1), "certificate": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.DER}), "private key": g.Private.Copy(), "two CSRs": []byte(g.PEM + g.PEM), "leading garbage": []byte("junk" + g.PEM), "trailing garbage": []byte(g.PEM + "junk"), "DER suffix": append(append([]byte{}, b.Bytes...), 0), "headers": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: b.Bytes, Headers: map[string]string{"X": "y"}}), "nested": []byte("-----BEGIN CERTIFICATE REQUEST-----\ninvalid\n" + g.PEM)}
	defer clear(cases["private key"])
	for name, input := range cases {
		t.Run(name, func(t *testing.T) {
			if _, e := requests.Decode(input); e == nil {
				t.Fatal("invalid input accepted")
			}
		})
	}
}
func TestDecodeUnknownExtensionAndSubjectRDNs(t *testing.T) {
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: "<img src=x onerror=alert(1)>", OrganizationalUnit: []string{"one", "two"}}, ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5}, Critical: true, Value: []byte{5, 0}}}}
	der, e := x509.CreateCertificateRequest(rand.Reader, tpl, k)
	if e != nil {
		t.Fatal(e)
	}
	out, e := requests.Decode(der)
	if e != nil {
		t.Fatal(e)
	}
	if len(out.Extensions) != 1 || out.Extensions[0].OID != "1.2.3.4.5" || out.Extensions[0].Hex != "0500" || !out.Extensions[0].Critical {
		t.Fatal("unknown extension lost")
	}
	units := []string{}
	for _, f := range out.SubjectFields {
		if strings.HasPrefix(f.Name, "OU ·") {
			units = append(units, f.Value)
		}
	}
	if len(units) != 2 {
		t.Fatal("repeated RDN lost")
	}

	oid, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2})
	unsupported := append([]byte{}, der...)
	index := bytes.LastIndex(unsupported, oid)
	if index < 0 {
		t.Fatal("signature OID not found")
	}
	unsupported[index+len(oid)-1] = 99
	unknown, e := requests.Decode(unsupported)
	if e != nil || unknown.SignatureStatus != "Unsupported" {
		t.Fatal("unknown signature algorithm was not distinguished", e, unknown.SignatureStatus)
	}
	if !bytes.Contains([]byte(out.Subject), []byte("<img")) {
		t.Fatal("unexpected alteration")
	}
}

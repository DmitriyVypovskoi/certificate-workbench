package requests_test

import (
	"certificateworkbench/internal/crypto/openssl"
	"certificateworkbench/internal/requests"
	"certificateworkbench/internal/secret"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"testing"
)

func makeInput(algorithm string, bits int) requests.Input {
	return requests.Input{Subject: requests.Subject{CN: "client.example.test", O: "Example", C: "GB"}, Algorithm: algorithm, Bits: bits, SAN: []requests.SAN{{Type: "DNS", Value: "api.example.test"}, {Type: "IP", Value: "2001:db8::1"}, {Type: "Email", Value: "alice@example.test"}, {Type: "URI", Value: "spiffe://example.test/client"}, {Type: "UPN", Value: "alice@example.test"}}}
}
func TestGenerateEveryKeyOption(t *testing.T) {
	for _, cfg := range []struct {
		a string
		b int
	}{{"RSA", 2048}, {"RSA", 4096}, {"RSA", 8192}, {"ECC", 256}, {"ECC", 384}, {"ECC", 521}} {
		t.Run(fmt.Sprintf("%s-%d", cfg.a, cfg.b), func(t *testing.T) {
			r, e := requests.Generate(context.Background(), makeInput(cfg.a, cfg.b), nil, nil)
			if e != nil {
				t.Fatal(e)
			}
			defer r.Private.Destroy()
			b, _ := pem.Decode([]byte(r.PEM))
			c, e := x509.ParseCertificateRequest(b.Bytes)
			if e != nil || c.CheckSignature() != nil {
				t.Fatal("bad CSR", e)
			}
			if c.Subject.CommonName != "client.example.test" || len(c.DNSNames) != 1 || len(c.IPAddresses) != 1 || len(c.URIs) != 1 || len(c.EmailAddresses) != 1 {
				t.Fatal("lost fields")
			}
			keyBytes := r.Private.Copy()
			defer clear(keyBytes)
			k, _ := pem.Decode(keyBytes)
			private, e := x509.ParsePKCS8PrivateKey(k.Bytes)
			if e != nil {
				t.Fatal(e)
			}
			switch key := private.(type) {
			case *rsa.PrivateKey:
				if key.N.BitLen() != cfg.b || !key.PublicKey.Equal(c.PublicKey) {
					t.Fatal("wrong RSA key")
				}
			case *ecdsa.PrivateKey:
				if key.Params().BitSize != cfg.b || !key.PublicKey.Equal(c.PublicKey) {
					t.Fatal("wrong EC key")
				}
			default:
				t.Fatal("wrong key kind")
			}
			raw, _ := json.Marshal(r)
			if strings.Contains(string(raw), "PRIVATE KEY") {
				t.Fatal("secret leaked into DTO")
			}
			found := false
			for _, ex := range c.Extensions {
				if ex.Id.String() == "2.5.29.17" {
					var values []asn1.RawValue
					if _, e = asn1.Unmarshal(ex.Value, &values); e != nil || len(values) != 5 {
						t.Fatal("SAN encoding", e)
					}
					found = values[4].Tag == 0
				}
			}
			if !found {
				t.Fatal("UPN absent")
			}
		})
	}
}
func TestFreshKeysAndEmptySubjectSAN(t *testing.T) {
	in := makeInput("ECC", 384)
	in.Subject = requests.Subject{}
	a, e := requests.Generate(context.Background(), in, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Private.Destroy()
	b, e := requests.Generate(context.Background(), in, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer b.Private.Destroy()
	if a.SPKI == b.SPKI {
		t.Fatal("key reused")
	}
	block, _ := pem.Decode([]byte(a.PEM))
	csr, _ := x509.ParseCertificateRequest(block.Bytes)
	if !csr.Extensions[0].Critical {
		t.Fatal("empty subject needs critical SAN")
	}
}
func TestValidation(t *testing.T) {
	for name, mutate := range map[string]func(*requests.Input){"curve512": func(i *requests.Input) { i.Bits = 512 }, "RSA1024": func(i *requests.Input) { i.Algorithm = "RSA"; i.Bits = 1024 }, "DNS URL": func(i *requests.Input) { i.SAN[0].Value = "https://example.test" }, "duplicate": func(i *requests.Input) { i.SAN = append(i.SAN, requests.SAN{Type: "DNS", Value: "API.EXAMPLE.TEST"}) }, "country": func(i *requests.Input) { i.Subject.C = "123" }, "control": func(i *requests.Input) { i.Subject.CN = "x\ny" }, "IP": func(i *requests.Input) { i.SAN[1].Value = "999.1.1.1" }, "URI": func(i *requests.Input) { i.SAN[3].Value = "relative/path" }, "unknown": func(i *requests.Input) { i.SAN[4].Type = "unknown" }, "limit": func(i *requests.Input) { i.SAN = make([]requests.SAN, 4097) }} {
		t.Run(name, func(t *testing.T) {
			i := makeInput("ECC", 384)
			mutate(&i)
			if requests.Validate(i) == nil {
				t.Fatal("invalid request accepted")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := requests.Generate(ctx, makeInput("ECC", 384), nil, nil); e == nil {
		t.Fatal("cancelled context ignored")
	}
}
func TestEncryptedPKCS8RoundTrip(t *testing.T) {
	engine, e := openssl.New(os.Getenv("WORKBENCH_HELPER"))
	if e != nil {
		t.Fatal(e)
	}
	in := makeInput("ECC", 384)
	in.Encrypt = true
	pass := secret.New([]byte("тестовый пароль"))
	defer pass.Destroy()
	r, e := requests.Generate(context.Background(), in, pass, engine)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Private.Destroy()
	keyPEM := r.Private.Copy()
	defer clear(keyPEM)
	key, _ := pem.Decode(keyPEM)
	if key.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatal("plaintext output")
	}
	var envelope struct {
		Algorithm pkix.AlgorithmIdentifier
		Data      []byte
	}
	if _, e = asn1.Unmarshal(key.Bytes, &envelope); e != nil || envelope.Algorithm.Algorithm.String() != "1.2.840.113549.1.5.13" {
		t.Fatal("not PBES2", e)
	}
	var params struct {
		KDF    pkix.AlgorithmIdentifier
		Cipher pkix.AlgorithmIdentifier
	}
	if _, e = asn1.Unmarshal(envelope.Algorithm.Parameters.FullBytes, &params); e != nil || params.KDF.Algorithm.String() != "1.2.840.113549.1.5.12" || params.Cipher.Algorithm.String() != "2.16.840.1.101.3.4.1.42" {
		t.Fatal("unexpected encryption parameters", e)
	}
	var kdf struct {
		Salt       []byte
		Iterations int
		KeyLength  int                      `asn1:"optional"`
		PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
	}
	if _, e = asn1.Unmarshal(params.KDF.Parameters.FullBytes, &kdf); e != nil || kdf.Iterations != 100000 || kdf.PRF.Algorithm.String() != "1.2.840.113549.2.9" {
		t.Fatal("unexpected KDF", e, kdf.Iterations, kdf.PRF.Algorithm)
	}
	keyDER := secret.New(key.Bytes)
	defer keyDER.Destroy()
	csr, _ := pem.Decode([]byte(r.PEM))
	match, e := engine.MatchCSRKey(context.Background(), keyDER, pass, csr.Bytes)
	if e != nil || !match {
		t.Fatal("encrypted key mismatch", e)
	}
	wrong := secret.New([]byte("wrong"))
	defer wrong.Destroy()
	if _, e = engine.MatchCSRKey(context.Background(), keyDER, wrong, csr.Bytes); e == nil {
		t.Fatal("wrong password accepted")
	}
}

func TestRequestedUsageExtensions(t *testing.T) {
	in := makeInput("RSA", 2048)
	in.KeyUsage = []string{"digitalSignature", "keyEncipherment"}
	in.ExtendedKeyUsage = []string{"serverAuth", "clientAuth"}
	r, e := requests.Generate(context.Background(), in, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Private.Destroy()
	b, _ := pem.Decode([]byte(r.PEM))
	csr, _ := x509.ParseCertificateRequest(b.Bytes)
	seen := 0
	for _, ext := range csr.Extensions {
		switch ext.Id.String() {
		case "2.5.29.15":
			var bits asn1.BitString
			if _, e = asn1.Unmarshal(ext.Value, &bits); e != nil || bits.At(0) != 1 || bits.At(1) != 0 || bits.At(2) != 1 || !ext.Critical {
				t.Fatal("wrong KU", e)
			}
			seen++
		case "2.5.29.37":
			var oids []asn1.ObjectIdentifier
			if _, e = asn1.Unmarshal(ext.Value, &oids); e != nil || len(oids) != 2 || oids[0].String() != "1.3.6.1.5.5.7.3.1" || oids[1].String() != "1.3.6.1.5.5.7.3.2" {
				t.Fatal("wrong EKU", e)
			}
			seen++
		}
	}
	if seen != 2 {
		t.Fatal("missing usages")
	}
	in.KeyUsage = []string{"keyCertSign"}
	if requests.Validate(in) == nil {
		t.Fatal("CA usage accepted")
	}
	in.Algorithm = "ECC"
	in.Bits = 384
	in.KeyUsage = []string{"keyEncipherment"}
	if requests.Validate(in) == nil {
		t.Fatal("ECC encipherment accepted")
	}
}

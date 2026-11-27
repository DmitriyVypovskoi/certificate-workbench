package openssl

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"certificateworkbench/internal/secret"
	"certificateworkbench/internal/testcert"
)

func secretForTest(t *testing.T, b []byte) *secret.Bytes {
	t.Helper()
	s := secret.New(b)
	t.Cleanup(s.Destroy)
	return s
}
func keyForTest(t *testing.T, key any) *secret.Bytes {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(der)
	return secretForTest(t, der)
}

func TestPKCS12RoundTrip(t *testing.T) {
	e := helper(t)
	ctx := context.Background()
	root := testcert.Issue(t, "root", true, nil, nil, nil)
	issuer := testcert.Issue(t, "issuer", true, &root, nil, nil)
	for _, algorithm := range []string{"RSA-2048", "ECC-P384"} {
		var key any
		if algorithm == "RSA-2048" {
			var err error
			key, err = rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
		} else {
			var err error
			key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
		}
		var public any
		switch k := key.(type) {
		case *rsa.PrivateKey:
			public = &k.PublicKey
		case *ecdsa.PrivateKey:
			public = &k.PublicKey
		}
		template := testcert.Issue(t, "example.test", false, &issuer, nil, nil).Parsed
		leaf, err := x509.CreateCertificate(rand.Reader, template, issuer.Parsed, public, issuer.Key)
		if err != nil {
			t.Fatal(err)
		}
		private := keyForTest(t, key)
		for _, password := range []string{"", "Пароль-🔑-test"} {
			name := "protected"
			if password == "" {
				name = "empty-password"
			}
			t.Run(algorithm+"/"+name, func(t *testing.T) {
				pass := secretForTest(t, []byte(password))
				pfx, err := e.CreatePKCS12(ctx, CreateContainer{PrivateKeyDER: private, Password: pass, CertificateDER: leaf, ChainDER: [][]byte{issuer.DER, root.DER}, FriendlyName: "Рабочий TLS"})
				if err != nil {
					t.Fatal(err)
				}
				defer pfx.Destroy()
				preview, err := e.InspectPKCS12(ctx, pfx, pass)
				if err != nil {
					t.Fatal(err)
				}
				if preview.Integrity != "MAC verified" || len(preview.Objects) != 4 {
					t.Fatalf("unexpected preview: count=%d integrity=%s", len(preview.Objects), preview.Integrity)
				}
				var keyID uint16
				var certs [][]byte
				foundLabel := false
				matches := 0
				for _, o := range preview.Objects {
					if o.Kind == "key" {
						keyID = o.ID
						if _, err := x509.ParsePKIXPublicKey(o.DER); err != nil {
							t.Fatal("preview key is not public SPKI")
						}
					} else {
						certs = append(certs, o.DER)
					}
					if o.FriendlyName == "Рабочий TLS" {
						foundLabel = true
					}
				}
				if !foundLabel {
					t.Fatal("friendly name lost")
				}
				for i, want := range [][]byte{leaf, issuer.DER, root.DER} {
					if !bytes.Equal(certs[i], want) {
						t.Fatalf("certificate/order changed at %d", i)
					}
				}
				for _, pair := range preview.Pairs {
					if pair.Status == "match" {
						matches++
					}
				}
				if matches != 1 {
					t.Fatalf("matching pairs=%d", matches)
				}
				if _, err := json.Marshal(preview); err != nil {
					t.Fatal("public preview must be serializable")
				}
				for _, encrypted := range []bool{false, true} {
					outpass := secretForTest(t, []byte("output-key-password"))
					extracted, err := e.ExtractPKCS12(ctx, ExtractContainer{Container: pfx, Password: pass, ExpectedContainerID: preview.ContainerID, KeyIDs: []uint16{keyID}, EncryptKeys: encrypted, KeyPassword: outpass})
					if err != nil {
						t.Fatal(err)
					}
					if len(extracted.Keys) != 1 || extracted.Keys[0].Encrypted != encrypted {
						t.Fatal("wrong extracted keys")
					}
					var matchPass *secret.Bytes
					if encrypted {
						matchPass = outpass
					}
					match, err := e.MatchCertificateKey(ctx, extracted.Keys[0].DER, matchPass, leaf)
					if err != nil || !match {
						t.Fatalf("extracted key mismatch: %v", err)
					}
					if !encrypted {
						der := extracted.Keys[0].DER.Copy()
						_, err := x509.ParsePKCS8PrivateKey(der)
						clear(der)
						if err != nil {
							t.Fatal("plaintext export is not PKCS#8")
						}
					}
					extracted.Destroy()
				}
				none, err := e.ExtractPKCS12(ctx, ExtractContainer{Container: pfx, Password: pass, ExpectedContainerID: preview.ContainerID})
				if err != nil || len(none.Keys) != 0 {
					t.Fatalf("unselected key extracted: %v", err)
				}
			})
		}
	}
}

func TestContainerFailuresReturnNoPartialResult(t *testing.T) {
	e := helper(t)
	ctx := context.Background()
	leaf := testcert.Issue(t, "example.test", false, nil, nil, nil)
	key := keyForTest(t, leaf.Key)
	pass := secretForTest(t, []byte("correct-password"))
	pfx, err := e.CreatePKCS12(ctx, CreateContainer{PrivateKeyDER: key, CertificateDER: leaf.DER, Password: pass})
	if err != nil {
		t.Fatal(err)
	}
	defer pfx.Destroy()
	preview, err := e.InspectPKCS12(ctx, pfx, pass)
	if err != nil {
		t.Fatal(err)
	}
	var keyID uint16
	var certID uint16
	for _, o := range preview.Objects {
		if o.Kind == "key" {
			keyID = o.ID
		} else {
			certID = o.ID
		}
	}
	wrong := secretForTest(t, []byte("wrong-password-private-marker"))
	for _, tc := range []struct {
		name  string
		input ExtractContainer
	}{
		{"wrong password", ExtractContainer{Container: pfx, Password: wrong, ExpectedContainerID: preview.ContainerID, KeyIDs: []uint16{keyID}}},
		{"stale preview", ExtractContainer{Container: pfx, Password: pass, ExpectedContainerID: "stale", KeyIDs: []uint16{keyID}}},
		{"certificate as key", ExtractContainer{Container: pfx, Password: pass, ExpectedContainerID: preview.ContainerID, KeyIDs: []uint16{certID}}},
		{"duplicate key", ExtractContainer{Container: pfx, Password: pass, ExpectedContainerID: preview.ContainerID, KeyIDs: []uint16{keyID, keyID}}},
		{"empty encrypted password", ExtractContainer{Container: pfx, Password: pass, ExpectedContainerID: preview.ContainerID, KeyIDs: []uint16{keyID}, EncryptKeys: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := e.ExtractPKCS12(ctx, tc.input)
			if err == nil || len(r.Keys) != 0 || len(r.Preview.Objects) != 0 {
				r.Destroy()
				t.Fatal("failed operation returned partial content")
			}
			if strings.Contains(err.Error(), "wrong-password-private-marker") {
				t.Fatal("password in error")
			}
		})
	}
	b := pfx.Copy()
	b[len(b)-1] ^= 1
	corrupt := secretForTest(t, b)
	clear(b)
	if r, err := e.InspectPKCS12(ctx, corrupt, pass); err == nil || len(r.Objects) != 0 {
		t.Fatal("corrupt container accepted")
	}
	if r, err := e.InspectPKCS12(ctx, secretForTest(t, []byte("invalid DER")), pass); err == nil || len(r.Objects) != 0 {
		t.Fatal("malformed container accepted")
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if r, err := e.InspectPKCS12(ctx, pfx, pass); !errors.Is(err, context.Canceled) || len(r.Objects) != 0 {
		t.Fatalf("cancellation: %v", err)
	}
}

func TestMatchCertificateAndCSR(t *testing.T) {
	e := helper(t)
	ctx := context.Background()
	leaf := testcert.Issue(t, "example.test", false, nil, nil, nil)
	other := testcert.Issue(t, "other.test", false, nil, nil, nil)
	key := keyForTest(t, leaf.Key)
	for _, tc := range []struct {
		cert []byte
		want bool
	}{{leaf.DER, true}, {other.DER, false}} {
		match, err := e.MatchCertificateKey(ctx, key, nil, tc.cert)
		if err != nil || match != tc.want {
			t.Fatalf("key comparison: %v", err)
		}
	}
	if pfx, err := e.CreatePKCS12(ctx, CreateContainer{PrivateKeyDER: key, CertificateDER: other.DER}); err == nil || pfx != nil {
		t.Fatal("mismatched key exported")
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: leaf.Parsed.Subject, DNSNames: []string{"example.test"}}, leaf.Key)
	if err != nil {
		t.Fatal(err)
	}
	if match, err := e.MatchCSRKey(ctx, key, nil, csr); err != nil || !match {
		t.Fatalf("CSR match: %v", err)
	}
	csr[len(csr)-1] ^= 1
	if match, err := e.MatchCSRKey(ctx, key, nil, csr); err == nil || match {
		t.Fatal("invalid CSR signature ignored")
	}
}

func TestContainerInputLimits(t *testing.T) {
	e := helper(t)
	ctx := context.Background()
	s := secretForTest(t, []byte{0, 1})
	if _, err := e.InspectPKCS12(ctx, s, secretForTest(t, []byte("password\x00suffix"))); err == nil {
		t.Fatal("NUL password truncated")
	}
	if _, err := e.InspectPKCS12(ctx, secretForTest(t, make([]byte, 900001)), nil); err == nil {
		t.Fatal("oversized input accepted")
	}
}

func nativeFixture(t *testing.T, mode string) *secret.Bytes {
	t.Helper()
	path := filepath.Join(filepath.Dir(os.Getenv("WORKBENCH_HELPER")), "pfx-fixture")
	cmd := exec.Command(path, mode)
	cmd.Env = []string{"LANG=C"}
	b, err := cmd.Output()
	if err != nil {
		t.Fatalf("build test fixture generator first: %v", err)
	}
	defer clear(b)
	return secretForTest(t, b)
}

func TestMultiIdentityAndCertificateOnlyContainers(t *testing.T) {
	e := helper(t)
	ctx := context.Background()
	pass := secretForTest(t, []byte("fixture-pass"))
	for _, mode := range []string{"multi", "cert-only", "legacy", "null-password"} {
		t.Run(mode, func(t *testing.T) {
			pfx := nativeFixture(t, mode)
			password := pass
			if mode == "null-password" {
				password = nil
			}
			preview, err := e.InspectPKCS12(ctx, pfx, password)
			if err != nil {
				t.Fatal(err)
			}
			var ids []uint16
			certs := 0
			for _, o := range preview.Objects {
				if o.Kind == "key" {
					ids = append(ids, o.ID)
				} else {
					certs++
				}
			}
			if mode == "multi" && (len(ids) != 2 || certs != 2 || len(preview.Pairs) != 4) {
				t.Fatal("multiple identities truncated")
			}
			if mode == "cert-only" && (len(ids) != 0 || certs != 1) {
				t.Fatal("certificate-only container misread")
			}
			for _, id := range ids {
				r, err := e.ExtractPKCS12(ctx, ExtractContainer{Container: pfx, Password: password, ExpectedContainerID: preview.ContainerID, KeyIDs: []uint16{id}})
				if err != nil {
					t.Fatal(err)
				}
				if len(r.Keys) != 1 || r.Keys[0].ID != id {
					r.Destroy()
					t.Fatal("selection exported an extra key")
				}
				r.Destroy()
			}
		})
	}
}

func TestUnsupportedContainersFailExplicitly(t *testing.T) {
	e := helper(t)
	pass := secretForTest(t, []byte("fixture-pass"))
	for _, tc := range []struct{ mode, reason string }{{"no-mac", "ContainerWithoutMACUnsupported"}, {"excessive-mac", "MACIterationLimit"}, {"unknown-bag", "UnsupportedBagType"}} {
		t.Run(tc.mode, func(t *testing.T) {
			pfx := nativeFixture(t, tc.mode)
			r, err := e.InspectPKCS12(context.Background(), pfx, pass)
			if err == nil || !strings.Contains(err.Error(), tc.reason) || len(r.Objects) != 0 {
				t.Fatalf("unsupported input not rejected correctly: %v", err)
			}
		})
	}
}

func TestCreatedContainerReadableByStandardOpenSSLParser(t *testing.T) {
	e := helper(t)
	root := testcert.Issue(t, "root", true, nil, nil, nil)
	issuer := testcert.Issue(t, "issuer", true, &root, nil, nil)
	leaf := testcert.Issue(t, "example.test", false, &issuer, nil, nil)
	pfx, err := e.CreatePKCS12(context.Background(), CreateContainer{PrivateKeyDER: keyForTest(t, leaf.Key), CertificateDER: leaf.DER, ChainDER: [][]byte{issuer.DER, root.DER}, Password: secretForTest(t, []byte("fixture-pass"))})
	if err != nil {
		t.Fatal(err)
	}
	defer pfx.Destroy()
	b := pfx.Copy()
	defer clear(b)
	cmd := exec.Command(filepath.Join(filepath.Dir(os.Getenv("WORKBENCH_HELPER")), "pfx-fixture"), "verify-created")
	cmd.Env = []string{"LANG=C"}
	cmd.Stdin = bytes.NewReader(b)
	if err := cmd.Run(); err != nil {
		t.Fatalf("standard OpenSSL parser could not read exported PFX: %v", err)
	}
}

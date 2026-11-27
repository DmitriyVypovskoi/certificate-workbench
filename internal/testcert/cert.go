// Package testcert creates ephemeral fixtures only. These keys are unrelated
// to the application's key-generation defaults and never belong to a user.
package testcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"
)

type Certificate struct {
	DER    []byte
	Parsed *x509.Certificate
	Key    *ecdsa.PrivateKey
}

func Issue(t testing.TB, name string, ca bool, parent *Certificate, key *ecdsa.PrivateKey, mutate func(*x509.Certificate)) Certificate {
	t.Helper()
	var err error
	if key == nil {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	x := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature}
	if ca {
		x.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		x.DNSNames = []string{name}
		x.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if mutate != nil {
		mutate(x)
	}
	issuer, signer := x, key
	if parent != nil {
		issuer = parent.Parsed
		signer = parent.Key
	}
	der, err := x509.CreateCertificate(rand.Reader, x, issuer, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return Certificate{der, parsed, key}
}

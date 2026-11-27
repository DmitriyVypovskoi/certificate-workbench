// Package diagnostics exercises only freshly generated test material. It never
// opens network sockets, scans user projects or installs trust certificates.
package diagnostics

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"certificateworkbench/internal/chains"
	"certificateworkbench/internal/crypto/openssl"
	"certificateworkbench/internal/secret"
	"certificateworkbench/internal/tlsprobe"
	"certificateworkbench/internal/workspace"
)

type Check struct {
	Name   string
	OK     bool
	Detail string
}

func Run(ctx context.Context, helper, parent string) []Check {
	checks := []Check{}
	run := func(name string, f func() (string, error)) {
		detail, e := f()
		if e != nil {
			detail = e.Error()
		}
		checks = append(checks, Check{name, e == nil, detail})
	}
	run("Workspace write, overwrite, rollback and lock", func() (string, error) {
		dir, e := os.MkdirTemp(parent, "Workbench test Кириллица ")
		if e != nil {
			return "", e
		}
		defer os.RemoveAll(dir)
		s, e := workspace.Open(dir)
		if e != nil {
			return "", e
		}
		defer s.Close()
		other, e := workspace.Open(dir)
		if e == nil {
			other.Close()
			return "", errors.New("second workspace lock unexpectedly succeeded")
		}
		area, e := s.Area("generated/keys")
		if e != nil {
			return "", e
		}
		defer area.Close()
		p, e := area.Prepare("Проверка key.txt", []byte("synthetic test data"))
		if e != nil {
			return "", e
		}
		defer p.Destroy()
		if e = area.Commit(p); e != nil {
			return "", e
		}
		q, e := area.Prepare("Проверка key.txt", []byte("replacement"))
		if e != nil {
			return "", e
		}
		defer q.Destroy()
		if !q.Exists() {
			return "", errors.New("existing file not detected")
		}
		if e = area.Commit(q); e != nil {
			return "", e
		}
		if e = area.Rollback(q); e != nil {
			return "", e
		}
		b, e := area.Read("Проверка key.txt")
		if e != nil {
			return "", e
		}
		if !bytes.Equal(b, []byte("synthetic test data")) {
			return "", errors.New("rollback content mismatch")
		}
		if e = verifyPermissions(filepath.Join(dir, "generated/keys/Проверка key.txt")); e != nil {
			return "", e
		}
		return "Private temporary workspace; Unicode paths, exclusive lock, write and rollback passed", nil
	})
	engine, e := openssl.New(helper)
	if e != nil {
		return append(checks, Check{"Bundled OpenSSL helper", false, e.Error()})
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return append(checks, Check{"Test key", false, e.Error()})
	}
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Workbench temporary test root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	rootDER, e := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if e != nil {
		return append(checks, Check{"Test certificate", false, e.Error()})
	}
	root, e = x509.ParseCertificate(rootDER)
	if e != nil {
		return append(checks, Check{"Test certificate", false, e.Error()})
	}
	leafKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return append(checks, Check{"Test key", false, e.Error()})
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "workbench.test"}, DNSNames: []string{"workbench.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, e := x509.CreateCertificate(rand.Reader, leaf, root, &leafKey.PublicKey, key)
	if e != nil {
		return append(checks, Check{"Test certificate", false, e.Error()})
	}
	keyDER, e := x509.MarshalPKCS8PrivateKey(leafKey)
	if e != nil {
		return append(checks, Check{"Test key encoding", false, e.Error()})
	}
	private := secret.New(keyDER)
	clear(keyDER)
	defer private.Destroy()
	password := secret.New([]byte("temporary diagnostic password"))
	defer password.Destroy()
	run("Bundled OpenSSL: encrypted key and CSR match", func() (string, error) {
		encrypted, e := engine.EncryptPKCS8(ctx, private, password)
		if e != nil {
			return "", e
		}
		defer encrypted.Destroy()
		if _, e = engine.InspectPrivateKey(ctx, encrypted, password); e != nil {
			return "", e
		}
		csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: leaf.Subject, DNSNames: leaf.DNSNames}, leafKey)
		if e != nil {
			return "", e
		}
		match, e := engine.MatchCSRKey(ctx, encrypted, password, csr)
		if e != nil {
			return "", e
		}
		if !match {
			return "", errors.New("CSR/key mismatch")
		}
		return "Encrypted PKCS#8 and CSR signature/key relationship passed", nil
	})
	run("Bundled OpenSSL: PFX round trip", func() (string, error) {
		pfx, e := engine.CreatePKCS12(ctx, openssl.CreateContainer{PrivateKeyDER: private, Password: password, CertificateDER: leafDER, ChainDER: [][]byte{rootDER}})
		if e != nil {
			return "", e
		}
		defer pfx.Destroy()
		preview, e := engine.InspectPKCS12(ctx, pfx, password)
		if e != nil {
			return "", e
		}
		var ids []uint16
		for _, o := range preview.Objects {
			if o.Kind == "key" {
				ids = append(ids, o.ID)
			}
		}
		if len(ids) != 1 {
			return "", errors.New("unexpected PFX key count")
		}
		extracted, e := engine.ExtractPKCS12(ctx, openssl.ExtractContainer{Container: pfx, Password: password, ExpectedContainerID: preview.ContainerID, KeyIDs: ids})
		if e != nil {
			return "", e
		}
		defer extracted.Destroy()
		if len(extracted.Keys) != 1 {
			return "", errors.New("key extraction failed")
		}
		match, e := engine.MatchCertificateKey(ctx, extracted.Keys[0].DER, nil, leafDER)
		if e != nil {
			return "", e
		}
		if !match {
			return "", errors.New("extracted key mismatch")
		}
		return preview.EngineVersion, nil
	})
	run("Bundled OpenSSL: exact custom chain", func() (string, error) {
		p, e := chains.NewProfile([][]byte{rootDER}, nil)
		if e != nil {
			return "", e
		}
		s, e := chains.NewSelection([][]byte{leafDER, rootDER}, p, chains.TLSServer, "workbench.test", now)
		if e != nil {
			return "", e
		}
		r, e := engine.VerifySelectedPath(ctx, s)
		if e != nil {
			return "", e
		}
		if !r.Passed() {
			return "", fmt.Errorf("chain check: %s", r.Reason)
		}
		return "Temporary in-memory anchor; no OS trust changes", nil
	})
	run("Bundled OpenSSL: TLS 1.3 over an in-memory stream", func() (string, error) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		server.SetDeadline(time.Now().Add(15 * time.Second))
		done := make(chan error, 1)
		go func() {
			conn := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, rootDER}, PrivateKey: leafKey}}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, SessionTicketsDisabled: true, NextProtos: []string{"h2"}})
			done <- conn.HandshakeContext(ctx)
		}()
		options := tlsprobe.Defaults()
		options.Host = "workbench.test"
		options.ALPN = []string{"h2"}
		options.TLSVersion = "1.3"
		plan, e := tlsprobe.NewPlan(options)
		if e != nil {
			return "", e
		}
		r, e := engine.Probe(ctx, client, plan)
		server.Close()
		if e != nil {
			return "", e
		}
		if e = <-done; e != nil {
			return "", e
		}
		if r.TLSVersion != "TLSv1.3" || r.ALPN != "h2" || len(r.CertificatesDER) != 2 {
			return "", errors.New("unexpected TLS capture")
		}
		return "TLS handshake and certificate capture passed; no DNS or network sockets", nil
	})
	return checks
}

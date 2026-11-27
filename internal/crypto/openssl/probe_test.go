package openssl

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
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"certificateworkbench/internal/tlsprobe"
)

func helper(t *testing.T) *Engine {
	t.Helper()
	path := os.Getenv("WORKBENCH_HELPER")
	if path == "" {
		t.Fatal("build helper and set WORKBENCH_HELPER; integration checks must not silently skip")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func chain(t *testing.T, dns string, expired bool) tls.Certificate {
	t.Helper()
	now := time.Now()
	var parent *x509.Certificate
	var parentKey *ecdsa.PrivateKey
	var ders [][]byte
	var leafKey *ecdsa.PrivateKey
	for i := 0; i < 3; i++ {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		cert := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: []string{"test root", "test intermediate", dns}[i]}, NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true, IsCA: i < 2, KeyUsage: x509.KeyUsageDigitalSignature}
		if i < 2 {
			cert.KeyUsage |= x509.KeyUsageCertSign
		} else {
			cert.DNSNames = []string{dns}
			cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			if expired {
				cert.NotAfter = now.Add(-time.Hour)
			}
		}
		if parent == nil {
			parent = cert
			parentKey = key
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		parent, err = x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		parentKey = key
		ders = append(ders, der)
		leafKey = key
	}
	// A well-formed OCSPResponse with status unauthorized. Capturing it must
	// never claim that the certificate is good; revocation is checked later.
	return tls.Certificate{Certificate: [][]byte{ders[2], ders[1]}, PrivateKey: leafKey, OCSPStaple: []byte{0x30, 0x03, 0x0a, 0x01, 0x06}}
}

func TestCaptureRealTLS(t *testing.T) {
	e := helper(t)
	defaultCert := chain(t, "portal.example.test", false)
	otherCert := chain(t, "other.example.test", true)
	for _, version := range []string{"1.2", "1.3"} {
		for _, mode := range []tlsprobe.SNIMode{tlsprobe.SNIAuto, tlsprobe.SNICustom, tlsprobe.SNIOff} {
			t.Run(version+"/"+string(mode), func(t *testing.T) {
				o := tlsprobe.Defaults()
				o.Host = "portal.example.test"
				o.EnableIPOverride = true
				o.IPOverride = "192.0.2.25"
				o.SNIMode = mode
				o.ServerName = "other.example.test"
				o.TLSVersion = version
				o.ALPN = []string{"h2", "http/1.1"}
				p, err := tlsprobe.NewPlan(o)
				if err != nil {
					t.Fatal(err)
				}
				client, server := net.Pipe()
				defer client.Close()
				defer server.Close()
				_ = server.SetDeadline(time.Now().Add(5 * time.Second))
				seenSNI := make(chan string, 1)
				serverDone := make(chan error, 1)
				conf := &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13, SessionTicketsDisabled: true, NextProtos: []string{"h2"}, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
					seenSNI <- hello.ServerName
					if hello.ServerName == "other.example.test" {
						return &otherCert, nil
					}
					return &defaultCert, nil
				}}
				go func() {
					s := tls.Server(server, conf)
					err := s.Handshake()
					if err == nil {
						buf := make([]byte, 1)
						n, _ := s.Read(buf)
						if n > 0 {
							err = errors.New("unexpected application data")
						}
					}
					server.Close()
					serverDone <- err
				}()
				result, err := e.Probe(context.Background(), client, p)
				if err != nil {
					t.Fatalf("probe: %v; status=%s, certs=%d", err, result.Status, len(result.CertificatesDER))
				}
				if err := <-serverDone; err != nil {
					t.Fatal(err)
				}
				if got := <-seenSNI; got != p.ServerName() {
					t.Fatalf("SNI: %q want %q", got, p.ServerName())
				}
				want := defaultCert
				if mode == tlsprobe.SNICustom {
					want = otherCert
				}
				if len(result.CertificatesDER) != 2 {
					t.Fatalf("server list changed: %d", len(result.CertificatesDER))
				}
				for i := range want.Certificate {
					if !bytes.Equal(want.Certificate[i], result.CertificatesDER[i]) {
						t.Fatalf("DER/order changed at %d", i)
					}
				}
				if !result.LocalHandshakeComplete || result.TLSVersion != "TLSv"+version || result.Cipher == "" || result.ALPN != "h2" {
					t.Fatalf("connection metadata: %+v", result)
				}
				if result.TrustStatus != "not-performed" || result.NameStatus != "not-performed" || result.RevocationStatus != "not-performed" {
					t.Fatal("capture claimed validation")
				}
				if !bytes.Equal(result.StapledOCSP, want.OCSPStaple) {
					t.Fatal("staple not preserved")
				}
				if mode == tlsprobe.SNICustom {
					leaf, _ := x509.ParseCertificate(result.CertificatesDER[0])
					if leaf.VerifyHostname(p.Options().VerifyName) == nil {
						t.Fatal("test requires distinct SNI and verification name")
					}
				}
			})
		}
	}
}

func TestHandshakeFailurePreservesServerCertificates(t *testing.T) {
	e := helper(t)
	cert := chain(t, "example.test", false)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	_ = server.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan error, 1)
	go func() {
		s := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, ClientAuth: tls.RequireAnyClientCert, SessionTicketsDisabled: true})
		err := s.Handshake()
		server.Close()
		done <- err
	}()
	o := tlsprobe.Defaults()
	o.Host = "example.test"
	o.TLSVersion = "1.2"
	p, _ := tlsprobe.NewPlan(o)
	r, err := e.Probe(context.Background(), client, p)
	if err == nil || r.Status != "partial" || len(r.CertificatesDER) != 2 || r.LocalHandshakeComplete {
		t.Fatalf("incorrect partial: %+v, %v", r, err)
	}
	if err := <-done; err == nil {
		t.Fatal("server unexpectedly accepted absent client certificate")
	}
}

func TestTimeoutAndCancellation(t *testing.T) {
	e := helper(t)
	for _, cancelNow := range []bool{false, true} {
		t.Run(map[bool]string{false: "timeout", true: "cancel"}[cancelNow], func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			done := make(chan struct{})
			hello := make(chan struct{})
			go func() {
				defer close(done)
				buf := make([]byte, 16384)
				server.Read(buf)
				close(hello)
				io.Copy(io.Discard, server)
			}()
			o := tlsprobe.Defaults()
			o.Host = "example.test"
			o.HandshakeTimeout = 250 * time.Millisecond
			p, _ := tlsprobe.NewPlan(o)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if cancelNow {
				go func() { <-hello; cancel() }()
			}
			start := time.Now()
			_, err := e.Probe(ctx, client, p)
			if err == nil || time.Since(start) > 2*time.Second {
				t.Fatalf("operation did not stop promptly: %v", err)
			}
			if cancelNow && !errors.Is(err, context.Canceled) {
				t.Fatalf("cancel cause lost: %v", err)
			}
			<-done
		})
	}
}

func TestMalformedStaplingNeverMeansNotRevoked(t *testing.T) {
	e := helper(t)
	cert := chain(t, "example.test", false)
	cert.OCSPStaple = []byte("malformed test response")
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		client, server := net.Pipe()
		_ = server.SetDeadline(time.Now().Add(3 * time.Second))
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer server.Close()
			s := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: version, MaxVersion: version, SessionTicketsDisabled: true})
			_ = s.Handshake()
		}()
		o := tlsprobe.Defaults()
		o.Host = "example.test"
		if version == tls.VersionTLS12 {
			o.TLSVersion = "1.2"
		} else {
			o.TLSVersion = "1.3"
		}
		p, _ := tlsprobe.NewPlan(o)
		r, err := e.Probe(context.Background(), client, p)
		client.Close()
		server.Close()
		<-done
		if err == nil || r.Status == "completed" || r.RevocationStatus != "not-performed" || r.TrustStatus != "not-performed" {
			t.Fatalf("malformed staple accepted as success: status=%s, err=%v", r.Status, err)
		}
	}
}

func TestFrameLimits(t *testing.T) {
	if _, _, err := readFrame(bytes.NewReader([]byte{'C', 0, 32, 0, 0})); err == nil {
		t.Fatal("oversize accepted")
	}
	if _, _, err := readFrame(bytes.NewReader([]byte{'C', 0, 0, 0, 2, 1})); err == nil {
		t.Fatal("truncated frame accepted")
	}
}

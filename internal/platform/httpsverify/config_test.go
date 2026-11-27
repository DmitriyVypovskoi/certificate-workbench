package httpsverify

import (
	"certificateworkbench/internal/testcert"
	"crypto/tls"
	"crypto/x509"
	"testing"
)

func TestHTTPSValidationCannotBeBypassed(t *testing.T) {
	config := Config()
	if config.VerifyConnection == nil || config.MinVersion < tls.VersionTLS12 {
		t.Fatal("HTTPS verification missing")
	}
	if e := config.VerifyConnection(tls.ConnectionState{}); e == nil {
		t.Fatal("empty peer accepted")
	}
	c := testcert.Issue(t, "untrusted.example.test", false, nil, nil, nil)
	if e := config.VerifyConnection(tls.ConnectionState{ServerName: "wrong.example.test", PeerCertificates: []*x509.Certificate{c.Parsed}}); e == nil {
		t.Fatal("hostname mismatch accepted")
	}
	if e := config.VerifyConnection(tls.ConnectionState{ServerName: "untrusted.example.test", PeerCertificates: []*x509.Certificate{c.Parsed}}); e == nil {
		t.Fatal("self-signed peer accepted")
	}
}

// Package httpsverify validates HTTPS peers against native system policy while
// prohibiting network retrievals inside the OS certificate validator.
package httpsverify

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
)

func Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, // Verification is mandatory in VerifyConnection below, including on resumption.
		VerifyConnection: func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 || len(s.PeerCertificates) > 32 || s.ServerName == "" {
				return errors.New("HTTPS peer chain or server name is missing")
			}
			if e := limit(s.PeerCertificates); e != nil {
				return e
			}
			if e := s.PeerCertificates[0].VerifyHostname(s.ServerName); e != nil {
				return e
			}
			return verify(s.PeerCertificates, s.ServerName)
		}}
}
func limit(cs []*x509.Certificate) error {
	total := 0
	for _, c := range cs {
		if c == nil || len(c.Raw) == 0 {
			return errors.New("invalid HTTPS certificate")
		}
		total += len(c.Raw)
	}
	if len(cs) == 0 || len(cs) > 32 || total > 2<<20 {
		return errors.New("HTTPS chain exceeds limit")
	}
	return nil
}

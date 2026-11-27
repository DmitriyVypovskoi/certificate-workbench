package certificates

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// Parse extracts X.509 certificates from PEM/DER or PKCS#7 SignedData. It does
// not verify CMS signatures, import CRLs, or change the original source bytes.
func Parse(data []byte, now time.Time) ([]Certificate, error) {
	if len(data) == 0 || len(data) > MaxInput {
		return nil, errors.New("certificate input must be between 1 byte and 4 MiB")
	}
	der := data
	trimmed := bytes.TrimSpace(data)
	p7 := false
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN PKCS7-----")) || bytes.HasPrefix(trimmed, []byte("-----BEGIN CMS-----")) {
		block, rest := pem.Decode(trimmed)
		if block == nil || len(block.Headers) > 0 || len(bytes.TrimSpace(rest)) != 0 || bytes.Count(trimmed, []byte("-----BEGIN")) != 1 {
			return nil, errors.New("invalid PKCS#7 PEM")
		}
		der = block.Bytes
		p7 = true
	} else {
		if cs, e := parseX509(data, now); e == nil {
			return cs, nil
		} else if bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
			return nil, e
		}
	}
	var outer struct {
		OID     asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	rest, e := asn1.Unmarshal(der, &outer)
	if e != nil || len(rest) != 0 || outer.OID.String() != "1.2.840.113549.1.7.2" {
		if p7 {
			return nil, errors.New("unsupported or malformed PKCS#7 SignedData")
		}
		return nil, errors.New("input is not an X.509 certificate or supported PKCS#7 bundle")
	}
	var signed struct {
		Version      int
		Algorithms   asn1.RawValue
		Content      asn1.RawValue
		Certificates asn1.RawValue `asn1:"optional,tag:0"`
		CRLs         asn1.RawValue `asn1:"optional,tag:1"`
		Signers      asn1.RawValue
	}
	rest, e = asn1.Unmarshal(outer.Content.Bytes, &signed)
	if e != nil || len(rest) != 0 || signed.Algorithms.Tag != 17 || signed.Signers.Tag != 17 {
		return nil, errors.New("invalid PKCS#7 SignedData structure")
	}
	b := signed.Certificates.Bytes
	out := []Certificate{}
	for len(b) > 0 {
		var raw asn1.RawValue
		rest, e = asn1.Unmarshal(b, &raw)
		if e != nil {
			return nil, e
		}
		if raw.Class != 0 || raw.Tag != 16 {
			return nil, errors.New("PKCS#7 contains an unsupported certificate choice")
		}
		c, e := x509.ParseCertificate(raw.FullBytes)
		if e != nil {
			return nil, fmt.Errorf("PKCS#7 certificate: %w", e)
		}
		out = append(out, describe(c, now))
		if len(out) > MaxCertificates {
			return nil, errors.New("at most 256 certificates per bundle")
		}
		b = rest
	}
	if len(out) == 0 {
		return nil, errors.New("PKCS#7 contains no X.509 certificates")
	}
	return out, nil
}

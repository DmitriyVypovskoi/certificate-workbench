// Package certificates parses public certificates without network access.
package certificates

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

const MaxInput = 4 << 20
const MaxCertificates = 256

type Field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type Extension struct {
	OID      string `json:"oid"`
	Critical bool   `json:"critical"`
	Hex      string `json:"hex"`
}
type Certificate struct {
	ID            string      `json:"id"`
	Subject       string      `json:"subject"`
	Issuer        string      `json:"issuer"`
	CommonName    string      `json:"commonName"`
	Serial        string      `json:"serial"`
	Version       int         `json:"version"`
	NotBefore     string      `json:"notBefore"`
	NotAfter      string      `json:"notAfter"`
	Validity      string      `json:"validity"`
	Signature     string      `json:"signature"`
	Key           string      `json:"key"`
	SHA256        string      `json:"sha256"`
	SHA1          string      `json:"sha1"`
	SPKI          string      `json:"spki"`
	SubjectFields []Field     `json:"subjectFields"`
	IssuerFields  []Field     `json:"issuerFields"`
	SAN           []Field     `json:"san"`
	Constraints   []Field     `json:"constraints"`
	Endpoints     []Field     `json:"endpoints"`
	Extensions    []Extension `json:"extensions"`
	PEM           string      `json:"pem"`
}

// Parse accepts only complete certificate inputs. Private keys, mixed content,
// PEM headers, malformed blocks and trailing garbage are rejected.
func parseX509(data []byte, now time.Time) ([]Certificate, error) {
	if len(data) == 0 || len(data) > MaxInput {
		return nil, errors.New("certificate input must be between 1 byte and 4 MiB")
	}
	var ders [][]byte
	remaining := bytes.TrimSpace(data)
	if bytes.HasPrefix(remaining, []byte("-----BEGIN")) {
		for len(remaining) > 0 {
			const begin = "-----BEGIN CERTIFICATE-----"
			const end = "-----END CERTIFICATE-----"
			if !bytes.HasPrefix(remaining, []byte(begin)) {
				return nil, errors.New("only CERTIFICATE PEM blocks are accepted; remove keys and other content")
			}
			n := bytes.Index(remaining, []byte(end))
			if n < 0 {
				return nil, errors.New("incomplete certificate PEM block")
			}
			blockData := remaining[:n+len(end)]
			block, rest := pem.Decode(blockData)
			if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 || len(bytes.TrimSpace(rest)) > 0 || bytes.Count(blockData, []byte("-----BEGIN")) != 1 {
				return nil, errors.New("invalid certificate PEM block")
			}
			ders = append(ders, block.Bytes)
			if len(ders) > MaxCertificates {
				return nil, errors.New("at most 256 certificates per input")
			}
			remaining = bytes.TrimSpace(remaining[n+len(end):])
		}
	} else {
		ders = append(ders, data)
	}
	result := make([]Certificate, 0, len(ders))
	for i, der := range ders {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", i+1, err)
		}
		result = append(result, describe(c, now))
	}
	return result, nil
}
func hexString(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) }
func digest(b []byte) string    { s := sha256.Sum256(b); return hexString(s[:]) }
func fields(raw []byte) []Field {
	result := []Field{}
	var rdns pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &rdns); err != nil {
		return result
	}
	labels := map[string]string{"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU", "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC"}
	for i, set := range rdns {
		for _, v := range set {
			oid := v.Type.String()
			label := labels[oid]
			if label == "" {
				label = oid
			}
			result = append(result, Field{fmt.Sprintf("%s · %s · RDN %d", label, oid, i+1), fmt.Sprint(v.Value)})
		}
	}
	return result
}
func describe(c *x509.Certificate, now time.Time) Certificate {
	sha1sum := sha1.Sum(c.Raw)
	out := Certificate{ID: digest(c.Raw), Subject: c.Subject.String(), Issuer: c.Issuer.String(), CommonName: c.Subject.CommonName, Serial: hexString(c.SerialNumber.Bytes()), Version: c.Version, NotBefore: c.NotBefore.UTC().Format(time.RFC3339), NotAfter: c.NotAfter.UTC().Format(time.RFC3339), Validity: "Within validity period", Signature: c.SignatureAlgorithm.String(), Key: c.PublicKeyAlgorithm.String(), SHA256: digest(c.Raw), SHA1: hexString(sha1sum[:]), SPKI: digest(c.RawSubjectPublicKeyInfo), SubjectFields: fields(c.RawSubject), IssuerFields: fields(c.RawIssuer), SAN: []Field{}, Constraints: []Field{}, Endpoints: []Field{}, Extensions: []Extension{}, PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))}
	if now.Before(c.NotBefore) {
		out.Validity = "Not yet valid"
	} else if now.After(c.NotAfter) {
		out.Validity = "Expired"
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		out.Key = fmt.Sprintf("RSA · %d bits", k.N.BitLen())
	case *ecdsa.PublicKey:
		out.Key = fmt.Sprintf("ECDSA · %s · %d bits", k.Curve.Params().Name, k.Curve.Params().BitSize)
	case ed25519.PublicKey:
		out.Key = "Ed25519 · 256 bits"
	}
	for _, v := range c.DNSNames {
		out.SAN = append(out.SAN, Field{"DNS", v})
	}
	for _, v := range c.IPAddresses {
		out.SAN = append(out.SAN, Field{"IP", v.String()})
	}
	for _, v := range c.EmailAddresses {
		out.SAN = append(out.SAN, Field{"Email", v})
	}
	for _, v := range c.URIs {
		out.SAN = append(out.SAN, Field{"URI", v.String()})
	}
	out.Constraints = append(out.Constraints, Field{"Basic constraints present", fmt.Sprint(c.BasicConstraintsValid)}, Field{"Certificate authority", fmt.Sprint(c.IsCA)})
	if c.BasicConstraintsValid && c.IsCA {
		limit := "Unspecified"
		if c.MaxPathLenZero || c.MaxPathLen > 0 {
			limit = fmt.Sprint(c.MaxPathLen)
		}
		out.Constraints = append(out.Constraints, Field{"Maximum path length", limit})
	}
	usages := []string{"Digital signature", "Content commitment", "Key encipherment", "Data encipherment", "Key agreement", "Certificate signing", "CRL signing", "Encipher only", "Decipher only"}
	for i, u := range usages {
		if c.KeyUsage&(1<<i) != 0 {
			out.Constraints = append(out.Constraints, Field{"Key usage", u})
		}
	}
	eku := map[x509.ExtKeyUsage]string{x509.ExtKeyUsageAny: "Any", x509.ExtKeyUsageServerAuth: "TLS server authentication", x509.ExtKeyUsageClientAuth: "TLS client authentication", x509.ExtKeyUsageCodeSigning: "Code signing", x509.ExtKeyUsageEmailProtection: "Email protection", x509.ExtKeyUsageTimeStamping: "Time stamping", x509.ExtKeyUsageOCSPSigning: "OCSP signing"}
	for _, u := range c.ExtKeyUsage {
		s, ok := eku[u]
		if !ok {
			s = fmt.Sprintf("Usage %d (see raw extension)", u)
		}
		out.Constraints = append(out.Constraints, Field{"Extended key usage", s})
	}
	for _, u := range c.UnknownExtKeyUsage {
		out.Constraints = append(out.Constraints, Field{"Extended key usage OID", u.String()})
	}
	out.Constraints = append(out.Constraints, Field{"Subject key identifier", hexString(c.SubjectKeyId)}, Field{"Authority key identifier", hexString(c.AuthorityKeyId)})
	for _, p := range c.Policies {
		out.Constraints = append(out.Constraints, Field{"Certificate policy", p.String()})
	}
	for _, v := range c.IssuingCertificateURL {
		out.Endpoints = append(out.Endpoints, Field{"AIA · issuer", v})
	}
	for _, v := range c.OCSPServer {
		out.Endpoints = append(out.Endpoints, Field{"OCSP", v})
	}
	for _, v := range c.CRLDistributionPoints {
		out.Endpoints = append(out.Endpoints, Field{"CRL", v})
	}
	for _, e := range c.Extensions {
		out.Extensions = append(out.Extensions, Extension{e.Id.String(), e.Critical, hexString(e.Value)})
		if e.Id.String() == "2.5.29.17" {
			out.SAN = append(out.SAN, otherSAN(e.Value)...)
		}
	}
	return out
}
func otherSAN(data []byte) []Field {
	result := []Field{}
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(data, &seq); err != nil {
		return result
	}
	rest := seq.Bytes
	for len(rest) > 0 {
		var item asn1.RawValue
		next, err := asn1.Unmarshal(rest, &item)
		if err != nil {
			break
		}
		rest = next
		if item.Class != 2 || item.Tag == 1 || item.Tag == 2 || item.Tag == 6 || item.Tag == 7 {
			continue
		}
		if item.Tag == 0 {
			var oid asn1.ObjectIdentifier
			tail, err := asn1.Unmarshal(item.Bytes, &oid)
			if err == nil && oid.String() == "1.3.6.1.4.1.311.20.2.3" {
				var explicit asn1.RawValue
				if _, err = asn1.Unmarshal(tail, &explicit); err == nil {
					var upn string
					if _, err = asn1.Unmarshal(explicit.Bytes, &upn); err == nil {
						result = append(result, Field{"UPN", upn})
						continue
					}
				}
			}
		}
		result = append(result, Field{fmt.Sprintf("GeneralName [%d] · DER", item.Tag), hexString(item.FullBytes)})
	}
	return result
}

// DecodeSubject preserves RDN order and OIDs for certificate/request inspectors.
func DecodeSubject(raw []byte) []Field { return fields(raw) }

// DecodeOtherSAN retains UPN and unrecognised GeneralName forms for inspectors.
func DecodeOtherSAN(raw []byte) []Field { return otherSAN(raw) }

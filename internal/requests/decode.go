package requests

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"certificateworkbench/internal/certificates"
)

const MaxCSRInput = 4 << 20

type Attribute struct {
	OID string `json:"oid"`
	Hex string `json:"hex"`
}
type Decoded struct {
	Format             string                   `json:"format"`
	Subject            string                   `json:"subject"`
	SubjectFields      []certificates.Field     `json:"subjectFields"`
	Version            int                      `json:"version"`
	Key                string                   `json:"key"`
	SignatureAlgorithm string                   `json:"signatureAlgorithm"`
	SignatureStatus    string                   `json:"signatureStatus"`
	SignatureDetail    string                   `json:"signatureDetail"`
	SHA256             string                   `json:"sha256"`
	SPKI               string                   `json:"spki"`
	SAN                []certificates.Field     `json:"san"`
	Usage              []certificates.Field     `json:"usage"`
	Extensions         []certificates.Extension `json:"extensions"`
	Attributes         []Attribute              `json:"attributes"`
	PEM                string                   `json:"pem"`
}

// Decode is strictly read-only: one complete PKCS#10 object, no networking,
// key generation or workspace writes. An invalid signature remains inspectable.
func Decode(input []byte) (Decoded, error) {
	out := Decoded{SubjectFields: []certificates.Field{}, SAN: []certificates.Field{}, Usage: []certificates.Field{}, Extensions: []certificates.Extension{}, Attributes: []Attribute{}, Format: "DER"}
	if len(input) == 0 || len(input) > MaxCSRInput {
		return out, errors.New("CSR input must be between 1 byte and 4 MiB")
	}
	der := input
	trimmed := bytes.TrimSpace(input)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		label := "CERTIFICATE REQUEST"
		if bytes.HasPrefix(trimmed, []byte("-----BEGIN NEW CERTIFICATE REQUEST-----")) {
			label = "NEW CERTIFICATE REQUEST"
		}
		begin := "-----BEGIN " + label + "-----"
		end := "-----END " + label + "-----"
		if !bytes.HasPrefix(trimmed, []byte(begin)) || !bytes.HasSuffix(trimmed, []byte(end)) || bytes.Count(trimmed, []byte("-----BEGIN")) != 1 {
			return out, errors.New("paste one complete CERTIFICATE REQUEST PEM block, without keys or other objects")
		}
		block, rest := pem.Decode(trimmed)
		if block == nil || block.Type != label || len(block.Headers) > 0 || len(bytes.TrimSpace(rest)) > 0 {
			return out, errors.New("invalid CSR PEM block")
		}
		der = block.Bytes
		out.Format = "PEM"
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return out, fmt.Errorf("cannot parse PKCS#10 CSR: %w", err)
	}
	out.Subject = csr.Subject.String()
	out.SubjectFields = certificates.DecodeSubject(csr.RawSubject)
	out.Version = csr.Version
	out.SignatureAlgorithm = csr.SignatureAlgorithm.String()
	out.Key = csr.PublicKeyAlgorithm.String()
	tooLarge := false
	switch k := csr.PublicKey.(type) {
	case *rsa.PublicKey:
		out.Key = fmt.Sprintf("RSA · %d bits", k.N.BitLen())
		tooLarge = k.N.BitLen() > 16384
	case *ecdsa.PublicKey:
		out.Key = fmt.Sprintf("ECDSA · %s · %d bits", k.Curve.Params().Name, k.Curve.Params().BitSize)
	case ed25519.PublicKey:
		out.Key = "Ed25519 · 256 bits"
	}
	out.SignatureStatus = "Valid"
	out.SignatureDetail = "The CSR signature matches its embedded public key. This is not a certificate trust check."
	if tooLarge {
		out.SignatureStatus = "Not checked"
		out.SignatureDetail = "RSA key exceeds the 16384-bit signature-verification limit."
	} else if e := csr.CheckSignature(); e != nil {
		var insecure x509.InsecureAlgorithmError
		if errors.Is(e, x509.ErrUnsupportedAlgorithm) || errors.As(e, &insecure) {
			out.SignatureStatus = "Unsupported"
			out.SignatureDetail = "The signature algorithm is unsupported or disabled by the verifier."
		} else {
			out.SignatureStatus = "Invalid"
			out.SignatureDetail = "The signature does not verify against the embedded public key."
		}
	}
	out.SHA256 = hashCSR(csr.Raw)
	out.SPKI = hashCSR(csr.RawSubjectPublicKeyInfo)
	out.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr.Raw}))
	for _, v := range csr.DNSNames {
		out.SAN = append(out.SAN, certificates.Field{Name: "DNS", Value: v})
	}
	for _, v := range csr.IPAddresses {
		out.SAN = append(out.SAN, certificates.Field{Name: "IP", Value: v.String()})
	}
	for _, v := range csr.EmailAddresses {
		out.SAN = append(out.SAN, certificates.Field{Name: "Email", Value: v})
	}
	for _, v := range csr.URIs {
		out.SAN = append(out.SAN, certificates.Field{Name: "URI", Value: v.String()})
	}
	for _, ex := range csr.Extensions {
		out.Extensions = append(out.Extensions, certificates.Extension{OID: ex.Id.String(), Critical: ex.Critical, Hex: strings.ToUpper(hex.EncodeToString(ex.Value))})
		switch ex.Id.String() {
		case "2.5.29.17":
			out.SAN = append(out.SAN, certificates.DecodeOtherSAN(ex.Value)...)
		case "2.5.29.15":
			var bits asn1.BitString
			if rest, e := asn1.Unmarshal(ex.Value, &bits); e == nil && len(rest) == 0 {
				labels := []string{"Digital signature", "Content commitment", "Key encipherment", "Data encipherment", "Key agreement", "Certificate signing", "CRL signing", "Encipher only", "Decipher only"}
				for i := 0; i < bits.BitLength; i++ {
					if bits.At(i) == 1 {
						label := fmt.Sprintf("Unknown bit %d", i)
						if i < len(labels) {
							label = labels[i]
						}
						out.Usage = append(out.Usage, certificates.Field{Name: "Key usage", Value: label})
					}
				}
			} else {
				out.Usage = append(out.Usage, certificates.Field{Name: "Key usage", Value: "Cannot decode; see raw extension"})
			}
		case "2.5.29.37":
			var oids []asn1.ObjectIdentifier
			if rest, e := asn1.Unmarshal(ex.Value, &oids); e == nil && len(rest) == 0 {
				labels := map[string]string{"1.3.6.1.5.5.7.3.1": "TLS server authentication", "1.3.6.1.5.5.7.3.2": "TLS client authentication", "1.3.6.1.5.5.7.3.3": "Code signing", "1.3.6.1.5.5.7.3.4": "Email protection", "1.3.6.1.5.5.7.3.8": "Time stamping", "1.3.6.1.5.5.7.3.9": "OCSP signing", "2.5.29.37.0": "Any usage"}
				for _, oid := range oids {
					label := labels[oid.String()]
					if label != "" {
						label += " · "
					}
					out.Usage = append(out.Usage, certificates.Field{Name: "Extended key usage", Value: label + oid.String()})
				}
			} else {
				out.Usage = append(out.Usage, certificates.Field{Name: "Extended key usage", Value: "Cannot decode; see raw extension"})
			}
		}
	}
	var info struct {
		Version    int
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Attributes []asn1.RawValue `asn1:"tag:0"`
	}
	if _, e := asn1.Unmarshal(csr.RawTBSCertificateRequest, &info); e == nil {
		for _, a := range info.Attributes {
			var parsed struct {
				OID    asn1.ObjectIdentifier
				Values []asn1.RawValue `asn1:"set"`
			}
			oid := "Unrecognised attribute"
			if _, e := asn1.Unmarshal(a.FullBytes, &parsed); e == nil {
				oid = parsed.OID.String()
			}
			out.Attributes = append(out.Attributes, Attribute{OID: oid, Hex: strings.ToUpper(hex.EncodeToString(a.FullBytes))})
		}
	}
	return out, nil
}
func hashCSR(b []byte) string {
	sum := sha256.Sum256(b)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

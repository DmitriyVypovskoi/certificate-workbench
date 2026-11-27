// Package requests generates fresh keys and signed PKCS#10 requests offline.
package requests

import (
	"certificateworkbench/internal/secret"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

type SAN struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}
type Subject struct {
	CN string `json:"cn"`
	O  string `json:"o"`
	OU string `json:"ou"`
	C  string `json:"c"`
	ST string `json:"st"`
	L  string `json:"l"`
}
type Input struct {
	KeyUsage         []string `json:"keyUsage"`
	ExtendedKeyUsage []string `json:"extendedKeyUsage"`
	Subject          Subject  `json:"subject"`
	Algorithm        string   `json:"algorithm"`
	Bits             int      `json:"bits"`
	SAN              []SAN    `json:"san"`
	Encrypt          bool     `json:"encrypt"`
}
type Result struct {
	PEM       string        `json:"pem"`
	Subject   string        `json:"subject"`
	Key       string        `json:"key"`
	SPKI      string        `json:"spki"`
	SAN       []SAN         `json:"san"`
	Encrypted bool          `json:"encrypted"`
	Private   *secret.Bytes `json:"-"`
}
type Encryptor interface {
	EncryptPKCS8(context.Context, *secret.Bytes, *secret.Bytes) (*secret.Bytes, error)
}

func Validate(in Input) error {
	if in.Algorithm != "RSA" && in.Algorithm != "ECC" {
		return errors.New("choose RSA or ECC")
	}
	if in.Algorithm == "RSA" && in.Bits != 2048 && in.Bits != 4096 && in.Bits != 8192 {
		return errors.New("RSA supports 2048, 4096 or 8192 bits")
	}
	if in.Algorithm == "ECC" && in.Bits != 256 && in.Bits != 384 && in.Bits != 521 {
		return errors.New("ECC supports P-256, P-384 or P-521")
	}
	for _, s := range []string{in.Subject.CN, in.Subject.O, in.Subject.OU, in.Subject.C, in.Subject.ST, in.Subject.L} {
		if !validText(s) || len(s) > 256 {
			return errors.New("subject fields must be UTF-8 without control characters, at most 256 bytes")
		}
	}
	if in.Subject.C != "" {
		if len(in.Subject.C) != 2 || strings.ToUpper(in.Subject.C) != in.Subject.C || in.Subject.C[0] < 'A' || in.Subject.C[0] > 'Z' || in.Subject.C[1] < 'A' || in.Subject.C[1] > 'Z' {
			return errors.New("country must be two uppercase ASCII letters")
		}
	}
	if len(in.SAN) > 4096 {
		return errors.New("at most 4096 SAN entries")
	}
	if in.Subject == (Subject{}) && len(in.SAN) == 0 {
		return errors.New("enter a subject or at least one SAN")
	}
	for _, entry := range []struct {
		values  []string
		allowed map[string]int
	}{{in.KeyUsage, usageBits}, {in.ExtendedKeyUsage, ekuIndex}} {
		seen := map[string]bool{}
		for _, value := range entry.values {
			if _, ok := entry.allowed[value]; !ok || seen[value] {
				return errors.New("unsupported or duplicate requested key usage")
			}
			seen[value] = true
		}
	}
	for _, value := range in.KeyUsage {
		if in.Algorithm == "ECC" && (value == "keyEncipherment" || value == "dataEncipherment") {
			return errors.New("ECC keys cannot request key/data encipherment")
		}
		if in.Algorithm == "RSA" && value == "keyAgreement" {
			return errors.New("RSA keys cannot request key agreement")
		}
	}
	seen := map[string]bool{}
	total := 0
	for i, s := range in.SAN {
		total += len(s.Value)
		if len(s.Value) == 0 || len(s.Value) > 2048 || !validText(s.Value) || strings.TrimSpace(s.Value) != s.Value {
			return fmt.Errorf("SAN %d: empty, too long or invalid whitespace", i+1)
		}
		key := s.Type + ":" + s.Value
		switch s.Type {
		case "DNS":
			if !validDNS(s.Value) {
				return fmt.Errorf("SAN %d: use a DNS name (ASCII/punycode), with an optional leading *.", i+1)
			}
			key = s.Type + ":" + strings.ToLower(s.Value)
		case "IP":
			ip := net.ParseIP(s.Value)
			if ip == nil {
				return fmt.Errorf("SAN %d: invalid IP address", i+1)
			}
			key = s.Type + ":" + ip.String()
		case "Email":
			a, e := mail.ParseAddress(s.Value)
			if e != nil || a.Address != s.Value || !ascii(s.Value) {
				return fmt.Errorf("SAN %d: use a plain ASCII email address", i+1)
			}
		case "URI":
			u, e := url.Parse(s.Value)
			if e != nil || !u.IsAbs() || !ascii(s.Value) {
				return fmt.Errorf("SAN %d: URI must be absolute and ASCII/percent-encoded", i+1)
			}
		case "UPN":
			if !strings.Contains(s.Value, "@") {
				return fmt.Errorf("SAN %d: UPN must contain @", i+1)
			}
		default:
			return fmt.Errorf("SAN %d: unsupported type", i+1)
		}
		if seen[key] {
			return fmt.Errorf("SAN %d: duplicate entry", i+1)
		}
		seen[key] = true
	}
	if total > 200000 {
		return errors.New("SAN input exceeds 200 KB")
	}
	return nil
}
func validText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func ascii(s string) bool {
	for _, r := range s {
		if r > 127 {
			return false
		}
	}
	return true
}
func validDNS(s string) bool {
	if strings.HasPrefix(s, "*.") {
		s = s[2:]
	}
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
	}
	return true
}
func sanDER(sans []SAN) ([]byte, error) {
	values := []asn1.RawValue{}
	for _, s := range sans {
		v := asn1.RawValue{Class: 2, Bytes: []byte(s.Value)}
		switch s.Type {
		case "DNS":
			v.Tag = 2
		case "IP":
			v.Tag = 7
			ip := net.ParseIP(s.Value)
			if a := ip.To4(); a != nil {
				ip = a
			} else {
				ip = ip.To16()
			}
			v.Bytes = ip
		case "Email":
			v.Tag = 1
		case "URI":
			v.Tag = 6
		case "UPN":
			v.Tag = 0
			v.IsCompound = true
			oid, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3})
			value, e := asn1.MarshalWithParams(s.Value, "utf8")
			if e != nil {
				return nil, e
			}
			explicit, e := asn1.Marshal(asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: value})
			if e != nil {
				return nil, e
			}
			v.Bytes = append(oid, explicit...)
		}
		values = append(values, v)
	}
	return asn1.Marshal(values)
}
func Generate(ctx context.Context, in Input, password *secret.Bytes, engine Encryptor) (out Result, err error) {
	if err = Validate(in); err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	if in.Encrypt && (password.Len() == 0 || engine == nil) {
		return out, errors.New("encryption requires a password and the bundled OpenSSL helper")
	}
	if password.Len() > 1024 {
		return out, errors.New("password exceeds 1024 bytes")
	}
	var key crypto.Signer
	if in.Algorithm == "RSA" {
		key, err = rsa.GenerateKey(rand.Reader, in.Bits)
	} else {
		curve := map[int]elliptic.Curve{256: elliptic.P256(), 384: elliptic.P384(), 521: elliptic.P521()}[in.Bits]
		key, err = ecdsa.GenerateKey(curve, rand.Reader)
	}
	if err != nil {
		return out, err
	}
	if err = ctx.Err(); err != nil {
		return out, err
	}
	s := in.Subject
	name := pkix.Name{CommonName: s.CN}
	if s.C != "" {
		name.Country = []string{s.C}
	}
	if s.O != "" {
		name.Organization = []string{s.O}
	}
	if s.OU != "" {
		name.OrganizationalUnit = []string{s.OU}
	}
	if s.ST != "" {
		name.Province = []string{s.ST}
	}
	if s.L != "" {
		name.Locality = []string{s.L}
	}
	tpl := &x509.CertificateRequest{Subject: name}
	if len(in.SAN) > 0 {
		value, e := sanDER(in.SAN)
		if e != nil {
			return out, e
		}
		tpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Critical: s == (Subject{}), Value: value}}
	}
	if len(in.KeyUsage) > 0 {
		mask := 0
		for _, u := range in.KeyUsage {
			mask |= 1 << usageBits[u]
		}
		length := 0
		for n := mask; n > 0; n >>= 1 {
			length++
		}
		data := make([]byte, (length+7)/8)
		for i := 0; i < length; i++ {
			if mask&(1<<i) != 0 {
				data[i/8] |= 1 << uint(7-i%8)
			}
		}
		value, e := asn1.Marshal(asn1.BitString{Bytes: data, BitLength: length})
		if e != nil {
			return out, e
		}
		tpl.ExtraExtensions = append(tpl.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: value})
	}
	if len(in.ExtendedKeyUsage) > 0 {
		oids := []asn1.ObjectIdentifier{}
		for _, u := range in.ExtendedKeyUsage {
			oids = append(oids, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, ekuIndex[u]})
		}
		value, e := asn1.Marshal(oids)
		if e != nil {
			return out, e
		}
		tpl.ExtraExtensions = append(tpl.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: value})
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tpl, key)
	if err != nil {
		return out, err
	}
	parsed, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return out, err
	}
	if err = parsed.CheckSignature(); err != nil {
		return out, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return out, err
	}
	defer clear(private)
	protected := secret.New(private)
	defer protected.Destroy()
	blockType := "PRIVATE KEY"
	if in.Encrypt {
		encrypted, e := engine.EncryptPKCS8(ctx, protected, password)
		if e != nil {
			return out, e
		}
		defer encrypted.Destroy()
		private = encrypted.Copy()
		defer clear(private)
		blockType = "ENCRYPTED PRIVATE KEY"
	}
	pemKey := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: private})
	defer clear(pemKey)
	hash := sha256.Sum256(parsed.RawSubjectPublicKeyInfo)
	return Result{PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), Subject: name.String(), Key: fmt.Sprintf("%s · %d bits", in.Algorithm, in.Bits), SPKI: strings.ToUpper(hex.EncodeToString(hash[:])), SAN: append([]SAN{}, in.SAN...), Encrypted: in.Encrypt, Private: secret.New(pemKey)}, nil
}

var usageBits = map[string]int{"digitalSignature": 0, "contentCommitment": 1, "keyEncipherment": 2, "dataEncipherment": 3, "keyAgreement": 4}
var ekuIndex = map[string]int{"serverAuth": 1, "clientAuth": 2, "codeSigning": 3, "emailProtection": 4}

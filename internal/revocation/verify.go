// Package revocation authenticates evidence relative to an explicitly selected
// issuer. It does not establish chain trust or make network requests.
package revocation

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"golang.org/x/crypto/ocsp"
	"math/big"
	"time"
)

const skew = 5 * time.Minute

type Evidence struct {
	Status     string    `json:"status"`
	Detail     string    `json:"detail"`
	ThisUpdate time.Time `json:"thisUpdate"`
	NextUpdate time.Time `json:"nextUpdate"`
	ProducedAt time.Time `json:"producedAt"`
	RevokedAt  time.Time `json:"revokedAt"`
	Reason     int       `json:"reason"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

func Issuer(cert, issuer *x509.Certificate) error {
	if cert == nil || issuer == nil {
		return errors.New("choose the certificate and its issuer")
	}
	if e := keyLimit(issuer); e != nil {
		return e
	}
	if !bytes.Equal(cert.RawIssuer, issuer.RawSubject) {
		return errors.New("selected issuer name does not match the certificate")
	}
	if len(cert.AuthorityKeyId) > 0 && len(issuer.SubjectKeyId) > 0 && !bytes.Equal(cert.AuthorityKeyId, issuer.SubjectKeyId) {
		return errors.New("issuer key identifiers do not match")
	}
	return cert.CheckSignatureFrom(issuer)
}
func fresh(this, next, now time.Time) (time.Time, error) {
	if this.IsZero() || this.After(now.Add(skew)) {
		return time.Time{}, errors.New("missing or future thisUpdate")
	}
	end := next
	if end.IsZero() {
		end = this.Add(24 * time.Hour)
	} else if !end.After(this) {
		return time.Time{}, errors.New("nextUpdate is not after thisUpdate")
	}
	if !now.Before(end) {
		return time.Time{}, errors.New("revocation evidence is stale")
	}
	return end, nil
}

type certID struct {
	Algorithm pkix.AlgorithmIdentifier
	NameHash  []byte
	KeyHash   []byte
	Serial    *big.Int
}
type single struct {
	ID         certID
	Status     asn1.RawValue
	This       time.Time        `asn1:"generalized"`
	Next       time.Time        `asn1:"explicit,tag:0,optional,generalized"`
	Extensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
}
type responseData struct {
	Raw        asn1.RawContent
	Version    int `asn1:"optional,default:0,explicit,tag:0"`
	Responder  asn1.RawValue
	Produced   time.Time `asn1:"generalized"`
	Responses  []single
	Extensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

func keyLimit(c *x509.Certificate) error {
	if k, ok := c.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() > 16384 {
		return errors.New("RSA verification key exceeds 16384 bits")
	}
	return nil
}
func ocspPreflight(data []byte) error {
	var envelope struct {
		Status   asn1.Enumerated
		Response struct {
			Type asn1.ObjectIdentifier
			Data []byte
		} `asn1:"explicit,tag:0,optional"`
	}
	rest, e := asn1.Unmarshal(data, &envelope)
	if e != nil || len(rest) != 0 {
		return errors.New("invalid OCSP envelope")
	}
	if envelope.Status != 0 {
		return nil
	}
	var basic struct {
		TBS          responseData
		Algorithm    pkix.AlgorithmIdentifier
		Signature    asn1.BitString
		Certificates []asn1.RawValue `asn1:"explicit,tag:0,optional"`
	}
	rest, e = asn1.Unmarshal(envelope.Response.Data, &basic)
	if e != nil || len(rest) != 0 || len(basic.Certificates) > 16 || len(basic.TBS.Responses) > 64 {
		return errors.New("invalid or oversized OCSP structure")
	}
	for _, raw := range basic.Certificates {
		c, e := x509.ParseCertificate(raw.FullBytes)
		if e != nil {
			return e
		}
		if e = keyLimit(c); e != nil {
			return e
		}
	}
	return nil
}
func OCSP(data []byte, cert, issuer *x509.Certificate, now time.Time) (Evidence, error) {
	var out Evidence
	if e := Issuer(cert, issuer); e != nil {
		return out, e
	}
	if len(data) == 0 || len(data) > 1<<20 {
		return out, errors.New("OCSP response exceeds limit")
	}
	if e := ocspPreflight(data); e != nil {
		return out, e
	}
	r, e := ocsp.ParseResponseForCert(data, cert, nil)
	if e != nil {
		return out, e
	}
	var tbs responseData
	rest, e := asn1.Unmarshal(r.TBSResponseData, &tbs)
	if e != nil || len(rest) != 0 || tbs.Version != 0 || len(tbs.Responses) > 64 {
		return out, errors.New("unsupported OCSP response structure")
	}
	for _, ext := range tbs.Extensions {
		if ext.Critical {
			return out, errors.New("unsupported critical OCSP response extension")
		}
	}
	request, e := ocsp.CreateRequest(cert, issuer, &ocsp.RequestOptions{Hash: r.IssuerHash})
	if e != nil {
		return out, e
	}
	expected, e := ocsp.ParseRequest(request)
	if e != nil {
		return out, e
	}
	matches := 0
	for _, sr := range tbs.Responses {
		if sr.ID.Serial != nil && sr.ID.Serial.Cmp(cert.SerialNumber) == 0 {
			matches++
			if !bytes.Equal(sr.ID.NameHash, expected.IssuerNameHash) || !bytes.Equal(sr.ID.KeyHash, expected.IssuerKeyHash) {
				return out, errors.New("OCSP CertID issuer hashes do not match")
			}
			if sr.Status.Class != 2 || sr.Status.Tag < 0 || sr.Status.Tag > 2 || (sr.Status.Tag != 1 && (sr.Status.IsCompound || len(sr.Status.Bytes) != 0)) {
				return out, errors.New("invalid OCSP certificate status choice")
			}
		}
	}
	if matches != 1 {
		return out, errors.New("ambiguous OCSP certificate status")
	}
	signer := issuer
	if r.Certificate != nil && !bytes.Equal(r.Certificate.Raw, issuer.Raw) {
		signer = r.Certificate
		if e = Issuer(signer, issuer); e != nil {
			return out, errors.New("unauthorized OCSP responder issuer")
		}
		eku := false
		for _, usage := range signer.ExtKeyUsage {
			if usage == x509.ExtKeyUsageOCSPSigning {
				eku = true
			}
		}
		if !eku {
			return out, errors.New("delegated responder lacks OCSP signing EKU")
		}
		if len(signer.UnhandledCriticalExtensions) > 0 || (signer.KeyUsage != 0 && signer.KeyUsage&x509.KeyUsageDigitalSignature == 0) {
			return out, errors.New("unsupported responder constraints or key usage")
		}
		if now.Before(signer.NotBefore) || now.After(signer.NotAfter) || r.ProducedAt.Before(signer.NotBefore) || r.ProducedAt.After(signer.NotAfter) {
			return out, errors.New("OCSP responder certificate is outside validity")
		}
		noCheck := false
		for _, ext := range signer.Extensions {
			if ext.Id.String() == "1.3.6.1.5.5.7.48.1.5" && bytes.Equal(ext.Value, []byte{5, 0}) && !ext.Critical {
				noCheck = true
			}
		}
		if !noCheck {
			return out, errors.New("delegated responder revocation is unestablished: OCSP no-check is absent")
		}
	}
	// Authorization and signature are separate: an embedded copy of the issuer
	// need not be self-signed (for example an intermediate CA).
	if e := r.CheckSignatureFrom(signer); e != nil {
		return out, e
	}
	if len(r.RawResponderName) > 0 {
		if !bytes.Equal(r.RawResponderName, signer.RawSubject) {
			return out, errors.New("OCSP responder name does not match signer")
		}
	} else {
		var pub struct {
			Algorithm pkix.AlgorithmIdentifier
			Key       asn1.BitString
		}
		rest, e := asn1.Unmarshal(signer.RawSubjectPublicKeyInfo, &pub)
		if e != nil || len(rest) != 0 {
			return out, errors.New("invalid responder public key")
		}
		h := sha1.Sum(pub.Key.RightAlign())
		if !bytes.Equal(h[:], r.ResponderKeyHash) {
			return out, errors.New("OCSP responder key hash does not match signer")
		}
	}
	end, e := fresh(r.ThisUpdate, r.NextUpdate, now)
	if e != nil {
		return out, e
	}
	if r.ProducedAt.IsZero() || r.ProducedAt.After(now.Add(skew)) || r.ProducedAt.Before(r.ThisUpdate.Add(-skew)) || (!r.NextUpdate.IsZero() && r.ProducedAt.After(r.NextUpdate)) {
		return out, errors.New("invalid OCSP producedAt")
	}
	out = Evidence{Status: "unknown", Detail: "Authenticated OCSP response: responder returned unknown", ThisUpdate: r.ThisUpdate, NextUpdate: r.NextUpdate, ProducedAt: r.ProducedAt, ExpiresAt: end, Reason: r.RevocationReason}
	switch r.Status {
	case ocsp.Good:
		out.Status = "good"
		out.Detail = "Current OCSP response reports good; chain trust is a separate check"
	case ocsp.Revoked:
		if r.RevokedAt.IsZero() || r.RevokedAt.After(now.Add(skew)) {
			return Evidence{}, errors.New("invalid OCSP revocation time")
		}
		out.Status = "revoked"
		out.Detail = "Current authenticated OCSP response reports revoked"
		out.RevokedAt = r.RevokedAt
	}
	return out, nil
}

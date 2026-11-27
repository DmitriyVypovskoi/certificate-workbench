package revocation

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// CRLDocument is authenticated public input, not a revocation verdict. A stale
// complete CRL may still be the base of a current compatible delta CRL.
type CRLDocument struct {
	list     *x509.RevocationList
	signer   *x509.Certificate
	idp      issuingPoint
	base     *big.Int
	freshest []distributionPoint
	entries  map[string]x509.RevocationListEntry
}

func entryID(issuer []byte, serial *big.Int) string { return issuerID(issuer) + "/" + serial.String() }

// AuthenticateCRL verifies structure and the signing relationship relative to
// issuer. Delegates must be directly issued by issuer; their revocation status
// is checked separately by EvaluateCRLs. No system trust or network is used.
func AuthenticateCRL(data []byte, issuer *x509.Certificate, candidates []*x509.Certificate, now time.Time) (*CRLDocument, error) {
	if issuer == nil {
		return nil, errors.New("choose the certificate issuer")
	}
	if len(data) == 0 || len(data) > 16<<20 {
		return nil, errors.New("CRL exceeds limit")
	}
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		b, rest := pem.Decode(trimmed)
		if b == nil || b.Type != "X509 CRL" || len(b.Headers) > 0 || len(bytes.TrimSpace(rest)) > 0 || bytes.Count(trimmed, []byte("-----BEGIN")) != 1 {
			return nil, errors.New("expected one X509 CRL PEM block")
		}
		data = b.Bytes
	}
	crl, e := x509.ParseRevocationList(data)
	if e != nil {
		return nil, e
	}
	if !bytes.Equal(crl.Raw, data) {
		return nil, errors.New("trailing CRL data")
	}
	if len(crl.RevokedCertificateEntries) > 200000 {
		return nil, errors.New("CRL entry limit exceeded")
	}
	d := &CRLDocument{list: crl, idp: issuingPoint{distributionPoint: distributionPoint{reasons: allReasons}}, entries: map[string]x509.RevocationListEntry{}}
	seen := map[string]bool{}
	for _, ext := range crl.Extensions {
		oid := ext.Id.String()
		if seen[oid] {
			return nil, errors.New("duplicate CRL extension")
		}
		seen[oid] = true
		switch oid {
		case "2.5.29.27":
			if !ext.Critical {
				return nil, errors.New("delta CRL indicator must be critical")
			}
			rest, err := asn1.Unmarshal(ext.Value, &d.base)
			if err != nil || len(rest) > 0 || d.base == nil || d.base.Sign() < 0 || d.base.BitLen() > 160 {
				return nil, errors.New("invalid delta base CRL number")
			}
		case "2.5.29.28":
			if !ext.Critical {
				return nil, errors.New("issuing distribution point must be critical")
			}
			d.idp, e = parseIDP(ext.Value)
			if e != nil {
				return nil, e
			}
		case "2.5.29.46":
			if ext.Critical {
				return nil, errors.New("Freshest CRL must not be critical")
			}
			d.freshest, e = parsePoints(ext.Value, true)
			if e != nil {
				return nil, e
			}
		default:
			if ext.Critical {
				return nil, fmt.Errorf("unsupported critical CRL extension %s", oid)
			}
		}
	}
	if crl.Number == nil || crl.Number.Sign() < 0 || crl.Number.BitLen() > 160 {
		return nil, errors.New("CRL number is required and must fit 20 octets")
	}
	if d.base != nil && (crl.Number.Cmp(d.base) <= 0 || len(d.freshest) > 0) {
		return nil, errors.New("invalid delta CRL number or Freshest CRL on a delta")
	}
	if crl.ThisUpdate.IsZero() || crl.ThisUpdate.After(now.Add(skew)) || crl.NextUpdate.IsZero() || !crl.NextUpdate.After(crl.ThisUpdate) {
		return nil, errors.New("missing or invalid CRL update times")
	}
	if len(candidates) > 256 {
		return nil, errors.New("too many CRL signer candidates; keep at most 256 imported certificates")
	}
	attempts := 0
	for _, s := range append([]*x509.Certificate{issuer}, candidates...) {
		if s == nil || !bytes.Equal(s.RawSubject, crl.RawIssuer) || keyLimit(s) != nil {
			continue
		}
		if len(crl.AuthorityKeyId) > 0 && len(s.SubjectKeyId) > 0 && !bytes.Equal(crl.AuthorityKeyId, s.SubjectKeyId) {
			continue
		}
		attempts++
		if attempts > 64 {
			return nil, errors.New("CRL signer verification limit exceeded")
		}
		if s.KeyUsage&x509.KeyUsageCRLSign == 0 {
			continue
		}
		if !bytes.Equal(s.Raw, issuer.Raw) {
			if !d.idp.indirect || Issuer(s, issuer) != nil || len(s.UnhandledCriticalExtensions) > 0 || now.Before(s.NotBefore) || !now.Before(s.NotAfter) || crl.ThisUpdate.Before(s.NotBefore) || crl.ThisUpdate.After(s.NotAfter) {
				continue
			}
			// A normal certificate path check also enforces issuer name constraints.
			roots := x509.NewCertPool()
			roots.AddCert(issuer)
			if _, err := s.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
				continue
			}
		}
		if s.CheckSignature(crl.SignatureAlgorithm, crl.RawTBSRevocationList, crl.Signature) == nil {
			d.signer = s
			break
		}
	}
	if d.signer == nil {
		return nil, errors.New("CRL signature could not be authenticated: import its cRLSign certificate directly issued by the selected issuer; unrelated or longer signer paths are not supported")
	}
	currentIssuer := crl.RawIssuer
	currentIssuerKey := issuerID(currentIssuer)
	for _, entry := range crl.RevokedCertificateEntries {
		if entry.SerialNumber == nil || entry.SerialNumber.Sign() < 0 || entry.SerialNumber.BitLen() > 160 {
			return nil, errors.New("invalid CRL entry serial (maximum 20 octets)")
		}
		seen := map[string]bool{}
		for _, ext := range entry.Extensions {
			oid := ext.Id.String()
			if seen[oid] {
				return nil, errors.New("duplicate CRL entry extension")
			}
			seen[oid] = true
			if oid == "2.5.29.29" {
				if !d.idp.indirect || !ext.Critical {
					return nil, errors.New("certificateIssuer requires an indirect CRL and a critical extension")
				}
				body, err := sequence(ext.Value)
				if err != nil {
					return nil, err
				}
				names, err := generalNames(body)
				if err != nil {
					return nil, err
				}
				currentIssuer, err = directoryName(names)
				currentIssuerKey = issuerID(currentIssuer)
				if err != nil {
					return nil, err
				}
			} else if ext.Critical {
				return nil, fmt.Errorf("unsupported critical CRL entry extension %s", oid)
			}
		}
		if entry.ReasonCode < 0 || entry.ReasonCode == 7 || entry.ReasonCode > 10 || (entry.ReasonCode == 8 && d.base == nil) {
			return nil, errors.New("invalid CRL revocation reason; removeFromCRL is delta-only")
		}
		if entry.RevocationTime.IsZero() || entry.RevocationTime.After(now.Add(skew)) {
			return nil, errors.New("invalid CRL revocation time")
		}
		if d.idp.reasons != allReasons && entry.ReasonCode != 8 {
			bit := entry.ReasonCode
			if bit == 9 {
				bit = 7
			} else if bit == 10 {
				bit = 8
			}
			if bit == 0 || d.idp.reasons&(1<<bit) == 0 {
				return nil, errors.New("CRL entry reason is outside its issuing distribution point")
			}
		}
		id := currentIssuerKey + "/" + entry.SerialNumber.String()
		if _, ok := d.entries[id]; ok {
			return nil, errors.New("duplicate CRL issuer and serial")
		}
		d.entries[id] = entry
	}
	return d, nil
}

// Downloads returns only destinations from signed evidence and the authenticated
// delegate certificate. Callers must still apply URL policy and obtain approval.
func (d *CRLDocument) Downloads(issuer *x509.Certificate) ([]string, error) {
	urls := pointURLs(d.freshest)
	if !bytes.Equal(d.signer.Raw, issuer.Raw) {
		more, e := CRLURLs(d.signer)
		if e != nil {
			return nil, e
		}
		urls = append(urls, more...)
	}
	return urls, nil
}
func (d *CRLDocument) Component() Evidence {
	kind := "Complete CRL"
	if d.base != nil {
		kind = fmt.Sprintf("Delta CRL (base number %s)", d.base)
	}
	return Evidence{Status: "component", Detail: fmt.Sprintf("%s · number %s · signature authenticated; see combined CRL result", kind, d.list.Number), ThisUpdate: d.list.ThisUpdate, NextUpdate: d.list.NextUpdate, ExpiresAt: d.list.NextUpdate}
}
func compatible(base, delta *CRLDocument) bool {
	return base.base == nil && delta.base != nil && bytes.Equal(base.list.RawIssuer, delta.list.RawIssuer) && bytes.Equal(base.signer.RawSubjectPublicKeyInfo, delta.signer.RawSubjectPublicKeyInfo) && bytes.Equal(base.list.AuthorityKeyId, delta.list.AuthorityKeyId) && bytes.Equal(base.idp.raw, delta.idp.raw) && base.list.Number.Cmp(delta.base) >= 0 && base.list.Number.Cmp(delta.list.Number) < 0 && !delta.list.ThisUpdate.Before(base.list.ThisUpdate)
}
func unknownCRL(detail string) Evidence { return Evidence{Status: "unknown", Detail: detail} }
func minTime(a, b time.Time) time.Time {
	if a.IsZero() || b.Before(a) {
		return b
	}
	return a
}

// EvaluateCRLs merges compatible deltas, resolves indirect entry issuers, and
// accumulates reason coverage. 'good' requires all eight reasons and current
// evidence, including evidence for any delegated CRL signer.
func EvaluateCRLs(docs []*CRLDocument, cert, issuer *x509.Certificate, now time.Time) Evidence {
	if e := Issuer(cert, issuer); e != nil {
		return unknownCRL(e.Error())
	}
	if len(docs) > 32 {
		return unknownCRL("CRL collection exceeds 32 documents")
	}
	total := 0
	for _, d := range docs {
		if d == nil {
			return unknownCRL("missing CRL document")
		}
		total += len(d.entries)
	}
	if total > 500000 {
		return unknownCRL("CRL collection exceeds 500000 entries")
	}
	return evaluateCRLs(docs, cert, issuer, now, map[string]bool{})
}
func evaluateCRLs(docs []*CRLDocument, cert, issuer *x509.Certificate, now time.Time, visiting map[string]bool) Evidence {
	id := string(cert.Raw)
	if cert.SerialNumber == nil || cert.SerialNumber.Sign() < 0 || cert.SerialNumber.BitLen() > 160 {
		return unknownCRL("Certificate serial must fit 20 octets for CRL processing")
	}
	if visiting[id] || len(visiting) >= 4 {
		return unknownCRL("circular or excessive CRL signer revocation dependency")
	}
	visiting[id] = true
	defer delete(visiting, id)
	freshest, e := certificatePoints(cert, "2.5.29.46")
	if e != nil {
		return unknownCRL(e.Error())
	}
	// A newer complete CRL supersedes older evidence for the same signed scope.
	groups := map[string]*CRLDocument{}
	ambiguous := map[string]bool{}
	for _, d := range docs {
		if d.base == nil {
			group := string(d.list.RawIssuer) + string(d.signer.RawSubjectPublicKeyInfo) + string(d.idp.raw)
			old := groups[group]
			if old == nil || d.list.Number.Cmp(old.list.Number) > 0 {
				groups[group] = d
			}
			if old != nil && ((d.list.Number.Cmp(old.list.Number) == 0 && !bytes.Equal(d.list.RawTBSRevocationList, old.list.RawTBSRevocationList)) || (d.list.Number.Cmp(old.list.Number) > 0 && d.list.ThisUpdate.Before(old.list.ThisUpdate)) || (d.list.Number.Cmp(old.list.Number) < 0 && d.list.ThisUpdate.After(old.list.ThisUpdate))) {
				ambiguous[group] = true
			}
		}
	}
	out := unknownCRL("No applicable complete CRL; a delta alone cannot establish revocation status")
	var coverage uint16
	details := []string{}
	for group, base := range groups {
		mask, err := scopeFor(cert, base)
		if err != nil {
			details = append(details, err.Error())
			continue
		}
		if ambiguous[group] {
			details = append(details, "Conflicting complete CRLs for one scope")
			continue
		}
		effective := base
		var delta *CRLDocument
		conflict := false
		hasDelta := false
		for _, d := range docs {
			if compatible(base, d) {
				hasDelta = true
				if _, err := fresh(d.list.ThisUpdate, d.list.NextUpdate, now); err != nil {
					continue
				}
				if delta != nil && d.list.Number.Cmp(delta.list.Number) == 0 && !bytes.Equal(d.list.RawTBSRevocationList, delta.list.RawTBSRevocationList) {
					conflict = true
				}
				if delta == nil || d.list.Number.Cmp(delta.list.Number) > 0 {
					delta = d
				}
			}
		}
		if conflict {
			details = append(details, "Conflicting delta CRLs")
			continue
		}
		if delta != nil {
			effective = delta
		} else if len(freshest) > 0 || len(base.freshest) > 0 || hasDelta {
			details = append(details, "A current compatible delta CRL is required but was not obtained (check Freshest CRL destinations, base number, issuer and scope)")
			continue
		}
		end, err := fresh(effective.list.ThisUpdate, effective.list.NextUpdate, now)
		if err != nil {
			details = append(details, err.Error())
			continue
		}
		delegatesOK := true
		checkedSigners := map[string]bool{}
		for _, signer := range []*x509.Certificate{base.signer, effective.signer} {
			if bytes.Equal(signer.Raw, issuer.Raw) || checkedSigners[string(signer.Raw)] {
				continue
			}
			checkedSigners[string(signer.Raw)] = true
			if now.Before(signer.NotBefore) || !now.Before(signer.NotAfter) {
				details = append(details, "CRL signer certificate expired or is not yet valid")
				delegatesOK = false
				break
			}
			signerStatus := evaluateCRLs(docs, signer, issuer, now, visiting)
			if signerStatus.Status != "good" {
				details = append(details, "Delegated CRL signer revocation is not established: "+signerStatus.Detail)
				delegatesOK = false
				break
			}
			end = minTime(end, minTime(signerStatus.ExpiresAt, signer.NotAfter))
		}
		if !delegatesOK {
			continue
		}

		target := entryID(cert.RawIssuer, cert.SerialNumber)
		entry, found := base.entries[target]
		if delta != nil {
			if change, ok := delta.entries[target]; ok {
				if change.ReasonCode == 8 {
					if found && entry.ReasonCode != 6 && now.Before(cert.NotAfter) {
						details = append(details, "Delta attempts to remove a permanent revocation from an unexpired certificate")
						continue
					}
					found = false
				} else {
					entry = change
					found = true
				}
			}
		}
		if found {
			return Evidence{Status: "revoked", Detail: fmt.Sprintf("Listed as revoked in authenticated CRL evidence (reason %d); chain trust is separate", entry.ReasonCode), ThisUpdate: effective.list.ThisUpdate, NextUpdate: effective.list.NextUpdate, ExpiresAt: end, RevokedAt: entry.RevocationTime, Reason: entry.ReasonCode}
		}
		coverage |= mask
		out.ExpiresAt = minTime(out.ExpiresAt, end)
		if out.ThisUpdate.IsZero() || effective.list.ThisUpdate.Before(out.ThisUpdate) {
			out.ThisUpdate = effective.list.ThisUpdate
		}
		out.NextUpdate = out.ExpiresAt
	}
	if coverage == allReasons {
		out.Status = "good"
		out.Detail = "Not listed in current, authenticated CRL evidence covering all revocation reasons; compatible deltas and delegated signers checked where required. Chain trust is separate"
		return out
	}
	if coverage != 0 {
		details = append([]string{"Only partial revocation reason coverage; missing: " + reasonNames(allReasons&^coverage) + ". Not-revoked cannot be concluded"}, details...)
	}
	if len(details) > 0 {
		unique := []string{}
		seen := map[string]bool{}
		for _, s := range details {
			if !seen[s] && len(unique) < 8 {
				seen[s] = true
				unique = append(unique, s)
			}
		}
		out.Detail = strings.Join(unique, "; ")
	}
	return out
}
func CRL(data []byte, cert, issuer *x509.Certificate, now time.Time) (Evidence, error) {
	if e := Issuer(cert, issuer); e != nil {
		return Evidence{}, e
	}
	d, e := AuthenticateCRL(data, issuer, nil, now)
	if e != nil {
		return Evidence{}, e
	}
	v := EvaluateCRLs([]*CRLDocument{d}, cert, issuer, now)
	if v.Status == "unknown" {
		return v, errors.New(v.Detail)
	}
	return v, nil
}

// CacheUsable retains an expired base only when delta discovery is possible.
// EvaluateCRLs still requires a current matching delta before any verdict.
func (d *CRLDocument) CacheUsable(cert *x509.Certificate, now time.Time) bool {
	if now.Before(d.list.NextUpdate) {
		return true
	}
	if d.base != nil {
		return false
	}
	points, e := certificatePoints(cert, "2.5.29.46")
	return e == nil && (len(points) > 0 || len(d.freshest) > 0)
}

func reasonNames(mask uint16) string {
	names := []string{"key compromise", "CA compromise", "affiliation changed", "superseded", "cessation of operation", "certificate hold", "privilege withdrawn", "AA compromise"}
	var covered []string
	for i, name := range names {
		if mask&(1<<(i+1)) != 0 {
			covered = append(covered, name)
		}
	}
	return strings.Join(covered, ", ")
}

// Hash the issuer once per certificateIssuer change. Inherited large names must
// not be copied into every entry key or rehashed for every serial.
func issuerID(name []byte) string      { h := sha256.Sum256(name); return string(h[:]) }
func (d *CRLDocument) EntryCount() int { return len(d.entries) }

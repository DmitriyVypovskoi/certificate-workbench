package revocation

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
)

const allReasons uint16 = 0x1fe // ReasonFlags 1..8, not CRLReason enumerations.

type distributionPoint struct {
	names    []asn1.RawValue
	relative []byte
	issuers  []asn1.RawValue
	reasons  uint16
}
type issuingPoint struct {
	distributionPoint
	users, cas, indirect, attributes bool
	raw                              []byte
}

func sequence(data []byte) ([]byte, error) {
	var v asn1.RawValue
	rest, e := asn1.Unmarshal(data, &v)
	if e != nil || len(rest) != 0 || v.Class != 0 || v.Tag != 16 || !v.IsCompound {
		return nil, errors.New("invalid ASN.1 sequence")
	}
	return v.Bytes, nil
}
func rawValues(data []byte) ([]asn1.RawValue, error) {
	var out []asn1.RawValue
	for len(data) > 0 {
		var v asn1.RawValue
		rest, e := asn1.Unmarshal(data, &v)
		if e != nil {
			return nil, e
		}
		data = rest
		out = append(out, v)
		if len(out) > 256 {
			return nil, errors.New("too many distribution point names or fields")
		}
	}
	return out, nil
}
func generalNames(data []byte) ([]asn1.RawValue, error) {
	names, e := rawValues(data)
	if e != nil {
		return nil, e
	}
	if len(names) == 0 {
		return nil, errors.New("empty GeneralNames")
	}
	for _, n := range names {
		if n.Class != 2 || n.Tag < 0 || n.Tag > 8 || n.IsCompound != (n.Tag == 0 || n.Tag == 3 || n.Tag == 4 || n.Tag == 5) {
			return nil, errors.New("invalid GeneralName")
		}
		if n.Tag == 4 {
			if _, e := sequence(n.Bytes); e != nil {
				return nil, e
			}
		}
	}
	return names, nil
}
func pointName(v asn1.RawValue, p *distributionPoint) error {
	var choice asn1.RawValue
	rest, e := asn1.Unmarshal(v.Bytes, &choice)
	if e != nil || len(rest) != 0 || choice.Class != 2 || !choice.IsCompound {
		return errors.New("invalid distribution point name")
	}
	switch choice.Tag {
	case 0:
		p.names, e = generalNames(choice.Bytes)
	case 1:
		// nameRelativeToCRLIssuer is an implicitly tagged RelativeDistinguishedName.
		var rdn []struct {
			Type  asn1.ObjectIdentifier
			Value asn1.RawValue
		}
		set, _ := asn1.Marshal(asn1.RawValue{Tag: 17, IsCompound: true, Bytes: choice.Bytes})
		rest, e = asn1.UnmarshalWithParams(set, &rdn, "set")
		if e != nil || len(rest) != 0 || len(rdn) == 0 {
			return errors.New("invalid relative distribution point name")
		}
		p.relative = set
	default:
		return errors.New("unsupported distribution point name choice")
	}
	return e
}
func reasonFlags(v asn1.RawValue) (uint16, error) {
	b, e := asn1.Marshal(asn1.RawValue{Tag: 3, Bytes: v.Bytes})
	if e != nil {
		return 0, e
	}
	var bits asn1.BitString
	rest, e := asn1.Unmarshal(b, &bits)
	if e != nil || len(rest) != 0 || v.IsCompound || bits.BitLength > 9 || bits.At(0) != 0 {
		return 0, errors.New("invalid CRL reason flags")
	}
	var mask uint16
	for i := 1; i < 9; i++ {
		if bits.At(i) != 0 {
			mask |= 1 << i
		}
	}
	if mask == 0 {
		return 0, errors.New("empty CRL reason coverage")
	}
	return mask, nil
}
func contextFields(data []byte, max int) ([]asn1.RawValue, error) {
	fields, e := rawValues(data)
	if e != nil {
		return nil, e
	}
	prev := -1
	for _, f := range fields {
		if f.Class != 2 || f.Tag <= prev || f.Tag > max {
			return nil, errors.New("invalid or duplicate distribution point field")
		}
		prev = f.Tag
	}
	return fields, nil
}
func parsePoints(data []byte, freshestOnCRL bool) ([]distributionPoint, error) {
	body, e := sequence(data)
	if e != nil {
		return nil, e
	}
	values, e := rawValues(body)
	if e != nil {
		return nil, e
	}
	if len(values) == 0 || len(values) > 64 {
		return nil, errors.New("invalid number of CRL distribution points")
	}
	out := []distributionPoint{}
	for _, v := range values {
		if v.Class != 0 || v.Tag != 16 || !v.IsCompound {
			return nil, errors.New("invalid distribution point")
		}
		fs, e := contextFields(v.Bytes, 2)
		if e != nil {
			return nil, e
		}
		p := distributionPoint{reasons: allReasons}
		for _, f := range fs {
			if freshestOnCRL && f.Tag != 0 {
				return nil, errors.New("Freshest CRL on a CRL must contain only distributionPoint")
			}
			switch f.Tag {
			case 0:
				if !f.IsCompound {
					return nil, errors.New("invalid distributionPoint")
				}
				e = pointName(f, &p)
			case 1:
				p.reasons, e = reasonFlags(f)
			case 2:
				if !f.IsCompound {
					return nil, errors.New("invalid cRLIssuer")
				}
				p.issuers, e = generalNames(f.Bytes)
			}
			if e != nil {
				return nil, e
			}
		}
		if len(p.names) == 0 && len(p.relative) == 0 && len(p.issuers) == 0 {
			return nil, errors.New("distribution point has neither a name nor cRLIssuer")
		}
		out = append(out, p)
	}
	return out, nil
}
func parseIDP(data []byte) (issuingPoint, error) {
	p := issuingPoint{distributionPoint: distributionPoint{reasons: allReasons}, raw: append([]byte(nil), data...)}
	body, e := sequence(data)
	if e != nil {
		return p, e
	}
	fs, e := contextFields(body, 5)
	if e != nil {
		return p, e
	}
	if len(fs) == 0 {
		return p, errors.New("empty issuing distribution point")
	}
	for _, f := range fs {
		switch f.Tag {
		case 0:
			if !f.IsCompound {
				return p, errors.New("invalid IDP name")
			}
			e = pointName(f, &p.distributionPoint)
		case 3:
			p.reasons, e = reasonFlags(f)
		default:
			if f.IsCompound || !bytes.Equal(f.Bytes, []byte{255}) {
				return p, errors.New("IDP booleans must be DER TRUE; omit DEFAULT FALSE")
			}
			switch f.Tag {
			case 1:
				p.users = true
			case 2:
				p.cas = true
			case 4:
				p.indirect = true
			case 5:
				p.attributes = true
			}
		}
		if e != nil {
			return p, e
		}
	}
	types := 0
	for _, v := range []bool{p.users, p.cas, p.attributes} {
		if v {
			types++
		}
	}
	if types > 1 {
		return p, errors.New("conflicting IDP certificate types")
	}
	return p, nil
}
func directoryName(names []asn1.RawValue) ([]byte, error) {
	var dn []byte
	for _, n := range names {
		if n.Tag == 4 {
			if dn != nil {
				return nil, errors.New("ambiguous directoryName")
			}
			dn = n.Bytes
		}
	}
	if dn == nil {
		return nil, errors.New("CRL issuer needs a directoryName")
	}
	return dn, nil
}
func expandedNames(p distributionPoint, issuer []byte) ([]asn1.RawValue, error) {
	if len(p.relative) == 0 {
		return p.names, nil
	}
	if len(p.issuers) > 0 {
		var e error
		issuer, e = directoryName(p.issuers)
		if e != nil {
			return nil, e
		}
	}
	body, e := sequence(issuer)
	if e != nil {
		return nil, e
	}
	dn, _ := asn1.Marshal(asn1.RawValue{Tag: 16, IsCompound: true, Bytes: append(append([]byte{}, body...), p.relative...)})
	raw, _ := asn1.Marshal(asn1.RawValue{Class: 2, Tag: 4, IsCompound: true, Bytes: dn})
	var n asn1.RawValue
	_, e = asn1.Unmarshal(raw, &n)
	return []asn1.RawValue{n}, e
}
func namesOverlap(a, b []asn1.RawValue) bool {
	for _, x := range a {
		for _, y := range b {
			if bytes.Equal(x.FullBytes, y.FullBytes) {
				return true
			}
		}
	}
	return false
}
func certificatePoints(cert *x509.Certificate, oid string) ([]distributionPoint, error) {
	var out []distributionPoint
	found := false
	for _, ext := range cert.Extensions {
		if ext.Id.String() == oid {
			if found {
				return nil, errors.New("duplicate certificate CRL extension")
			}
			found = true
			if oid == "2.5.29.46" && ext.Critical {
				return nil, errors.New("critical Freshest CRL is invalid")
			}
			var e error
			out, e = parsePoints(ext.Value, false)
			if e != nil {
				return nil, e
			}
		}
	}
	return out, nil
}
func pointURLs(points []distributionPoint) []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range points {
		for _, n := range p.names {
			if n.Tag == 6 && !seen[string(n.Bytes)] {
				seen[string(n.Bytes)] = true
				out = append(out, string(n.Bytes))
			}
		}
	}
	return out
}

// CRLURLs is local parsing only. Policy checks and approval happen in the caller.
func CRLURLs(cert *x509.Certificate) ([]string, error) {
	points, e := certificatePoints(cert, "2.5.29.31")
	if e != nil {
		return nil, e
	}
	delta, e := certificatePoints(cert, "2.5.29.46")
	if e != nil {
		return nil, e
	}
	return pointURLs(append(points, delta...)), nil
}
func scopeFor(cert *x509.Certificate, d *CRLDocument) (uint16, error) {
	p := d.idp
	if p.attributes || (p.users && cert.IsCA) || (p.cas && !cert.IsCA) {
		return 0, errors.New("CRL covers a different certificate type")
	}
	points, e := certificatePoints(cert, "2.5.29.31")
	if e != nil {
		return 0, e
	}
	if len(points) == 0 {
		points = []distributionPoint{{reasons: allReasons}}
	}
	idpNames, e := expandedNames(p.distributionPoint, d.list.RawIssuer)
	if e != nil {
		return 0, e
	}
	var mask uint16
	for _, dp := range points {
		if len(dp.issuers) > 0 {
			dn, e := directoryName(dp.issuers)
			if e != nil {
				return 0, e
			}
			if !p.indirect || !bytes.Equal(dn, d.list.RawIssuer) {
				continue
			}
		} else if !bytes.Equal(cert.RawIssuer, d.list.RawIssuer) {
			continue
		}
		names, e := expandedNames(dp, cert.RawIssuer)
		if e != nil {
			return 0, e
		}
		if len(names) == 0 {
			names = dp.issuers
		}
		if len(idpNames) > 0 && !namesOverlap(names, idpNames) {
			continue
		}
		mask |= dp.reasons & p.reasons
	}
	if mask == 0 {
		return 0, fmt.Errorf("CRL distribution point or issuer does not cover this certificate")
	}
	return mask, nil
}

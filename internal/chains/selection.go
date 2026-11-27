// Package chains represents an exact user-selected path and its trust profile.
package chains

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"time"
)

type Purpose string

const (
	General   Purpose = "general"
	TLSServer Purpose = "tls-server"
	TLSClient Purpose = "tls-client"
)

func Fingerprint(der []byte) string { h := sha256.Sum256(der); return hex.EncodeToString(h[:]) }

// Profile is a local, explicit policy. Imported certificates are never added
// by merely appearing in the selected path. Exclusions apply to every position.
type Profile struct {
	revision    string
	anchors     map[string]bool
	exclusions  map[string]bool
	unsupported map[string]bool
}

func NewProfile(anchors [][]byte, excluded []string) (Profile, error) {
	p := Profile{anchors: map[string]bool{}, exclusions: map[string]bool{}}
	for _, der := range anchors {
		if len(der) == 0 || len(der) > 1<<20 {
			return Profile{}, errors.New("invalid anchor size")
		}
		p.anchors[Fingerprint(der)] = true
	}
	for _, id := range excluded {
		b, err := hex.DecodeString(id)
		if err != nil || len(b) != 32 {
			return Profile{}, errors.New("invalid excluded fingerprint")
		}
		p.exclusions[strings.ToLower(id)] = true
	}
	a, x := make([]string, 0, len(p.anchors)), make([]string, 0, len(p.exclusions))
	for id := range p.anchors {
		a = append(a, id)
	}
	for id := range p.exclusions {
		x = append(x, id)
	}
	sort.Strings(a)
	sort.Strings(x)
	b, _ := json.Marshal(struct{ Anchors, Excluded []string }{a, x})
	p.revision = Fingerprint(b)
	return p, nil
}
func (p Profile) Revision() string { return p.revision }

// WithSourceRevision also invalidates results after a platform snapshot change.
func (p Profile) WithSourceRevision(source string) Profile {
	if p.revision != "" {
		p.revision = Fingerprint([]byte(p.revision + "\x00" + source))
	}
	return p
}

// WithUnsupported prevents policy-constrained certificates from silently
// re-entering a path, while distinguishing unknown policy from explicit deny.
func (p Profile) WithUnsupported(ids []string) (Profile, error) {
	if p.revision == "" {
		return Profile{}, errors.New("profile is not initialized")
	}
	u := make(map[string]bool, len(ids)+len(p.unsupported))
	for id := range p.unsupported {
		u[id] = true
	}
	for _, id := range ids {
		b, err := hex.DecodeString(id)
		if err != nil || len(b) != 32 {
			return Profile{}, errors.New("invalid unsupported fingerprint")
		}
		u[strings.ToLower(id)] = true
	}
	keys := make([]string, 0, len(u))
	for id := range u {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	b, _ := json.Marshal(keys)
	p.unsupported = u
	p.revision = Fingerprint(append([]byte(p.revision+"\x00unsupported\x00"), b...))
	return p, nil
}

type Selection struct {
	path         [][]byte
	fingerprints []string
	profile      Profile
	purpose      Purpose
	name         string
	at           time.Time
	id           string
}

func NewSelection(path [][]byte, p Profile, purpose Purpose, name string, at time.Time) (Selection, error) {
	if len(path) == 0 || len(path) > 32 || p.revision == "" {
		return Selection{}, errors.New("a path of 1–32 certificates and an explicit profile are required")
	}
	if purpose != General && purpose != TLSServer && purpose != TLSClient {
		return Selection{}, errors.New("unsupported purpose")
	}
	if purpose != TLSServer && name != "" {
		return Selection{}, errors.New("hostname/IP checking requires TLS server purpose")
	}
	if len(name) > 253 || strings.ContainsAny(name, "\x00\r\n /\\@:") {
		if ip, err := netip.ParseAddr(name); err != nil || ip.Zone() != "" {
			return Selection{}, errors.New("invalid verification name")
		}
	}
	if name != "" {
		if ip, err := netip.ParseAddr(name); err == nil {
			if ip.Zone() != "" {
				return Selection{}, errors.New("scoped IP not supported")
			}
			name = ip.Unmap().String()
		} else {
			name = strings.ToLower(strings.TrimSuffix(name, "."))
			for _, label := range strings.Split(name, ".") {
				if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
					return Selection{}, errors.New("invalid verification DNS name")
				}
				for _, c := range label {
					if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
						return Selection{}, errors.New("verification DNS name must be ASCII/punycode")
					}
				}
			}
		}
	}
	if at.IsZero() {
		at = time.Now()
	}
	at = at.UTC().Truncate(time.Second)
	if at.Unix() < 0 || at.Unix() > 253402300799 {
		return Selection{}, errors.New("verification time out of range")
	}
	s := Selection{profile: p, purpose: purpose, name: name, at: at}
	total := 0
	seen := map[string]bool{}
	for _, der := range path {
		total += len(der) + 4
		if len(der) == 0 || total > 900000 {
			return Selection{}, errors.New("selected path exceeds size limit")
		}
		id := Fingerprint(der)
		if seen[id] {
			return Selection{}, errors.New("duplicate certificate in selected path")
		}
		seen[id] = true
		s.path = append(s.path, append([]byte(nil), der...))
		s.fingerprints = append(s.fingerprints, id)
	}
	b, _ := json.Marshal(struct {
		Path    []string
		Profile string
		Purpose Purpose
		Name    string
		At      time.Time
	}{s.fingerprints, p.revision, purpose, name, at})
	s.id = Fingerprint(b)
	return s, nil
}
func (s Selection) ID() string              { return s.id }
func (s Selection) ProfileRevision() string { return s.profile.revision }
func (s Selection) Purpose() Purpose        { return s.purpose }
func (s Selection) Name() string            { return s.name }
func (s Selection) Time() time.Time         { return s.at }
func (s Selection) Fingerprints() []string  { return append([]string(nil), s.fingerprints...) }
func (s Selection) Path() [][]byte {
	p := make([][]byte, len(s.path))
	for i := range s.path {
		p[i] = append([]byte(nil), s.path[i]...)
	}
	return p
}

func (s Selection) TrustIssue() string {
	if s.id == "" {
		return "InvalidSelection"
	}
	for _, id := range s.fingerprints {
		if s.profile.exclusions[id] {
			return "CertificateExcluded"
		}
	}
	for _, id := range s.fingerprints {
		if s.profile.unsupported[id] {
			return "TrustConstraintsUnsupported"
		}
	}
	if !s.profile.anchors[s.fingerprints[len(s.fingerprints)-1]] {
		return "AnchorNotTrusted"
	}
	return ""
}

type Result struct {
	SelectionID      string
	ProfileRevision  string
	CheckedAt        time.Time
	VerificationTime time.Time
	SelectedPath     []string
	ActualPath       []string
	ActualDER        [][]byte
	PathStatus       string
	NameStatus       string
	PurposeStatus    string
	RevocationStatus string
	Reason           string
	OpenSSLError     int
	ErrorDepth       int
	EngineVersion    string
	ValidationPolicy string
}

// Passed excludes revocation: callers must display its separate status.
func (r Result) Passed() bool {
	return r.PathStatus == "pass" && (r.NameStatus == "pass" || r.NameStatus == "not-performed") && (r.PurposeStatus == "pass" || r.PurposeStatus == "not-performed")
}

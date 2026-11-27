// Package trust reads a conservative snapshot of public platform trust data.
// It does not evaluate chains, fetch network data or change OS trust settings.
package trust

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"time"

	"certificateworkbench/internal/chains"
)

type Rule struct {
	Result      byte
	Constrained bool
}
type Entry struct {
	Domain byte
	DER    []byte
	Rules  []Rule
}
type Snapshot struct {
	Candidates     [][]byte
	CandidateError int32
	CapturedAt     time.Time
	Source         string
	Entries        []Entry
	DomainErrors   map[byte]int32
	Revision       string
}

func ReadMacOS(ctx context.Context, helper string) (s Snapshot, err error) {
	if runtime.GOOS != "darwin" {
		return s, errors.New("macOS trust adapter is unavailable on this OS")
	}
	if !filepath.IsAbs(helper) {
		return s, errors.New("trust helper path must be absolute")
	}
	info, err := os.Stat(helper)
	if err != nil {
		return s, err
	}
	if !info.Mode().IsRegular() {
		return s, errors.New("trust helper must be a regular file")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, helper)
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	cmd.Dir = filepath.Dir(helper)
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		return s, err
	}
	if err := cmd.Start(); err != nil {
		out.Close()
		return s, err
	}
	waited := false
	defer func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
	}()
	s, err = decode(out)
	if err != nil {
		return s, err
	}
	err = cmd.Wait()
	waited = true
	if err != nil {
		return s, err
	}
	s.CapturedAt = time.Now().UTC()
	s.Source = "macOS SecTrustSettings: user/admin/system (conservative mapping)"
	return s, nil
}

func decode(r io.Reader) (s Snapshot, err error) {
	s.DomainErrors = map[byte]int32{}
	domains := map[byte]bool{}
	localSeen := false
	seen := map[string]bool{}
	total := 0
	for count := 0; count < 4101; count++ {
		var h [5]byte
		if _, err = io.ReadFull(r, h[:]); err != nil {
			return s, err
		}
		n := binary.BigEndian.Uint32(h[1:])
		total += int(n)
		if n > 1<<20 || total > 16<<20 {
			return s, errors.New("trust snapshot exceeds limit")
		}
		b := make([]byte, n)
		if _, err = io.ReadFull(r, b); err != nil {
			return s, err
		}
		switch h[0] {
		case 'D':
			if len(b) != 5 || b[0] > 2 || domains[b[0]] {
				return s, errors.New("invalid trust domain result")
			}
			domains[b[0]] = true
			if code := int32(binary.BigEndian.Uint32(b[1:])); code != 0 {
				s.DomainErrors[b[0]] = code
			}
		case 'L':
			if len(b) != 4 || localSeen {
				return s, errors.New("invalid local certificate status")
			}
			localSeen = true
			s.CandidateError = int32(binary.BigEndian.Uint32(b))
		case 'P':
			if !localSeen || s.CandidateError != 0 || len(b) == 0 || len(b) > 900000 {
				return s, errors.New("invalid local certificate")
			}
			s.Candidates = append(s.Candidates, b)
		case 'C':
			if len(b) < 6 || b[0] > 2 || !domains[b[0]] || s.DomainErrors[b[0]] != 0 {
				return s, errors.New("invalid trust certificate entry")
			}
			nrules := int(binary.BigEndian.Uint16(b[1:3]))
			if nrules < 1 || nrules > 256 || 3+2*nrules >= len(b) {
				return s, errors.New("invalid trust rule count")
			}
			e := Entry{Domain: b[0], DER: append([]byte(nil), b[3+2*nrules:]...)}
			for i := 0; i < nrules; i++ {
				v, c := b[3+2*i], b[4+2*i]
				if v < 1 || v > 5 || c > 1 {
					return s, errors.New("invalid trust rule")
				}
				e.Rules = append(e.Rules, Rule{v, c == 1})
			}
			key := fmt.Sprint(e.Domain) + ":" + chains.Fingerprint(e.DER)
			if seen[key] {
				return s, errors.New("duplicate trust certificate/domain")
			}
			seen[key] = true
			s.Entries = append(s.Entries, e)
		case 'Z':
			if len(b) != 0 || len(domains) != 3 {
				return s, errors.New("incomplete trust snapshot")
			}
			// Stable revision excludes enumeration order and capture time.
			sort.Slice(s.Entries, func(i, j int) bool {
				a, b := s.Entries[i], s.Entries[j]
				if a.Domain != b.Domain {
					return a.Domain < b.Domain
				}
				return chains.Fingerprint(a.DER) < chains.Fingerprint(b.DER)
			})
			data, _ := json.Marshal(struct {
				Entries []Entry
				Errors  map[byte]int32
			}{s.Entries, s.DomainErrors})
			s.Revision = chains.Fingerprint(data)
			return s, nil
		default:
			return s, errors.New("unknown trust frame")
		}
	}
	return s, errors.New("too many trust entries")
}

type Decisions struct {
	Anchors     [][]byte
	Excluded    []string
	Unsupported []string
}

// This intentionally under-approximates OS trust. Conditional/unknown rules
// in any domain block automatic use. We do not attempt to emulate native
// policy precedence or treat exporting roots as reproducing Apple's validator.
func (s Snapshot) Decisions() (Decisions, error) {
	d := Decisions{}
	if len(s.DomainErrors) != 0 || s.Revision == "" {
		return d, errors.New("cannot derive trust from an incomplete platform snapshot")
	}
	groups := map[string][]Entry{}
	for _, e := range s.Entries {
		id := chains.Fingerprint(e.DER)
		groups[id] = append(groups[id], e)
	}
	ids := make([]string, 0, len(groups))
	for id := range groups {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		entries := groups[id]
		deny, unsupported, root, asRoot := false, false, false, false
		for _, e := range entries {
			if len(e.Rules) == 0 {
				unsupported = true
			}
			for _, rule := range e.Rules {
				if rule.Constrained {
					unsupported = true
					continue
				}
				switch rule.Result {
				case 1:
					root = true
				case 2:
					asRoot = true
				case 3:
					deny = true
				default:
					unsupported = true
				}
			}
		}
		if deny {
			d.Excluded = append(d.Excluded, id)
			continue
		}
		cert, err := x509.ParseCertificate(entries[0].DER)
		selfSigned := false
		if err == nil {
			selfSigned = bytes.Equal(cert.RawSubject, cert.RawIssuer) && cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
		}
		if err != nil || unsupported || (!root && !asRoot) || (root && !selfSigned) || (asRoot && selfSigned) {
			d.Unsupported = append(d.Unsupported, id)
			continue
		}
		d.Anchors = append(d.Anchors, append([]byte(nil), entries[0].DER...))
	}
	return d, nil
}

func (s Snapshot) Profile() (chains.Profile, error) {
	d, err := s.Decisions()
	if err != nil {
		return chains.Profile{}, err
	}
	// Unsupported constraints may affect an intermediate too, so they must
	// not re-enter the selected path via an imported copy or cached AIA.
	p, err := chains.NewProfile(d.Anchors, d.Excluded)
	if err != nil {
		return p, err
	}
	p, err = p.WithUnsupported(d.Unsupported)
	if err != nil {
		return p, err
	}
	return p.WithSourceRevision(s.Revision), nil
}

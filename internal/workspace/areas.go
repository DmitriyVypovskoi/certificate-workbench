package workspace

import (
	"crypto/sha256"
	"errors"
	"os"
)

// Area opens one fixed generated-file area; frontend-provided paths are not used.
// The child borrows the project root and lock and must be closed before its parent.
func (s *Store) Area(area string) (*Store, error) {
	allowed := map[string]bool{"imported/certificates": true, "reports/tls": true, "generated/requests": true, "generated/keys": true, "generated/containers": true, "imported/keys": true, "imported/containers": true, "chains": true, "trust-profiles": true, "reports/history": true, "cache/aia": true, "cache/ocsp": true, "cache/crl": true}
	if !allowed[area] {
		return nil, errors.New("unsupported workspace area")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, dir := range []string{area, ".workbench/transactions"} {
		if e := ensureDir(s.root, dir); e != nil {
			return nil, e
		}
		f, e := s.root.Open(dir)
		if e != nil {
			return nil, e
		}
		e = restrict(f, true)
		f.Close()
		if e != nil {
			return nil, e
		}
	}
	root, e := s.root.OpenRoot(area)
	if e != nil {
		return nil, e
	}
	limit := 0
	if area == "cache/aia" || area == "cache/crl" || area == "cache/ocsp" {
		limit = 24 << 20
	}
	return &Store{root: s.root, certs: root, Path: s.Path, borrowed: true, private: true, fileLimit: limit, cache: limit > 0}, nil
}
func (p *Plan) Destroy() {
	if p != nil {
		clear(p.data)
		clear(p.previous)
		p.data = nil
		p.previous = nil
	}
}
func (s *Store) SecureFile(f *os.File) error {
	if s.private {
		return restrict(f, false)
	}
	return nil
}

// Rollback reverses our own completed write only if its identity/content still
// match. An external change is never silently overwritten during rollback.
func (s *Store) Rollback(p *Plan) error {
	s.mu.Lock()
	if p == nil || p.owner != s || p.writtenInfo == nil {
		s.mu.Unlock()
		return errors.New("invalid rollback plan")
	}
	current, info, e := readRegular(s.certs, p.name, s.maxFile())
	if e != nil || !os.SameFile(info, p.writtenInfo) || sha256.Sum256(current) != sha256.Sum256(p.data) {
		clear(current)
		s.mu.Unlock()
		return ErrChanged
	}
	if p.info == nil {
		clear(current)
		e = s.certs.Remove(p.name)
		s.mu.Unlock()
		return e
	}
	reverse := &Plan{name: p.name, data: append([]byte(nil), p.previous...), previous: current, info: info, owner: s}
	s.mu.Unlock()
	defer reverse.Destroy()
	return s.Commit(reverse)
}

// RemoveCache checks the reviewed contents again. Only a designated cache area
// can use this operation; private-key and other user-file areas cannot.
func (s *Store) RemoveCache(name string, expected [32]byte) error {
	if !s.cache {
		return errors.New("not a cache area")
	}
	if e := ValidateName(name); e != nil {
		return e
	}
	b, _, e := readRegular(s.certs, name, s.maxFile())
	if e != nil {
		return e
	}
	if sha256.Sum256(b) != expected {
		return ErrChanged
	}
	return s.certs.Remove(name)
}

// Package workspace owns writes under a user-selected directory. A process lock
// coordinates app instances; external editors are detected before replacement.
package workspace

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const MaxFile = 4 << 20

var ErrChanged = errors.New("the destination changed; try saving again to review the current file")
var ErrExists = errors.New("the destination already exists")
var folders = []string{"imported/certificates", "imported/requests", "imported/keys", "imported/containers", "generated/certificates", "generated/requests", "generated/keys", "generated/containers", "chains", "trust-profiles", "reports/tls", "cache/aia", "cache/crl", "cache/ocsp", ".workbench/transactions"}

type Store struct {
	fileLimit int
	cache     bool

	borrowed bool
	private  bool
	mu       sync.Mutex
	root     *os.Root
	certs    *os.Root
	lock     *os.File
	Path     string
}
type Plan struct {
	writtenInfo os.FileInfo
	name        string
	data        []byte
	previous    []byte
	info        os.FileInfo
	owner       *Store
}

func (p *Plan) Exists() bool { return p.info != nil }
func (p *Plan) Name() string { return p.name }
func Open(path string) (s *Store, err error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(absolute)
	if err != nil {
		return nil, err
	}
	s = &Store{root: root, Path: absolute}
	opened := s
	defer func() {
		if err != nil {
			opened.Close()
		}
	}()
	// Validate the marker before creating any managed directories.
	if fi, e := root.Lstat("project.json"); e == nil {
		if !fi.Mode().IsRegular() || fi.Size() > 4096 {
			return nil, errors.New("invalid project.json; choose an empty directory or a Workbench project")
		}
		b, e := root.ReadFile("project.json")
		if e != nil {
			return nil, e
		}
		var config struct {
			Application string `json:"application"`
			Version     int    `json:"version"`
		}
		if json.Unmarshal(b, &config) != nil || config.Application != "certificate-workbench" || config.Version != 1 {
			return nil, errors.New("unsupported project.json; existing file was not changed")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	for _, dir := range folders {
		if err = ensureDir(root, dir); err != nil {
			return nil, err
		}
	}
	if fi, e := root.Lstat(".workbench/project.lock"); e == nil && !fi.Mode().IsRegular() {
		return nil, errors.New("project lock must be a regular file")
	}
	s.lock, err = root.OpenFile(".workbench/project.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = lockFile(s.lock); err != nil {
		return nil, errors.New("this workspace is already open or cannot be locked")
	}
	f, e := root.OpenFile("project.json", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e == nil {
		_, err = f.WriteString("{\n  \"application\": \"certificate-workbench\",\n  \"version\": 1\n}\n")
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err == nil {
			err = closeErr
		}
		if err != nil {
			return nil, err
		}
	} else if !errors.Is(e, os.ErrExist) {
		return nil, e
	}
	s.certs, err = root.OpenRoot("imported/certificates")
	if err != nil {
		return nil, err
	}
	return s, nil
}
func ensureDir(root *os.Root, path string) error {
	current := ""
	for _, part := range strings.Split(path, "/") {
		if current != "" {
			current += "/"
		}
		current += part
		fi, err := root.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			if err = root.Mkdir(current, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
			fi, err = root.Lstat(current)
		}
		if err != nil {
			return err
		}
		if !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("managed directory %s is not a real directory", current)
		}
	}
	return nil
}
func (s *Store) Close() {
	if s == nil {
		return
	}
	if s.certs != nil {
		s.certs.Close()
	}
	if s.lock != nil {
		unlockFile(s.lock)
		s.lock.Close()
	}
	if s.root != nil && !s.borrowed {
		s.root.Close()
	}
}
func ValidateName(name string) error {
	if name == "" || len(name) > 180 || !utf8.ValidString(name) || name != norm.NFC.String(name) || strings.TrimSpace(name) != name || strings.HasSuffix(name, ".") || name == "." || name == ".." {
		return errors.New("use a filename of 1–180 bytes, without leading/trailing spaces or dots")
	}
	for _, r := range name {
		if unicode.IsControl(r) || strings.ContainsRune("/\\<>:\"|?*", r) {
			return errors.New("filename contains a path separator or a character unsupported on Windows")
		}
	}
	base := strings.ToUpper(strings.SplitN(name, ".", 2)[0])
	reserved := base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || base == "CLOCK$" || base == "CONIN$" || base == "CONOUT$"
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '0' && base[3] <= '9' {
		reserved = true
	}
	if strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT") {
		if strings.HasSuffix(base, "¹") || strings.HasSuffix(base, "²") || strings.HasSuffix(base, "³") {
			reserved = true
		}
	}
	if reserved || strings.HasPrefix(name, ".") {
		return errors.New("choose a non-hidden filename that is not reserved by Windows")
	}
	return nil
}
func (s *Store) Names() ([]string, error) {
	f, e := s.certs.Open(".")
	if e != nil {
		return nil, e
	}
	defer f.Close()
	entries, e := f.ReadDir(-1)
	if e != nil {
		return nil, e
	}
	if len(entries) > 1024 {
		return nil, errors.New("workspace contains more than 1024 certificate files")
	}
	names := []string{}
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ".") {
			names = append(names, entry.Name())
		}
	}
	return names, nil
}
func (s *Store) Read(name string) ([]byte, error) {
	if e := ValidateName(name); e != nil {
		return nil, e
	}
	b, _, e := readRegular(s.certs, name, s.maxFile())
	return b, e
}
func readRegular(root *os.Root, name string, limit int) ([]byte, os.FileInfo, error) {
	before, e := root.Lstat(name)
	if e != nil {
		return nil, nil, e
	}
	if !before.Mode().IsRegular() || before.Size() > int64(limit) {
		return nil, nil, errors.New("only regular files within the area size limit are supported")
	}
	f, e := root.Open(name)
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil {
		return nil, nil, e
	}
	if !os.SameFile(before, info) {
		return nil, nil, ErrChanged
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if e != nil {
		return nil, nil, e
	}
	if len(b) > limit {
		return nil, nil, errors.New("file exceeds the area size limit")
	}
	return b, info, nil
}
func (s *Store) Prepare(name string, data []byte) (*Plan, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := ValidateName(name); e != nil {
		return nil, e
	}
	if len(data) == 0 || len(data) > s.maxFile() {
		return nil, errors.New("empty file or area size limit exceeded")
	}
	names, e := s.Names()
	if e != nil {
		return nil, e
	}
	matches := 0
	for _, n := range names {
		if strings.EqualFold(norm.NFC.String(n), name) {
			name = n
			matches++
		}
	}
	if matches > 1 {
		return nil, errors.New("ambiguous case-insensitive filename collision; rename the conflicting files first")
	}
	p := &Plan{name: name, data: append([]byte(nil), data...), owner: s}
	b, fi, e := readRegular(s.certs, name, s.maxFile())
	if errors.Is(e, os.ErrNotExist) {
		return p, nil
	}
	if e != nil {
		return nil, e
	}
	p.previous = b
	p.info = fi
	return p, nil
}

// Commit accepts a backend-owned plan. Caller must obtain approval when Exists.
// No portable filesystem offers atomic compare-and-replace against external
// writers: the final recheck narrows that race, but cannot eliminate it.
func (s *Store) Commit(p *Plan) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p == nil || p.owner != s {
		return errors.New("invalid save plan")
	}
	tokenBytes := make([]byte, 16)
	if _, err = rand.Read(tokenBytes); err != nil {
		return err
	}
	token := hex.EncodeToString(tokenBytes)
	temp := ".save-" + token
	f, err := s.certs.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer s.certs.Remove(temp)
	if err = s.SecureFile(f); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(p.data); err == nil {
		err = f.Sync()
	}
	if err == nil {
		p.writtenInfo, err = f.Stat()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if p.info == nil {
		names, e := s.Names()
		if e != nil {
			return e
		}
		for _, n := range names {
			if strings.EqualFold(norm.NFC.String(n), p.name) {
				return ErrExists
			}
		}
		if err = s.certs.Link(temp, p.name); errors.Is(err, os.ErrExist) {
			return ErrExists
		}
		return err
	}
	current, info, err := readRegular(s.certs, p.name, s.maxFile())
	if err != nil {
		return ErrChanged
	}
	if !os.SameFile(p.info, info) || sha256.Sum256(current) != sha256.Sum256(p.previous) {
		return ErrChanged
	}
	backup := ".workbench/transactions/" + token + ".previous"
	bf, err := s.root.OpenFile(backup, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err = s.SecureFile(bf); err != nil {
		bf.Close()
		return err
	}
	_, err = bf.Write(p.previous)
	if err == nil {
		err = bf.Sync()
	}
	closeErr = bf.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	current, info, err = readRegular(s.certs, p.name, s.maxFile())
	if err != nil || !os.SameFile(p.info, info) || sha256.Sum256(current) != sha256.Sum256(p.previous) {
		return ErrChanged
	}
	return s.certs.Rename(temp, p.name)
}

func (s *Store) maxFile() int {
	if s.fileLimit > 0 {
		return s.fileLimit
	}
	return MaxFile
}

// Usage reads metadata only and does not follow symlinks.
func (s *Store) Usage() (int64, error) {
	names, e := s.Names()
	if e != nil {
		return 0, e
	}
	var total int64
	for _, name := range names {
		fi, e := s.certs.Lstat(name)
		if e != nil {
			return 0, e
		}
		if !fi.Mode().IsRegular() {
			return 0, errors.New("non-regular entry in managed cache")
		}
		total += fi.Size()
	}
	return total, nil
}

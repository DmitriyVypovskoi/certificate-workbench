package workspace

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSaveAndReopen(t *testing.T) {
	dir := t.TempDir()
	s, e := Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { s.Close() }()
	if _, e := Open(dir); e == nil {
		t.Fatal("second writer got lock")
	}
	p, e := s.Prepare("one.pem", []byte("original"))
	if e != nil || p.Exists() {
		t.Fatal(e)
	}
	if e = s.Commit(p); e != nil {
		t.Fatal(e)
	}
	if e = s.Commit(p); !errors.Is(e, ErrExists) {
		t.Fatal("silent overwrite", e)
	}
	p, e = s.Prepare("ONE.pem", []byte("replacement"))
	if e != nil || !p.Exists() || p.Name() != "one.pem" {
		t.Fatal("case collision", e)
	}
	if e = s.Commit(p); e != nil {
		t.Fatal(e)
	}
	got, _ := s.Read("one.pem")
	if string(got) != "replacement" {
		t.Fatal(string(got))
	}
	files, _ := filepath.Glob(filepath.Join(dir, ".workbench/transactions/*.previous"))
	if len(files) != 1 {
		t.Fatal("missing backup")
	}
	old, _ := os.ReadFile(files[0])
	if string(old) != "original" {
		t.Fatal("wrong backup")
	}
	s.Close()
	s, e = Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	got, e = s.Read("one.pem")
	if e != nil || string(got) != "replacement" {
		t.Fatal("reopen", e)
	}
}
func TestChangedDestination(t *testing.T) {
	s, e := Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	p, _ := s.Prepare("a.der", []byte("one"))
	if e = s.Commit(p); e != nil {
		t.Fatal(e)
	}
	p, _ = s.Prepare("a.der", []byte("two"))
	if e = os.WriteFile(filepath.Join(s.Path, "imported/certificates/a.der"), []byte("external"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = s.Commit(p); !errors.Is(e, ErrChanged) {
		t.Fatal(e)
	}
	b, _ := s.Read("a.der")
	if string(b) != "external" {
		t.Fatal("external edit overwritten")
	}
}
func TestPaths(t *testing.T) {
	s, e := Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	for _, name := range []string{"../x", "/tmp/x", "a/b", "a\\b", "NUL.pem", "COM1.cer", "LPT².crt", "a.", " x", "a:stream", ".hidden", "x\n.pem", "e\u0301.pem"} {
		if _, e = s.Prepare(name, []byte("x")); e == nil {
			t.Errorf("accepted %q", name)
		}
	}
	outside := t.TempDir()
	if e = os.Symlink(outside, filepath.Join(s.Path, "imported/certificates/link.pem")); e == nil {
		if _, e = s.Prepare("link.pem", []byte("x")); e == nil {
			t.Fatal("accepted symlink")
		}
	}
	if _, e = s.Prepare("big.pem", bytes.Repeat([]byte{1}, MaxFile+1)); e == nil {
		t.Fatal("oversize")
	}
}
func TestRejectForeignProjectAndSymlinkDirectory(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "project.json"), []byte("unrelated"), 0600)
	if _, e := Open(dir); e == nil {
		t.Fatal("foreign project accepted")
	}
	if _, e := os.Stat(filepath.Join(dir, "imported")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("modified foreign folder")
	}
	dir = t.TempDir()
	if e := os.Symlink(t.TempDir(), filepath.Join(dir, "imported")); e == nil {
		if _, e = Open(dir); e == nil {
			t.Fatal("directory symlink accepted")
		}
	}
}

func TestGeneratedAreasAndPermissions(t *testing.T) {
	s, e := Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	for _, area := range []string{"generated/keys", "generated/requests"} {
		child, e := s.Area(area)
		if e != nil {
			t.Fatal(e)
		}
		p, e := child.Prepare("sample.pem", []byte("test-only material"))
		if e != nil {
			t.Fatal(e)
		}
		if e = child.Commit(p); e != nil {
			t.Fatal(e)
		}
		p.Destroy()
		child.Close()
		if runtime.GOOS != "windows" {
			info, e := os.Stat(filepath.Join(s.Path, area, "sample.pem"))
			if e != nil || info.Mode().Perm() != 0600 {
				t.Fatal("private file permissions", e)
			}
			dir, e := os.Stat(filepath.Join(s.Path, area))
			if e != nil || dir.Mode().Perm() != 0700 {
				t.Fatal("private directory permissions", e)
			}
		}
		got, e := os.ReadFile(filepath.Join(s.Path, area, "sample.pem"))
		if e != nil || string(got) != "test-only material" {
			t.Fatal("file missing", e)
		}
	}
	if _, e = s.Area("../outside"); e == nil {
		t.Fatal("accepted arbitrary area")
	}
	if _, e = s.Names(); e != nil {
		t.Fatal("child closed parent root", e)
	}
}

func TestRollbackGeneratedPairWrite(t *testing.T) {
	s, e := Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	k, e := s.Area("generated/keys")
	if e != nil {
		t.Fatal(e)
	}
	defer k.Close()
	p, _ := k.Prepare("new.key.pem", []byte("new"))
	defer p.Destroy()
	if e = k.Commit(p); e != nil {
		t.Fatal(e)
	}
	if e = k.Rollback(p); e != nil {
		t.Fatal(e)
	}
	if _, e = k.Read("new.key.pem"); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("new file retained", e)
	}
	old, _ := k.Prepare("existing.pem", []byte("old"))
	defer old.Destroy()
	if e = k.Commit(old); e != nil {
		t.Fatal(e)
	}
	replacement, _ := k.Prepare("existing.pem", []byte("new"))
	defer replacement.Destroy()
	if e = k.Commit(replacement); e != nil {
		t.Fatal(e)
	}
	if e = k.Rollback(replacement); e != nil {
		t.Fatal(e)
	}
	b, _ := k.Read("existing.pem")
	if string(b) != "old" {
		t.Fatal("old key not restored")
	}
	changed, _ := k.Prepare("existing.pem", []byte("newer"))
	defer changed.Destroy()
	if e = k.Commit(changed); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(filepath.Join(s.Path, "generated/keys/existing.pem"), []byte("external"), 0600)
	if e = k.Rollback(changed); !errors.Is(e, ErrChanged) {
		t.Fatal("external change lost", e)
	}
}

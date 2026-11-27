package chains

import (
	"testing"
	"time"
)

func TestSelectionIsImmutableAndBindsEveryParameter(t *testing.T) {
	p, _ := NewProfile([][]byte{[]byte("root")}, nil)
	at := time.Now()
	path := [][]byte{[]byte("leaf"), []byte("root")}
	s, err := NewSelection(path, p, TLSServer, "example.test", at)
	if err != nil {
		t.Fatal(err)
	}
	path[0][0] = 'X'
	returned := s.Path()
	returned[0][0] = 'Y'
	if string(s.Path()[0]) != "leaf" {
		t.Fatal("selection mutated")
	}
	excluded, _ := NewProfile([][]byte{[]byte("root")}, []string{Fingerprint([]byte("leaf"))})
	for _, q := range []Profile{p.WithSourceRevision("new snapshot"), excluded} {
		x, _ := NewSelection(s.Path(), q, TLSServer, "example.test", at)
		if x.ID() == s.ID() {
			t.Fatal("profile change retained result identity")
		}
	}
	x, _ := NewSelection(s.Path(), p, TLSServer, "other.test", at)
	if x.ID() == s.ID() {
		t.Fatal("name change retained result identity")
	}
	x, _ = NewSelection(s.Path(), p, TLSServer, "example.test", at.Add(time.Second))
	if x.ID() == s.ID() {
		t.Fatal("time change retained result identity")
	}
}

func TestInvalidSelections(t *testing.T) {
	p, _ := NewProfile(nil, nil)
	for _, path := range [][][]byte{nil, {[]byte("a"), []byte("a")}, {nil}, {make([]byte, 900001)}} {
		if _, err := NewSelection(path, p, General, "", time.Now()); err == nil {
			t.Fatal("invalid path accepted")
		}
	}
	for _, name := range []string{"https://example.test", "*.example.test", "x\x00.test", "bad name", "fe80::1%en0", "-a.test"} {
		if _, err := NewSelection([][]byte{[]byte("cert")}, p, TLSServer, name, time.Now()); err == nil {
			t.Fatalf("invalid name accepted: %q", name)
		}
	}
}

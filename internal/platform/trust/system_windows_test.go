package trust

import (
	"certificateworkbench/internal/chains"
	"certificateworkbench/internal/testcert"
	"context"
	"testing"
	"time"
)

func TestWindowsSuppliedRootDoesNotBecomeTrusted(t *testing.T) {
	root := testcert.Issue(t, "Untrusted temporary root", true, nil, nil, nil)
	leaf := testcert.Issue(t, "test.example", false, &root, nil, nil)
	if e := VerifySystemPath(context.Background(), [][]byte{leaf.DER, root.DER}, chains.TLSServer, "test.example", time.Now()); e == nil {
		t.Fatal("supplied root implicitly trusted by Windows")
	}
}
func TestWindowsReadPublicStores(t *testing.T) {
	s, e := ReadSystem(context.Background(), "")
	if e != nil {
		t.Fatal(e)
	}
	if s.Revision == "" {
		t.Fatal("missing snapshot identity")
	}
	if _, e := s.Decisions(); e != nil {
		t.Fatal(e)
	}
}

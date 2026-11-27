package trust

import (
	"bytes"
	"encoding/binary"
	"testing"

	"certificateworkbench/internal/chains"
	"certificateworkbench/internal/testcert"
)

func TestConservativeTrustDecisions(t *testing.T) {
	root := testcert.Issue(t, "test root", true, nil, nil, nil)
	intermediate := testcert.Issue(t, "test intermediate", true, &root, nil, nil)
	for _, tc := range []struct {
		name                         string
		entries                      []Entry
		anchors, denied, unsupported int
	}{
		{"unrestricted root", []Entry{{2, root.DER, []Rule{{1, false}}}}, 1, 0, 0},
		{"explicit nonroot anchor", []Entry{{0, intermediate.DER, []Rule{{2, false}}}}, 1, 0, 0},
		{"invalid nonroot TrustRoot", []Entry{{0, intermediate.DER, []Rule{{1, false}}}}, 0, 0, 1},
		{"policy restriction", []Entry{{2, root.DER, []Rule{{1, true}}}}, 0, 0, 1},
		{"unknown result", []Entry{{2, root.DER, []Rule{{5, false}}}}, 0, 0, 1},
		{"unspecified", []Entry{{2, root.DER, []Rule{{4, false}}}}, 0, 0, 1},
		{"explicit deny wins", []Entry{{2, root.DER, []Rule{{1, false}}}, {0, root.DER, []Rule{{3, false}}}}, 0, 1, 0},
		{"conditional deny not discarded", []Entry{{2, root.DER, []Rule{{1, false}}}, {0, root.DER, []Rule{{3, true}}}}, 0, 0, 1},
		{"scoped higher domain not ignored", []Entry{{2, root.DER, []Rule{{1, false}}}, {0, root.DER, []Rule{{1, true}}}}, 0, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := Snapshot{Entries: tc.entries, Revision: "synthetic snapshot"}
			d, err := s.Decisions()
			if err != nil {
				t.Fatal(err)
			}
			if len(d.Anchors) != tc.anchors || len(d.Excluded) != tc.denied || len(d.Unsupported) != tc.unsupported {
				t.Fatalf("anchors=%d denied=%d unsupported=%d", len(d.Anchors), len(d.Excluded), len(d.Unsupported))
			}
		})
	}
}

func TestIncompleteSnapshotCannotProduceTrust(t *testing.T) {
	s := Snapshot{Revision: "partial", DomainErrors: map[byte]int32{0: -1}}
	if _, err := s.Profile(); err == nil {
		t.Fatal("partial trust snapshot accepted")
	}
}

func TestUnsupportedIntermediateCannotReenterThroughImport(t *testing.T) {
	root := testcert.Issue(t, "root", true, nil, nil, nil)
	issuer := testcert.Issue(t, "issuer", true, &root, nil, nil)
	leaf := testcert.Issue(t, "example.test", false, &issuer, nil, nil)
	s := Snapshot{Revision: "snapshot", Entries: []Entry{{2, root.DER, []Rule{{1, false}}}, {0, issuer.DER, []Rule{{1, true}}}}}
	p, err := s.Profile()
	if err != nil {
		t.Fatal(err)
	}
	selection, err := chains.NewSelection([][]byte{leaf.DER, issuer.DER, root.DER}, p, chains.TLSServer, "example.test", leaf.Parsed.NotBefore)
	if err != nil {
		t.Fatal(err)
	}
	if selection.TrustIssue() != "TrustConstraintsUnsupported" {
		t.Fatal("scoped certificate re-entered through imported path")
	}
}

func frameForTest(kind byte, b []byte) []byte {
	r := []byte{kind}
	r = binary.BigEndian.AppendUint32(r, uint32(len(b)))
	return append(r, b...)
}

func TestDecodeRequiresCompleteAndBoundedProtocol(t *testing.T) {
	var good []byte
	for domain := byte(0); domain < 3; domain++ {
		good = append(good, frameForTest('D', []byte{domain, 0, 0, 0, 0})...)
	}
	good = append(good, frameForTest('Z', nil)...)
	if _, err := decode(bytes.NewReader(good)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{good[:len(good)-1], frameForTest('Z', nil), {'C', 0, 32, 0, 0}, append(frameForTest('D', []byte{0, 0, 0, 0, 0}), frameForTest('D', []byte{0, 0, 0, 0, 0})...)} {
		if _, err := decode(bytes.NewReader(bad)); err == nil {
			t.Fatal("invalid protocol accepted")
		}
	}
}

func TestLocalCertificatesAreCandidatesAndNeverTrustAnchors(t *testing.T) {
	root := testcert.Issue(t, "untrusted local root", true, nil, nil, nil)
	var wire []byte
	for d := byte(0); d < 3; d++ {
		wire = append(wire, frameForTest('D', []byte{d, 0, 0, 0, 0})...)
	}
	wire = append(wire, frameForTest('L', []byte{0, 0, 0, 0})...)
	wire = append(wire, frameForTest('P', root.DER)...)
	wire = append(wire, frameForTest('Z', nil)...)
	snapshot, e := decode(bytes.NewReader(wire))
	if e != nil || len(snapshot.Candidates) != 1 {
		t.Fatal(snapshot, e)
	}
	decisions, e := snapshot.Decisions()
	if e != nil || len(decisions.Anchors) != 0 {
		t.Fatal("ordinary certificate promoted to trust", decisions, e)
	}
}

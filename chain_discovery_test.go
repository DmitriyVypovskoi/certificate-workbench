package main

import (
	"certificateworkbench/internal/chains"
	"certificateworkbench/internal/platform/trust"
	"certificateworkbench/internal/testcert"
	"testing"
)

func TestChainSearchUsesOrdinaryLocalIssuerWithoutPromotingIt(t *testing.T) {
	a := iterationApp(t)
	root := testcert.Issue(t, "System root", true, nil, nil, nil)
	issuer := testcert.Issue(t, "Local intermediate", true, &root, nil, nil)
	leaf := testcert.Issue(t, "service.test", false, &issuer, nil, nil)
	a.systemTrust = &trust.Snapshot{Revision: "test", Entries: []trust.Entry{{Domain: 2, DER: root.DER, Rules: []trust.Rule{{Result: 1}}}}, Candidates: [][]byte{issuer.DER}}
	in := ChainConfig{Version: 1, Certificates: []string{certText(leaf)}, UseSystem: true, Purpose: chains.TLSServer}
	candidates, e := a.BuildChainCandidates(in, chains.Fingerprint(leaf.DER))
	if e != nil || len(candidates) != 1 || !candidates[0].Complete || len(candidates[0].Path) != 3 {
		t.Fatal(candidates, e)
	}
	d, e := a.systemTrust.Decisions()
	if e != nil || len(d.Anchors) != 1 || chains.Fingerprint(d.Anchors[0]) != chains.Fingerprint(root.DER) {
		t.Fatal("local issuer promoted", d, e)
	}
}
func TestUnavailableSystemTrustDoesNotBlockAssemblyOrSilentlyValidate(t *testing.T) {
	a := iterationApp(t)
	root := testcert.Issue(t, "Imported root", true, nil, nil, nil)
	leaf := testcert.Issue(t, "service.test", false, &root, nil, nil)
	in := ChainConfig{Version: 1, Certificates: []string{certText(leaf), certText(root)}, UseSystem: true, Purpose: chains.TLSServer}
	candidates, e := a.BuildChainCandidates(in, chains.Fingerprint(leaf.DER))
	if e != nil || len(candidates) != 1 || candidates[0].Complete || len(candidates[0].Path) != 2 {
		t.Fatal(candidates, e)
	}
	in.Path = candidates[0].Path
	if _, e = a.ValidateChain(in); e == nil {
		t.Fatal("unavailable system trust silently replaced")
	}
}

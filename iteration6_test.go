package main

import (
	"bytes"
	"certificateworkbench/internal/chains"
	"certificateworkbench/internal/secret"
	"certificateworkbench/internal/testcert"
	"certificateworkbench/internal/workspace"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func iterationApp(t *testing.T) *App {
	t.Helper()
	s, e := workspace.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	helper := os.Getenv("WORKBENCH_HELPER")
	if helper == "" {
		t.Fatal("WORKBENCH_HELPER is required")
	}
	a := &App{store: s, helperForTest: helper, confirm: func(o runtime.MessageDialogOptions) (string, error) { return "Rename", nil }}
	t.Cleanup(func() { a.clearKeySession(); s.Close() })
	return a
}
func certText(c testcert.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.DER}))
}
func TestAppPFXSelectedExtractionAndWrongPassword(t *testing.T) {
	a := iterationApp(t)
	c := testcert.Issue(t, "identity.test", false, nil, nil, nil)
	der, e := x509.MarshalPKCS8PrivateKey(c.Key)
	if e != nil {
		t.Fatal(e)
	}
	defer clear(der)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(keyPEM)
	k, e := a.loadKey("identity.key.pem", keyPEM, "")
	if e != nil {
		t.Fatal(e)
	}
	if k.Encrypted || !strings.Contains(k.Key, "P-256") {
		t.Fatal(k)
	}
	s, e := a.ImportPEM(certText(c))
	if e != nil {
		t.Fatal(e)
	}
	matched, e := a.MatchKeyCertificate(k.ID, CertRef{s.Sources[0].ID, 0})
	if e != nil || !matched {
		t.Fatal("standalone key match", e)
	}
	in := CreatePFXInput{KeyID: k.ID, Certificate: CertRef{s.Sources[0].ID, 0}, Filename: "identity.pfx", FriendlyName: "Identity"}
	action, e := a.CreatePFX(in, "container-password")
	if e != nil || action != "saved" {
		t.Fatal(action, e)
	}
	raw, e := os.ReadFile(filepath.Join(a.store.Path, "generated/containers/identity.pfx"))
	if e != nil {
		t.Fatal(e)
	}
	defer clear(raw)
	a.pfx = &pfxSession{name: "identity.pfx", data: secret.New(raw)}
	v, e := a.UnlockPFX("container-password")
	if e != nil || !v.Unlocked || len(v.Objects) != 2 {
		t.Fatal(v, e)
	}
	var id uint16
	found := false
	for _, o := range v.Objects {
		if o.Kind == "key" {
			id = o.ID
			found = true
		}
	}
	if !found {
		t.Fatal("key absent")
	}
	if _, e = a.ExtractPFXKeys(nil, false, "", "none"); e == nil {
		t.Fatal("empty selection accepted")
	}
	action, e = a.ExtractPFXKeys([]uint16{id}, true, "new-key-password", "extracted")
	if e != nil || action != "saved" {
		t.Fatal(action, e)
	}
	area, e := a.store.Area("imported/keys")
	if e != nil {
		t.Fatal(e)
	}
	defer area.Close()
	names, e := area.Names()
	if e != nil || len(names) != 1 {
		t.Fatal(names, e)
	}
	encrypted, e := area.Read(names[0])
	if e != nil {
		t.Fatal(e)
	}
	defer clear(encrypted)
	if !bytes.Contains(encrypted, []byte("BEGIN ENCRYPTED PRIVATE KEY")) {
		t.Fatal("extraction not encrypted")
	}
	if _, e = a.loadKey("wrong.pem", encrypted, "wrong"); e == nil {
		t.Fatal("wrong key password accepted")
	}
	opened, e := a.loadKey("extracted.pem", encrypted, "new-key-password")
	if e != nil || opened.SPKI != k.SPKI || !opened.Encrypted {
		t.Fatal(opened, e)
	}
	if _, e = a.UnlockPFX("wrong"); e == nil {
		t.Fatal("wrong PFX password accepted")
	}
	if v = a.PFXState(); v.Unlocked || len(v.Objects) != 0 || len(v.Pairs) != 0 {
		t.Fatal("stale PFX results", v)
	}
	if _, e = a.ExtractPFXKeys([]uint16{id}, false, "", "forbidden"); e == nil {
		t.Fatal("extracted locked session")
	}
	if _, e = a.UnlockPFX("container-password"); e != nil {
		t.Fatal(e)
	}
	state, e := a.ImportPFXCertificates()
	if e != nil || len(state.Sources) != 2 {
		t.Fatal(e)
	}
	other := testcert.Issue(t, "other.test", false, nil, nil, nil)
	state, e = a.ImportPEM(certText(other))
	if e != nil {
		t.Fatal(e)
	}
	in.Certificate = CertRef{state.Sources[len(state.Sources)-1].ID, 0}
	in.Filename = "mismatch.pfx"
	if _, e = a.CreatePFX(in, ""); e == nil {
		t.Fatal("key mismatch accepted")
	}
	if _, e = os.Stat(filepath.Join(a.store.Path, "generated/containers/mismatch.pfx")); !os.IsNotExist(e) {
		t.Fatal("mismatch output exists")
	}
	history, e := a.ListHistory()
	if e != nil || len(history) < 4 {
		t.Fatal(history, e)
	}
	dto, _ := json.Marshal(struct {
		Keys    []KeyView
		PFX     PFXView
		History []HistoryEntry
	}{a.ListKeys(), a.PFXState(), history})
	for _, secret := range []string{"container-password", "new-key-password", "PRIVATE KEY"} {
		if bytes.Contains(dto, []byte(secret)) {
			t.Fatal("secret in DTO")
		}
	}
	original := a.keys[k.ID]
	if _, e = a.CloseKey(k.ID); e != nil {
		t.Fatal(e)
	}
	if len(original.der.Copy()) != 0 || len(original.original.Copy()) != 0 {
		t.Fatal("key retained after close")
	}
}
func TestAppManualCrossSignedChainsAndProfiles(t *testing.T) {
	a := iterationApp(t)
	r1 := testcert.Issue(t, "root one", true, nil, nil, nil)
	r2 := testcert.Issue(t, "root two", true, nil, nil, nil)
	i1 := testcert.Issue(t, "issuer", true, &r1, nil, nil)
	i2 := testcert.Issue(t, "issuer", true, &r2, i1.Key, nil)
	leaf := testcert.Issue(t, "service.test", false, &i1, nil, nil)
	fp := func(c testcert.Certificate) string { return chains.Fingerprint(c.DER) }
	in := ChainConfig{Version: 1, Certificates: []string{certText(leaf), certText(i1), certText(i2), certText(r1), certText(r2)}, Path: []string{fp(leaf), fp(i1), fp(r1)}, Anchors: []string{fp(r1), fp(r2)}, Excluded: []string{}, Purpose: chains.TLSServer, Name: "service.test"}
	variants, e := a.BuildChainCandidates(in, fp(leaf))
	if e != nil || len(variants) != 2 || !variants[0].Complete || !variants[1].Complete {
		t.Fatal(variants, e)
	}
	for _, v := range variants {
		in.Path = v.Path
		r, e := a.ValidateChain(in)
		if e != nil || r.PathStatus != "pass" || r.NameStatus != "pass" || r.RevocationStatus != "not-performed" {
			t.Fatal(r, e)
		}
	}
	in.Path = []string{fp(leaf), fp(r1), fp(i1)}
	r, e := a.ValidateChain(in)
	if e == nil && r.PathStatus == "pass" {
		t.Fatal("reordered chain passed")
	}
	in.Path = []string{fp(leaf), fp(i1), fp(r1)}
	in.Excluded = []string{fp(i1)}
	r, e = a.ValidateChain(in)
	if e == nil && r.PathStatus == "pass" {
		t.Fatal("excluded issuer passed")
	}
	in.Excluded = []string{}
	in.UseSystem = true
	if _, e = a.ValidateChain(in); e == nil {
		t.Fatal("missing system snapshot accepted")
	}
	in.UseSystem = false
	if action, e := a.SaveChainConfig("chains", "cross.json", in); e != nil || action != "saved" {
		t.Fatal(action, e)
	}
	saved, e := a.LoadChainConfig("chains", "cross.json")
	if e != nil || len(saved.Entries) != 5 || len(saved.Path) != 3 {
		t.Fatal(saved, e)
	}
	r, e = a.ValidateChain(saved)
	if e != nil || r.PathStatus != "pass" {
		t.Fatal(r, e)
	}
	if action, e := a.SaveChainConfig("trust-profiles", "custom.json", in); e != nil || action != "saved" {
		t.Fatal(action, e)
	}
	profile, e := a.LoadChainConfig("trust-profiles", "custom.json")
	if e != nil || len(profile.Path) != 0 || len(profile.Anchors) != 2 {
		t.Fatal(profile, e)
	}
	b, _ := json.Marshal(in)
	b = append(b, []byte("{}")...)
	if _, e = a.saveFiles("chains", []NamedData{{"bad.json", b}}); e != nil {
		t.Fatal(e)
	}
	if _, e = a.LoadChainConfig("chains", "bad.json"); e == nil {
		t.Fatal("trailing JSON accepted")
	}
}
func TestMultiFileSaveDecisionAppliesBeforeAnyWrite(t *testing.T) {
	a := iterationApp(t)
	action, e := a.saveFiles("imported/keys", []NamedData{{"existing.pem", []byte("original")}})
	if e != nil || action != "saved" {
		t.Fatal(e)
	}
	calls := 0
	a.confirm = func(o runtime.MessageDialogOptions) (string, error) {
		calls++
		if o.DefaultButton != "Rename" || o.CancelButton != "Rename" {
			t.Fatal("unsafe dialog")
		}
		return "Rename", nil
	}
	files := []NamedData{{"new.pem", []byte("new")}, {"existing.pem", []byte("replacement")}}
	action, e = a.saveFiles("imported/keys", files)
	if e != nil || action != "rename" || calls != 1 {
		t.Fatal(action, e, calls)
	}
	if _, e = os.Stat(filepath.Join(a.store.Path, "imported/keys/new.pem")); !os.IsNotExist(e) {
		t.Fatal("wrote file before confirmation")
	}
	b, _ := os.ReadFile(filepath.Join(a.store.Path, "imported/keys/existing.pem"))
	if string(b) != "original" {
		t.Fatal("overwrote without consent")
	}
	a.confirm = func(o runtime.MessageDialogOptions) (string, error) { return "Overwrite", nil }
	action, e = a.saveFiles("imported/keys", files)
	if e != nil || action != "saved" {
		t.Fatal(action, e)
	}
}

package main

import (
	"bytes"
	"certificateworkbench/internal/requests"
	"certificateworkbench/internal/testcert"
	"certificateworkbench/internal/workspace"
	"encoding/pem"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"os"
	"path/filepath"
	"testing"
)

func TestSaveRequiresNativeDecision(t *testing.T) {
	s, e := workspace.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	fixture := testcert.Issue(t, "save.example.test", false, nil, nil, nil)
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.DER})
	calls := 0
	answer := ""
	a := &App{store: s, confirm: func(o runtime.MessageDialogOptions) (string, error) {
		calls++
		if len(o.Buttons) != 2 || o.Buttons[0] != "Overwrite" || o.Buttons[1] != "Rename" || o.DefaultButton != "Rename" {
			t.Fatal("unsafe dialog", o)
		}
		return answer, nil
	}}
	state, e := a.ImportPEM(string(data))
	if e != nil {
		t.Fatal(e)
	}
	id := state.Sources[0].ID
	if _, e = a.SaveSource(id, "test.pem"); e != nil || calls != 0 {
		t.Fatal("first save", e, calls)
	}
	for _, choice := range []string{"", "Rename", "Overwrite"} {
		answer = choice
		result, e := a.SaveSource(id, "test.pem")
		if e != nil {
			t.Fatal(e)
		}
		want := map[string]string{"": "cancelled", "Rename": "rename", "Overwrite": "saved"}[choice]
		if result.Action != want {
			t.Fatal(choice, result.Action)
		}
	}
	if calls != 3 {
		t.Fatal("confirmation bypassed")
	}
	got, e := os.ReadFile(filepath.Join(s.Path, "imported/certificates/test.pem"))
	if e != nil || !bytes.Equal(data, got) {
		t.Fatal("input changed", e)
	}
}
func TestImportErrorsDoNotChangeState(t *testing.T) {
	s, e := workspace.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	a := &App{store: s}
	if _, e = a.ImportPEM("a secret key is not a certificate"); e == nil {
		t.Fatal("accepted invalid input")
	}
	if len(a.Snapshot().Sources) != 0 {
		t.Fatal("partial state")
	}
}

func TestRequestSaveAndPendingKey(t *testing.T) {
	s, e := workspace.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	calls := 0
	a := &App{store: s, confirm: func(o runtime.MessageDialogOptions) (string, error) { calls++; return "Rename", nil }}
	in := requests.Input{Subject: requests.Subject{CN: "new.example.test"}, Algorithm: "ECC", Bits: 384}
	first, e := a.GenerateRequest(in, "")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = a.GenerateRequest(in, ""); e == nil {
		t.Fatal("pending key lost")
	}
	saved, e := a.SaveRequest("my-request")
	if e != nil || !saved.Request.Saved {
		t.Fatal(e)
	}
	list, e := a.ListSavedRequests()
	if e != nil || len(list) != 1 {
		t.Fatal("reload", e)
	}
	second, e := a.GenerateRequest(in, "")
	if e != nil || first.SPKI == second.SPKI {
		t.Fatal("fresh key", e)
	}
	renamed, e := a.SaveRequest("my-request")
	if e != nil || renamed.Action != "rename" || calls != 1 {
		t.Fatal("overwrite decision", e)
	}
	saved, e = a.SaveRequest("another-request")
	if e != nil || !saved.Request.Saved {
		t.Fatal(e)
	}
	data, e := os.ReadFile(filepath.Join(s.Path, "generated/keys/another-request.key.pem"))
	if e != nil || !bytes.Contains(data, []byte("BEGIN PRIVATE KEY")) {
		t.Fatal("key missing", e)
	}
}

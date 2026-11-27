package main

import (
	"certificateworkbench/internal/requests"
	"certificateworkbench/internal/secret"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"path/filepath"
	"strings"
	"time"
)

type RequestView struct {
	ID        string `json:"id"`
	PEM       string `json:"pem"`
	Subject   string `json:"subject"`
	Key       string `json:"key"`
	SPKI      string `json:"spki"`
	Encrypted bool   `json:"encrypted"`
	KeyPath   string `json:"keyPath"`
	CSRPath   string `json:"csrPath"`
	Saved     bool   `json:"saved"`
	CanSave   bool   `json:"canSave"`
}
type RequestSave struct {
	Action  string      `json:"action"`
	Request RequestView `json:"request"`
}

func (a *App) GenerateRequest(in requests.Input, password string) (RequestView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return RequestView{}, errors.New("choose a workspace first")
	}
	if a.pendingRequest != nil {
		return RequestView{}, errors.New("save or discard the pending request before generating another key")
	}
	pass := secret.New([]byte(password))
	defer pass.Destroy()
	password = ""
	var engine requests.Encryptor
	if in.Encrypt {
		v, e := a.engine()
		if e != nil {
			return RequestView{}, errors.New("bundled OpenSSL helper is unavailable; key encryption cannot proceed")
		}
		engine = v
	}
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	r, e := requests.Generate(ctx, in, pass, engine)
	if e != nil {
		return RequestView{}, e
	}
	a.pendingRequest = &r
	a.requestView = RequestView{ID: r.SPKI, PEM: r.PEM, Subject: r.Subject, Key: r.Key, SPKI: r.SPKI, Encrypted: r.Encrypted, CanSave: true}
	return a.requestView, nil
}
func (a *App) DiscardRequest() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pendingRequest != nil {
		a.pendingRequest.Private.Destroy()
		a.pendingRequest = nil
	}
	a.requestView = RequestView{}
	return nil
}
func (a *App) SaveRequest(stem string) (RequestSave, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	result := func(action string) RequestSave { return RequestSave{action, a.requestView} }
	if a.pendingRequest == nil || a.store == nil {
		return result(""), errors.New("no pending generated request")
	}
	keys, e := a.store.Area("generated/keys")
	if e != nil {
		return result(""), e
	}
	defer keys.Close()
	csrs, e := a.store.Area("generated/requests")
	if e != nil {
		return result(""), e
	}
	defer csrs.Close()
	material := a.pendingRequest.Private.Copy()
	defer clear(material)
	kp, e := keys.Prepare(stem+".key.pem", material)
	if e != nil {
		return result(""), e
	}
	defer kp.Destroy()
	cp, e := csrs.Prepare(stem+".csr.pem", []byte(a.pendingRequest.PEM))
	if e != nil {
		return result(""), e
	}
	defer cp.Destroy()
	if kp.Exists() || cp.Exists() {
		paths := []string{}
		if kp.Exists() {
			paths = append(paths, filepath.Join(a.store.Path, "generated/keys", kp.Name()))
		}
		if cp.Exists() {
			paths = append(paths, filepath.Join(a.store.Path, "generated/requests", cp.Name()))
		}
		answer, e := a.ask(runtime.MessageDialogOptions{Type: runtime.WarningDialog, Title: "Generated files already exist", Message: "Overwrite these files or change the base name? Previous contents will be retained locally.\n\n" + strings.Join(paths, "\n"), Buttons: []string{"Overwrite", "Rename"}, DefaultButton: "Rename", CancelButton: "Rename"})
		if e != nil {
			return result(""), e
		}
		if answer == "Rename" {
			return result("rename"), nil
		}
		if answer != "Overwrite" {
			return result("cancelled"), nil
		}
	}
	// Publish the key first; roll it back if CSR publication fails.
	if e = keys.Commit(kp); e != nil {
		return result(""), e
	}
	a.requestView.KeyPath = filepath.Join("generated/keys", kp.Name())
	if e = csrs.Commit(cp); e != nil {
		if rollbackErr := keys.Rollback(kp); rollbackErr != nil {
			return result("partial"), fmt.Errorf("CSR save failed (%v); key rollback also failed (%v). Inspect %s and .workbench/transactions before retrying", e, rollbackErr, a.requestView.KeyPath)
		}
		a.requestView.KeyPath = ""
		return result(""), fmt.Errorf("CSR save failed; the key write was rolled back: %w. The same pending key is available for retry", e)
	}
	a.requestView.CSRPath = filepath.Join("generated/requests", cp.Name())
	a.requestView.Saved = true
	a.requestView.CanSave = false
	a.pendingRequest.Private.Destroy()
	a.pendingRequest = nil
	a.record("csr-key-saved", a.requestView.CSRPath)
	return result("saved"), nil
}
func (a *App) ListSavedRequests() ([]RequestView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []RequestView{}
	if a.store == nil {
		return out, nil
	}
	area, e := a.store.Area("generated/requests")
	if e != nil {
		return nil, e
	}
	defer area.Close()
	names, e := area.Names()
	if e != nil {
		return nil, e
	}
	for _, name := range names {
		if !strings.HasSuffix(name, ".csr.pem") {
			continue
		}
		b, e := area.Read(name)
		if e != nil {
			continue
		}
		block, rest := pem.Decode(b)
		if block == nil || block.Type != "CERTIFICATE REQUEST" || len(strings.TrimSpace(string(rest))) != 0 {
			continue
		}
		csr, e := x509.ParseCertificateRequest(block.Bytes)
		if e != nil || csr.CheckSignature() != nil {
			continue
		}
		out = append(out, RequestView{ID: name, PEM: string(b), Subject: csr.Subject.String(), Key: csr.PublicKeyAlgorithm.String(), CSRPath: filepath.Join("generated/requests", name), Saved: true})
	}
	return out, nil
}

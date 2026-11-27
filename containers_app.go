package main

import (
	"bytes"
	"certificateworkbench/internal/crypto/openssl"
	"certificateworkbench/internal/secret"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"path/filepath"
	"sort"
	"strings"
)

type KeyView struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Key       string `json:"key"`
	SPKI      string `json:"spki"`
	Encrypted bool   `json:"encrypted"`
}
type loadedKey struct {
	view                KeyView
	der, pass, original *secret.Bytes
}

func (k *loadedKey) destroy() { k.der.Destroy(); k.pass.Destroy(); k.original.Destroy() }

type PFXObject struct {
	ID          uint16 `json:"id"`
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Fingerprint string `json:"fingerprint"`
	LocalKeyID  string `json:"localKeyID"`
}
type PFXView struct {
	Name     string                       `json:"name"`
	ID       string                       `json:"id"`
	Unlocked bool                         `json:"unlocked"`
	Objects  []PFXObject                  `json:"objects"`
	Pairs    []openssl.KeyCertificatePair `json:"pairs"`
}
type pfxSession struct {
	name           string
	data, password *secret.Bytes
	preview        openssl.ContainerPreview
	unlocked       bool
}

func (p *pfxSession) destroy() {
	if p != nil {
		p.data.Destroy()
		p.password.Destroy()
	}
}
func keyDescription(der []byte) string {
	key, e := x509.ParsePKIXPublicKey(der)
	if e != nil {
		return "Unsupported public key"
	}
	switch k := key.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA · %d bits", k.N.BitLen())
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA · %s", k.Curve.Params().Name)
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "Other public key"
}
func (a *App) keyViews() []KeyView {
	out := []KeyView{}
	for _, k := range a.keys {
		out = append(out, k.view)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
func (a *App) ListKeys() []KeyView { a.mu.Lock(); defer a.mu.Unlock(); return a.keyViews() }
func (a *App) loadKey(name string, input []byte, password string) (KeyView, error) {
	if len(a.keys) >= 16 {
		return KeyView{}, errors.New("at most 16 keys can be held in a session")
	}
	if len(input) == 0 || len(input) > 900000 {
		return KeyView{}, errors.New("key input exceeds 900 KB")
	}
	der := input
	encrypted := false
	t := bytes.TrimSpace(input)
	if bytes.HasPrefix(t, []byte("-----BEGIN")) {
		block, rest := pem.Decode(t)
		if block == nil || len(bytes.TrimSpace(rest)) != 0 || bytes.Count(t, []byte("-----BEGIN")) != 1 || len(block.Headers) > 0 {
			return KeyView{}, errors.New("use one PKCS#8, PKCS#1 or SEC1 key; legacy PEM encryption is not supported")
		}
		switch block.Type {
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
		case "ENCRYPTED PRIVATE KEY":
			encrypted = true
		default:
			return KeyView{}, errors.New("unsupported private key PEM label")
		}
		defer clear(block.Bytes)
		der = block.Bytes
	} else {
		if _, e := x509.ParsePKCS8PrivateKey(der); e != nil {
			if _, e = x509.ParsePKCS1PrivateKey(der); e != nil {
				if _, e = x509.ParseECPrivateKey(der); e != nil {
					encrypted = true
				}
			}
		}
	}
	key := secret.New(der)
	pass := secret.New([]byte(password))
	engine, e := a.engine()
	if e != nil {
		key.Destroy()
		pass.Destroy()
		return KeyView{}, e
	}
	preview, e := engine.InspectPrivateKey(a.operationContext(), key, pass)
	if e != nil {
		key.Destroy()
		pass.Destroy()
		return KeyView{}, e
	}
	view := KeyView{token(), name, keyDescription(preview.DER), preview.Fingerprint, encrypted}
	if a.keys == nil {
		a.keys = map[string]*loadedKey{}
	}
	a.keys[view.ID] = &loadedKey{view, key, pass, secret.New(input)}
	return view, nil
}
func (a *App) OpenKeyFile(password string) (*KeyView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	path, e := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Open a private key locally", Filters: []runtime.FileFilter{{DisplayName: "Private keys", Pattern: "*.pem;*.key;*.der"}, {DisplayName: "All files", Pattern: "*"}}})
	if e != nil || path == "" {
		return nil, e
	}
	data, e := pickedBytes(path, 900000)
	if e != nil {
		return nil, e
	}
	defer clear(data)
	view, e := a.loadKey(filepath.Base(path), data, password)
	if e != nil {
		return nil, e
	}
	a.record("key-opened", view.Name)
	return &view, nil
}
func (a *App) CloseKey(id string) ([]KeyView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := a.keys[id]
	if k == nil {
		return a.keyViews(), errors.New("key no longer loaded")
	}
	k.destroy()
	delete(a.keys, id)
	return a.keyViews(), nil
}
func (a *App) SaveKey(id, name string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := a.keys[id]
	if k == nil {
		return "", errors.New("key no longer loaded")
	}
	data := k.original.Copy()
	defer clear(data)
	action, e := a.saveFiles("imported/keys", []NamedData{{name, data}})
	if action == "saved" {
		a.record("key-saved", name)
	}
	return action, e
}
func (a *App) pfxView() PFXView {
	v := PFXView{Objects: []PFXObject{}, Pairs: []openssl.KeyCertificatePair{}}
	p := a.pfx
	if p == nil {
		return v
	}
	v.Name = p.name
	v.ID = p.preview.ContainerID
	v.Unlocked = p.unlocked
	if !p.unlocked {
		return v
	}
	v.Pairs = append(v.Pairs, p.preview.Pairs...)
	for _, o := range p.preview.Objects {
		description := keyDescription(o.DER)
		if o.Kind == "certificate" {
			c, e := x509.ParseCertificate(o.DER)
			if e == nil {
				description = c.Subject.String()
			} else {
				description = "Unsupported certificate"
			}
		}
		v.Objects = append(v.Objects, PFXObject{o.ID, o.Kind, o.FriendlyName, description, o.Fingerprint, fmt.Sprintf("%X", o.LocalKeyID)})
	}
	return v
}
func (a *App) PFXState() PFXView { a.mu.Lock(); defer a.mu.Unlock(); return a.pfxView() }
func (a *App) OpenPFX() (*PFXView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	path, e := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Open a PKCS#12 container locally", Filters: []runtime.FileFilter{{DisplayName: "PKCS#12 containers", Pattern: "*.pfx;*.p12"}, {DisplayName: "All files", Pattern: "*"}}})
	if e != nil || path == "" {
		return nil, e
	}
	data, e := pickedBytes(path, 900000)
	if e != nil {
		return nil, e
	}
	defer clear(data)
	a.pfx.destroy()
	a.pfx = &pfxSession{name: filepath.Base(path), data: secret.New(data)}
	v := a.pfxView()
	return &v, nil
}
func (a *App) UnlockPFX(password string) (PFXView, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pfx == nil {
		return a.pfxView(), errors.New("open a PFX file first")
	}
	engine, e := a.engine()
	if e != nil {
		return a.pfxView(), e
	}
	pass := secret.New([]byte(password))
	preview, e := engine.InspectPKCS12(a.operationContext(), a.pfx.data, pass)
	if e != nil {
		pass.Destroy()
		a.pfx.unlocked = false
		a.pfx.password.Destroy()
		a.pfx.password = nil
		a.pfx.preview = openssl.ContainerPreview{}
		return a.pfxView(), e
	}
	a.pfx.password.Destroy()
	a.pfx.password = pass
	a.pfx.preview = preview
	a.pfx.unlocked = true
	a.record("pfx-inspected", a.pfx.name)
	return a.pfxView(), nil
}
func (a *App) ImportPFXCertificates() (State, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return a.snapshot(), errors.New("choose a workspace first")
	}
	if a.pfx == nil || !a.pfx.unlocked {
		return a.snapshot(), errors.New("inspect a PFX first")
	}
	data := []byte{}
	for _, o := range a.pfx.preview.Objects {
		if o.Kind == "certificate" {
			data = append(data, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: o.DER})...)
		}
	}
	if len(data) == 0 {
		return a.snapshot(), errors.New("container has no certificates")
	}
	if e := a.add(strings.TrimSuffix(a.pfx.name, filepath.Ext(a.pfx.name))+"-certificates.pem", data, false); e != nil {
		return a.snapshot(), e
	}
	a.record("pfx-certificates-imported", a.pfx.name)
	return a.snapshot(), nil
}
func (a *App) ExtractPFXKeys(ids []uint16, encrypt bool, password, stem string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return "", errors.New("choose a workspace first")
	}
	if a.pfx == nil || !a.pfx.unlocked {
		return "", errors.New("inspect a PFX first")
	}
	if len(ids) == 0 || len(ids) > 16 {
		return "", errors.New("select between 1 and 16 keys")
	}
	engine, e := a.engine()
	if e != nil {
		return "", e
	}
	pass := secret.New([]byte(password))
	defer pass.Destroy()
	extracted, e := engine.ExtractPKCS12(a.operationContext(), openssl.ExtractContainer{Container: a.pfx.data, Password: a.pfx.password, ExpectedContainerID: a.pfx.preview.ContainerID, KeyIDs: ids, EncryptKeys: encrypt, KeyPassword: pass})
	if e != nil {
		return "", e
	}
	defer extracted.Destroy()
	files := []NamedData{}
	defer func() {
		for _, f := range files {
			clear(f.Data)
		}
	}()
	for _, key := range extracted.Keys {
		der := key.DER.Copy()
		kind := "PRIVATE KEY"
		if key.Encrypted {
			kind = "ENCRYPTED PRIVATE KEY"
		}
		p := pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
		clear(der)
		files = append(files, NamedData{fmt.Sprintf("%s-%d.key.pem", stem, key.ID), p})
	}
	action, e := a.saveFiles("imported/keys", files)
	if action == "saved" {
		a.record("pfx-keys-extracted", fmt.Sprintf("%s · %d selected keys", a.pfx.name, len(files)))
	}
	return action, e
}
func (a *App) SavePFXOriginal(name string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pfx == nil {
		return "", errors.New("open a PFX first")
	}
	data := a.pfx.data.Copy()
	defer clear(data)
	action, e := a.saveFiles("imported/containers", []NamedData{{name, data}})
	if action == "saved" {
		a.record("pfx-copy-saved", name)
	}
	return action, e
}

type CreatePFXInput struct {
	KeyID        string    `json:"keyID"`
	Certificate  CertRef   `json:"certificate"`
	Chain        []CertRef `json:"chain"`
	FriendlyName string    `json:"friendlyName"`
	Filename     string    `json:"filename"`
}

func (a *App) CreatePFX(in CreatePFXInput, password string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return "", errors.New("choose a workspace first")
	}
	key := a.keys[in.KeyID]
	if key == nil {
		return "", errors.New("select a loaded private key")
	}
	cert, e := a.certificateDER(in.Certificate)
	if e != nil {
		return "", e
	}
	if len(in.Chain) > 32 {
		return "", errors.New("at most 32 additional certificates")
	}
	chain := [][]byte{}
	for _, ref := range in.Chain {
		der, e := a.certificateDER(ref)
		if e != nil {
			return "", e
		}
		chain = append(chain, der)
	}
	engine, e := a.engine()
	if e != nil {
		return "", e
	}
	pass := secret.New([]byte(password))
	defer pass.Destroy()
	pfx, e := engine.CreatePKCS12(a.operationContext(), openssl.CreateContainer{PrivateKeyDER: key.der, KeyPassword: key.pass, Password: pass, CertificateDER: cert, ChainDER: chain, FriendlyName: in.FriendlyName})
	if e != nil {
		return "", e
	}
	defer pfx.Destroy()
	data := pfx.Copy()
	defer clear(data)
	action, e := a.saveFiles("generated/containers", []NamedData{{in.Filename, data}})
	if action == "saved" {
		a.record("pfx-created", in.Filename)
	}
	return action, e
}
func (a *App) clearKeySession() {
	for _, k := range a.keys {
		k.destroy()
	}
	a.keys = map[string]*loadedKey{}
	a.pfx.destroy()
	a.pfx = nil
}

func (a *App) MatchKeyCertificate(id string, ref CertRef) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	k := a.keys[id]
	if k == nil {
		return false, errors.New("select a loaded private key")
	}
	cert, e := a.certificateDER(ref)
	if e != nil {
		return false, e
	}
	engine, e := a.engine()
	if e != nil {
		return false, e
	}
	return engine.MatchCertificateKey(a.operationContext(), k.der, k.pass, cert)
}
func (a *App) ClosePFX() PFXView {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pfx.destroy()
	a.pfx = nil
	return a.pfxView()
}

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"certificateworkbench/internal/certificates"
	"certificateworkbench/internal/network"
	"certificateworkbench/internal/platform/trust"
	"certificateworkbench/internal/requests"
	"certificateworkbench/internal/workspace"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

type Source struct {
	ID           string                     `json:"id"`
	Name         string                     `json:"name"`
	Saved        bool                       `json:"saved"`
	Format       string                     `json:"format"`
	Certificates []certificates.Certificate `json:"certificates"`
	data         []byte
}
type State struct {
	Workspace string   `json:"workspace"`
	Sources   []Source `json:"sources"`
	Warnings  []string `json:"warnings"`
}
type SaveResult struct {
	Action string `json:"action"`
	Name   string `json:"name"`
	State  State  `json:"state"`
}

// Only these public application methods are bound to the WebView. File selection
// and overwrite approval are native Go-owned dialogs, never JS approval flags.
type App struct {
	tlsSessions map[string]*tlsSession
	netCancel   context.CancelFunc
	netJob      string
	netDisabled bool
	netClient   *network.Client

	systemTrust    *trust.Snapshot
	keys           map[string]*loadedKey
	pfx            *pfxSession
	pendingRequest *requests.Result
	requestView    RequestView
	helperForTest  string
	mu             sync.Mutex
	ctx            context.Context
	store          *workspace.Store
	sources        []Source
	warnings       []string
	confirm        func(runtime.MessageDialogOptions) (string, error)
}

func (a *App) startup(ctx context.Context) { a.ctx = ctx }
func (a *App) shutdown(context.Context) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.netCancel != nil {
		a.netCancel()
		a.netJob = ""
	}
	if a.pendingRequest != nil {
		a.pendingRequest.Private.Destroy()
	}
	a.clearKeySession()
	a.tlsSessions = nil
	a.store.Close()
}
func (a *App) snapshot() State {
	path := ""
	if a.store != nil {
		path = a.store.Path
	}
	sources := append([]Source{}, a.sources...)
	return State{path, sources, append([]string{}, a.warnings...)}
}
func (a *App) Snapshot() State { a.mu.Lock(); defer a.mu.Unlock(); return a.snapshot() }
func (a *App) OpenWorkspace() (State, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.netJob != "" {
		return a.snapshot(), errors.New("cancel or finish the network operation before changing workspace")
	}
	if a.pendingRequest != nil {
		return a.snapshot(), errors.New("save or discard the pending CSR/key before changing workspace")
	}
	for _, s := range a.sources {
		if !s.Saved {
			return a.snapshot(), errors.New("save or close unsaved imports before changing workspace")
		}
	}
	path, err := runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{Title: "Choose a Certificate Workbench folder", CanCreateDirectories: true})
	if err != nil || path == "" {
		return a.snapshot(), err
	}
	if a.store != nil && path == a.store.Path {
		return a.snapshot(), nil
	}
	next, err := workspace.Open(path)
	if err != nil {
		return a.snapshot(), err
	}
	names, err := next.Names()
	if err != nil {
		next.Close()
		return a.snapshot(), err
	}
	a.clearKeySession()
	a.tlsSessions = nil
	a.store.Close()
	a.store = next
	a.sources = []Source{}
	a.warnings = []string{}
	sort.Strings(names)
	for _, name := range names {
		data, e := next.Read(name)
		if e != nil {
			a.warnings = append(a.warnings, name+": "+e.Error())
			continue
		}
		if e = a.add(name, data, true); e != nil {
			a.warnings = append(a.warnings, name+": "+e.Error())
		}
	}
	return a.snapshot(), nil
}
func (a *App) add(name string, data []byte, saved bool) error {
	total := len(data)
	for _, s := range a.sources {
		total += len(s.data)
	}
	if len(a.sources) >= 256 || total > 32<<20 {
		return errors.New("session limit reached (256 sources / 32 MiB); close an import or reopen a smaller workspace")
	}
	cs, err := certificates.Parse(data, time.Now())
	if err != nil {
		return err
	}
	token := make([]byte, 16)
	if _, err = rand.Read(token); err != nil {
		return err
	}
	format := "DER"
	if len(data) > 0 && cs[0].PEM != "" {
		for _, b := range data {
			if b == ' ' || b == '\r' || b == '\n' || b == '\t' {
				continue
			}
			if b == '-' {
				format = "PEM"
			}
			break
		}
	}
	if bytes.Contains(data, []byte("-----BEGIN PKCS7-----")) || bytes.Contains(data, []byte("-----BEGIN CMS-----")) {
		format = "PKCS#7"
	} else if format == "DER" {
		if _, e := x509.ParseCertificate(data); e != nil {
			format = "PKCS#7"
		}
	}
	a.sources = append(a.sources, Source{ID: hex.EncodeToString(token), Name: name, Saved: saved, Format: format, Certificates: cs, data: append([]byte(nil), data...)})
	return nil
}
func (a *App) ImportFile() (State, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return a.snapshot(), errors.New("choose a workspace first")
	}
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Import a public certificate", Filters: []runtime.FileFilter{{DisplayName: "Certificates (PEM, DER, CER, CRT, P7B, P7C)", Pattern: "*.pem;*.cer;*.crt;*.der;*.p7b;*.p7c"}, {DisplayName: "All files", Pattern: "*"}}})
	if err != nil || path == "" {
		return a.snapshot(), err
	}
	f, err := os.Open(path)
	if err != nil {
		return a.snapshot(), err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return a.snapshot(), err
	}
	if !fi.Mode().IsRegular() || fi.Size() > certificates.MaxInput {
		return a.snapshot(), errors.New("choose a regular certificate file up to 4 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, certificates.MaxInput+1))
	if err != nil {
		return a.snapshot(), err
	}
	err = a.add(filepath.Base(path), data, false)
	return a.snapshot(), err
}
func (a *App) ImportPEM(text string) (State, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil {
		return a.snapshot(), errors.New("choose a workspace first")
	}
	err := a.add("certificate.pem", []byte(text), false)
	return a.snapshot(), err
}
func (a *App) CloseSource(id string) (State, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, s := range a.sources {
		if s.ID == id {
			a.sources = append(a.sources[:i], a.sources[i+1:]...)
			return a.snapshot(), nil
		}
	}
	return a.snapshot(), errors.New("import no longer exists")
}
func (a *App) SaveSource(id, name string) (SaveResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	result := func(action, name string) SaveResult { return SaveResult{action, name, a.snapshot()} }
	if a.store == nil {
		return result("", name), errors.New("choose a workspace first")
	}
	index := -1
	for i, s := range a.sources {
		if s.ID == id {
			index = i
			break
		}
	}
	if index < 0 {
		return result("", name), errors.New("import no longer exists")
	}
	plan, err := a.store.Prepare(name, a.sources[index].data)
	if err != nil {
		return result("", name), err
	}
	if plan.Exists() {
		answer, e := a.ask(runtime.MessageDialogOptions{Type: runtime.WarningDialog, Title: "File already exists", Message: fmt.Sprintf("%s\n\nOverwrite this certificate file or choose a different name? A local copy of the previous file will be kept in .workbench/transactions.", filepath.Join(a.store.Path, "imported", "certificates", plan.Name())), Buttons: []string{"Overwrite", "Rename"}, DefaultButton: "Rename", CancelButton: "Rename"})
		if e != nil {
			return result("", name), e
		}
		if answer == "Rename" {
			return result("rename", name), nil
		}
		if answer != "Overwrite" {
			return result("cancelled", name), nil
		}
	}
	if err = a.store.Commit(plan); err != nil {
		return result("", name), err
	}
	// Refresh any open preview of the same saved file after replacement.
	for i := range a.sources {
		if a.sources[i].Saved && a.sources[i].Name == plan.Name() {
			a.sources[i].Certificates = a.sources[index].Certificates
			a.sources[i].data = append([]byte(nil), a.sources[index].data...)
			a.sources[i].Format = a.sources[index].Format
		}
	}
	a.sources[index].Saved = true
	a.sources[index].Name = plan.Name()
	a.record("certificate-saved", plan.Name())
	return result("saved", plan.Name()), nil
}
func (a *App) CopyCertificate(id string, index int) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range a.sources {
		if s.ID == id && index >= 0 && index < len(s.Certificates) {
			return runtime.ClipboardSetText(a.ctx, s.Certificates[index].PEM)
		}
	}
	return errors.New("certificate no longer exists")
}

func (a *App) ask(options runtime.MessageDialogOptions) (string, error) {
	if a.confirm != nil {
		return a.confirm(options)
	}
	return desktopMessageDialog(a.ctx, options)
}
func (a *App) beforeClose(context.Context) bool {
	// A native dialog may already be opening while the UI thread processes a
	// close request. Keep the window responsive instead of blocking that thread.
	if !a.mu.TryLock() {
		return true
	}
	defer a.mu.Unlock()
	if a.pendingRequest != nil {
		answer, err := a.ask(runtime.MessageDialogOptions{Type: runtime.WarningDialog, Title: "Unsaved generated key", Message: "The pending CSR and private key have not been fully saved. Close and discard the in-memory key?", Buttons: []string{"Close", "Keep open"}, DefaultButton: "Keep open", CancelButton: "Keep open"})
		if err != nil || answer != "Close" {
			return true
		}
	}
	for _, s := range a.sources {
		if !s.Saved {
			answer, err := a.ask(runtime.MessageDialogOptions{Type: runtime.WarningDialog, Title: "Unsaved imports", Message: "Imported previews have not been saved to this workspace. Close the application and discard these previews? Original files are unchanged.", Buttons: []string{"Close", "Keep open"}, DefaultButton: "Keep open", CancelButton: "Keep open"})
			return err != nil || answer != "Close"
		}
	}
	return false
}

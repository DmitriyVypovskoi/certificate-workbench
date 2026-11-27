package main

import (
	"certificateworkbench/internal/crypto/openssl"
	"certificateworkbench/internal/workspace"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func (a *App) operationContext() context.Context {
	if a.ctx != nil {
		return a.ctx
	}
	return context.Background()
}
func (a *App) engine() (*openssl.Engine, error) {
	path := a.helperForTest
	if path == "" {
		bundled, e := openssl.BundledPath()
		if e != nil {
			return nil, e
		}
		path = bundled
	}
	return openssl.New(path)
}
func token() string {
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}
func pickedBytes(path string, limit int) ([]byte, error) {
	info, e := os.Stat(path)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Size() > int64(limit) {
		return nil, errors.New("file is not regular or exceeds the size limit")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	current, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !os.SameFile(info, current) {
		return nil, workspace.ErrChanged
	}
	data, e := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if e != nil {
		return nil, e
	}
	if len(data) > limit {
		clear(data)
		return nil, errors.New("file size limit exceeded")
	}
	return data, nil
}
func (a *App) certificateDER(ref CertRef) ([]byte, error) {
	for _, source := range a.sources {
		if source.ID == ref.Source && ref.Index >= 0 && ref.Index < len(source.Certificates) {
			block, _ := pem.Decode([]byte(source.Certificates[ref.Index].PEM))
			if block != nil {
				return block.Bytes, nil
			}
		}
	}
	return nil, errors.New("certificate selection is no longer available")
}

type CertRef struct {
	Source string `json:"source"`
	Index  int    `json:"index"`
}
type NamedData struct {
	Name string
	Data []byte
}

// Write all reviewed files with rollback on ordinary failure. No crash atomicity
// is claimed; old versions stay in the private transactions directory.
type areaFile struct {
	Area string
	NamedData
}

func (a *App) saveFiles(area string, files []NamedData) (string, error) {
	out := []areaFile{}
	for _, f := range files {
		out = append(out, areaFile{area, f})
	}
	return a.saveAreas(out)
}
func (a *App) saveAreas(files []areaFile) (string, error) {
	if a.store == nil {
		return "", errors.New("choose a workspace first")
	}
	if len(files) == 0 || len(files) > 32 {
		return "", errors.New("invalid number of files")
	}
	stores := map[string]*workspace.Store{}
	defer func() {
		for _, s := range stores {
			s.Close()
		}
	}()
	var e error
	plans := []*workspace.Plan{}
	defer func() {
		for _, p := range plans {
			p.Destroy()
		}
	}()
	seen := map[string]bool{}
	collisions := []string{}
	for _, file := range files {
		store := stores[file.Area]
		if store == nil {
			store, e = a.store.Area(file.Area)
			if e != nil {
				return "", e
			}
			stores[file.Area] = store
		}
		p, e := store.Prepare(file.Name, file.Data)
		if e != nil {
			return "", e
		}
		plans = append(plans, p)
		id := file.Area + "/" + strings.ToLower(p.Name())
		if seen[id] {
			return "", errors.New("duplicate output filename")
		}
		seen[id] = true
		if p.Exists() {
			collisions = append(collisions, filepath.Join(a.store.Path, file.Area, p.Name()))
		}
	}
	if len(collisions) > 0 {
		answer, e := a.ask(runtime.MessageDialogOptions{Type: runtime.WarningDialog, Title: "Files already exist", Message: "Overwrite these files or choose another name? Previous contents are retained locally.\n\n" + strings.Join(collisions, "\n"), Buttons: []string{"Overwrite", "Rename"}, DefaultButton: "Rename", CancelButton: "Rename"})
		if e != nil {
			return "", e
		}
		if answer == "Rename" {
			return "rename", nil
		}
		if answer != "Overwrite" {
			return "cancelled", nil
		}
	}
	for i, p := range plans {
		if e = stores[files[i].Area].Commit(p); e != nil {
			issues := []string{}
			for j := i - 1; j >= 0; j-- {
				if rollback := stores[files[j].Area].Rollback(plans[j]); rollback != nil {
					issues = append(issues, plans[j].Name()+": "+rollback.Error())
				}
			}
			if len(issues) > 0 {
				return "", fmt.Errorf("save failed: %v; rollback incomplete: %s; inspect .workbench/transactions", e, strings.Join(issues, "; "))
			}
			return "", e
		}
	}
	return "saved", nil
}

type HistoryEntry struct {
	At     string `json:"at"`
	Action string `json:"action"`
	Detail string `json:"detail"`
}

func (a *App) record(action, detail string) {
	if a.store == nil {
		return
	}
	area, e := a.store.Area("reports/history")
	if e != nil {
		a.warnings = append(a.warnings, "History was not written: "+e.Error())
		return
	}
	defer area.Close()
	entry := HistoryEntry{time.Now().UTC().Format(time.RFC3339Nano), action, detail}
	b, e := json.Marshal(entry)
	if e == nil {
		var p *workspace.Plan
		p, e = area.Prepare(token()+".json", b)
		if e == nil {
			defer p.Destroy()
			if p.Exists() {
				e = errors.New("unexpected history filename collision")
			} else {
				e = area.Commit(p)
			}
		}
	}
	if e != nil {
		a.warnings = append(a.warnings, "History was not written: "+e.Error())
	}
}
func (a *App) ListHistory() ([]HistoryEntry, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []HistoryEntry{}
	if a.store == nil {
		return out, nil
	}
	area, e := a.store.Area("reports/history")
	if e != nil {
		return nil, e
	}
	defer area.Close()
	names, e := area.Names()
	if e != nil {
		return nil, e
	}
	for _, name := range names {
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		b, e := area.Read(name)
		if e != nil {
			return nil, e
		}
		if len(b) > 8192 {
			return nil, errors.New("history entry exceeds size limit")
		}
		var entry HistoryEntry
		if e = json.Unmarshal(b, &entry); e != nil {
			return nil, fmt.Errorf("history entry %s is invalid", name)
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At > out[j].At })
	return out, nil
}

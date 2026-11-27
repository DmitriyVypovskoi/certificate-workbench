package main

import (
	"certificateworkbench/internal/requests"
	"errors"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"io"
	"os"
)

func (a *App) DecodeCSR(text string) (requests.Decoded, error) { return requests.Decode([]byte(text)) }

// File paths originate in a native picker, never in a WebView method argument.
func (a *App) DecodeCSRFile() (*requests.Decoded, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	path, e := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Decode a certificate signing request", Filters: []runtime.FileFilter{{DisplayName: "CSR files (*.csr, *.req, *.pem, *.der)", Pattern: "*.csr;*.req;*.pem;*.der"}, {DisplayName: "All files", Pattern: "*"}}})
	if e != nil || path == "" {
		return nil, e
	}
	info, e := os.Stat(path)
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Size() > requests.MaxCSRInput {
		return nil, errors.New("choose a regular CSR file up to 4 MiB")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !os.SameFile(info, opened) {
		return nil, errors.New("CSR file changed while opening")
	}
	b, e := io.ReadAll(io.LimitReader(f, requests.MaxCSRInput+1))
	if e != nil {
		return nil, e
	}
	out, e := requests.Decode(b)
	if e != nil {
		return nil, e
	}
	return &out, nil
}

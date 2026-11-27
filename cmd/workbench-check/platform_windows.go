package main

import (
	"certificateworkbench/internal/diagnostics"
	"certificateworkbench/internal/platform/trust"
	"context"
	"fmt"
	"github.com/wailsapp/go-webview2/webviewloader"
)

func platformChecks(ctx context.Context) []diagnostics.Check {
	v, e := webviewloader.GetAvailableCoreWebView2BrowserVersionString("")
	detail := v
	if e != nil {
		detail = e.Error()
	}
	if detail == "" {
		detail = "Install Microsoft Edge WebView2 Runtime (x64) using your organization's approved method"
	}
	out := []diagnostics.Check{{Name: "WebView2 Runtime", OK: e == nil && v != "", Detail: detail}}
	s, e := trust.ReadSystem(ctx, "")
	if e != nil {
		return append(out, diagnostics.Check{Name: "Windows public trust stores", OK: false, Detail: e.Error()})
	}
	d, e := s.Decisions()
	if e != nil {
		return append(out, diagnostics.Check{Name: "Windows public trust stores", OK: false, Detail: e.Error()})
	}
	return append(out, diagnostics.Check{Name: "Windows public trust stores", OK: true, Detail: fmt.Sprintf("%d anchors, %d intermediate candidates, %d blocked, %d constrained; no certificate identities recorded", len(d.Anchors), len(s.Candidates), len(d.Excluded), len(d.Unsupported))})
}

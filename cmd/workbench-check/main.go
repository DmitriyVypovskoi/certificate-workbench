package main

import (
	"certificateworkbench/internal/crypto/openssl"
	"certificateworkbench/internal/diagnostics"
	"context"
	"fmt"
	"io"
	"os"
	"time"
)

func main() {
	report, e := os.CreateTemp("", "Certificate-Workbench-check-*.txt")
	var out io.Writer = os.Stdout
	if e == nil {
		defer report.Close()
		fmt.Println("Local diagnostic report:", report.Name())
		out = io.MultiWriter(os.Stdout, report)
	}
	fmt.Fprintln(out, "Certificate Workbench 0.10.0 — offline installation check")
	fmt.Fprintln(out, "Only generated test keys/certificates and a temporary workspace are used. Nothing is uploaded. System trust is read-only.")
	path, e := openssl.BundledPath()
	if e != nil {
		fmt.Fprintln(out, e)
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	checks := diagnostics.Run(ctx, path, os.TempDir())
	checks = append(checks, platformChecks(ctx)...)
	failed := false
	for _, c := range checks {
		status := "PASS"
		if !c.OK {
			status = "FAIL"
			failed = true
		}
		fmt.Fprintf(out, "%s | %s | %s\n", status, c.Name, c.Detail)
	}
	if report != nil {
		report.Sync()
	}
	if failed {
		os.Exit(1)
	}
}

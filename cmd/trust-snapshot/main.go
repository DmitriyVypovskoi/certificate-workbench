// trust-snapshot prints counts only. It never exports machine certificate names
// or DER into a report and has no mutation/network operation.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"certificateworkbench/internal/platform/trust"
)

func main() {
	helper := flag.String("helper", "", "absolute path of the macOS trust helper")
	flag.Parse()
	s, err := trust.ReadMacOS(context.Background(), *helper)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	d, err := s.Decisions()
	summary := struct {
		Source       string
		Entries      int
		Anchors      int
		Denied       int
		Unsupported  int
		DomainErrors map[byte]int32
		Error        string
	}{Source: s.Source, Entries: len(s.Entries), Anchors: len(d.Anchors), Denied: len(d.Excluded), Unsupported: len(d.Unsupported), DomainErrors: s.DomainErrors}
	if err != nil {
		summary.Error = err.Error()
	}
	if encodeErr := json.NewEncoder(os.Stdout).Encode(summary); encodeErr != nil {
		fmt.Fprintln(os.Stderr, encodeErr)
		os.Exit(1)
	}
	if err != nil {
		os.Exit(1)
	}
}

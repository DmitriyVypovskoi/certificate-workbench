//go:build !windows

package main

import (
	"certificateworkbench/internal/diagnostics"
	"context"
)

func platformChecks(context.Context) []diagnostics.Check { return nil }

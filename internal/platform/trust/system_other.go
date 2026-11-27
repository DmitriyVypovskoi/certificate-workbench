//go:build !windows

package trust

import (
	"certificateworkbench/internal/chains"
	"context"
	"path/filepath"
	"time"
)

func ReadSystem(ctx context.Context, executableDir string) (Snapshot, error) {
	return ReadMacOS(ctx, filepath.Join(executableDir, "macos-trust"))
}

func VerifySystemPath(context.Context, [][]byte, chains.Purpose, string, time.Time) error { return nil }

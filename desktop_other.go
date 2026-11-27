//go:build !windows

package main

import (
	"context"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

func preflightDesktop() error { return nil }
func showStartupError(string) {}

func desktopMessageDialog(ctx context.Context, options runtime.MessageDialogOptions) (string, error) {
	return runtime.MessageDialog(ctx, options)
}

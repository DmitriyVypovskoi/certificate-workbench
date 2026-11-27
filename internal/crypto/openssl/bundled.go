package openssl

import (
	"os"
	"path/filepath"
	"runtime"
)

// BundledPath never searches PATH, the current directory or a workspace.
func BundledPath() (string, error) {
	exe, e := os.Executable()
	if e != nil {
		return "", e
	}
	name := "openssl-helper"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return filepath.Join(filepath.Dir(exe), name), nil
}

package openssl

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestBundledPathIsBesideExecutable(t *testing.T) {
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	path, e := BundledPath()
	if e != nil {
		t.Fatal(e)
	}
	name := "openssl-helper"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if path != filepath.Join(filepath.Dir(exe), name) {
		t.Fatal(path)
	}
}

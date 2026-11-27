//go:build !windows && !darwin

package workspace

import "os"

func restrict(f *os.File, dir bool) error {
	mode := os.FileMode(0600)
	if dir {
		mode = 0700
	}
	return f.Chmod(mode)
}

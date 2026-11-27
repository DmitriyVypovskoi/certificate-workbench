//go:build darwin && !cgo

package workspace

import (
	"errors"
	"os"
)

func restrict(f *os.File, dir bool) error {
	return errors.New("private file permissions on macOS require the native build")
}

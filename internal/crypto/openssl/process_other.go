//go:build !windows

package openssl

import "os/exec"

func configureProcess(*exec.Cmd) {}

//go:build !windows

package diagnostics

func verifyPermissions(string) error { return nil }

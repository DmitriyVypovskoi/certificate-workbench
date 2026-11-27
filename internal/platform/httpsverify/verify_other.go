//go:build (!darwin && !windows) || (darwin && !cgo)

package httpsverify

import (
	"crypto/x509"
	"errors"
)

func verify([]*x509.Certificate, string) error {
	return errors.New("offline system HTTPS validation is unavailable on this platform")
}

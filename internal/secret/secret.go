// Package secret prevents accidental formatting/JSON serialization of key and
// password bytes. It is not locked memory and cannot erase all runtime copies.
package secret

import (
	"errors"
	"fmt"
	"io"
)

type Bytes struct{ data []byte }

func New(b []byte) *Bytes { return &Bytes{data: append([]byte(nil), b...)} }
func (b *Bytes) Copy() []byte {
	if b == nil {
		return nil
	}
	return append([]byte(nil), b.data...)
}
func (b *Bytes) Len() int {
	if b == nil {
		return 0
	}
	return len(b.data)
}
func (b *Bytes) Destroy() {
	if b != nil {
		clear(b.data)
		b.data = nil
	}
}
func (b Bytes) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "[REDACTED]") }
func (b Bytes) MarshalJSON() ([]byte, error) {
	return nil, errors.New("secret bytes cannot be serialized")
}

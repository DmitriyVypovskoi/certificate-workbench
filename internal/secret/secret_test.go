package secret

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestNoAccidentalSecretFormatting(t *testing.T) {
	s := New([]byte("private-material-unique"))
	defer s.Destroy()
	for _, v := range []any{s, *s, struct{ Secret *Bytes }{s}} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
			out := fmt.Sprintf(format, v)
			if strings.Contains(out, "private-material") || strings.Contains(out, "70726976617465") {
				t.Fatalf("secret leaked for %s", format)
			}
		}
	}
	if _, err := json.Marshal(s); err == nil {
		t.Fatal("secret serialized")
	}
}
func TestDestroyAndOwnedCopies(t *testing.T) {
	input := []byte("sensitive")
	s := New(input)
	input[0] = 'x'
	copy := s.Copy()
	copy[0] = 'y'
	if string(s.Copy()) != "sensitive" {
		t.Fatal("unowned secret")
	}
	s.Destroy()
	if s.Len() != 0 {
		t.Fatal("destroy failed")
	}
	clear(input)
	clear(copy)
}

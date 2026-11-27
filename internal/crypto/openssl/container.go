package openssl

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
	"unicode/utf8"

	"certificateworkbench/internal/chains"
	"certificateworkbench/internal/secret"
)

type CreateContainer struct {
	PrivateKeyDER  *secret.Bytes `json:"-"`
	KeyPassword    *secret.Bytes `json:"-"`
	Password       *secret.Bytes `json:"-"`
	CertificateDER []byte
	ChainDER       [][]byte
	FriendlyName   string
}
type ContainerObject struct {
	ID           uint16
	Kind         string
	DER          []byte // certificate DER or public SPKI only
	Fingerprint  string
	FriendlyName string
	LocalKeyID   []byte
}
type KeyCertificatePair struct {
	KeyID         uint16
	CertificateID uint16
	Status        string
}
type ContainerPreview struct {
	ContainerID   string
	Objects       []ContainerObject
	Pairs         []KeyCertificatePair
	EngineVersion string
	Integrity     string
}
type ExtractContainer struct {
	Container           *secret.Bytes `json:"-"`
	Password            *secret.Bytes `json:"-"`
	ExpectedContainerID string
	KeyIDs              []uint16
	EncryptKeys         bool
	KeyPassword         *secret.Bytes `json:"-"`
}
type ExtractedKey struct {
	ID        uint16
	DER       *secret.Bytes `json:"-"`
	Encrypted bool
}
type ExtractedContainer struct {
	Preview ContainerPreview
	Keys    []ExtractedKey `json:"-"`
}

func (r *ExtractedContainer) Destroy() {
	for _, k := range r.Keys {
		k.DER.Destroy()
	}
	r.Keys = nil
}

type containerCall struct {
	op                     byte
	pass, keypass, outpass *secret.Bytes
	label                  string
	encrypt                bool
	selected               []uint16
	blobs                  [][]byte
}
type containerResult struct {
	preview  ContainerPreview
	artifact *secret.Bytes
	keys     []ExtractedKey
	match    bool
	hasMatch bool
}

func (r *containerResult) destroy() {
	if r.artifact != nil {
		r.artifact.Destroy()
	}
	for _, k := range r.keys {
		k.DER.Destroy()
	}
}

func (e *Engine) CreatePKCS12(ctx context.Context, in CreateContainer) (*secret.Bytes, error) {
	key := in.PrivateKeyDER.Copy()
	defer clear(key)
	if len(in.ChainDER) > 32 {
		return nil, errors.New("at most 32 additional certificates are allowed")
	}
	seen := map[string]bool{chains.Fingerprint(in.CertificateDER): true}
	for _, der := range in.ChainDER {
		id := chains.Fingerprint(der)
		if seen[id] {
			return nil, errors.New("duplicate certificate in container input")
		}
		seen[id] = true
	}
	blobs := [][]byte{key, in.CertificateDER}
	blobs = append(blobs, in.ChainDER...)
	r, err := e.container(ctx, containerCall{op: 1, pass: in.Password, keypass: in.KeyPassword, label: in.FriendlyName, blobs: blobs})
	if err != nil {
		return nil, err
	}
	return r.artifact, nil
}

func (e *Engine) InspectPKCS12(ctx context.Context, container, password *secret.Bytes) (ContainerPreview, error) {
	b := container.Copy()
	defer clear(b)
	r, err := e.container(ctx, containerCall{op: 2, pass: password, blobs: [][]byte{b}})
	if err != nil {
		return ContainerPreview{}, err
	}
	r.preview.ContainerID = chains.Fingerprint(b)
	return r.preview, nil
}

func (e *Engine) ExtractPKCS12(ctx context.Context, in ExtractContainer) (ExtractedContainer, error) {
	b := in.Container.Copy()
	defer clear(b)
	if in.ExpectedContainerID == "" || chains.Fingerprint(b) != in.ExpectedContainerID {
		return ExtractedContainer{}, errors.New("container changed since preview")
	}
	var outpass *secret.Bytes
	if in.EncryptKeys {
		if in.KeyPassword.Len() == 0 {
			return ExtractedContainer{}, errors.New("encrypted export requires a non-empty password")
		}
		outpass = in.KeyPassword
	}
	r, err := e.container(ctx, containerCall{op: 3, pass: in.Password, outpass: outpass, encrypt: in.EncryptKeys, selected: in.KeyIDs, blobs: [][]byte{b}})
	if err != nil {
		return ExtractedContainer{}, err
	}
	r.preview.ContainerID = in.ExpectedContainerID
	return ExtractedContainer{Preview: r.preview, Keys: r.keys}, nil
}

func (e *Engine) MatchCertificateKey(ctx context.Context, key, password *secret.Bytes, certDER []byte) (bool, error) {
	return e.matchKey(ctx, 4, key, password, certDER)
}
func (e *Engine) MatchCSRKey(ctx context.Context, key, password *secret.Bytes, csrDER []byte) (bool, error) {
	return e.matchKey(ctx, 5, key, password, csrDER)
}
func (e *Engine) matchKey(ctx context.Context, op byte, key, password *secret.Bytes, target []byte) (bool, error) {
	b := key.Copy()
	defer clear(b)
	r, err := e.container(ctx, containerCall{op: op, keypass: password, blobs: [][]byte{b, target}})
	return r.match, err
}

func (c containerCall) encode() ([]byte, error) {
	b := make([]byte, 2, 900000)
	b[0], b[1] = 1, c.op
	valid := false
	defer func() {
		if !valid {
			clear(b)
		}
	}()
	for _, s := range []*secret.Bytes{c.pass, c.keypass, c.outpass} {
		v := s.Copy()
		if len(v) > 1024 || !utf8.Valid(v) || bytes.IndexByte(v, 0) >= 0 {
			clear(v)
			return nil, errors.New("password must be UTF-8 without NUL, at most 1024 bytes")
		}
		b = binary.BigEndian.AppendUint16(b, uint16(len(v)))
		b = append(b, v...)
		clear(v)
	}
	if len(c.label) > 256 || !utf8.ValidString(c.label) || bytes.IndexByte([]byte(c.label), 0) >= 0 {
		return nil, errors.New("invalid friendly name")
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(c.label)))
	b = append(b, c.label...)
	if c.encrypt {
		b = append(b, 1)
	} else {
		b = append(b, 0)
	}
	if len(c.selected) > 16 {
		return nil, errors.New("at most 16 keys can be selected")
	}
	b = append(b, byte(len(c.selected)))
	seen := map[uint16]bool{}
	for _, id := range c.selected {
		if id >= 64 || seen[id] {
			return nil, errors.New("invalid or duplicate key selection")
		}
		seen[id] = true
		b = binary.BigEndian.AppendUint16(b, id)
	}
	if len(c.blobs) < 1 || len(c.blobs) > 34 {
		return nil, errors.New("invalid container object count")
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(c.blobs)))
	for _, v := range c.blobs {
		if len(v) == 0 || len(v) > 900000 || len(b)+4+len(v) > 900000 {
			return nil, errors.New("input is empty or exceeds 900 KB limit")
		}
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	valid = true
	return b, nil
}

func (e *Engine) container(parent context.Context, c containerCall) (r containerResult, err error) {
	input, err := c.encode()
	if err != nil {
		return r, err
	}
	defer clear(input)
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	defer func() {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			r.destroy()
			r = containerResult{}
		}
	}()
	if err := ctx.Err(); err != nil {
		return r, err
	}
	cmd := exec.CommandContext(ctx, e.helper)
	configureProcess(cmd)
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	if root := os.Getenv("SystemRoot"); root != "" {
		cmd.Env = append(cmd.Env, "SystemRoot="+root)
	}
	cmd.Dir = filepath.Dir(e.helper)
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	in, err := cmd.StdinPipe()
	if err != nil {
		return r, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return r, err
	}
	if err := cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return r, err
	}
	waited := false
	defer func() {
		in.Close()
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	if err := writeFrame(in, 'B', input); err != nil {
		return r, err
	}
	in.Close()
	objects := map[uint16]int{}
	private := map[uint16]bool{}
	selected := map[uint16]bool{}
	attrs := map[string]bool{}
	seenVersion := false
	total := 0
	for _, id := range c.selected {
		selected[id] = true
	}
	for frames := 0; frames < 2048; frames++ {
		kind, data, err := readFrame(out)
		if err != nil {
			clear(data)
			return r, err
		}
		total += len(data)
		if total > maxTraffic {
			clear(data)
			return r, errors.New("container output limit exceeded")
		}
		switch kind {
		case 'V':
			if seenVersion {
				return r, errors.New("duplicate engine version")
			}
			seenVersion = true
			r.preview.EngineVersion = string(data)
		case 'B':
			if (c.op != 1 && c.op != 6) || r.artifact != nil {
				clear(data)
				return r, errors.New("unexpected container output")
			}
			r.artifact = secret.New(data)
			clear(data)
		case 'C', 'U', 'L', 'A', 'P':
			if c.op != 2 && c.op != 3 && !(c.op == 7 && kind == 'U') {
				clear(data)
				return r, errors.New("unexpected object output")
			}
			if len(data) < 3 {
				clear(data)
				return r, errors.New("empty container object")
			}
			id := binary.BigEndian.Uint16(data[:2])
			if id >= 64 {
				clear(data)
				return r, errors.New("object ID limit")
			}
			index, exists := objects[id]
			switch kind {
			case 'C', 'U':
				if exists {
					return r, errors.New("duplicate object ID")
				}
				objectKind := "certificate"
				if kind == 'U' {
					objectKind = "key"
				}
				objects[id] = len(r.preview.Objects)
				der := append([]byte(nil), data[2:]...)
				r.preview.Objects = append(r.preview.Objects, ContainerObject{ID: id, Kind: objectKind, DER: der, Fingerprint: chains.Fingerprint(der)})
			case 'L', 'A':
				k := fmt.Sprintf("%c:%d", kind, id)
				if !exists || attrs[k] {
					return r, errors.New("invalid object attribute")
				}
				attrs[k] = true
				if kind == 'L' {
					r.preview.Objects[index].FriendlyName = string(data[2:])
				} else {
					r.preview.Objects[index].LocalKeyID = append([]byte(nil), data[2:]...)
				}
			case 'P':
				if c.op != 3 || !exists || r.preview.Objects[index].Kind != "key" || !selected[id] || private[id] {
					clear(data)
					return r, errors.New("unrequested private key output")
				}
				private[id] = true
				r.keys = append(r.keys, ExtractedKey{ID: id, DER: secret.New(data[2:]), Encrypted: c.encrypt})
				clear(data)
			}
		case 'M':
			if c.op == 4 || c.op == 5 {
				if len(data) != 1 || data[0] > 1 || r.hasMatch {
					return r, errors.New("invalid key comparison")
				}
				r.match = data[0] == 1
				r.hasMatch = true
			} else if c.op == 2 || c.op == 3 {
				if len(data) != 5 || data[4] > 2 {
					return r, errors.New("invalid pair result")
				}
				key, cert := binary.BigEndian.Uint16(data[:2]), binary.BigEndian.Uint16(data[2:4])
				ki, kok := objects[key]
				ci, cok := objects[cert]
				if !kok || !cok || r.preview.Objects[ki].Kind != "key" || r.preview.Objects[ci].Kind != "certificate" {
					return r, errors.New("invalid pair references")
				}
				pairKey := fmt.Sprintf("pair:%d:%d", key, cert)
				if attrs[pairKey] {
					return r, errors.New("duplicate pair")
				}
				attrs[pairKey] = true
				r.preview.Pairs = append(r.preview.Pairs, KeyCertificatePair{key, cert, []string{"mismatch", "match", "unknown"}[data[4]]})
			} else {
				return r, errors.New("unexpected pair result")
			}
		case 'F':
			return r, fmt.Errorf("container operation: %s", data)
		case 'Z':
			if c.op == 7 && (len(r.preview.Objects) != 1 || r.preview.Objects[0].Kind != "key") {
				return r, errors.New("invalid private key preview")
			}
			if len(data) != 0 || !seenVersion || ((c.op == 1 || c.op == 6) && r.artifact == nil) || ((c.op == 4 || c.op == 5) && !r.hasMatch) || (c.op == 3 && len(private) != len(selected)) {
				return r, errors.New("incomplete container result")
			}
			err := cmd.Wait()
			waited = true
			if err != nil {
				return r, err
			}
			if c.op == 2 || c.op == 3 {
				r.preview.Integrity = "MAC verified"
			}
			return r, nil
		default:
			clear(data)
			return r, errors.New("unknown container frame")
		}
	}
	return r, errors.New("container frame count limit exceeded")
}

// EncryptPKCS8 wraps a generated private key without exposing it in arguments.
func (e *Engine) EncryptPKCS8(ctx context.Context, key, password *secret.Bytes) (*secret.Bytes, error) {
	if password.Len() == 0 {
		return nil, errors.New("encryption requires a non-empty password")
	}
	b := key.Copy()
	defer clear(b)
	r, err := e.container(ctx, containerCall{op: 6, outpass: password, encrypt: true, blobs: [][]byte{b}})
	if err != nil {
		return nil, err
	}
	return r.artifact, nil
}

func (e *Engine) InspectPrivateKey(ctx context.Context, key, password *secret.Bytes) (ContainerObject, error) {
	b := key.Copy()
	defer clear(b)
	r, err := e.container(ctx, containerCall{op: 7, keypass: password, blobs: [][]byte{b}})
	if err != nil {
		return ContainerObject{}, err
	}
	return r.preview.Objects[0], nil
}

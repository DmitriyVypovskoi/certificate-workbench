package openssl

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"time"

	"certificateworkbench/internal/chains"
)

func (e *Engine) VerifySelectedPath(parent context.Context, s chains.Selection) (r chains.Result, err error) {
	r = chains.Result{SelectionID: s.ID(), ProfileRevision: s.ProfileRevision(), CheckedAt: time.Now().UTC(), VerificationTime: s.Time(), SelectedPath: s.Fingerprints(), PathStatus: "not-performed", NameStatus: "not-performed", PurposeStatus: "not-performed", RevocationStatus: "not-performed", ErrorDepth: -1}
	if issue := s.TrustIssue(); issue != "" {
		r.PathStatus = "fail"
		if issue == "TrustConstraintsUnsupported" {
			r.PathStatus = "unknown"
		}
		r.Reason = issue
		return r, nil
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	defer func() {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			r.PathStatus = "unknown"
			r.PurposeStatus = "not-performed"
			r.NameStatus = "not-performed"
			r.Reason = err.Error()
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
	if err := writeFrame(in, 'Q', verificationInput(s)); err != nil {
		return r, err
	}
	in.Close()
	seen := map[byte]bool{}
	total := 0
	var status []byte
	var diagnostic string
	for count := 0; count < 40; count++ {
		kind, data, err := readFrame(out)
		if err != nil {
			return r, err
		}
		total += len(data)
		if total > maxTraffic {
			return r, errors.New("verification output limit exceeded")
		}
		if kind != 'C' {
			if seen[kind] {
				return r, errors.New("duplicate verification frame")
			}
			seen[kind] = true
		}
		switch kind {
		case 'V':
			r.EngineVersion = string(data)
		case 'C':
			if len(data) == 0 || len(r.ActualDER) >= 32 {
				return r, errors.New("invalid actual path")
			}
			r.ActualDER = append(r.ActualDER, data)
			r.ActualPath = append(r.ActualPath, chains.Fingerprint(data))
		case 'K':
			if len(data) != 11 || data[0] > 1 || data[1] > 1 || data[10] > 3 {
				return r, errors.New("invalid verification status")
			}
			status = data
		case 'E':
			diagnostic = string(data)
		case 'F':
			return r, fmt.Errorf("OpenSSL verification: %s", data)
		case 'Z':
			if len(data) != 0 || !seen['V'] || !seen['K'] || !seen['E'] || len(r.ActualPath) == 0 {
				return r, errors.New("incomplete verification response")
			}
			if (s.Name() == "") != (status[10] == 0) {
				return r, errors.New("helper did not perform the requested name check")
			}
			err := cmd.Wait()
			waited = true
			if err != nil {
				return r, err
			}
			r.OpenSSLError = int(binary.BigEndian.Uint32(status[2:6]))
			r.ValidationPolicy = "OpenSSL strict; auth level 2; explicit anchor; partial chain allowed; self-signature checked; DNS SAN only; no partial wildcards; no revocation"
			r.ErrorDepth = int(int32(binary.BigEndian.Uint32(status[6:10])))
			r.NameStatus = []string{"not-performed", "pass", "fail", "unknown"}[status[10]]
			// DER fingerprints are compared again here; a helper flag alone
			// must never mark a different selection as successfully checked.
			if status[0] != 1 || r.OpenSSLError != 0 {
				r.PathStatus = "fail"
				r.Reason = diagnostic
			} else if status[1] != 1 || !slices.Equal(r.SelectedPath, r.ActualPath) {
				r.PathStatus = "fail"
				r.Reason = "SelectedPathNotUsed"
			} else {
				r.PathStatus = "pass"
				r.Reason = "SelectedPathVerified"
				if s.Purpose() != chains.General {
					r.PurposeStatus = "pass"
				}
			}
			if r.NameStatus == "fail" && r.PathStatus == "pass" {
				r.Reason = "NameMismatch"
			}
			if r.NameStatus == "unknown" && r.PathStatus == "pass" {
				r.Reason = "NameCheckError"
			}
			return r, nil
		default:
			return r, errors.New("unknown verification frame")
		}
	}
	return r, errors.New("verification frame count limit exceeded")
}

func verificationInput(s chains.Selection) []byte {
	path := s.Path()
	name := s.Name()
	b := make([]byte, 15+len(name))
	b[0] = 1
	if s.Purpose() == chains.TLSServer {
		b[1] = 1
	} else if s.Purpose() == chains.TLSClient {
		b[1] = 2
	}
	binary.BigEndian.PutUint64(b[2:10], uint64(s.Time().Unix()))
	if name != "" {
		b[10] = 1
		if _, err := netip.ParseAddr(name); err == nil {
			b[10] = 2
		}
	}
	binary.BigEndian.PutUint16(b[11:13], uint16(len(name)))
	binary.BigEndian.PutUint16(b[13:15], uint16(len(path)))
	copy(b[15:], name)
	for _, der := range path {
		b = binary.BigEndian.AppendUint32(b, uint32(len(der)))
		b = append(b, der...)
	}
	return b
}

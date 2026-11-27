// Package openssl implements the experimental v1 helper protocol. It never
// opens a remote socket: transport is supplied by the application broker.
package openssl

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"certificateworkbench/internal/tlsprobe"
)

const maxFrame = 1 << 20
const maxTraffic = 16 << 20

type Engine struct{ helper string }

func New(helper string) (*Engine, error) {
	if !filepath.IsAbs(helper) {
		return nil, errors.New("helper path must be absolute")
	}
	info, err := os.Stat(helper)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("helper must be a regular file")
	}
	return &Engine{helper: helper}, nil
}

func (e *Engine) Probe(parent context.Context, conn net.Conn, plan tlsprobe.Plan) (result tlsprobe.Result, err error) {
	result = tlsprobe.Result{PlanID: plan.ID(), CapturedAt: time.Now().UTC(), Status: "failed", TrustStatus: "not-performed", NameStatus: "not-performed", RevocationStatus: "not-performed"}
	if plan.ID() == "" {
		return result, errors.New("invalid plan")
	}
	ctx, cancel := context.WithTimeout(parent, plan.Options().HandshakeTimeout)
	defer cancel()
	defer func() {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		if err != nil {
			result.Diagnostic = err.Error()
			result.Status = "failed"
			if len(result.CertificatesDER) > 0 {
				result.Status = "partial"
			}
			if errors.Is(err, context.Canceled) {
				result.Status = "cancelled"
			}
		}
	}()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return result, err
	}
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	defer conn.Close()
	cmd := exec.CommandContext(ctx, e.helper)
	configureProcess(cmd)
	// Do not inherit OpenSSL/provider configuration, proxy credentials or
	// dynamic loader injection variables from the parent process.
	cmd.Env = []string{"LANG=C", "LC_ALL=C"}
	if root := os.Getenv("SystemRoot"); root != "" {
		cmd.Env = append(cmd.Env, "SystemRoot="+root)
	}
	cmd.Dir = filepath.Dir(e.helper)
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	in, err := cmd.StdinPipe()
	if err != nil {
		return result, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return result, err
	}
	if err := cmd.Start(); err != nil {
		in.Close()
		out.Close()
		return result, err
	}
	waited := false
	defer func() {
		in.Close()
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	if err := writeFrame(in, 'I', initial(plan)); err != nil {
		return result, err
	}
	traffic := 0
	seen := map[byte]bool{}
	for count := 0; count < 16384; count++ {
		kind, data, err := readFrame(out)
		if err != nil {
			return result, fmt.Errorf("helper protocol: %w", err)
		}
		traffic += len(data) + 5
		if traffic > maxTraffic {
			return result, errors.New("helper output limit exceeded")
		}
		switch kind {
		case 'V', 'T', 'Y', 'P', 'S':
			if seen[kind] {
				return result, errors.New("duplicate helper metadata")
			}
			seen[kind] = true
			switch kind {
			case 'V':
				result.EngineVersion = string(data)
			case 'T':
				result.TLSVersion = string(data)
			case 'Y':
				result.Cipher = string(data)
			case 'P':
				result.ALPN = string(data)
			case 'S':
				result.StapledOCSP = data
			}
		case 'O':
			if len(data) == 0 {
				return result, errors.New("empty TLS output")
			}
			if err := writeAll(conn, data); err != nil {
				return result, err
			}
		case 'R':
			if len(data) != 0 {
				return result, errors.New("invalid helper read request")
			}
			buf := make([]byte, 16384)
			n, readErr := conn.Read(buf)
			traffic += n
			if traffic > maxTraffic {
				return result, errors.New("TLS traffic limit exceeded")
			}
			if n > 0 {
				if err := writeFrame(in, 'D', buf[:n]); err != nil {
					return result, err
				}
			} else if errors.Is(readErr, io.EOF) {
				if err := writeFrame(in, 'E', nil); err != nil {
					return result, err
				}
			} else if readErr != nil {
				return result, readErr
			} else {
				return result, io.ErrNoProgress
			}
		case 'C':
			if len(data) == 0 || len(result.CertificatesDER) >= 32 {
				return result, errors.New("invalid certificate output or count limit")
			}
			// Raw DER is preserved even if Go cannot parse its algorithm.
			result.CertificatesDER = append(result.CertificatesDER, data)
		case 'F':
			return result, fmt.Errorf("OpenSSL handshake: %s", data)
		case 'Z':
			if len(data) != 0 || !seen['V'] || !seen['T'] || !seen['Y'] || !seen['P'] || len(result.CertificatesDER) == 0 {
				return result, errors.New("incomplete helper result")
			}
			in.Close()
			err := cmd.Wait()
			waited = true
			if err != nil {
				return result, fmt.Errorf("helper exit: %w", err)
			}
			result.Status = "completed"
			result.LocalHandshakeComplete = true
			return result, nil
		default:
			return result, errors.New("unknown helper frame")
		}
	}
	return result, errors.New("helper frame count limit exceeded")
}

func initial(p tlsprobe.Plan) []byte {
	o := p.Options()
	min, max := uint16(0x0303), uint16(0x0304)
	if o.TLSVersion == "1.2" {
		max = min
	}
	if o.TLSVersion == "1.3" {
		min = max
	}
	var alpn []byte
	for _, protocol := range o.ALPN {
		alpn = append(alpn, byte(len(protocol)))
		alpn = append(alpn, protocol...)
	}
	sni := p.ServerName()
	b := make([]byte, 10+len(sni)+len(alpn))
	b[0] = 1
	binary.BigEndian.PutUint16(b[1:3], min)
	binary.BigEndian.PutUint16(b[3:5], max)
	if o.RequestOCSPStapling {
		b[5] = 1
	}
	binary.BigEndian.PutUint16(b[6:8], uint16(len(sni)))
	copy(b[8:], sni)
	binary.BigEndian.PutUint16(b[8+len(sni):10+len(sni)], uint16(len(alpn)))
	copy(b[10+len(sni):], alpn)
	return b
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}

func writeFrame(w io.Writer, kind byte, data []byte) error {
	if len(data) > maxFrame {
		return errors.New("frame too large")
	}
	var header [5]byte
	header[0] = kind
	binary.BigEndian.PutUint32(header[1:], uint32(len(data)))
	if err := writeAll(w, header[:]); err != nil {
		return err
	}
	return writeAll(w, data)
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(header[1:])
	if n > maxFrame {
		return 0, nil, errors.New("frame too large")
	}
	data := make([]byte, n)
	_, err := io.ReadFull(r, data)
	return header[0], data, err
}

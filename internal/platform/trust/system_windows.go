package trust

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"syscall"
	"time"
	"unsafe"

	"certificateworkbench/internal/chains"
	"golang.org/x/sys/windows"
)

var certProperties = windows.NewLazySystemDLL("crypt32.dll").NewProc("CertEnumCertificateContextProperties")

func ReadSystem(ctx context.Context, _ string) (Snapshot, error) {
	s := Snapshot{Source: "Windows CurrentUser + LocalMachine ROOT / CA / Disallowed; read-only snapshot, offline native policy check", DomainErrors: map[byte]int32{}, CapturedAt: time.Now().UTC()}
	total, count := 0, 0
	seen := map[string]bool{}
	for domain, location := range []uint32{windows.CERT_SYSTEM_STORE_CURRENT_USER, windows.CERT_SYSTEM_STORE_LOCAL_MACHINE} {
		for _, name := range []string{"ROOT", "CA", "Disallowed"} {
			if e := ctx.Err(); e != nil {
				return s, e
			}
			wide, e := windows.UTF16PtrFromString(name)
			if e != nil {
				return s, e
			}
			store, e := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM_W, 0, 0, location|windows.CERT_STORE_READONLY_FLAG|windows.CERT_STORE_OPEN_EXISTING_FLAG, uintptr(unsafe.Pointer(wide)))
			if e != nil && name != "ROOT" && (errors.Is(e, syscall.Errno(0x80092004)) || errors.Is(e, windows.ERROR_FILE_NOT_FOUND) || errors.Is(e, windows.ERROR_PATH_NOT_FOUND)) {
				continue
			}
			if e != nil {
				return s, fmt.Errorf("cannot read Windows %s store (%d): %w", name, location, e)
			}
			e = func() error {
				defer windows.CertCloseStore(store, 0)
				var c *windows.CertContext
				defer func() {
					if c != nil {
						windows.CertFreeCertificateContext(c)
					}
				}()
				for {
					var err error
					c, err = windows.CertEnumCertificatesInStore(store, c)
					// Enumeration frees its previous context, including on the final call.
					if c == nil {
						if errors.Is(err, syscall.Errno(0x80092004)) || errors.Is(err, windows.ERROR_NO_MORE_FILES) {
							return nil
						}
						return fmt.Errorf("enumerate %s: %w", name, err)
					}
					if e := ctx.Err(); e != nil {
						return e
					}
					count++
					total += int(c.Length)
					if count > 8192 || c.Length == 0 || c.Length > 1<<20 || total > 32<<20 {
						return errors.New("Windows public certificate snapshot exceeds its limit")
					}
					der := bytes.Clone(unsafe.Slice(c.EncodedCert, c.Length))
					id := chains.Fingerprint(der)
					if name == "CA" && !seen[id] {
						seen[id] = true
						s.Candidates = append(s.Candidates, der)
					}
					constrained := false
					prop := uintptr(0)
					for n := 0; n < 257; n++ {
						next, _, _ := certProperties.Call(uintptr(unsafe.Pointer(c)), prop)
						if next == 0 {
							break
						}
						if next == prop || n == 256 {
							return errors.New("invalid certificate property enumeration")
						}
						prop = next
						// EKU and Windows root-program/distrust policy metadata cannot be
						// faithfully flattened into a list of unrestricted OpenSSL anchors.
						switch prop {
						case 9, 83, 84, 104, 105:
							constrained = true
						}
					}
					switch name {
					case "ROOT":
						s.Entries = append(s.Entries, Entry{Domain: byte(domain), DER: der, Rules: []Rule{{Result: 1, Constrained: constrained}}})
					case "Disallowed":
						s.Entries = append(s.Entries, Entry{Domain: byte(domain), DER: der, Rules: []Rule{{Result: 3}}})
					case "CA":
						if constrained {
							s.Entries = append(s.Entries, Entry{Domain: byte(domain), DER: der, Rules: []Rule{{Result: 4, Constrained: true}}})
						}
					}
				}
			}()
			if e != nil {
				return s, e
			}
		}
	}
	sort.Slice(s.Entries, func(i, j int) bool {
		a, b := s.Entries[i], s.Entries[j]
		if a.Domain != b.Domain {
			return a.Domain < b.Domain
		}
		ai, bi := chains.Fingerprint(a.DER), chains.Fingerprint(b.DER)
		if ai != bi {
			return ai < bi
		}
		return a.Rules[0].Result < b.Rules[0].Result
	})
	sort.Slice(s.Candidates, func(i, j int) bool { return bytes.Compare(s.Candidates[i], s.Candidates[j]) < 0 })
	data, _ := json.Marshal(struct {
		Entries    []Entry
		Candidates [][]byte
	}{s.Entries, s.Candidates})
	s.Revision = chains.Fingerprint(data)
	return s, nil
}

// VerifySystemPath is an additional Windows policy gate after the exact path
// succeeds in OpenSSL. It must not silently replace the user-selected path.
func VerifySystemPath(ctx context.Context, path [][]byte, purpose chains.Purpose, name string, at time.Time) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if len(path) == 0 || len(path) > 32 {
		return errors.New("invalid selected Windows path")
	}
	store, e := windows.CertOpenStore(windows.CERT_STORE_PROV_MEMORY, 0, 0, windows.CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG, 0)
	if e != nil {
		return e
	}
	defer windows.CertCloseStore(store, 0)
	var leaf *windows.CertContext
	for i, der := range path {
		if len(der) == 0 || len(der) > 1<<20 {
			return errors.New("invalid certificate size")
		}
		c, e := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &der[0], uint32(len(der)))
		if e != nil {
			return e
		}
		var dest **windows.CertContext
		if i == 0 {
			dest = &leaf
		}
		e = windows.CertAddCertificateContextToStore(store, c, windows.CERT_STORE_ADD_ALWAYS, dest)
		windows.CertFreeCertificateContext(c)
		if e != nil {
			return e
		}
		if i == 0 {
			defer windows.CertFreeCertificateContext(leaf)
		}
	}
	para := windows.CertChainPara{}
	para.Size = uint32(unsafe.Sizeof(para))
	para.RequestedUsage.Type = windows.USAGE_MATCH_TYPE_AND
	var oid []byte
	var oidp *byte
	switch purpose {
	case chains.TLSServer:
		oid = []byte("1.3.6.1.5.5.7.3.1\x00")
	case chains.TLSClient:
		oid = []byte("1.3.6.1.5.5.7.3.2\x00")
	}
	if len(oid) > 0 {
		oidp = &oid[0]
		para.RequestedUsage.Usage.Length = 1
		para.RequestedUsage.Usage.UsageIdentifiers = &oidp
	}
	// CACHE_ONLY_URL_RETRIEVAL | DISABLE_AUTH_ROOT_AUTO_UPDATE |
	// DISABLE_AIA | REVOCATION_CHECK_CACHE_ONLY. No revocation claim is made.
	const flags = 0x00000004 | 0x00000100 | 0x00002000 | 0x80000000
	if at.Year() < 1601 {
		return errors.New("Windows certificate policy does not support dates before 1601")
	}
	ticks := uint64(at.Unix()+11644473600)*10000000 + uint64(at.Nanosecond()/100)
	date := windows.Filetime{LowDateTime: uint32(ticks), HighDateTime: uint32(ticks >> 32)}
	var chain *windows.CertChainContext
	if e = windows.CertGetCertificateChain(0, leaf, &date, store, &para, flags, 0, &chain); e != nil {
		return e
	}
	if chain == nil {
		return errors.New("Windows returned no chain")
	}
	defer windows.CertFreeCertificateChain(chain)
	if e := ctx.Err(); e != nil {
		return e
	}
	if chain.TrustStatus.ErrorStatus != 0 {
		return fmt.Errorf("Windows offline chain policy rejected the path (0x%x)", chain.TrustStatus.ErrorStatus)
	}
	if chain.ChainCount != 1 || chain.Chains == nil {
		return errors.New("Windows selected an ambiguous path")
	}
	simple := *chain.Chains
	if simple == nil || int(simple.NumElements) != len(path) || simple.Elements == nil {
		return errors.New("Windows selected a different path; exact selected path cannot be confirmed")
	}
	for i, el := range unsafe.Slice(simple.Elements, simple.NumElements) {
		if el == nil || el.CertContext == nil {
			return errors.New("invalid Windows chain element")
		}
		c := el.CertContext
		if c.Length > 1<<20 || !bytes.Equal(path[i], unsafe.Slice(c.EncodedCert, c.Length)) {
			return errors.New("Windows selected a different certificate; exact selected path cannot be confirmed")
		}
	}
	policyID := uintptr(windows.CERT_CHAIN_POLICY_BASE)
	p := windows.CertChainPolicyPara{}
	p.Size = uint32(unsafe.Sizeof(p))
	var ssl windows.SSLExtraCertChainPolicyPara
	if purpose == chains.TLSServer && name != "" {
		host, e := windows.UTF16PtrFromString(name)
		if e != nil {
			return e
		}
		ssl = windows.SSLExtraCertChainPolicyPara{AuthType: windows.AUTHTYPE_SERVER, ServerName: host}
		ssl.Size = uint32(unsafe.Sizeof(ssl))
		p.ExtraPolicyPara = windows.Pointer(unsafe.Pointer(&ssl))
		policyID = uintptr(windows.CERT_CHAIN_POLICY_SSL)
	}
	status := windows.CertChainPolicyStatus{}
	status.Size = uint32(unsafe.Sizeof(status))
	if e = windows.CertVerifyCertificateChainPolicy(policyID, chain, &p, &status); e != nil {
		return e
	}
	if status.Error != 0 {
		return fmt.Errorf("Windows offline certificate policy rejected the path (0x%x)", status.Error)
	}
	return ctx.Err()
}

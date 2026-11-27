//go:build windows

package httpsverify

import (
	"bytes"
	"crypto/x509"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"unsafe"
)

func verify(certs []*x509.Certificate, name string) error {
	if e := limit(certs); e != nil {
		return e
	}
	store, e := windows.CertOpenStore(windows.CERT_STORE_PROV_MEMORY, 0, 0, windows.CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG, 0)
	if e != nil {
		return e
	}
	defer windows.CertCloseStore(store, 0)
	var leaf *windows.CertContext
	for i, c := range certs {
		ctx, e := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &c.Raw[0], uint32(len(c.Raw)))
		if e != nil {
			return e
		}
		var dest **windows.CertContext
		if i == 0 {
			dest = &leaf
		}
		e = windows.CertAddCertificateContextToStore(store, ctx, windows.CERT_STORE_ADD_ALWAYS, dest)
		windows.CertFreeCertificateContext(ctx)
		if e != nil {
			return e
		}
		if i == 0 {
			defer windows.CertFreeCertificateContext(leaf)
		}
	}
	oid := []byte("1.3.6.1.5.5.7.3.1\x00")
	oidp := &oid[0]
	para := windows.CertChainPara{}
	para.Size = uint32(unsafe.Sizeof(para))
	para.RequestedUsage.Type = windows.USAGE_MATCH_TYPE_AND
	para.RequestedUsage.Usage.Length = 1
	para.RequestedUsage.Usage.UsageIdentifiers = &oidp
	// Cached URLs only; no AIA, revocation downloads or root auto-update.
	const flags = 0x00000004 | 0x00000100 | 0x00002000 | 0x80000000
	var chain *windows.CertChainContext
	e = windows.CertGetCertificateChain(0, leaf, nil, store, &para, flags, 0, &chain)
	if e != nil {
		return e
	}
	if chain == nil {
		return errors.New("missing HTTPS system chain")
	}
	defer windows.CertFreeCertificateChain(chain)
	if chain.TrustStatus.ErrorStatus != 0 {
		return fmt.Errorf("HTTPS chain trust error 0x%x (OS network retrieval disabled)", chain.TrustStatus.ErrorStatus)
	}
	server, e := windows.UTF16PtrFromString(name)
	if e != nil {
		return e
	}
	ssl := windows.SSLExtraCertChainPolicyPara{AuthType: windows.AUTHTYPE_SERVER, ServerName: server}
	ssl.Size = uint32(unsafe.Sizeof(ssl))
	policy := windows.CertChainPolicyPara{ExtraPolicyPara: windows.Pointer(unsafe.Pointer(&ssl))}
	policy.Size = uint32(unsafe.Sizeof(policy))
	status := windows.CertChainPolicyStatus{}
	status.Size = uint32(unsafe.Sizeof(status))
	e = windows.CertVerifyCertificateChainPolicy(windows.CERT_CHAIN_POLICY_SSL, chain, &policy, &status)
	if e != nil {
		return e
	}
	if status.Error != 0 {
		return fmt.Errorf("HTTPS SSL policy error 0x%x", status.Error)
	}
	// Independently recheck ECDSA signatures, including the platform curve-spoofing mitigation used by Go.
	if chain.ChainCount == 0 || chain.ChainCount > 16 || chain.Chains == nil {
		return errors.New("invalid native HTTPS chain")
	}
	for _, simple := range unsafe.Slice(chain.Chains, chain.ChainCount) {
		if simple == nil || simple.NumElements == 0 || simple.NumElements > 32 || simple.Elements == nil {
			return errors.New("invalid native HTTPS chain elements")
		}
		var previous *x509.Certificate
		for _, element := range unsafe.Slice(simple.Elements, simple.NumElements) {
			c := element.CertContext
			if c == nil || c.Length == 0 || c.Length > 1<<20 {
				return errors.New("invalid native certificate")
			}
			parsed, e := x509.ParseCertificate(bytes.Clone(unsafe.Slice(c.EncodedCert, c.Length)))
			if e != nil {
				return e
			}
			if previous != nil && parsed.PublicKeyAlgorithm == x509.ECDSA {
				if e = parsed.CheckSignature(previous.SignatureAlgorithm, previous.RawTBSCertificate, previous.Signature); e != nil {
					return e
				}
			}
			previous = parsed
		}
	}
	return nil
}

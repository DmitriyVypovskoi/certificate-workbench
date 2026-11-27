//go:build darwin && cgo

package httpsverify

/*
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdint.h>
static int workbench_verify(const unsigned char *data,size_t size,const char *hostname) {
 CFMutableArrayRef certs=CFArrayCreateMutable(NULL,0,&kCFTypeArrayCallBacks);
 CFMutableArrayRef policies=CFArrayCreateMutable(NULL,0,&kCFTypeArrayCallBacks);
 CFStringRef host=CFStringCreateWithCString(NULL,hostname,kCFStringEncodingUTF8);
 SecTrustRef trust=NULL;CFErrorRef error=NULL;int result=-1;size_t pos=0;
 if(!certs||!policies||!host)goto done;
 while(pos<size){if(size-pos<4)goto done;uint32_t n=((uint32_t)data[pos]<<24)|((uint32_t)data[pos+1]<<16)|((uint32_t)data[pos+2]<<8)|data[pos+3];pos+=4;if(n==0||n>size-pos)goto done;CFDataRef der=CFDataCreate(NULL,data+pos,n);pos+=n;SecCertificateRef cert=der?SecCertificateCreateWithData(NULL,der):NULL;if(der)CFRelease(der);if(!cert)goto done;CFArrayAppendValue(certs,cert);CFRelease(cert);}
 SecPolicyRef ssl=SecPolicyCreateSSL(true,host);SecPolicyRef rev=SecPolicyCreateRevocation(kSecRevocationUseAnyAvailableMethod|kSecRevocationNetworkAccessDisabled);
 if(!ssl||!rev){if(ssl)CFRelease(ssl);if(rev)CFRelease(rev);goto done;}CFArrayAppendValue(policies,ssl);CFArrayAppendValue(policies,rev);CFRelease(ssl);CFRelease(rev);
 if(SecTrustCreateWithCertificates(certs,policies,&trust)!=errSecSuccess||!trust)goto done;
 if(SecTrustSetNetworkFetchAllowed(trust,false)!=errSecSuccess)goto done;
 if(SecTrustEvaluateWithError(trust,&error))result=0;else if(error)result=(int)CFErrorGetCode(error);
 done:if(error)CFRelease(error);if(trust)CFRelease(trust);if(host)CFRelease(host);if(policies)CFRelease(policies);if(certs)CFRelease(certs);return result;
}
#include <stdlib.h>
*/
import "C"
import (
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"unsafe"
)

func verify(certs []*x509.Certificate, name string) error {
	if e := limit(certs); e != nil {
		return e
	}
	data := []byte{}
	for _, c := range certs {
		data = binary.BigEndian.AppendUint32(data, uint32(len(c.Raw)))
		data = append(data, c.Raw...)
	}
	host := C.CString(name)
	defer C.free(unsafe.Pointer(host))
	result := C.workbench_verify((*C.uchar)(unsafe.Pointer(&data[0])), C.size_t(len(data)), host)
	if result != 0 {
		return fmt.Errorf("HTTPS system trust failed (%d); OS network fetching is disabled", int(result))
	}
	return nil
}

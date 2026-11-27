//go:build darwin && cgo

package proxy

/*
#cgo LDFLAGS: -framework CFNetwork -framework CoreFoundation
#include <CFNetwork/CFNetwork.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
// CFNetwork evaluates static exceptions locally. PAC/WPAD is reported, never fetched.
static char *workbench_proxy(const char *input) {
 CFURLRef url=CFURLCreateWithBytes(NULL,(const UInt8*)input,strlen(input),kCFStringEncodingUTF8,NULL);
 CFDictionaryRef settings=CFNetworkCopySystemProxySettings();
 if(!url||!settings){if(url)CFRelease(url);if(settings)CFRelease(settings);return strdup("!Cannot read macOS proxy settings");}
 CFArrayRef proxies=CFNetworkCopyProxiesForURL(url,settings);CFRelease(url);CFRelease(settings);
 if(!proxies||CFArrayGetCount(proxies)==0){if(proxies)CFRelease(proxies);return strdup("!No proxy route returned by macOS");}
 CFDictionaryRef p=(CFDictionaryRef)CFArrayGetValueAtIndex(proxies,0);
 CFStringRef type=CFDictionaryGetValue(p,kCFProxyTypeKey);char *out=NULL;
 if(type&&CFEqual(type,kCFProxyTypeNone))out=strdup("");
 else if(type&&(CFEqual(type,kCFProxyTypeHTTP)||CFEqual(type,kCFProxyTypeHTTPS))){
  CFStringRef host=CFDictionaryGetValue(p,kCFProxyHostNameKey);CFNumberRef port=CFDictionaryGetValue(p,kCFProxyPortNumberKey);char h[1024];int n=0;
  if(CFDictionaryGetValue(p,kCFProxyUsernameKey)||CFDictionaryGetValue(p,kCFProxyPasswordKey))out=strdup("!Proxy credentials are not used automatically");
  else if(host&&CFGetTypeID(host)==CFStringGetTypeID()&&port&&CFGetTypeID(port)==CFNumberGetTypeID()&&CFStringGetCString(host,h,sizeof(h),kCFStringEncodingUTF8)&&CFNumberGetValue(port,kCFNumberIntType,&n)&&n>0&&n<65536){
   // kCFProxyTypeHTTPS means an HTTP CONNECT tunneling proxy, not TLS to the proxy.
   out=malloc(1200);if(out)snprintf(out,1200,"http://%s%s%s:%d",strchr(h,':')?"[":"",h,strchr(h,':')?"]":"",n);
  }
 }else out=strdup("!PAC/WPAD/SOCKS proxy configuration is not supported; no direct fallback was made");
 CFRelease(proxies);return out?out:strdup("!Invalid proxy configuration");
}
*/
import "C"
import (
	"certificateworkbench/internal/network"
	"context"
	"errors"
	"net/url"
	"strings"
	"unsafe"
)

func Resolve(ctx context.Context, u *url.URL) (network.Route, error) {
	if e := ctx.Err(); e != nil {
		return network.Route{}, e
	}
	s := C.CString(u.String())
	defer C.free(unsafe.Pointer(s))
	r := C.workbench_proxy(s)
	if r == nil {
		return network.Route{}, errors.New("cannot read system proxy")
	}
	defer C.free(unsafe.Pointer(r))
	raw := C.GoString(r)
	if strings.HasPrefix(raw, "!") {
		return network.Route{}, errors.New(raw[1:])
	}
	if raw == "" {
		return network.Route{Detail: "Direct · macOS system proxy settings / exceptions"}, nil
	}
	p, e := url.Parse(raw)
	if e != nil {
		return network.Route{}, e
	}
	return network.Route{Proxy: p, Detail: "System proxy " + p.Host + " · destination DNS/IP is handled by the proxy"}, nil
}

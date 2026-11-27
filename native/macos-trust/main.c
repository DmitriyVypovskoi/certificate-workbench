/* Read-only enumeration of public certificates and trust settings. No identity,
 * private-key, SecTrustEvaluate, network, or keychain mutation API is called. */
#include <Security/Security.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int frame(unsigned char type,const void *data,uint32_t size){
    unsigned char h[5]={type,size>>24,size>>16,size>>8,size};
    if(size>1024*1024||fwrite(h,1,5,stdout)!=5)return 0;
    return (!size||fwrite(data,1,size,stdout)==size)&&fflush(stdout)==0;
}

/* Rule encoding: trustRoot=1, trustAsRoot=2, deny=3, unspecified=4,
 * unsupported/conditional=5. The constrained bit also preserves conditional
 * denials; Go never promotes any constrained rule into unconditional trust. */
static void rule(CFDictionaryRef dict,unsigned char *result,unsigned char *constrained){
    *result=1;*constrained=0;
    if(!dict||CFGetTypeID(dict)!=CFDictionaryGetTypeID()){*result=5;*constrained=1;return;}
    CFTypeRef v=CFDictionaryGetValue(dict,kSecTrustSettingsResult);
    int n=1;
    if(v&& (CFGetTypeID(v)!=CFNumberGetTypeID()||!CFNumberGetValue(v,kCFNumberIntType,&n)||n<1||n>4)){*result=5;*constrained=1;return;}
    *result=(unsigned char)n;
    /* All other keys are retained as an unsupported constraint at this stage.
     * Even allowed-error exceptions must not weaken OpenSSL checks silently. */
    if(CFDictionaryGetCount(dict)>(v?1:0))*constrained=1;
}

int main(void){
    uint32_t total=0;unsigned int count=0;
    for(int domain=0;domain<3;domain++){
        CFArrayRef certs=NULL;
        OSStatus status=SecTrustSettingsCopyCertificates((SecTrustSettingsDomain)domain,&certs);
        if(status==errSecNoTrustSettings)status=errSecSuccess;
        unsigned char domain_result[5]={(unsigned char)domain,(uint32_t)status>>24,(uint32_t)status>>16,(uint32_t)status>>8,(uint32_t)status};
        if(!frame('D',domain_result,5)){if(certs)CFRelease(certs);return 1;}
        if(status!=errSecSuccess){if(certs)CFRelease(certs);continue;}
        CFIndex len=certs?CFArrayGetCount(certs):0;
        for(CFIndex i=0;i<len;i++){
            if(++count>4096){CFRelease(certs);return 1;}
            SecCertificateRef cert=(SecCertificateRef)CFArrayGetValueAtIndex(certs,i);
            CFDataRef der=SecCertificateCopyData(cert);if(!der){CFRelease(certs);return 1;}
            CFArrayRef settings=NULL;
            OSStatus settings_status=SecTrustSettingsCopyTrustSettings(cert,(SecTrustSettingsDomain)domain,&settings);
            CFIndex rules=settings?CFArrayGetCount(settings):0;
            if(rules>256){CFRelease(der);if(settings)CFRelease(settings);CFRelease(certs);return 1;}
            unsigned int emitted=settings_status==errSecSuccess&&settings&&rules>0?(unsigned int)rules:1;
            CFIndex der_size=CFDataGetLength(der);
            if(der_size<=0||der_size>900000){CFRelease(der);if(settings)CFRelease(settings);CFRelease(certs);return 1;}
            uint32_t size=3+2*emitted+(uint32_t)der_size;
            unsigned char *data=malloc(size);if(!data){CFRelease(der);if(settings)CFRelease(settings);CFRelease(certs);return 1;}
            data[0]=(unsigned char)domain;data[1]=emitted>>8;data[2]=emitted;
            if(settings_status!=errSecSuccess||!settings){data[3]=5;data[4]=1;}
            else if(rules==0){data[3]=1;data[4]=0;}
            else for(CFIndex j=0;j<rules;j++)rule((CFDictionaryRef)CFArrayGetValueAtIndex(settings,j),data+3+2*j,data+4+2*j);
            memcpy(data+3+2*emitted,CFDataGetBytePtr(der),(size_t)der_size);
            total+=size;int ok=total<=16*1024*1024&&frame('C',data,size);
            free(data);CFRelease(der);if(settings)CFRelease(settings);
            if(!ok){CFRelease(certs);return 1;}
        }
        if(certs)CFRelease(certs);
    }
    /* Ordinary public certificates are issuer candidates, never trust rules. */
    /* This helper reads the legacy file-based Keychain search list. Disable
     * interaction in this process only; modern LAContext query keys target the
     * data-protection Keychain and can be rejected by the legacy implementation. */
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    OSStatus interaction=SecKeychainSetUserInteractionAllowed(false);
#pragma clang diagnostic pop
    const void *keys[]={kSecClass,kSecMatchLimit,kSecReturnRef};
    const void *values[]={kSecClassCertificate,kSecMatchLimitAll,kCFBooleanTrue};
    CFDictionaryRef query=CFDictionaryCreate(NULL,keys,values,3,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    CFTypeRef matches=NULL;
    OSStatus local=interaction==errSecSuccess?SecItemCopyMatching(query,&matches):interaction;CFRelease(query);
    if(local==errSecItemNotFound)local=errSecSuccess;
    unsigned char local_result[4]={(uint32_t)local>>24,(uint32_t)local>>16,(uint32_t)local>>8,(uint32_t)local};
    if(!frame('L',local_result,4)){if(matches)CFRelease(matches);return 1;}
    if(local==errSecSuccess&&matches&&CFGetTypeID(matches)==CFArrayGetTypeID()){
        CFArrayRef list=(CFArrayRef)matches;
        for(CFIndex i=0;i<CFArrayGetCount(list);i++){
            if(++count>4096){CFRelease(matches);return 1;}
            CFDataRef der=SecCertificateCopyData((SecCertificateRef)CFArrayGetValueAtIndex(list,i));
            if(!der){CFRelease(matches);return 1;}
            CFIndex n=CFDataGetLength(der);total+=(uint32_t)n;
            int ok=n>0&&n<=900000&&total<=16*1024*1024&&frame('P',CFDataGetBytePtr(der),(uint32_t)n);
            CFRelease(der);if(!ok){CFRelease(matches);return 1;}
        }
    }
    if(matches)CFRelease(matches);
    return frame('Z',NULL,0)?0:1;
}

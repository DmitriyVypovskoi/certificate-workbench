#include "verify.h"
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint32_t get32(const unsigned char *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static void put32(unsigned char *p,uint32_t v){p[0]=v>>24;p[1]=v>>16;p[2]=v>>8;p[3]=v;}

int verify_selected(const unsigned char *input,uint32_t size){
    X509 *selected[32]={0};
    X509_STORE *store=NULL;
    X509_STORE_CTX *ctx=NULL;
    STACK_OF(X509) *untrusted=NULL;
    int exit_code=1;
    const char *failure="invalid chain verification input";
    if(size<15||input[0]!=1||input[1]>2||input[10]>2)goto done;
    unsigned int count=((unsigned int)input[13]<<8)|input[14];
    unsigned int name_len=((unsigned int)input[11]<<8)|input[12];
    if(count<1||count>32||name_len>253||size<15+name_len)goto done;
    if((name_len==0)!=(input[10]==0)|| (input[10] && input[1]!=1))goto done;
    uint64_t seconds=0;for(int i=2;i<10;i++)seconds=(seconds<<8)|input[i];
    time_t at=(time_t)seconds;
    if(seconds>253402300799ULL||at<0||(uint64_t)at!=seconds)goto done;
    char name[254];memcpy(name,input+15,name_len);name[name_len]=0;if(strlen(name)!=name_len)goto done;
    uint32_t offset=15+name_len;
    for(unsigned int i=0;i<count;i++){
        if(size-offset<4)goto done;
        uint32_t len=get32(input+offset);offset+=4;
        if(len==0||len>size-offset)goto done;
        const unsigned char *cursor=input+offset;
        selected[i]=d2i_X509(NULL,&cursor,len);
        if(!selected[i]||cursor!=input+offset+len)goto done;
        offset+=len;
    }
    if(offset!=size)goto done;
    store=X509_STORE_new();ctx=X509_STORE_CTX_new();untrusted=sk_X509_new_null();
    if(!store||!ctx||!untrusted)goto done;
    /* Only the explicitly selected anchor; no default paths or network loaders. */
    if(!X509_STORE_add_cert(store,selected[count-1]))goto done;
    for(unsigned int i=1;i+1<count;i++)if(!sk_X509_push(untrusted,selected[i]))goto done;
    if(!X509_STORE_CTX_init(ctx,store,selected[0],untrusted))goto done;
    X509_VERIFY_PARAM *param=X509_STORE_CTX_get0_param(ctx);
    if(!X509_VERIFY_PARAM_set_flags(param,X509_V_FLAG_X509_STRICT|X509_V_FLAG_PARTIAL_CHAIN|X509_V_FLAG_CHECK_SS_SIGNATURE))goto done;
    X509_VERIFY_PARAM_set_depth(param,32);
    X509_VERIFY_PARAM_set_auth_level(param,2);
    X509_VERIFY_PARAM_set_time(param,at);
    int purpose=input[1]==1?X509_PURPOSE_SSL_SERVER:input[1]==2?X509_PURPOSE_SSL_CLIENT:X509_PURPOSE_ANY;
    if(!X509_VERIFY_PARAM_set_purpose(param,purpose))goto done;
    int ok=X509_verify_cert(ctx);
    int error=X509_STORE_CTX_get_error(ctx),depth=X509_STORE_CTX_get_error_depth(ctx);
    STACK_OF(X509) *actual=X509_STORE_CTX_get0_chain(ctx);
    int actual_count=actual?sk_X509_num(actual):0;
    if(actual_count>32)goto done;
    int same=actual_count==(int)count;
    if(!message('V',OpenSSL_version(OPENSSL_VERSION)))goto done;
    for(int i=0;i<actual_count;i++){
        X509 *cert=sk_X509_value(actual,i);
        if(i>=(int)count||X509_cmp(cert,selected[i])!=0)same=0;
        unsigned char *der=NULL;int len=i2d_X509(cert,&der);
        int sent=len>0&&send_frame('C',der,(uint32_t)len);OPENSSL_free(der);if(!sent)goto done;
    }
    int match=0;
    if(input[10]==1)match=X509_check_host(selected[0],name,name_len,X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS|X509_CHECK_FLAG_NEVER_CHECK_SUBJECT,NULL);
    else if(input[10]==2)match=X509_check_ip_asc(selected[0],name,0);
    unsigned char status[11];status[0]=ok==1;status[1]=same;
    put32(status+2,(uint32_t)error);put32(status+6,(uint32_t)depth);
    status[10]=input[10]==0?0:match==1?1:match==0?2:3;
    if(!send_frame('K',status,sizeof(status))||!message('E',X509_verify_cert_error_string(error))||!send_frame('Z',NULL,0))goto done;
    exit_code=0;
done:
    if(exit_code)message('F',failure);
    X509_STORE_CTX_free(ctx);X509_STORE_free(store);sk_X509_free(untrusted);
    for(int i=0;i<32;i++)X509_free(selected[i]);
    return exit_code;
}

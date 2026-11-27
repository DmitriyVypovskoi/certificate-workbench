#include "container.h"
#include "verify.h"
#include <openssl/pkcs12.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>

#define MAX_OBJECTS 64
#define ITERATIONS 100000
typedef struct { const unsigned char *data;uint32_t len; } Blob;
typedef struct { X509 *cert;EVP_PKEY *key;char *name;unsigned char *local_id;int local_len; } Object;
typedef struct { Object objects[MAX_OBJECTS];int count;int bags;int keys;const char *error; } Contents;

static unsigned int get16(const unsigned char *p){return ((unsigned int)p[0]<<8)|p[1];}
static uint32_t get32(const unsigned char *p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static int text_field(const unsigned char *in,uint32_t size,uint32_t *pos,char **out,unsigned int limit){
    if(size-*pos<2)return 0;unsigned int n=get16(in+*pos);*pos+=2;
    if(n>limit||n>size-*pos||memchr(in+*pos,0,n))return 0;
    *out=OPENSSL_malloc(n+1);if(!*out)return 0;memcpy(*out,in+*pos,n);(*out)[n]=0;*pos+=n;return 1;
}
static int valid_private(EVP_PKEY *key){
    EVP_PKEY_CTX *ctx=key?EVP_PKEY_CTX_new(key,NULL):NULL;if(!ctx)return 0;
    int ok=EVP_PKEY_pairwise_check(ctx)==1;EVP_PKEY_CTX_free(ctx);return ok;
}
static EVP_PKEY *read_key(Blob b,const char *pass){
    const unsigned char *cursor=b.data;
    EVP_PKEY *key=d2i_AutoPrivateKey(NULL,&cursor,b.len);
    if(key&&cursor==b.data+b.len)return key;EVP_PKEY_free(key);ERR_clear_error();
    cursor=b.data;X509_SIG *encrypted=d2i_X509_SIG(NULL,&cursor,b.len);
    if(!encrypted||cursor!=b.data+b.len){X509_SIG_free(encrypted);return NULL;}
    PKCS8_PRIV_KEY_INFO *p8=PKCS8_decrypt(encrypted,pass,(int)strlen(pass));X509_SIG_free(encrypted);
    if(!p8)return NULL;key=EVP_PKCS82PKEY(p8);PKCS8_PRIV_KEY_INFO_free(p8);return key;
}
static X509 *read_cert(Blob b){const unsigned char *p=b.data;X509 *x=d2i_X509(NULL,&p,b.len);if(!x||p!=b.data+b.len){X509_free(x);return NULL;}return x;}
static int indexed(unsigned char type,int id,const unsigned char *data,int n){
    if(n<0||n>900000)return 0;unsigned char *b=OPENSSL_malloc((size_t)n+2);if(!b)return 0;
    b[0]=(unsigned int)id>>8;b[1]=id;if(n)memcpy(b+2,data,n);
    int ok=send_frame(type,b,(uint32_t)n+2);OPENSSL_clear_free(b,(size_t)n+2);return ok;
}
static int collect(Contents *c,const STACK_OF(PKCS12_SAFEBAG) *bags,const char *pass,int depth){
    if(!bags||depth>4){c->error="BagNestingLimit";return 0;}
    for(int i=0;i<sk_PKCS12_SAFEBAG_num(bags);i++){
        if(++c->bags>256){c->error="BagCountLimit";return 0;}
        const PKCS12_SAFEBAG *bag=sk_PKCS12_SAFEBAG_value(bags,i);int type=PKCS12_SAFEBAG_get_nid(bag);
        if(type==NID_safeContentsBag){if(!collect(c,PKCS12_SAFEBAG_get0_safes(bag),pass,depth+1))return 0;continue;}
        if(c->count>=MAX_OBJECTS){c->error="ObjectCountLimit";return 0;}
        Object *o=&c->objects[c->count++];
        if(type==NID_certBag&&PKCS12_SAFEBAG_get_bag_nid(bag)==NID_x509Certificate){o->cert=PKCS12_SAFEBAG_get1_cert(bag);if(!o->cert)return 0;}
        else if(type==NID_keyBag||type==NID_pkcs8ShroudedKeyBag){
            if(++c->keys>16){c->error="KeyCountLimit";return 0;}
            if(type==NID_keyBag)o->key=EVP_PKCS82PKEY(PKCS12_SAFEBAG_get0_p8inf(bag));
            else{PKCS8_PRIV_KEY_INFO *p8=PKCS12_decrypt_skey(bag,pass,pass?(int)strlen(pass):0);if(p8){o->key=EVP_PKCS82PKEY(p8);PKCS8_PRIV_KEY_INFO_free(p8);}}
            if(!valid_private(o->key)){c->error="InvalidKeyOrUnsupportedEncryption";return 0;}
        }else{c->error="UnsupportedBagType";return 0;}
        o->name=PKCS12_get_friendlyname((PKCS12_SAFEBAG *)bag);
        if(o->name&&strlen(o->name)>4096){c->error="AttributeSizeLimit";return 0;}
        const ASN1_TYPE *id=PKCS12_SAFEBAG_get0_attr(bag,NID_localKeyID);
        if(id){if(id->type!=V_ASN1_OCTET_STRING){c->error="InvalidLocalKeyID";return 0;}o->local_len=ASN1_STRING_length(id->value.octet_string);if(o->local_len<0||o->local_len>4096){c->error="AttributeSizeLimit";return 0;}if(o->local_len){o->local_id=OPENSSL_memdup(ASN1_STRING_get0_data(id->value.octet_string),o->local_len);if(!o->local_id)return 0;}}
    }
    return 1;
}

int container_operation(const unsigned char *input,uint32_t size){
    char *pass=NULL,*keypass=NULL,*outpass=NULL,*label=NULL;uint32_t pos=2;
    Blob blobs[34];unsigned int selected[16],selected_count=0,blob_count=0,flags=0;
    EVP_PKEY *key=NULL,*public_key=NULL;X509 *cert=NULL;X509_REQ *req=NULL;PKCS12 *p12=NULL;
    STACK_OF(X509) *ca=NULL;STACK_OF(PKCS7) *safes=NULL;
    Contents contents={0};contents.error="InvalidContainer";
    int result=1;const char *failure="InvalidContainerInput";unsigned char *output=NULL;int output_len=0;
    if(size<2||input[0]!=1||input[1]<1||input[1]>7)goto done;
    unsigned int op=input[1];
    if(!text_field(input,size,&pos,&pass,1024)||!text_field(input,size,&pos,&keypass,1024)||!text_field(input,size,&pos,&outpass,1024)||!text_field(input,size,&pos,&label,256))goto done;
    if(size-pos<2)goto done;flags=input[pos++];selected_count=input[pos++];
    if(flags>1||selected_count>16||size-pos<2*selected_count+2)goto done;
    for(unsigned int i=0;i<selected_count;i++){selected[i]=get16(input+pos);pos+=2;for(unsigned int j=0;j<i;j++)if(selected[j]==selected[i])goto done;}
    blob_count=get16(input+pos);pos+=2;if(blob_count<1||blob_count>34)goto done;
    for(unsigned int i=0;i<blob_count;i++){if(size-pos<4)goto done;blobs[i].len=get32(input+pos);pos+=4;if(!blobs[i].len||blobs[i].len>size-pos)goto done;blobs[i].data=input+pos;pos+=blobs[i].len;}
    if(pos!=size||(flags&&(!outpass[0]||(op!=3&&op!=6)))||(selected_count&&(op!=3&&op!=6)))goto done;
    if(op==7){
        if(blob_count!=1||flags||selected_count)goto done;
        key=read_key(blobs[0],keypass);if(!valid_private(key)){failure="InvalidKeyOrPassword";goto done;}
        output_len=i2d_PUBKEY(key,&output);if(output_len<=0||!indexed('U',0,output,output_len))goto done;
        result=0;goto done;
    }
    if(op==6){
        if(blob_count!=1||!flags||!outpass[0]||selected_count)goto done;
        key=read_key(blobs[0],keypass);if(!valid_private(key)){failure="InvalidKeyOrPassword";goto done;}
        PKCS8_PRIV_KEY_INFO *p8=EVP_PKEY2PKCS8(key);if(!p8)goto done;
        X509_SIG *enc=PKCS8_encrypt(-1,EVP_aes_256_cbc(),outpass,(int)strlen(outpass),NULL,0,ITERATIONS,p8);
        PKCS8_PRIV_KEY_INFO_free(p8);output_len=enc?i2d_X509_SIG(enc,&output):-1;X509_SIG_free(enc);
        if(output_len<=0||!send_frame('B',output,(uint32_t)output_len))goto done;
        result=0;goto done;
    }
    if(op==1||op==4||op==5){
        if(blob_count<2||(op!=1&&blob_count!=2))goto done;
        key=read_key(blobs[0],keypass);if(!valid_private(key)){failure="InvalidKeyOrPassword";goto done;}
        if(op==5){const unsigned char *p=blobs[1].data;req=d2i_X509_REQ(NULL,&p,blobs[1].len);if(!req||p!=blobs[1].data+blobs[1].len)goto done;public_key=X509_REQ_get_pubkey(req);if(!public_key||X509_REQ_verify(req,public_key)!=1){failure="InvalidCSRSignature";goto done;}}
        else{cert=read_cert(blobs[1]);if(!cert)goto done;public_key=X509_get_pubkey(cert);}
        int equal=public_key?EVP_PKEY_eq(key,public_key):-2;
        if(equal==-2){failure="UnsupportedKeyComparison";goto done;}
        if(op==4||op==5){unsigned char match=equal==1;if(!send_frame('M',&match,1))goto done;result=0;goto done;}
        if(equal!=1){failure="KeyCertificateMismatch";goto done;}
        ca=sk_X509_new_null();if(!ca)goto done;
        for(unsigned int i=2;i<blob_count;i++){X509 *x=read_cert(blobs[i]);if(!x)goto done;if(!sk_X509_push(ca,x)){X509_free(x);goto done;}}
        p12=PKCS12_create(pass,label[0]?label:NULL,key,cert,ca,NID_aes_256_cbc,NID_aes_256_cbc,ITERATIONS,ITERATIONS,0);
        if(!p12||!PKCS12_set_mac(p12,pass,(int)strlen(pass),NULL,0,ITERATIONS,EVP_sha256())){failure="ContainerCreationFailed";goto done;}
        output_len=i2d_PKCS12(p12,&output);if(output_len<=0||!send_frame('B',output,(uint32_t)output_len))goto done;
        result=0;goto done;
    }
    if(blob_count!=1)goto done;
    const unsigned char *cursor=blobs[0].data;p12=d2i_PKCS12(NULL,&cursor,blobs[0].len);
    if(!p12||cursor!=blobs[0].data+blobs[0].len)goto done;
    if(!PKCS12_mac_present(p12)){failure="ContainerWithoutMACUnsupported";goto done;}
    const ASN1_INTEGER *iter=NULL;PKCS12_get0_mac(NULL,NULL,NULL,&iter,p12);
    int64_t iterations=1;if(iter&&(!ASN1_INTEGER_get_int64(&iterations,iter)||iterations<1||iterations>1000000)){failure="MACIterationLimit";goto done;}
    const char *effective_pass=pass;
    if(!PKCS12_verify_mac(p12,pass,(int)strlen(pass))){
        if(pass[0]||!PKCS12_verify_mac(p12,NULL,0)){failure="WrongPasswordOrCorruptContainer";goto done;}effective_pass=NULL;
    }
    safes=PKCS12_unpack_authsafes(p12);if(!safes||sk_PKCS7_num(safes)>64)goto done;
    for(int i=0;i<sk_PKCS7_num(safes);i++){
        PKCS7 *p7=sk_PKCS7_value(safes,i);STACK_OF(PKCS12_SAFEBAG) *bags=NULL;
        if(PKCS7_type_is_data(p7))bags=PKCS12_unpack_p7data(p7);
        else if(PKCS7_type_is_encrypted(p7))bags=PKCS12_unpack_p7encdata(p7,effective_pass,effective_pass?(int)strlen(effective_pass):0);
        else{failure="UnsupportedAuthenticatedSafe";goto done;}
        if(!bags){failure="InvalidPasswordOrUnsupportedEncryption";goto done;}
        int ok=collect(&contents,bags,effective_pass,0);sk_PKCS12_SAFEBAG_pop_free(bags,PKCS12_SAFEBAG_free);
        if(!ok){failure=contents.error;goto done;}
    }
    for(unsigned int i=0;i<selected_count;i++)if(selected[i]>=(unsigned)contents.count||!contents.objects[selected[i]].key){failure="InvalidKeySelection";goto done;}
    /* All safes are authenticated and parsed before any object is returned. */
    for(int i=0;i<contents.count;i++){
        Object *o=&contents.objects[i];unsigned char *der=NULL;
        int n=o->cert?i2d_X509(o->cert,&der):i2d_PUBKEY(o->key,&der);
        int ok=n>0&&indexed(o->cert?'C':'U',i,der,n);OPENSSL_free(der);if(!ok)goto done;
        if(o->name&&!indexed('L',i,(unsigned char *)o->name,(int)strlen(o->name)))goto done;
        if(o->local_len&&!indexed('A',i,o->local_id,o->local_len))goto done;
        int extract=0;for(unsigned int j=0;j<selected_count;j++)if(selected[j]==(unsigned)i)extract=1;
        if(op==3&&extract){
            PKCS8_PRIV_KEY_INFO *p8=EVP_PKEY2PKCS8(o->key);if(!p8)goto done;
            der=NULL;
            if(flags){X509_SIG *enc=PKCS8_encrypt(-1,EVP_aes_256_cbc(),outpass,(int)strlen(outpass),NULL,0,ITERATIONS,p8);n=enc?i2d_X509_SIG(enc,&der):-1;X509_SIG_free(enc);}
            else n=i2d_PKCS8_PRIV_KEY_INFO(p8,&der);
            PKCS8_PRIV_KEY_INFO_free(p8);ok=n>0&&indexed('P',i,der,n);if(der)OPENSSL_clear_free(der,n>0?(size_t)n:0);if(!ok)goto done;
        }
    }
    for(int i=0;i<contents.count;i++)if(contents.objects[i].key){
        for(int j=0;j<contents.count;j++)if(contents.objects[j].cert){
            EVP_PKEY *pub=X509_get_pubkey(contents.objects[j].cert);int equal=pub?EVP_PKEY_eq(contents.objects[i].key,pub):-2;EVP_PKEY_free(pub);
            unsigned char match[5]={(unsigned)i>>8,i,(unsigned)j>>8,j,equal==1?1:equal==-2?2:0};
            if(!send_frame('M',match,5))goto done;
        }
    }
    result=0;
done:
    if(!result){if(!message('V',OpenSSL_version(OPENSSL_VERSION))||!send_frame('Z',NULL,0))result=1;}
    else message('F',failure);
    for(int i=0;i<contents.count;i++){Object *o=&contents.objects[i];X509_free(o->cert);EVP_PKEY_free(o->key);OPENSSL_free(o->name);OPENSSL_free(o->local_id);}
    if(output)OPENSSL_clear_free(output,output_len>0?(size_t)output_len:0);
    if(pass)OPENSSL_clear_free(pass,strlen(pass)+1);if(keypass)OPENSSL_clear_free(keypass,strlen(keypass)+1);if(outpass)OPENSSL_clear_free(outpass,strlen(outpass)+1);OPENSSL_free(label);
    EVP_PKEY_free(key);EVP_PKEY_free(public_key);X509_free(cert);X509_REQ_free(req);PKCS12_free(p12);sk_X509_pop_free(ca,X509_free);sk_PKCS7_pop_free(safes,PKCS7_free);
    return result;
}

/* Test-only generator: all keys/certificates are ephemeral and synthetic.
 * This binary is not included in the application runtime. */
#include <openssl/pkcs12.h>
#include <openssl/ec.h>
#include <openssl/crypto.h>
#include <stdio.h>
#include <string.h>

int main(int argc,char **argv){
    if(argc!=2||!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG,NULL))return 1;
    if(!strcmp(argv[1],"verify-created")){
        PKCS12 *pfx=d2i_PKCS12_fp(stdin,NULL);EVP_PKEY *key=NULL;X509 *cert=NULL;STACK_OF(X509) *ca=NULL;
        int ok=pfx&&PKCS12_parse(pfx,"fixture-pass",&key,&cert,&ca)&&key&&cert&&X509_check_private_key(cert,key)==1&&sk_X509_num(ca)==2;
        PKCS12_free(pfx);EVP_PKEY_free(key);X509_free(cert);sk_X509_pop_free(ca,X509_free);
        return ok?0:1;
    }
    int multi=!strcmp(argv[1],"multi"),cert_only=!strcmp(argv[1],"cert-only"),no_mac=!strcmp(argv[1],"no-mac"),excessive=!strcmp(argv[1],"excessive-mac"),legacy=!strcmp(argv[1],"legacy"),nullpass=!strcmp(argv[1],"null-password"),unknown=!strcmp(argv[1],"unknown-bag");
    if(!multi&&!cert_only&&!no_mac&&!excessive&&!legacy&&!nullpass&&!unknown)return 1;
    EVP_PKEY *keys[2]={0};X509 *certs[2]={0};STACK_OF(PKCS12_SAFEBAG) *bags=NULL;STACK_OF(PKCS7) *safes=NULL;PKCS12 *pfx=NULL;int result=1;
    const char *pass=nullpass?NULL:"fixture-pass";
    for(int i=0;i<(multi?2:1);i++){
        keys[i]=EVP_EC_gen("prime256v1");certs[i]=X509_new();if(!keys[i]||!certs[i])goto done;
        X509 *x=certs[i];X509_set_version(x,2);ASN1_INTEGER_set(X509_get_serialNumber(x),i+1);X509_gmtime_adj(X509_getm_notBefore(x),-3600);X509_gmtime_adj(X509_getm_notAfter(x),3600);X509_set_pubkey(x,keys[i]);
        X509_NAME *name=X509_get_subject_name(x);X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,(const unsigned char *)(i?"second.example.test":"first.example.test"),-1,-1,0);X509_set_issuer_name(x,name);if(!X509_sign(x,keys[i],EVP_sha256()))goto done;
        if(!PKCS12_add_cert(&bags,x))goto done;
        if(!cert_only){int nid=legacy?NID_pbe_WithSHA1And3_Key_TripleDES_CBC:NID_aes_256_cbc;if(!PKCS12_add_key(&bags,keys[i],0,2048,nid,pass))goto done;}
    }
    if(unknown&&!PKCS12_add_secret(&bags,NID_secretBag,(const unsigned char *)"synthetic",9))goto done;
    if(!PKCS12_add_safe(&safes,bags,-1,0,pass))goto done;
    pfx=PKCS12_add_safes(safes,NID_pkcs7_data);if(!pfx)goto done;
    if(!no_mac&&!PKCS12_set_mac(pfx,pass,pass?(int)strlen(pass):0,NULL,0,2048,EVP_sha256()))goto done;
    if(excessive){const ASN1_INTEGER *iter=NULL;PKCS12_get0_mac(NULL,NULL,NULL,&iter,pfx);if(!iter||!ASN1_INTEGER_set((ASN1_INTEGER *)iter,1000001))goto done;}
    result=i2d_PKCS12_fp(stdout,pfx)?0:1;
done:
    for(int i=0;i<2;i++){EVP_PKEY_free(keys[i]);X509_free(certs[i]);}
    sk_PKCS12_SAFEBAG_pop_free(bags,PKCS12_SAFEBAG_free);sk_PKCS7_pop_free(safes,PKCS7_free);PKCS12_free(pfx);return result;
}

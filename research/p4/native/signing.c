#include <openssl/evp.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/resource.h>
void *p4_keygen(void){return EVP_PKEY_Q_keygen(NULL,NULL,"ED25519");}
void *p4_key_from_seed(const unsigned char*s){return EVP_PKEY_new_raw_private_key_ex(NULL,"ED25519",NULL,s,32);}
void p4_keyfree(void*k){EVP_PKEY_free(k);}
int p4_public(void*k,unsigned char*out){size_t n=32;return EVP_PKEY_get_raw_public_key(k,out,&n)==1&&n==32;}
int p4_sign(void*k,const unsigned char*msg,size_t n,unsigned char*out){EVP_MD_CTX*c=EVP_MD_CTX_new();if(!c)return 0;size_t len=64;int ok=EVP_DigestSignInit(c,NULL,NULL,NULL,k)==1&&EVP_DigestSign(c,out,&len,msg,n)==1&&len==64;EVP_MD_CTX_free(c);return ok;}
int p4_verify(const unsigned char*pub,const unsigned char*msg,size_t n,const unsigned char*sig){EVP_PKEY*k=EVP_PKEY_new_raw_public_key_ex(NULL,"ED25519",NULL,pub,32);EVP_MD_CTX*c=EVP_MD_CTX_new();if(!k||!c){EVP_PKEY_free(k);EVP_MD_CTX_free(c);return 0;}int ok=EVP_DigestVerifyInit(c,NULL,NULL,NULL,k)==1&&EVP_DigestVerify(c,sig,64,msg,n)==1;EVP_MD_CTX_free(c);EVP_PKEY_free(k);return ok;}
int p4_harden(void){struct rlimit lim={0,0};return setrlimit(RLIMIT_CORE,&lim)==0&&prctl(PR_SET_DUMPABLE,0,0,0,0)==0&&prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)==0;}

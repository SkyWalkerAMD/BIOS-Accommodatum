/* Host test. Mint the upgrade record with the unmodified selection-cap-0603 objects. */
#include "password_core.h"
static AP_READ_RESULT absent(void *ctx, uint8_t *buf, size_t cap, size_t *n)
{ (void)ctx; (void)buf; (void)cap; *n=0; return AP_READ_NOT_FOUND; }
static int store(void *ctx, const uint8_t *record, size_t n)
{ if(n!=128) return 1; for(size_t i=0;i<n;++i) ((uint8_t *)ctx)[i]=record[i]; return 0; }
static int salt(void *ctx, uint8_t *p, size_t n)
{ (void)ctx; for(size_t i=0;i<n;++i) p[i]=(uint8_t)(i+27); return 0; }
static int now(void *ctx,uint64_t *t) { (void)ctx; *t=1; return 0; }
__declspec(dllexport) int mint_legacy(const uint8_t *a, size_t n, uint8_t *out)
{
    AP_CORE core;
    AP_ENV env={out,absent,store,salt,now};
    if(ap_init(&core,&env)!=AP_UNCONFIGURED) return 0;
    uint64_t token=ap_session_begin(&core);
    return token && ap_set_password(&core,token,0,0,a,n)==AP_OK && ap_record_valid(out,128);
}

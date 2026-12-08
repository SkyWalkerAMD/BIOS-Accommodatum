/* Windows host fixture. Only this DLL supplies the scripted login, UI tree
 * and EFI variable services. The firmware image links offline_owner.c. */
#include "internal.h"
#include "admin_visit.h"
#include "owner_api/change.h"

typedef struct {
    uint64_t sequence;
    uintptr_t object, app, page;
    uint32_t index, active;
} TICKET;
static struct {
    unsigned published;
    struct { uintptr_t base; } tse;
    TICKET manage;
    CONFIG *config;
    HANDLE setup_hii;
    W890_ADMIN_VISIT management_visit;
    uint16_t management_qid;
    uint64_t provider_token;
    uint32_t loops;
} s;
static uint8_t tse[0xb1000], page[0x68], frame[0x50];
static uintptr_t frames[1], controls[2];
static CONFIG config;
static int hii, role, on_read, io_mode, gets, sets, after_bytes, premature_done, unexpected_variable;
static uint64_t serial, login, generation, clock_ms, dispatch_action;
static uint16_t question;
static uint8_t storage[128];
static MP_STATE publisher;
MP_STATE *mp_current = &publisher;
extern int mp_provider_caller(void *);
extern const C16 *test_text(void);
extern void test_console_start(int (*)(const void *,size_t,int));

#define NO_READ 1
#define NO_WRITE 2
#define NO_MANAGE 3
#define NO_CALL_REQUEST 3
#define NO_CALL_SCOPE 4
static uint16_t u16(const void *p) { uint16_t n; memcpy(&n,p,2); return n; }
static uint32_t u32(const void *p) { uint32_t n; memcpy(&n,p,4); return n; }
static uint64_t u64(const void *p) { uint64_t n; memcpy(&n,p,8); return n; }
static void put32(void *p, uint32_t n) { memcpy(p,&n,4); }
static void put64(void *p, uintptr_t n) { memcpy(p,&n,8); }
static int no_range(uintptr_t p, UN n, unsigned mode) { (void)mode; return p && n; }
static int frame_active(void) { return 1; }
static int identity_live(int mode) { (void)mode; return 1; }
static uint64_t readg(uint32_t rva) { (void)rva; return dispatch_action; }
static int app_read(uintptr_t *app,uint32_t *index,uintptr_t *selected) {
    *app=1; *index=0; *selected=(uintptr_t)page; return 1;
}
static int page_identity(uintptr_t p,uint32_t index) { return p==(uintptr_t)page && !index; }
static int management_control(uintptr_t p,uintptr_t c,uint16_t qid) {
    return p==(uintptr_t)page && c==controls[0] && qid==0xffd0;
}
static void mint(TICKET *t,unsigned kind,uintptr_t obj,uintptr_t caller) {
    (void)kind; (void)caller; t->sequence=++serial; t->object=obj; t->active=1;
}
static int ticket_valid(TICKET *t) { return t->active != 0; }
static int callsite(uintptr_t address, unsigned kind) {
    return kind==NO_CALL_SCOPE && mp_provider_caller((void *)address);
}
#include "ticket-functions.inc"

static int EA visit(void *ctx, W890_MENU_PAGE *out, uint64_t *id) {
    static const uint8_t guid[16]={0x4a,0x10,0x59,0x7b,0x0d,0xc0,0x58,0x41,0x87,0xff,0xf0,0x4d,0x63,0x96,0xa9,0x15};
    (void)ctx;
    if (!role) return 0;
    *out=(W890_MENU_PAGE){.hii=&hii,.generation=generation,.form=0x271d,.question=question,.can_manage=role==2};
    memcpy(out->formset,guid,sizeof(guid)); *id=role==2 ? login : 0;
    return 1;
}
const W890_SETUP_OWNER *w890_0603_platform_owner(void) {
    static const W890_SETUP_OWNER owner={.config=&config,.hii=&hii,.visit=visit};
    return &owner;
}
__declspec(dllexport) void apply_event(unsigned event) {
    switch(event) {
    case 1: role=0; ++login; break;                 /* logout */
    case 2: role=1; ++login; break;                 /* User */
    case 3: role=2; ++login; break;                 /* new admin login */
    case 4: question=0x271e; put32(frame+0x44,1); break;
    case 5: ++generation; break;
    }
}
int mp_live(MP_STATE *p) { return p==&publisher; }
int mp_identity(MP_STATE *p,int bridge) { return p==&publisher && bridge; }
int EA ws05_profile_callback_gate(CONFIG *c,UN a,uint16_t q,uint8_t t,void *v,UN *r,void *caller) {
    (void)c;(void)a;(void)q;(void)t;(void)v;(void)r;(void)caller;return 0;
}
/* The stock browser callsite alone is modeled here. The read selection, role
 * guard, ticket and pre-write recheck below execute the production source. */
static int EA enter_from_browser(void *ctx,void *caller,CONFIG *c,UN a,uint16_t q,uint8_t t,void *v,UN *r,uint64_t *ticket) {
    (void)caller;
    return no_management_enter(ctx,tse+0x3e4f0,c,a,q,t,v,r,ticket);
}
static int has_done(void) {
    const C16 *p=test_text();
    while (*p) { if (p[0]=='D' && p[1]=='o' && p[2]=='n' && p[3]=='e' && p[4]=='.') return 1; ++p; }
    return 0;
}
static ES EA read_var(C16 *name,GUID *guid,uint32_t *attrs,UN *n,void *out) {
    if(name!=w890_credential_name || guid!=&w890_credential_guid || *n!=128) { ++unexpected_variable; return ERR(2); }
    ++gets; *attrs=3; *n=sizeof(storage); memcpy(out,storage,*n);
    if(sets) { after_bytes=(int)*n; premature_done=has_done(); if(io_mode==2) ((uint8_t *)out)[127]^=1; }
    if(on_read) { apply_event((unsigned)on_read); on_read=0; }
    return 0;
}
static ES EA write_var(C16 *name,GUID *guid,uint32_t attrs,UN n,void *in) {
    if(name!=w890_credential_name || guid!=&w890_credential_guid || attrs!=3 || n!=128) { ++unexpected_variable; return ERR(2); }
    ++sets; if(io_mode==1) return ERR(8); memcpy(storage,in,n); return 0;
}
static GETVAR original_get=read_var;
static SETVAR original_set=write_var;
#include "record-functions.inc"
static int EA available(void) { return 1; }
static int EA memory(void *p,size_t n) { return p && n; }
static int probe(const void *p,size_t n,int mode) { (void)mode; return p && n; }
static int EA browser_owner(void *caller,unsigned op,uint64_t *out,uint64_t held,uint32_t depth) {
    (void)caller;(void)held;return op==1 && !depth && out;
}
static int entropy(void *ctx,uint8_t *out,size_t n) {
    (void)ctx; for(size_t i=0;i<n;++i) out[i]=(uint8_t)(i+1); return 0;
}
static int now(void *ctx,uint64_t *ms) { (void)ctx; *ms=++clock_ms; return 0; }
__declspec(dllexport) int start_case(const uint8_t *seed,const uint8_t *setup,const uint8_t *tse_hash,int initial_role) {
    role=initial_role; login=1; generation=1; question=0xffd0;
    s.config=&config; s.setup_hii=&hii; s.tse.base=(uintptr_t)tse; s.published=1; s.loops=1;
    tse[0xafd88]=tse[0xafff8]=1; controls[0]=1; controls[1]=2; frames[0]=(uintptr_t)frame;
    put32(page+0x2a,0x271d); put32(page+0x4c,1); put64(page+0x50,(uintptr_t)frames);
    put32(frame+0x3c,2); put64(frame+0x48,(uintptr_t)controls);
    publisher.binding.config=&config; publisher.stage=MP_PUBLISHED; publisher.dirty=1;
    publisher.authority.management_enter=enter_from_browser;
    publisher.authority.management_valid=no_management_valid; publisher.authority.management_leave=no_management_leave;
    memcpy(storage,seed,128); test_console_start(probe);
    W890_HOST host={1,sizeof(W890_HOST),available,available,browser_owner,host_active,memory,w890_console_prompt,host_authorize};
    AP_ENV env={0,w890_read_record,w890_persist_record,entropy,now};
    if(w890_provider_initialize(&env,&host,setup,tse_hash)!=AP_OK) return 0;
    return w890_provider_begin(&w890_provider,&s.provider_token)==0;
}
__declspec(dllexport) void set_io(int mode,int event) { io_mode=mode; on_read=event; }
__declspec(dllexport) uint64_t action(unsigned a) {
    UN request=0; uint16_t value=0;
    dispatch_action=a;
    return mp_callback(&config,a,0xffd0,10,&value,&request);
}
__declspec(dllexport) int observe_result(uint8_t *record,int *metrics) {
    memcpy(record,storage,128);
    metrics[0]=gets; metrics[1]=sets; metrics[2]=after_bytes; metrics[3]=premature_done; metrics[4]=unexpected_variable;
    return has_done();
}

/* Host-only UEFI boundary test. The allocated HII token, console, variable
 * service and session below belong exclusively to this test program. */
#include "hii.c"
#include "services.c"
#include "entry.c"

#define API __declspec(dllexport)
#define LABEL_UNITS 72
static const char supported[] = "en-US;zh-chs;zh-cht";
static const char *const tags[] = {"en-US", "zh-chs", "zh-cht"};
static C16 labels[3][LABEL_UNITS];
static STRINGS strings;
static ST table;
static BS boot;
static RT runtime;
static TEXTOUT console;
static INPUT keyboard;
static uint8_t pool[4096];
static int pool_active;
static uint8_t stored[AP_RECORD_BYTES];
static int has_value, reject_write, break_readback, awaiting_readback;
static unsigned writes, verified, string_calls, timer_requests, timer_armed;
static unsigned early_label, alias_error, done_shown, storage_messages, redraws;
static unsigned fail_language = 3, browser_active, salt_generation;
static unsigned unexpected_dxe_call, incomplete_redraw;
static const uint8_t *keys;
static UN key_count, key_index;
static uint64_t clock_ms;
AP_CORE password_core;
int boot_services_ended;

static int ascii_equal(const char *a,const char *b) {
    while (*a && *a==*b) { ++a; ++b; }
    return *a==*b;
}
static int wide_equal(const C16 *a,const C16 *b) {
    while (*a && *a==*b) { ++a; ++b; }
    return *a==*b;
}
static ES EA language_list(STRINGS *s,HANDLE h,char *dst,UN *n) {
    if (s!=&strings || h!=setup_hii) return ERR(2);
    if (!dst || *n<sizeof(supported)) { *n=sizeof(supported); return ERR(5); }
    memcpy(dst,supported,sizeof(supported)); *n=sizeof(supported); return 0;
}
static ES EA put_string(STRINGS *s,HANDLE h,uint16_t id,char *language,C16 *text,void *font) {
    if (s!=&strings || h!=setup_hii || id!=17 || font) return ERR(2);
    unsigned i=0;
    while (i<3 && !ascii_equal(tags[i],language)) ++i;
    if (i==3 || !text || c16len(text)>=LABEL_UNITS) return ERR(2);
    ++string_calls;
    if (i==fail_language) { fail_language=3; return ERR(7); }
    if (awaiting_readback ||
        ((password_core.mode==AP_MODE_ENABLED || password_core.mode==AP_MODE_DISABLED) &&
         (!has_value || memcmp(password_core.record,stored,sizeof(stored))))) ++early_label;
    memcpy(labels[i],text,(c16len(text)+1)*sizeof(C16));
    return 0;
}
static ES EA new_title(STRINGS *s,HANDLE h,uint16_t *id,char *language,C16 *langname,C16 *value,void *font) {
    if (*id || langname) return ERR(2);
    *id=17;
    return put_string(s,h,*id,language,value,font);
}
static ES EA allocate(uint32_t type,UN bytes,void **dest) {
    if (pool_active || type!=4 || bytes>sizeof(pool)) return ERR(9);
    pool_active=1; *dest=pool; return 0;
}
static ES EA free_pool(void *ptr) {
    if (!pool_active || ptr!=pool) return ERR(2);
    pool_active=0; return 0;
}
static ES EA get_variable(C16 *name,GUID *guid,uint32_t *attrs,UN *n,void *buf) {
    if (!wide_equal(name,credential_name) || memcmp(guid,&credential_guid,sizeof(GUID))) return ERR(2);
    if (!has_value) return ERR(14);
    if (awaiting_readback) {
        awaiting_readback=0;
        if (break_readback) { break_readback=0; return ERR(7); }
        ++verified;
    }
    if (*n<sizeof(stored)) { *n=sizeof(stored); return ERR(5); }
    *attrs=3; *n=sizeof(stored); memcpy(buf,stored,sizeof(stored)); return 0;
}
static ES EA set_variable(C16 *name,GUID *guid,uint32_t attrs,UN n,void *buf) {
    if (!wide_equal(name,credential_name) || memcmp(guid,&credential_guid,sizeof(GUID)) ||
        attrs!=3 || n!=sizeof(stored)) { ++alias_error; return ERR(2); }
    ++writes;
    if (reject_write) { reject_write=0; return ERR(8); }
    memcpy(stored,buf,n); has_value=1; awaiting_readback=1; return 0;
}
static int entropy_for_test(void *opaque,uint8_t *buf,size_t n) {
    (void)opaque; ++salt_generation;
    for (size_t i=0;i<n;++i) buf[i]=(uint8_t)(i*29u+salt_generation);
    return 0;
}
static int monotonic_for_test(void *opaque,uint64_t *t) {
    (void)opaque; *t=++clock_ms; return 0;
}
static ES EA read_key(INPUT *in,KEY *k) {
    if (in!=&keyboard || key_index>=key_count) return ERR(7);
    k->ch=keys[key_index++]; k->scan=0; return 0;
}
static ES EA output(TEXTOUT *out,C16 *txt) {
    if (out!=&console) return ERR(2);
    if (wide_equal(txt,U("\r\nDone.\r\n"))) ++done_shown;
    if (wide_equal(txt,U("\r\nPassword storage or platform service failed.\r\n"))) ++storage_messages;
    return 0;
}
static ES EA attribute(TEXTOUT *o,UN a){(void)o;(void)a;return 0;}
static ES EA clear_screen(TEXTOUT *o){(void)o;return 0;}
static ES EA cursor(TEXTOUT *o,UN a,UN b){(void)o;(void)a;(void)b;return 0;}
static ES EA show_cursor(TEXTOUT *o,uint8_t b){(void)o;(void)b;return 0;}
static ES EA locate(GUID *id,void *reg,void **out){(void)id;(void)reg;*out=0;return ERR(14);}
static ES EA timer(EVENT e,uint32_t kind,uint64_t ticks) {
    if (e!=timer_event) return ERR(2);
    if (kind==1 && ticks) { ++timer_requests; timer_armed=1; return 0; }
    if (kind==0 && ticks==0) { timer_armed=0; return 0; }
    return ERR(2);
}

int platform_session_owned(void){return browser_active && password_core.active;}
int platform_can_enter(void){return platform_session_owned() && ap_can_enter(&password_core);}
void provider_fault(void){ap_fault(&password_core);}
void request_management_redraw(void) {
    ++redraws;
    for (unsigned i=0; i<3; ++i)
        if (!wide_equal(labels[i],management_text(tags[i],0,1))) ++incomplete_redraw;
}
int native_browser_state(void){return browser_active?0:1;}
/* Native image discovery and package registration are tested by the separate
 * OVMF observer. This fixture never supplies a firmware identity or handle. */
int locate_bound_setup(uint8_t **image,UN *length){(void)image;(void)length;++unexpected_dxe_call;return 0;}
/* The DLL linker resolves references from the full translation units. These
 * DXE paths are outside this host test, and entering any one fails the test. */
GATE_PROVIDER native_provider;
AP_STATUS provider_initialize(const AP_ENV *env,const PROVIDER_HOST *host) {
    (void)env;(void)host;++unexpected_dxe_call;return AP_BAD_ARGUMENT;
}
void provider_end_boot(void){++unexpected_dxe_call;}
int cpu_entropy(uint8_t *out,size_t n){(void)out;(void)n;++unexpected_dxe_call;return 1;}
int verify_owner_caller(void *p,unsigned op,uint64_t *owner,uint64_t active,uint32_t depth) {
    (void)p;(void)op;(void)owner;(void)active;(void)depth;++unexpected_dxe_call;return 0;
}
int verify_owner_active(uint64_t owner,uint32_t depth){(void)owner;(void)depth;++unexpected_dxe_call;return 0;}
int policy_ifr_insert(const uint8_t *src,UN n,uint16_t a,uint16_t b,uint16_t c,uint16_t d,uint8_t *dst,UN cap,UN *written){
    (void)src;(void)n;(void)a;(void)b;(void)c;(void)d;(void)dst;(void)cap;(void)written;
    ++unexpected_dxe_call;return 0;
}

API int status_start(void) {
    boot.allocate_pool=allocate; boot.free_pool=free_pool; boot.locate_protocol=locate; boot.set_timer=timer;
    runtime.get_variable=get_variable; runtime.set_variable=set_variable;
    keyboard.read=read_key; console.out=output; console.attribute=attribute; console.clear=clear_screen;
    console.cursor=cursor; console.enable_cursor=show_cursor;
    table.bs=&boot; table.rt=&runtime; table.in=&keyboard; table.out=&console; system_table=&table;
    strings.new_string=new_title; strings.set_string=put_string; strings.languages=language_list;
    persist_variable=set_variable; timer_event=(EVENT)&timer_armed;
    AP_ENV boundary={0,read_record,persist_record,entropy_for_test,monotonic_for_test};
    if (ap_init(&password_core,&boundary)!=AP_UNCONFIGURED || password_core.mode!=AP_MODE_UNCONFIGURED) return 0;
    setup_hii=&strings;
    title_id=write_string(&strings,setup_hii,0,1,0);
    if (!title_id) return 0;
    installed_strings=&strings; displayed_mode=(int)password_core.mode; manager_state=1;
    browser_active=1;
    return ap_session_begin(&password_core)!=0;
}
API int status_operation(int op,const uint8_t *input,UN n) {
    keys=input; key_count=n; key_index=0; done_shown=0; storage_messages=0;
    clock_ms+=AP_RETRY_DELAY_MS+1;
    int ok=prompt(op);
    if (key_index!=key_count) return -1;
    return ok;
}
API int status_verify(const uint8_t *word,UN n) {
    clock_ms+=AP_RETRY_DELAY_MS+1; ap_session_end(&password_core);
    uint64_t token=ap_session_begin(&password_core);
    int accepted=ap_unlock(&password_core,token,word,n)==AP_OK;
    ap_session_end(&password_core);ap_session_begin(&password_core);
    return accepted;
}
API void status_timer(int idle_browser) {
    if (idle_browser) { browser_active=0; ap_session_end(&password_core); }
    if (timer_armed) discover(0,0);
}
API void status_fail(int which) {
    if (which==1) reject_write=1;
    if (which==2) fail_language=1;
    if (which==3) break_readback=1;
}
API const C16 *status_label(unsigned which) { return which<3?labels[which]:0; }
API unsigned status_info(unsigned which) {
    const unsigned metrics[]={writes,verified,string_calls,timer_requests,timer_armed,early_label,alias_error,
                              done_shown,storage_messages,password_core.mode,(unsigned)platform_can_enter(),pool_active,
                              redraws,unexpected_dxe_call,incomplete_redraw};
    return which<sizeof(metrics)/sizeof(metrics[0])?metrics[which]:~0u;
}

/* QEMU-only. Inspect the board's stock Setup image resource, then exercise a
 * separate test HII owner through its own ConfigAccess. No OEM callback calls. */
#define efi_main prior_probe_entry
#include "probe.c"
#undef efi_main
#include "password_core.h"

extern const uint8_t test_package[];
static GUID test_guid = {0x9e66dad5,0x19f3,0x4285,{0xa7,0x12,0xcc,0xe7,0x4a,0x8f,0x96,0xb0}};
static GUID native_store = {0xc811fa38,0x42c8,0x4579,{0xa9,0xbb,0x60,0xe9,0x4e,0xdd,0xfb,0x34}};
static GUID rng_guid = {0x3152bca5,0xeade,0x433d,{0x86,0x2e,0xc0,0x1c,0xdc,0x29,0x1f,0x44}};
static GUID cpu_guid = {0x26baccb1,0x6f42,0x11d4,{0xbc,0xe7,0,0x80,0xc7,0x3c,0x88,0x81}};
static ST *system_table;
static CPU *clock_cpu;
static uint64_t ticks_per_ms, clock_origin, session;
static AP_CORE core;
static CONFIG access;
static const uint8_t *current, *replacement;
static unsigned callback_count;
static C16 record_name[] = L"AiTweakerPassword2003Test";
/* Public, disposable test input. Only salted verifier bytes enter NVRAM. */
static const uint8_t a[] = "W790SE-Test2003-A";
static const uint8_t b[] = "W790SE-Test2003-B";

static unsigned read16(const uint8_t *p) { return p[0] | p[1]<<8; }
static unsigned read32(const uint8_t *p) { return read16(p) | (uint32_t)read16(p+2)<<16; }

static void check(int ok, const char *label) {
    field(label,!!ok);
    if (!ok) {
        field("credential.failure",1);
        __asm__ volatile ("outl %0,%w1" :: "a"(0x11), "Nd"(0xf4));
        for (;;) __asm__ volatile ("hlt");
    }
}

static void inspect_controls(HANDLE self, LOADED *app) {
    uint8_t *path = 0, *pkg = 0;
    HANDLE driver = 0;
    check(!append_filename(app->device,paths[0],&path),"stock.path");
    check(!bs->load_image(0,self,path,0,0,&driver),"stock.LoadImage");
    bs->free_pool(path);
    LOADED *loaded = 0;
    check(!bs->handle_protocol(driver,&image_guid,(void **)&loaded) &&
          !bs->handle_protocol(driver,&hii_image_guid,(void **)&pkg) && loaded && pkg &&
          same(pkg,&modules[0],16),"stock.image_package");
    UN size = read32(pkg+16);
    check(size>=24 && size<=loaded->image_size,"stock.package_size");
    unsigned controls[4] = {0}, store_declarations = 0, forms = 0;
    for (UN p=20; p<size; ) {
        check(size-p>=4,"stock.package_header");
        unsigned length = read32(pkg+p) & 0xffffff;
        check(length>=4 && length<=size-p,"stock.package_bounds");
        if (pkg[p+3]==2) {
            uint16_t scope[128], form=0;
            unsigned depth=0;
            ++forms;
            for (UN q=p+4; q<p+length; ) {
                if (p+length-q<2) check(0,"stock.truncated_ifr");
                const uint8_t *r = pkg+q;
                unsigned n=r[1]&0x7f;
                if (n<2 || n>p+length-q) check(0,"stock.ifr_bounds");
                if (r[1]&0x80) {
                    if (depth==128) check(0,"stock.scope_overflow");
                    scope[depth++]=form;
                }
                if (r[0]==0x29) {
                    if (!depth || n!=2) check(0,"stock.invalid_end");
                    form=scope[--depth];
                } else if (r[0]==1 && n>=6) {
                    form=(uint16_t)read16(r+2);
                } else if (r[0]==0x24 && n==34 && same(r+2,&native_store,16) &&
                           read16(r+18)==0xf013 && read16(r+20)==81 && same(r+22,"AMITSESetup",12)) {
                    ++store_declarations;
                } else if (form==0x271e && n>=13 && (r[0]==8 || r[0]==12)) {
                    unsigned id=read16(r+6), store=read16(r+8);
                    if (r[0]==12 && id==0x271f && !store) ++controls[0];
                    if (r[0]==12 && id==0x2720 && !store) ++controls[1];
                    if (r[0]==8 && id==0x18 && store==0xf013) ++controls[2];
                    if (r[0]==8 && id==0x19 && store==0xf013) ++controls[3];
                }
                q+=n;
            }
            check(!depth,"stock.closed_scopes");
        }
        p+=length;
    }
    check(forms==1,"stock.one_forms_package");
    check(controls[0]==1,"stock.admin_action");
    check(controls[1]==1,"stock.user_action");
    check(controls[2]==1,"stock.admin_password");
    check(controls[3]==1,"stock.user_password");
    check(store_declarations==1,"stock.native_store_binding");
    check(!bs->unload_image(driver),"stock.UnloadImage");
}

static AP_READ_RESULT read_record(void *ctx, uint8_t *data, size_t cap, size_t *actual) {
    (void)ctx;
    UN n=cap;
    uint32_t attributes=0;
    ES s=system_table->rt->get_variable(record_name,&test_guid,&attributes,&n,data);
    *actual=s==ERR(14)?0:n;
    if (s==ERR(14)) return AP_READ_NOT_FOUND;
    return !s && attributes==3 && n==AP_RECORD_BYTES ? AP_READ_OK : AP_READ_ERROR;
}

static int persist(void *ctx, const uint8_t *record, size_t n) {
    (void)ctx;
    if (!core.active || !ap_record_valid(record,n)) return 1;
    ES s=system_table->rt->set_variable(record_name,&test_guid,3,n,(void *)record);
    if (s) return 1;
    uint8_t readback[AP_RECORD_BYTES];
    size_t got=0;
    if (read_record(0,readback,sizeof(readback),&got)!=AP_READ_OK ||
        got!=n || !same(readback,record,n)) {
        ap_fault(&core);
        return 1;
    }
    return 0;
}

static int entropy(void *ctx, uint8_t *bytes,size_t n) {
    (void)ctx;
    RNG *rng=0;
    return bs->locate_protocol(&rng_guid,0,(void **)&rng) || !rng || rng->get(rng,0,n,bytes);
}

static int now_ms(void *ctx,uint64_t *ms) {
    (void)ctx;
    uint64_t tick=0;
    if (clock_cpu->timer(clock_cpu,0,&tick,0) || tick<clock_origin) return 1;
    *ms=(tick-clock_origin)/ticks_per_ms;
    return 0;
}

static ES EA route(CONFIG *self,C16 *conf,C16 **progress) {
    (void)self;
    if (!progress) return ERR(2);
    *progress=conf;
    return ERR(14);
}
static ES EA extract(CONFIG *self,C16 *request,C16 **progress,C16 **result) {
    if (!result) return ERR(2);
    *result=0;
    return route(self,request,progress);
}
static ES EA callback(CONFIG *self,UN action,uint16_t question,uint8_t type,void *value,BROWSER_ACTION_REQUEST *request) {
    (void)value;
    if (self!=&access || !request) return ERR(2);
    *request=0;
    if (action!=0 || question!=0xffe0 || type!=0x0a || !replacement) return ERR(3);
    ++callback_count;
    AP_STATUS s=ap_set_password(&core,session,current,current?sizeof(a)-1:0,replacement,sizeof(b)-1);
    return s==AP_OK?0:ERR(15);
}

static void native_store_absent(const char *label) {
    UN n=0;
    check(system_table->rt->get_variable(U("AMITSESetup"),&native_store,0,&n,0)==ERR(14),label);
}
static int exported_action(HANDLE handle) {
    UN size=0;
    uint8_t *data=0;
    if (hii->export_list(hii,handle,&size,0)!=ERR(5) || size<24 || size>65536 ||
        bs->allocate_pool(4,size,(void **)&data)) return 0;
    int good=!hii->export_list(hii,handle,&size,data) && same(data,&test_guid,16) && read32(data+16)==size;
    unsigned actions=0;
    for (UN pos=20; good && pos<size; ) {
        if (size-pos<4) { good=0; break; }
        unsigned len=read32(data+pos)&0xffffff;
        if (len<4 || len>size-pos) { good=0; break; }
        if (data[pos+3]==2) {
            unsigned form=0;
            for (UN at=pos+4; at<pos+len; ) {
                if (pos+len-at<2) { good=0; break; }
                const uint8_t *ins=data+at;
                unsigned n=ins[1]&0x7f;
                if (n<2 || n>pos+len-at) { good=0; break; }
                if (ins[0]==1 && n==6) form=read16(ins+2);
                if (ins[0]==12 && form==0x271e && n==15 && read16(ins+6)==0xffe0 && !read16(ins+8) &&
                    read16(ins+10)==0xffff && ins[12]==4) ++actions;
                at+=n;
            }
        }
        pos+=len;
    }
    bs->free_pool(data);
    return good && actions==1;
}
static void invoke(CONFIG *owner,const uint8_t *old,const uint8_t *next,const char *label) {
    BROWSER_ACTION_REQUEST req=~(UN)0;
    current=old; replacement=next;
    ES s=owner->callback(owner,0,0xffe0,0x0a,0,&req);
    current=0; replacement=0;
    check(!s && !req,label);
}

ES EA efi_main(HANDLE self, ST *st) {
    if (!tcg()) return ERR(3);
    system_table=st; bs=st->bs;
    bs->set_watchdog(0,0,0,0);
    LOADED *app=0;
    check(!bs->handle_protocol(self,&image_guid,(void **)&app) && app,"credential.application");
    inspect_controls(self,app);
    native_store_absent("stock.native_store_before");
    check(!bs->locate_protocol(&hii_guid,0,(void **)&hii),"test.hii_database");
    /* Vendor device path bearing the test formset GUID, owned by a fresh handle. */
    uint8_t dp[24]={1,4,20,0};
    copy(dp+4,&test_guid,16);
    dp[20]=0x7f; dp[21]=0xff; dp[22]=4;
    HANDLE owner=0, package=0, read_owner=0;
    access.extract=extract; access.route=route; access.callback=callback;
    check(!bs->install_protocol(&owner,&path_guid,0,dp) &&
          !bs->install_protocol(&owner,&config_guid,0,&access),"test.install_own_ConfigAccess");
    typedef ES (EA *NEW)(HII *,const void *,HANDLE,HANDLE *);
    check(!((NEW)hii->new_list)(hii,test_package,owner,&package) && package,"test.NewPackageList");
    check(exported_action(package),"test.readback_2003_Security_action");
    CONFIG *actual=0;
    check(!hii->get_driver(hii,package,&read_owner) && read_owner==owner &&
          !bs->handle_protocol(read_owner,&config_guid,(void **)&actual) && actual==&access,"test.resolve_own_callback");
    uint64_t first=0;
    check(!bs->locate_protocol(&cpu_guid,0,(void **)&clock_cpu) && clock_cpu && clock_cpu->timer_count &&
          !clock_cpu->timer(clock_cpu,0,&first,0) && !bs->stall(100000) &&
          !clock_cpu->timer(clock_cpu,0,&clock_origin,0) && clock_origin>first+100,"test.monotonic_clock");
    ticks_per_ms=(clock_origin-first+99)/100;
    AP_ENV env={0,read_record,persist,entropy,now_ms};
    AP_STATUS initial=ap_init(&core,&env);
    check((initial==AP_UNCONFIGURED && core.mode==AP_MODE_UNCONFIGURED) ||
          (initial==AP_OK && core.mode==AP_MODE_ENABLED),"test.initialize_core");
    session=ap_session_begin(&core);
    check(!!session,"test.session_open");
    if (core.mode==AP_MODE_UNCONFIGURED) {
        field("test.boot",1);
        invoke(actual,0,a,"test.set_A");
        check(core.mode==AP_MODE_ENABLED && read32(core.record+24)==1 && !read32(core.record+28),"test.generation_one");
        ap_session_end(&core); session=ap_session_begin(&core);
        invoke(actual,a,b,"test.authorized_change_A_to_B");
        check(callback_count==2,"test.two_own_callbacks");
    } else {
        field("test.boot",2);
        check(core.mode==AP_MODE_ENABLED && !core.unlocked,"test.cold_starts_locked");
    }
    check(read32(core.record+24)==2 && !read32(core.record+28) &&
          ap_record_valid(core.record,sizeof(core.record)),"test.generation_two");
    ap_session_end(&core); session=ap_session_begin(&core);
    check(ap_unlock(&core,session,b,sizeof(b)-1)==AP_OK && ap_can_enter(&core),"test.B_accepted");
    ap_session_end(&core); session=ap_session_begin(&core);
    check(ap_unlock(&core,session,a,sizeof(a)-1)==AP_DENIED && !ap_can_enter(&core),"test.A_rejected");
    ap_session_end(&core);
    native_store_absent("stock.native_store_after");
    field("credential.complete",1);
    __asm__ volatile ("outl %0,%w1" :: "a"(0x10), "Nd"(0xf4));
    return 0;
}

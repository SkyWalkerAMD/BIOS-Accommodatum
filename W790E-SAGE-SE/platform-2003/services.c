/* Passive protocol/HII observer around the PI dispatcher's own DEPEX decisions. */
#define efi_main previous_probe_entry
#include "probe.c"
#undef efi_main
#include "providers.h"

typedef struct {
    HDR hdr; void *gcd[13]; ES (EA *dispatch)(void); void *schedule,*trust;
    ES (EA *process)(void *, UN, HANDLE *);
} SERVICES;
static SERVICES *services;
static GUID hob_guid = {0x7739f24c,0x93d7,0x11d4,{0x9a,0x3a,0,0x90,0x27,0x3f,0xc1,0x4d}};
static GUID browser2_guid = {0xb9d4c360,0xbcfb,0x4f9b,{0x92,0x98,0x53,0xc1,0x36,0x98,0x22,0x58}};
extern const uint8_t service_fv[],browser_fv[];
#if TEST_MIXED
extern const uint8_t setup_fv[],password_fv[],consumer_fv[];
#endif

static void need(int ok,const char *label) {
    if (ok) return;
    field(label,0);
    field("services.failure",1);
    __asm__ volatile ("outl %0,%w1" :: "a"(0x11), "Nd"(0xf4));
    for (;;) __asm__ volatile ("hlt");
}

static UN missing(GUID *guids,UN count) {
    UN result=0;
    for (UN n=0;n<count;++n) {
        void *iface=0;
        if (bs->locate_protocol(&guids[n],0,&iface)) result|=(UN)1<<n;
    }
    return result;
}

static void hii_owners(void) {
    UN n=0;
    HANDLE *handles=0;
    need(hii->list(hii,0,0,&n,0)==ERR(5) && n && n<32768,"services.hii_list_size");
    need(!bs->allocate_pool(4,n,(void **)&handles) && !hii->list(hii,0,0,&n,handles),"services.hii_list");
    unsigned package=0,owner=0,tse=0;
    for (UN i=0;i<n/sizeof(HANDLE);++i) {
        UN size=0;
        uint8_t *data=0;
        need(hii->export_list(hii,handles[i],&size,0)==ERR(5) && size>=20 && size<(8u<<20),"services.export_size");
        need(!bs->allocate_pool(4,size,(void **)&data) && !hii->export_list(hii,handles[i],&size,data),"services.export");
        if (same(data,&modules[2],16)) ++tse;
        if (same(data,&modules[0],16)) {
            HANDLE h=0;
            CONFIG *config=0;
            ++package;
            if (!hii->get_driver(hii,handles[i],&h) && h &&
                !bs->handle_protocol(h,&config_guid,(void **)&config) && config && config->callback) ++owner;
        }
        bs->free_pool(data);
    }
    bs->free_pool(handles);
    field("services.SetupHii",package);
    field("services.SetupConfigAccess",owner);
    field("services.TseHii",tse);
}

static void resident_browser(void) {
    UN n=0;
    HANDLE *handles=0;
    unsigned images=0, browsers=0;
    uintptr_t base=0,end=0;
    need(!bs->locate_handles(2,&image_guid,0,&n,&handles),"services.images");
    for (UN i=0;i<n;++i) {
        LOADED *image=0;
        uint8_t *packages=0;
#if TEST_MIXED
        if (bs->handle_protocol(handles[i],&image_guid,(void **)&image) || !image) continue;
        const uint8_t *path=image->filepath;
        for (unsigned used=0; path && used<4096; ) {
            unsigned length=path[2]|path[3]<<8;
            if (length<4 || length>4096-used || path[0]==0x7f) break;
            if (path[0]==4 && path[1]==6 && length==20) {
                for (unsigned j=0;j<sizeof(tracked)/sizeof(*tracked);++j)
                    if (same(path+4,&tracked[j],16)) {
                        field("services.resident_index",j);
                        field("services.resident_image_base",(uintptr_t)image->image_base);
                    }
                break;
            }
            used+=length; path+=length;
        }
        if (!bs->handle_protocol(handles[i],&hii_image_guid,(void **)&packages) && packages &&
            same(packages,&modules[2],16)) {
#else
        if (!bs->handle_protocol(handles[i],&hii_image_guid,(void **)&packages) && packages &&
            same(packages,&modules[2],16) &&
            !bs->handle_protocol(handles[i],&image_guid,(void **)&image) && image) {
#endif
            ++images;
            base=(uintptr_t)image->image_base;
            end=base+image->image_size;
        }
    }
    bs->free_pool(handles);
    need(!bs->locate_handles(2,&browser2_guid,0,&n,&handles),"services.browsers");
    for (UN i=0;i<n;++i) {
        uintptr_t *iface=0;
        if (!bs->handle_protocol(handles[i],&browser2_guid,(void **)&iface) && iface && base &&
            iface[0]>=base && iface[0]<end) ++browsers;
    }
    bs->free_pool(handles);
    field("services.TseResident",images);
    field("services.TseFormBrowser2",browsers);
}

static void inventory(const char *stage) {
    field(stage,1);
    field("services.setup_missing",missing(deps[0],dep_counts[0]));
    field("services.passwordsupport_missing",missing(deps[1],dep_counts[1]));
    field("services.provider_missing",missing(protocols,sizeof(protocols)/sizeof(*protocols)));
    hii_owners();
    resident_browser();
}

static void EA notify(EVENT event,void *context) {
    (void)event;
    field("services.notification",(uintptr_t)context);
}

static void submit(const uint8_t *in,UN n) {
    uint64_t pages=0;
    HANDLE handle=0;
    need(!bs->allocate_pages(0,4,(n+4095)/4096,&pages),"services.allocate_fv");
    copy((void *)(uintptr_t)pages,in,n);
    need(!services->process((void *)(uintptr_t)pages,n,&handle) && handle,"services.process_fv");
    ES s=services->dispatch();
    field("services.dispatch_return",s);
    need(!s || s==ERR(14),"services.dispatch_failed");
}

ES EA efi_main(HANDLE self,ST *st) {
    (void)self;
    if (!tcg()) return ERR(3);
    bs=st->bs;
    bs->set_watchdog(0,0,0,0);
    need(!bs->locate_protocol(&hii_guid,0,(void **)&hii) && hii,"services.hii");
    uint8_t *hob=0;
    for (UN n=0;n<st->table_count;++n) {
        if (same(&st->tables[n].guid,&hob_guid,16)) hob=st->tables[n].table;
        if (same(&st->tables[n].guid,&dxe_guid,16)) services=st->tables[n].table;
    }
    need(services && services->hdr.size>=offsetof(SERVICES,process)+8 && hob,"services.tables");
    unsigned bits=0,steps=0;
    while (steps++<8192) {
        unsigned kind=hob[0]|hob[1]<<8, len=hob[2]|hob[3]<<8;
        if (kind==0xffff) break;
        need(len>=8 && !(len&7),"services.hob_length");
        if (kind==4 && len>=24)
            for (unsigned i=0;i<sizeof(board_hobs)/sizeof(*board_hobs);++i)
                if (same(&board_hobs[i],hob+8,16)) bits|=1u<<i;
        hob+=len;
    }
    need(steps<=8192,"services.hob_end");
    field("services.board_hobs",bits);
    for (unsigned i=0;i<sizeof(protocols)/sizeof(*protocols);++i) {
        EVENT e=0;
        void *registration=0;
        need(!bs->create_event(0x200,8,notify,(void *)(uintptr_t)i,&e) &&
             !bs->register_notify(&protocols[i],e,&registration),"services.watch");
    }
    inventory("services.before");
    publish_data_only_fv(st);
    need(!failures && layout_sections()==1,"services.layout");
    need(!configure_q35_timer(),"services.timer");
    submit(service_fv,SERVICE_SIZE);
    inventory("services.after");
    field("services.enter_amitse",1);
    submit(browser_fv,BROWSER_SIZE);
    inventory("services.after_amitse");
#if TEST_MIXED
    field("services.enter_setup",1);
    submit(setup_fv,SETUP_SIZE);
    inventory("services.after_setup");
    field("services.enter_password_chain",1);
    submit(password_fv,PASSWORD_SIZE);
    inventory("services.after_password_chain");
    field("services.enter_native_credential_consumer",1);
    submit(consumer_fv,CONSUMER_SIZE);
    inventory("services.after_credential_consumer");
#endif
    field("services.complete",1);
    /* The host samples the original image's stored ECAM value, then quits QEMU. */
    for (;;) __asm__ volatile ("pause");
    return 0;
}

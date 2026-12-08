/* PI/UEFI observer for QEMU TCG. PI dispatches the stock Setup, browser and
 * platform drivers. One separate boot measures StartImage on the topology
 * provider after checking its original dependency and absence of an instance. */
#include "efi.h"
#include "inputs.h"

typedef struct File File;
struct File {
    uint64_t revision;
    ES (EA *open)(File *, File **, C16 *, uint64_t, uint64_t);
    ES (EA *close)(File *);
    void *delete_file;
    ES (EA *read)(File *, UN *, void *);
};
typedef struct Fs Fs;
struct Fs { uint64_t revision; ES (EA *open)(Fs *, File **); };
typedef struct {
    HDR header;
    void *gcd_services[13];
    ES (EA *dispatch)(void);
    void *schedule, *trust;
    ES (EA *process)(void *, UN, HANDLE *);
} Dxe;
typedef struct Fv Fv;
struct Fv {
    void *get_attributes, *set_attributes, *read_file;
    ES (EA *read_section)(Fv *, GUID *, uint8_t, UN, void **, UN *, uint32_t *);
};
typedef struct Browser Browser;
struct Browser {
    ES (EA *send_form)(Browser *, HANDLE *, UN, GUID *, uint16_t, void *, UN *);
    void *browser_callback;
};
typedef struct { uint16_t header_size, size; GUID type; } StatusData;
typedef ES (EA *StatusListener)(uint32_t, uint32_t, uint32_t, GUID *, StatusData *);
typedef struct {
    ES (EA *subscribe)(StatusListener, UN);
    ES (EA *unsubscribe)(StatusListener);
} ReportStatus;
OFF(Dxe,dispatch,0x80); OFF(Dxe,process,0x98); OFF(Fv,read_section,0x18);

static GUID dxe_id = {0x05ad34ba,0x6f02,0x4214,{0x95,0x2e,0x4d,0xa0,0x39,0x8e,0x2b,0xb9}};
static GUID fv_id = {0x220e73b6,0x6bdb,0x4413,{0x84,0x05,0xb9,0x74,0xb1,0x08,0x61,0x9a}};
static GUID fs_id = {0x964e5b22,0x6459,0x11d2,{0x8e,0x39,0,0xa0,0xc9,0x69,0x72,0x3b}};
static GUID loaded_id = {0x5b1b31a1,0x9562,0x11d2,{0x8e,0x3f,0,0xa0,0xc9,0x69,0x72,0x3b}};
static GUID dp_id = {0x09576e91,0x6d3f,0x11d2,{0x8e,0x39,0,0xa0,0xc9,0x69,0x72,0x3b}};
static GUID package_id = {0x6a1ee763,0xd47a,0x43b4,{0xaa,0xbe,0xef,0x1d,0xe2,0xab,0x56,0xfc}};
static GUID hii_id = {0xef9fc172,0xa1b2,0x4693,{0xb3,0x27,0x6d,0x32,0xfc,0x41,0x60,0x42}};
static GUID config_id = {0x330d4706,0xf2a0,0x4e4f,{0xa3,0x69,0xb6,0x6f,0xa8,0xd5,0x43,0x85}};
static GUID browser_id = {0xb9d4c360,0xbcfb,0x4f9b,{0x92,0x98,0x53,0xc1,0x36,0x98,0x22,0x58}};
static GUID rsc_id = {0x86212936,0x0e76,0x41c8,{0xa0,0x3a,0x2a,0xf2,0xfc,0x1c,0x39,0xe2}};
static GUID formset_id = {0x7b59104a,0xc00d,0x4158,{0x87,0xff,0xf0,0x4d,0x63,0x96,0xa9,0x15}};
static GUID hob_list_id = {0x7739f24c,0x93d7,0x11d4,{0x9a,0x3a,0,0x90,0x27,0x3f,0xc1,0x4d}};
static GUID topology_hob_id = {0x7650a0f2,0x0d91,0x4b0c,{0x92,0x3b,0xbd,0xcf,0x22,0xd1,0x64,0x35}};
static BS *bs;
static File *root;
static Dxe *dxe;
static HANDLE self;
static void *image_registration;
static HANDLE dispatch_images[MODULE_COUNT];
static HANDLE target_list;
static Browser *target_browser;
static int dispatch_phase;

static void output(const char *s) {
    while (*s) __asm__ volatile("outb %0,%1" :: "a"((uint8_t)*s++), "Nd"((uint16_t)0x402));
}
static void hex(UN value) {
    char text[17];
    for (int i = 15; i >= 0; --i) { text[i] = "0123456789abcdef"[value & 15]; value >>= 4; }
    text[16] = 0;
    output(text);
}
static void record(const char *op, const char *subject, UN value) {
    output("W89 "); output(op); output(" "); output(subject); output(" "); hex(value); output("\n");
}
static void finish(unsigned code) {
    __asm__ volatile("outl %0,%1" :: "a"(code), "Nd"((uint16_t)0xf4));
    for (;;) __asm__ volatile("hlt");
}
static void check(int ok, const char *name) {
    if (!ok) { record("failure",name,1); finish(0x11); }
}
static int is_tcg(void) {
    uint32_t a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a),"=b"(b),"=c"(c),"=d"(d) : "a"(0x40000000),"c"(0));
    return b==0x54474354 && c==0x43544743 && d==0x47435447;
}
static int equal(const void *left, const void *right, UN length) {
    const uint8_t *a=left, *b=right;
    while (length--) if (*a++ != *b++) return 0;
    return 1;
}
static void copy(void *to, const void *from, UN bytes) {
    uint8_t *dst=to; const uint8_t *src=from;
    while (bytes--) *dst++ = *src++;
}
static UN node_size(const uint8_t *p) { return p[2] | ((UN)p[3] << 8); }
static int file_id(const uint8_t *p) {
    if (!p) return -1;
    for (UN used = 0; used < 4096 && p[0]!=0x7f; ) {
        UN length = node_size(p);
        if (length < 4 || length > 4096-used) break;
        if (p[0]==4 && p[1]==6 && length==20) {
            for (int i=0; i<MODULE_COUNT; ++i) if (equal(p+4,&module_ids[i],16)) return i;
        }
        used+=length; p+=length;
    }
    return -1;
}
static LOADED *loaded_image(HANDLE handle) {
    LOADED *li=0;
    return !bs->handle_protocol(handle,&loaded_id,(void **)&li) ? li : 0;
}
static void EA images_added(EVENT event, void *arg) {
    (void)event; (void)arg;
    UN count=0; HANDLE *handles=0;
    while (!bs->locate_handles(1,0,image_registration,&count,&handles)) {
        for (UN j=0; j<count; ++j) {
            LOADED *li=loaded_image(handles[j]);
            int id=li ? file_id(li->filepath) : -1;
            if (id<0 || !dispatch_phase) continue;
            dispatch_images[id]=handles[j];
            record("pi-loaded",module_names[id],1);
            /* Addresses stay in the disposable VM log. Host reports only
             * component identity if OVMF itself prints a guest exception. */
            output("W89_RANGE "); output(module_names[id]); output(" ");
            hex((UN)li->image_base); output(" "); hex(li->image_size); output("\n");
        }
        bs->free_pool(handles);
    }
}
static ES EA status_report(uint32_t type, uint32_t value, uint32_t instance,
                           GUID *caller, StatusData *data) {
    (void)caller; (void)instance;
    if (!dispatch_phase || type!=1 || (value!=0x03040002 && value!=0x03040003) ||
        !data || data->header_size<sizeof(*data) || data->size!=sizeof(HANDLE)) return 0;
    HANDLE h=0;
    copy(&h,(uint8_t *)data+data->header_size,sizeof h);
    for (int i=0; i<MODULE_COUNT; ++i)
        if (h && h==dispatch_images[i])
            record(value==0x03040002 ? "pi-start-begin" : "pi-start-end",module_names[i],1);
    return 0;
}
static int method_owner(HANDLE *images, UN count, const void *method) {
    UN address=(UN)method;
    for (UN i=0; i<count; ++i) {
        LOADED *li=loaded_image(images[i]);
        if (li && address>=(UN)li->image_base && address-(UN)li->image_base<li->image_size)
            return file_id(li->filepath);
    }
    return -1;
}
static void observe_hob_list(ST *st) {
    uint8_t *start=0;
    for (UN i=0; i<st->table_count; ++i)
        if (equal(&st->tables[i].guid,&hob_list_id,16)) start=st->tables[i].table;
    record("config-table-present","PI-HOB-list",start!=0);
    if (!start) return;
    uint16_t kind=0, size=0;
    copy(&kind,start,2); copy(&size,start+2,2);
    check(kind==1 && size>=56,"hob-handoff-header");
    /* DXE may publish a copy of the PEI HOB list. Bound the PI length walk
     * against the actual map containing that copy, through its END HOB. */
    UN bytes=0, key=0, stride=0, limit=0;
    uint32_t version=0; uint8_t *map=0;
    check(bs->memory_map(&bytes,0,&key,&stride,&version)==ERR(5) && stride>=40,"memory-map-size");
    bytes+=8*stride;
    check(!bs->allocate_pool(4,bytes,(void **)&map) &&
          !bs->memory_map(&bytes,map,&key,&stride,&version),"hob-memory-map");
    for (UN off=0; off+stride<=bytes; off+=stride) {
        UN base=0, pages=0;
        copy(&base,map+off+8,8); copy(&pages,map+off+24,8);
        if ((UN)start>=base && ((UN)start-base)/4096<pages) { limit=base+pages*4096; break; }
    }
    bs->free_pool(map);
    check(limit>(UN)start,"hob-memory-range");
    unsigned found=0, end_found=0;
    for (UN pos=(UN)start; limit-pos>=8 && pos-(UN)start<(64u<<20); ) {
        uint8_t *p=(uint8_t *)(uintptr_t)pos;
        copy(&kind,p,2); copy(&size,p+2,2);
        check(size>=8 && size%8==0 && size<=limit-pos,"hob-length");
        if (kind==0xffff) { end_found=1; break; }
        if (kind==4 && size>=24 && equal(p+8,&topology_hob_id,16)) {
            ++found; record("hob-payload-bytes","7650a0f2-0d91-4b0c-923b-bdcf22d16435",size-24);
        }
        pos+=size;
    }
    check(end_found,"hob-list-end");
    record("guid-extension-hob-count","7650a0f2-0d91-4b0c-923b-bdcf22d16435",found);
}
static void snapshot(const char *stage) {
    record("snapshot",stage,1);
    for (unsigned i=0; i<sizeof(setup_deps)/sizeof(*setup_deps); ++i) {
        void *iface=0;
        record("locate-setup-dep",dep_names[i],bs->locate_protocol(&setup_deps[i],0,&iface));
    }
    HANDLE *images=0, *browsers=0; UN ni=0, nb=0;
    check(!bs->locate_handles(2,&loaded_id,0,&ni,&images),"enumerate-images");
    unsigned residents[MODULE_COUNT]={0};
    for (UN i=0;i<ni;++i) {
        LOADED *li=loaded_image(images[i]);
        int id=li ? file_id(li->filepath) : -1;
        if (id>=0) ++residents[id];
    }
    for (int i=0;i<MODULE_COUNT;++i) record("resident",module_names[i],residents[i]);
    ES s=bs->locate_handles(2,&browser_id,0,&nb,&browsers);
    record("locate-browser2","handles",s);
    target_browser=0;
    UN native_browsers=0;
    if (!s) {
        for (UN i=0;i<nb;++i) {
            Browser *browser=0;
            if (!bs->handle_protocol(browsers[i],&browser_id,(void **)&browser) && browser &&
                method_owner(images,ni,(const void *)browser->send_form)==AMITSE) {
                target_browser=browser; ++native_browsers;
            }
        }
        bs->free_pool(browsers);
    }
    record("browser2-count","all",nb);
    record("browser2-count","amitse-send-form-owner",native_browsers);
    if (native_browsers!=1) target_browser=0;

    HII *db=0; UN bytes=0, count=0, owned=0; HANDLE *lists=0;
    target_list=0;
    check(!bs->locate_protocol(&hii_id,0,(void **)&db) && db,"hii-database");
    check(db->list(db,0,0,&bytes,0)==ERR(5) && bytes && bytes<=65536,"hii-list-size");
    check(!bs->allocate_pool(4,bytes,(void **)&lists) && !db->list(db,0,0,&bytes,lists),"hii-list");
    for (UN i=0; i<bytes/sizeof(HANDLE); ++i) {
        UN size=0; uint8_t *pkg=0;
        check(db->export_list(db,lists[i],&size,0)==ERR(5) && size>=20 && size<(16u<<20),"hii-export-size");
        check(!bs->allocate_pool(4,size,(void **)&pkg) && !db->export_list(db,lists[i],&size,pkg),"hii-export");
        if (equal(pkg,&module_ids[SETUP],16)) {
            HANDLE owner=0; CONFIG *cfg=0;
            ++count;
            s=db->get_driver(db,lists[i],&owner); record("hii-owner","Setup",s);
            if (!s && owner) {
                s=bs->handle_protocol(owner,&config_id,(void **)&cfg);
                record("hii-config-access","Setup",s);
                if (!s && cfg && method_owner(images,ni,(const void *)cfg->callback)==SETUP) {
                    ++owned; target_list=lists[i];
                }
            }
        }
        bs->free_pool(pkg);
    }
    bs->free_pool(lists); bs->free_pool(images);
    if (owned!=1) target_list=0;
    record("hii-count","Setup-lists",count); record("hii-count","Setup-callback-owners",owned);
}
static void load_observation(HANDLE volume, int i, int measure_provider) {
    uint8_t *base=0, *dp=0;
    ES s=bs->handle_protocol(volume,&dp_id,(void **)&base);
    record("fv-device-path",module_names[i],s);
    if (s || !base) return;
    UN len=0;
    while (len<4096 && base[len]!=0x7f) {
        UN n=node_size(base+len);
        check(n>=4 && n<=4096-len,"fv-device-path-node"); len+=n;
    }
    check(len<4096 && base[len+1]==0xff && node_size(base+len)==4,"fv-device-path-end");
    check(!bs->allocate_pool(4,len+24,(void **)&dp),"file-device-path-buffer");
    copy(dp,base,len);
    dp[len]=4; dp[len+1]=6; dp[len+2]=20; dp[len+3]=0;
    copy(dp+len+4,&module_ids[i],16); copy(dp+len+20,base+len,4);
    HANDLE h=0;
    s=bs->load_image(0,self,dp,0,0,&h);
    record(measure_provider ? "load-image" : "load-image-only",module_names[i],s);
    if (!s) {
        void *pkg=0;
        s=bs->handle_protocol(h,&package_id,&pkg); record("image-hii-resource",module_names[i],s);
        if (!s && pkg && i==SETUP) {
            uint32_t size=0, crc=0;
            copy(&size,(uint8_t *)pkg+16,4);
            check(size==PACKAGE_BYTES && equal(pkg,&module_ids[SETUP],16),"image-package-header");
            check(!bs->crc32(pkg,size,&crc) && crc==PACKAGE_CRC,"image-package-crc");
            record("image-hii-resource-bytes","Setup",size);
        }
        if (measure_provider) {
            record("start-image-begin",module_names[i],1);
            s=bs->start_image(h,0,0); record("start-image-return",module_names[i],s);
        } else {
            s=bs->unload_image(h); record("unload-unstarted",module_names[i],s);
            check(!s,"unload-unstarted");
        }
    }
    bs->free_pool(dp);
}
static int provider_can_start(void) {
    void *protocol=0;
    ES dep=bs->locate_protocol(&topology_only_dependency,0,&protocol);
    ES existing=bs->locate_protocol(&topology_interface,0,&protocol);
    record("provider-depex","EFI-PCD",dep);
    record("provider-interface-before","83e72b1e",existing);
    HANDLE *images=0; UN count=0, resident=0;
    check(!bs->locate_handles(2,&loaded_id,0,&count,&images),"provider-existing-images");
    for (UN i=0; i<count; ++i) {
        LOADED *li=loaded_image(images[i]);
        if (li && file_id(li->filepath)==TOPOLOGY) ++resident;
    }
    bs->free_pool(images); record("provider-resident-before","platform_topology",resident);
    return dep==0 && existing==ERR(14) && resident==0;
}
static void dispatch_volume(C16 *filename, const char *label, UN length, unsigned mask) {
    File *file=0; UN size=length; uint64_t pages=0; HANDLE volume=0; Fv *fv=0;
    check(!root->open(root,&file,filename,1,0) && file,"open-volume");
    check(!bs->allocate_pages(0,4,(length+4095)/4096,&pages),"allocate-volume");
    void *data=(void *)(uintptr_t)pages;
    check(!file->read(file,&size,data) && size==length && !file->close(file),"read-volume");
    ES s=dxe->process(data,length,&volume); record("process-firmware-volume",label,s);
    check(!s && volume && !bs->handle_protocol(volume,&fv_id,(void **)&fv) && fv,"process-fv");
    for (int i=0; i<MODULE_COUNT; ++i) if (mask & (1u<<i)) {
        void *section=0; UN length_read=0; uint32_t auth=0, crc=0;
        s=fv->read_section(fv,&module_ids[i],section_types[i],0,&section,&length_read,&auth);
        record("read-section",module_names[i],s); record("section-auth",module_names[i],auth);
        check(!s && section && length_read==section_sizes[i] &&
              !bs->crc32(section,length_read,&crc) && crc==section_crcs[i],"read-original-section");
        bs->free_pool(section);
        if (i==SETUP || i==AMITSE) load_observation(volume,i,0);
        if (MEASURE_PROVIDER && i==TOPOLOGY) {
            if (provider_can_start()) load_observation(volume,i,1);
            else record("start-image-skipped","platform_topology",1);
        }
    }
    if (MEASURE_PROVIDER) { snapshot(label); return; }
    record("dispatch-begin",label,1);
    dispatch_phase=1;
    s=dxe->dispatch(); record("dispatch-return",label,s);
    dispatch_phase=0;
    snapshot(label);
    /* FV2 retains the RAM backing until the end of boot services. */
}
ES EA efi_main(HANDLE image, ST *st) {
    if (!is_tcg()) return ERR(3);
    self=image; bs=st->bs;
    LOADED *li=loaded_image(self); Fs *fs=0;
    check(li && !bs->handle_protocol(li->device,&fs_id,(void **)&fs) && fs &&
          !fs->open(fs,&root),"boot-filesystem");
    for (UN i=0; i<st->table_count; ++i)
        if (equal(&st->tables[i].guid,&dxe_id,16)) dxe=st->tables[i].table;
    check(dxe && dxe->header.size>=offsetof(Dxe,process)+sizeof(dxe->process),"dxe-services");
    observe_hob_list(st);
    EVENT image_event=0;
    check(!bs->create_event(0x200,8,images_added,0,&image_event) &&
          !bs->register_notify(&loaded_id,image_event,&image_registration),"image-notification");
    ReportStatus *rsc=0;
    ES s=bs->locate_protocol(&rsc_id,0,(void **)&rsc);
    record("locate-status-code-handler","PI",s);
    if (!s && rsc) record("register-status-observer","PI",rsc->subscribe(status_report,31));
    snapshot("initial");
    for (unsigned i=0;i<VOLUME_COUNT;++i)
        dispatch_volume(volume_paths[i],volume_labels[i],volume_sizes[i],volume_masks[i]);
    if (target_browser && target_list) {
        UN request=0;
        record("send-form-begin","native-Security",0x271d);
        s=target_browser->send_form(target_browser,&target_list,1,&formset_id,0x271d,0,&request);
        record("send-form-return","native-Security",s);
    }
    if (rsc) rsc->unsubscribe(status_report);
    bs->close_event(image_event);
    record("complete","boot",1); finish(0x10); return 0;
}

/* Observe normal PI dispatch of the three original FFS files in a QEMU TCG guest. */
#include "efi.h"
#include "inputs.h"

#ifndef EXPECTED_PROVIDER_REVISION
#define EXPECTED_PROVIDER_REVISION 1
#define EXPECTED_PROVIDER_SIZE 56
#endif

typedef struct File File;
struct File {
    uint64_t revision;
    ES (EA *open)(File *, File **, C16 *, uint64_t, uint64_t);
    ES (EA *close)(File *);
    void *delete_file;
    ES (EA *read)(File *, UN *, void *);
};
typedef struct FS FS;
struct FS { uint64_t revision; ES (EA *open)(FS *, File **); };
typedef struct {
    HDR hdr;
    void *gcd[13];
    ES (EA *dispatch)(void);
    void *schedule, *trust;
    ES (EA *process)(void *, UN, HANDLE *);
} Dxe;
typedef struct {
    void *get_attributes, *set_attributes;
    ES (EA *read_file)(void *, GUID *, void **, UN *, uint8_t *, uint32_t *, uint32_t *);
    ES (EA *read_section)(void *, GUID *, uint8_t, UN, void **, UN *, uint32_t *);
} Fv;
typedef struct Provider Provider;
struct Provider { uint64_t magic; uint32_t rev, size; void *begin, *end; uint32_t (EA *query)(Provider *); };
static GUID dxe_guid = {0x05ad34ba,0x6f02,0x4214,{0x95,0x2e,0x4d,0xa0,0x39,0x8e,0x2b,0xb9}};
static GUID loaded_guid = {0x5b1b31a1,0x9562,0x11d2,{0x8e,0x3f,0,0xa0,0xc9,0x69,0x72,0x3b}};
static GUID fs_guid = {0x964e5b22,0x6459,0x11d2,{0x8e,0x39,0,0xa0,0xc9,0x69,0x72,0x3b}};
static GUID fv_guid = {0x220e73b6,0x6bdb,0x4413,{0x84,0x05,0xb9,0x74,0xb1,0x08,0x61,0x9a}};
static GUID gate_guid = {0xf29d11ab,0xc12a,0x455a,{0x95,0xd3,0x9a,0x8e,0xcf,0x04,0x5c,0x04}};
static GUID db_guid = {0xef9fc172,0xa1b2,0x4693,{0xb3,0x27,0x6d,0x32,0xfc,0x41,0x60,0x42}};
static GUID config_guid = {0x330d4706,0xf2a0,0x4e4f,{0xa3,0x69,0xb6,0x6f,0xa8,0xd5,0x43,0x85}};
static GUID credential_guid = {0x750e9d9d,0xf2d8,0x4e14,{0x9b,0x53,0x89,0x23,0xa7,0x19,0x04,0x61}};
static ST *table;
static File *root;
static Dxe *dxe;
static const char *module_names[] = {"PROVIDER", "SETUP", "AMITSE"};

static void string(const char *s) {
    while (*s) __asm__ volatile("outb %0,%1" :: "a"((uint8_t)*s++), "Nd"((uint16_t)0x402));
}
static void hex(uint64_t n) {
    const char digits[] = "0123456789abcdef";
    char s[17];
    for (unsigned i = 0; i < 16; ++i) { s[15-i] = digits[n & 15]; n >>= 4; }
    s[16] = 0; string(s);
}
static void event(const char *name, uint64_t value) {
    string("NP "); string(name); string(" "); hex(value); string("\n");
}
static void stop(unsigned code) {
    __asm__ volatile("outl %0,%1" :: "a"(code), "Nd"((uint16_t)0xf4));
    for (;;) __asm__ volatile("hlt");
}
static void need(int ok, const char *step) {
    if (!ok) { string("NP FAIL "); string(step); string("\n"); stop(0x11); }
}
static int same(const void *a, const void *b, UN n) {
    const uint8_t *x = a, *y = b;
    while (n--) if (*x++ != *y++) return 0;
    return 1;
}
static int is_tcg(void) {
    uint32_t a,b,c,d;
    __asm__ volatile("cpuid" : "=a"(a),"=b"(b),"=c"(c),"=d"(d) : "a"(0x40000000),"c"(0));
    return b==0x54474354 && c==0x43544743 && d==0x47435447;
}
typedef struct Pci Pci;
typedef ES (EA *ConfigIo)(Pci *, uint32_t, uint32_t, UN, void *);
struct Pci {
    void *poll_mem, *poll_io, *mem_read, *mem_write, *io_read, *io_write;
    ConfigIo read, write;
    void *copy_mem, *map, *unmap, *allocate, *free, *flush;
    ES (EA *location)(Pci *, UN *, UN *, UN *, UN *);
};
static GUID pci_guid = {0x4cf5b200,0x68b8,0x4ca5,{0x9e,0xec,0xb2,0x3e,0x3f,0x50,0x02,0x9a}};
static uint32_t pm_timer(void) {
    uint32_t count;
    __asm__ volatile ("inl %w1,%0" : "=a"(count) : "Nd"(0x508));
    return count;
}
/* Positive timing control on the emulated ICH9 LPC, before starting AMITSE. */
static void configure_timer(void) {
    HANDLE *handles = 0;
    UN count = 0;
    int configured = 0;
    need(is_tcg() && !table->bs->locate_handles(2,&pci_guid,0,&count,&handles),"TCG PCI bus");
    for (UN i=0; i<count; ++i) {
        Pci *pci = 0;
        UN segment, bus, dev, function;
        if (table->bs->handle_protocol(handles[i],&pci_guid,(void **)&pci) || !pci ||
            pci->location(pci,&segment,&bus,&dev,&function) || segment || bus || dev!=31 || function) continue;
        uint32_t id=0, initial=0, base=0x501, observed=0;
        need(!pci->read(pci,2,0,1,&id) && id==0x29188086 && !pci->read(pci,2,0x40,1,&initial)
             && initial==0x601,"expected Q35 ICH9-LPC and PMBASE");
        need(!pci->write(pci,2,0x40,1,&base) && !pci->read(pci,2,0x40,1,&observed) && observed==base,
             "map simulated PM timer");
        uint32_t first=pm_timer();
        for (unsigned j=0; j<1000; ++j) __asm__ volatile ("pause");
        need(first!=pm_timer(),"simulated timer advances");
        event("Q35_PMBASE_BEFORE",initial); event("Q35_PMBASE_AFTER",observed); event("Q35_TIMER_ADVANCES",1);
        configured=1;
        break;
    }
    table->bs->free_pool(handles);
    need(configured,"Q35 timing control");
}
static void check_depex(void) {
    unsigned mask = 0;
    for (unsigned i=0; i<sizeof(setup_deps)/sizeof(*setup_deps); ++i) {
        void *interface = 0;
        ES s = table->bs->locate_protocol(&setup_deps[i],0,&interface);
        need(s==0 || s==ERR(14), "LocateProtocol for Setup dependency");
        if (s==0) mask |= 1u << i; /* Marker protocols may have a null interface. */
    }
    event("SETUP_DEPENDENCY_MASK", mask);
}
typedef struct { void *methods[17]; ES (EA *next_space)(GUID **); } Pcd;
static void pcd_spaces(void) {
    GUID protocol={0x13a3f0f6,0x264a,0x3ef0,{0xf2,0xe0,0xde,0xc5,0x12,0x34,0x2f,0x34}};
    GUID board={0x914aebe7,0x4635,0x459b,{0xaa,0x1c,0x11,0xe2,0x19,0xb0,0x3a,0x10}};
    Pcd *pcd=0; GUID *next=0; unsigned count=0, matches=0;
    need(!table->bs->locate_protocol(&protocol,0,(void **)&pcd) && pcd && pcd->next_space,"PI PCD service");
    ES s;
    while ((s=pcd->next_space(&next)) == 0) {
        need(next && count<1024,"bounded PCD namespace enumeration");
        ++count;
        if (same(next,&board,sizeof(board))) ++matches;
    }
    need(s==ERR(14),"end of PCD namespace enumeration");
    event("PCD_NAMESPACES",count); event("BOARD_PCD_NAMESPACE",matches);
}
static void loaded_images(void) {
    HANDLE *handles = 0; UN count = 0; unsigned present = 0;
    need(!table->bs->locate_handles(2,&loaded_guid,0,&count,&handles),"locate loaded images");
    for (UN i=0; i<count; ++i) {
        LOADED *li = 0;
        if (table->bs->handle_protocol(handles[i],&loaded_guid,(void **)&li) || !li || !li->filepath) continue;
        const uint8_t *p = li->filepath;
        for (UN consumed=0; consumed<4096; ) {
            UN size = (UN)p[2] | ((UN)p[3]<<8);
            if (size<4 || size>4096-consumed || p[0]==0x7f) break;
            if (p[0]==4 && p[1]==6 && size==20) {
                for (unsigned k=0;k<3;++k) if (same(p+4,&module_ids[k],16)) present |= 1u<<k;
                break;
            }
            p += size; consumed += size;
        }
    }
    table->bs->free_pool(handles);
    event("LOADED_FFS_MASK",present);
}
static void hii_state(void) {
    HII *db = 0; UN bytes = 0; HANDLE *handles = 0; unsigned matches=0, cfg=0;
    need(!table->bs->locate_protocol(&db_guid,0,(void **)&db) && db,"locate HII Database");
    need(db->list(db,0,0,&bytes,0)==ERR(5) && bytes && bytes<=32768,"HII handle list size");
    need(!table->bs->allocate_pool(4,bytes,(void **)&handles) && !db->list(db,0,0,&bytes,handles),"list HII handles");
    for (UN i=0;i<bytes/sizeof(HANDLE);++i) {
        UN size=0; uint8_t *packages=0;
        need(db->export_list(db,handles[i],&size,0)==ERR(5) && size>=20 && size<(8u<<20),"HII export size");
        need(!table->bs->allocate_pool(4,size,(void **)&packages) && !db->export_list(db,handles[i],&size,packages),"export HII");
        if (same(packages,&module_ids[1],16)) {
            HANDLE owner=0; CONFIG *access=0; ++matches;
            if (!db->get_driver(db,handles[i],&owner) && owner &&
                !table->bs->handle_protocol(owner,&config_guid,(void **)&access) && access) ++cfg;
        }
        table->bs->free_pool(packages);
    }
    table->bs->free_pool(handles);
    event("ASUS_HII_PACKAGE_LISTS",matches); event("ASUS_CONFIG_ACCESS_OWNERS",cfg);
}
static void observe(void) {
    check_depex(); loaded_images(); hii_state();
    Provider *p=0; ES s=table->bs->locate_protocol(&gate_guid,0,(void **)&p);
    if (!s) { need(p && p->magic==0x3430393152504741ULL && p->rev==EXPECTED_PROVIDER_REVISION &&
                   p->size==EXPECTED_PROVIDER_SIZE,"Provider ABI"); event("PROVIDER_FLAGS",p->query(p)); }
    else { need(s==ERR(14),"look up Provider"); event("PROVIDER_ABSENT",s); }
    uint8_t record[128]; UN size=sizeof(record); uint32_t attrs=0;
    s=table->rt->get_variable(L"AiTweakerPassword1904",&credential_guid,&attrs,&size,record);
    event("READ_CREDENTIAL_STATUS",s);
    if (!s) { need(size==128 && attrs==3,"credential size and attributes"); event("CREDENTIAL_ENABLED",record[12]); }
    else need(s==ERR(14),"read credential");
}

static void dispatch_volume(C16 *name, UN length, unsigned mask) {
    File *file=0; void *data=0; UN size=length; HANDLE volume=0; Fv *fv=0;
    need(!root->open(root,&file,name,1,0) && file,"open test FV");
    uint64_t pages=0;
    need(!table->bs->allocate_pages(0,4,(length+4095)/4096,&pages),"aligned volume allocation");
    data=(void *)(uintptr_t)pages;
    need(!file->read(file,&size,data) && size==length && !file->close(file),"read test FV");
    ES s=dxe->process(data,length,&volume); event("PROCESS_FV",s);
    need(!s && volume && !table->bs->handle_protocol(volume,&fv_guid,(void **)&fv) && fv,"firmware volume protocol");
    for (unsigned i=0;i<3;++i) if (mask & (1u<<i)) {
        void *section=0; uint32_t authentication=0; UN size_pe=0;
        s=fv->read_section(fv,&module_ids[i],0x10,0,&section,&size_pe,&authentication);
        string("NP READ_SECTION "); string(module_names[i]); string(" "); hex(s); string(" "); hex(size_pe); string("\n");
        need(!s && section && size_pe==module_lengths[i],"original PE readable by PI FV2");
        table->bs->free_pool(section);
    }
    if (WITH_TIMER && mask == 4) configure_timer();
    event("DISPATCH_BEGIN",mask); s=dxe->dispatch(); event("DISPATCH_RETURN",s);
    need(!s || s==ERR(14),"unexpected DXE Dispatch return");
    event("DISPATCH_SETTLED",dxe->dispatch()); table->bs->stall(400000); observe();
    /* The dispatcher holds the registered volume. Its aligned backing must remain live. */
}

ES EA efi_main(HANDLE image,ST *st) {
    if (!is_tcg()) return ERR(3);
    table=st; LOADED *li=0; FS *fs=0;
    need(!st->bs->handle_protocol(image,&loaded_guid,(void **)&li) && li &&
         !st->bs->handle_protocol(li->device,&fs_guid,(void **)&fs) && fs && !fs->open(fs,&root),"read-only boot volume");
    for (UN i=0;i<st->table_count;++i) if (same(&st->tables[i].guid,&dxe_guid,16)) dxe=st->tables[i].table;
    need(dxe && dxe->hdr.size>=offsetof(Dxe,process)+sizeof(dxe->process) && dxe->dispatch && dxe->process,"PI DXE services table");
    event("INITIAL",0); observe(); pcd_spaces();
    dispatch_volume(L"\\BASE.FV",BASE_BYTES,3);
    if (WITH_BROWSER) dispatch_volume(L"\\BROWSER.FV",BROWSER_BYTES,4);
    event("COMPLETE",WITH_BROWSER); stop(0x10); return 0;
}

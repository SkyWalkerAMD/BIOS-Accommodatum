/* Observe stock W790E-SAGE SE 2003 drivers through standard PI/UEFI protocols. */
#include "efi.h"
#include "stock_inputs.h"

static BS *bs;
static HII *hii;
static GUID image_guid = {0x5b1b31a1,0x9562,0x11d2,{0x8e,0x3f,0,0xa0,0xc9,0x69,0x72,0x3b}};
static GUID path_guid = {0x09576e91,0x6d3f,0x11d2,{0x8e,0x39,0,0xa0,0xc9,0x69,0x72,0x3b}};
static GUID image_path_guid = {0xbc62157e,0x3e33,0x4fec,{0x99,0x20,0x2d,0x3b,0x36,0xd7,0x50,0xdf}};
static GUID hii_guid = {0xef9fc172,0xa1b2,0x4693,{0xb3,0x27,0x6d,0x32,0xfc,0x41,0x60,0x42}};
static GUID hii_image_guid = {0x6a1ee763,0xd47a,0x43b4,{0xaa,0xbe,0xef,0x1d,0xe2,0xab,0x56,0xfc}};
static GUID config_guid = {0x330d4706,0xf2a0,0x4e4f,{0xa3,0x69,0xb6,0x6f,0xa8,0xd5,0x43,0x85}};
static GUID dxe_guid = {0x05ad34ba,0x6f02,0x4214,{0x95,0x2e,0x4d,0xa0,0x39,0x8e,0x2b,0xb9}};
static GUID fv_guid = {0x220e73b6,0x6bdb,0x4413,{0x84,0x05,0xb9,0x74,0xb1,0x08,0x61,0x9a}};
static GUID layout_guid = {0xfe612b72,0x203c,0x47b1,{0x85,0x60,0xa6,0x6d,0x94,0x6e,0xb3,0x71}};
static GUID pcd_guid = {0x13a3f0f6,0x264a,0x3ef0,{0xf2,0xe0,0xde,0xc5,0x12,0x34,0x2f,0x34}};
static GUID token_space = {0x914aebe7,0x4635,0x459b,{0xaa,0x1c,0x11,0xe2,0x19,0xb0,0x3a,0x10}};
static UN observed;
static UN failures;

static void output(const char *text) {
    for (; *text; ++text)
        __asm__ volatile ("outb %0,%w1" :: "a"(*text), "Nd"(0x402));
}

static void field(const char *name, UN value) {
    char number[17] = {0};
    static const char digits[] = "0123456789abcdef";
    for (int i = 15; i >= 0; --i) {
        number[i] = digits[value & 15];
        value >>= 4;
    }
    output("S2003 "); output(name); output(" "); output(number); output("\n");
}

static int same(const void *a, const void *b, UN n) {
    const uint8_t *p = a, *q = b;
    for (UN i = 0; i < n; ++i) if (p[i] != q[i]) return 0;
    return 1;
}

static void copy(void *dest, const void *src, UN n) {
    uint8_t *to = dest;
    const uint8_t *from = src;
    for (UN i = 0; i < n; ++i) to[i] = from[i];
}

static int tcg(void) {
    unsigned a, b, c, d;
    __asm__ volatile ("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0x40000000));
    return b == 0x54474354 && c == 0x43544743 && d == 0x47435447;
}

static ES append_filename(HANDLE device, C16 *file, uint8_t **out) {
    uint8_t *base;
    ES s = bs->handle_protocol(device, &path_guid, (void **)&base);
    if (FAILED(s)) return s;
    UN at = 0, chars = 0;
    while (base[at] != 0x7f) {
        UN length = base[at+2] | ((UN)base[at+3] << 8);
        if (length < 4 || at + length > 4096) return ERR(2);
        at += length;
    }
    if (base[at+1] != 0xff) return ERR(3);
    while (file[chars]) ++chars;
    UN length = 4 + (chars + 1) * 2;
    uint8_t *p;
    s = bs->allocate_pool(4, at + length + 4, (void **)&p);
    if (FAILED(s)) return s;
    copy(p, base, at);
    p[at] = 4; p[at+1] = 4; p[at+2] = (uint8_t)length; p[at+3] = (uint8_t)(length >> 8);
    copy(p + at + 4, file, length - 4);
    copy(p + at + length, base + at, 4);
    *out = p;
    return 0;
}

typedef ES (EA *HII_NOTICE)(uint8_t, const GUID *, const void *, HANDLE, UN);
typedef ES (EA *HII_REGISTER)(HII *, uint8_t, const GUID *, HII_NOTICE, UN, HANDLE *);
static ES EA notice(uint8_t type, const GUID *guid, const void *pkg, HANDLE handle, UN why) {
    (void)guid; (void)pkg; (void)handle;
    if (type == 4 && why == 1) {
        if (observed == 0) field("first_new_string_package",1);
        ++observed;
    }
    return 0;
}

typedef struct {
    void *get_attributes, *set_attributes, *read_file;
    ES (EA *read_section)(void *, GUID *,uint8_t, UN, void **, UN *,uint32_t *);
} FV;
typedef struct { HDR hdr; void *prior[16]; ES (EA *process_fv)(void *,UN,HANDLE *); } DXE;
_Static_assert(offsetof(DXE, process_fv) == 0x98, "PI DXE_SERVICES");
extern const uint8_t layout_fv[];

typedef struct { void *prior[17]; ES (EA *next_space)(GUID **); } PI_PCD;
static void inspect_token_spaces(void) {
    PI_PCD *pcd;
    ES s = bs->locate_protocol(&pcd_guid,0,(void **)&pcd);
    field("pcd.locate",s);
    if (FAILED(s)) { ++failures; return; }
    GUID *space = 0;
    UN total = 0, found = 0;
    for (; total < 1024; ++total) {
        s = pcd->next_space(&space);
        if (FAILED(s) || !space) break;
        if (same(space,&token_space,16)) ++found;
    }
    field("pcd.namespaces",total);
    field("pcd.board_namespace_matches",found);
    field("pcd.enumeration_end",s);
    if (s != ERR(14) || !total || total==1024) ++failures;
}

typedef struct PCI PCI;
typedef ES (EA *PCI_CONFIG)(PCI *,uint32_t,uint32_t,UN,void *);
struct PCI {
    void *poll_mem,*poll_io,*mem_read,*mem_write,*io_read,*io_write;
    PCI_CONFIG read,write;
    void *copy_mem,*map,*unmap,*alloc,*free,*flush;
    ES (EA *location)(PCI *,UN *,UN *,UN *,UN *);
};
static GUID pci_guid = {0x4cf5b200,0x68b8,0x4ca5,{0x9e,0xec,0xb2,0x3e,0x3f,0x50,0x02,0x9a}};

/* Configure only QEMU TCG's identified ICH9 LPC device in the timing controls. */
static ES configure_q35_timer(void) {
    HANDLE *handles;
    UN count;
    ES s = bs->locate_handles(2,&pci_guid,0,&count,&handles);
    if (FAILED(s)) return s;
    ES result = ERR(14);
    for (UN i=0; i<count; ++i) {
        UN seg,bus,dev,fn;
        PCI *pci;
        if (FAILED(bs->handle_protocol(handles[i],&pci_guid,(void **)&pci)) ||
            FAILED(pci->location(pci,&seg,&bus,&dev,&fn)) || seg || bus || dev!=31 || fn) continue;
        uint32_t id = 0, original = 0, new_base = 0x501, after = 0;
        if (FAILED(pci->read(pci,2,0,1,&id)) || id != 0x29188086 ||
            FAILED(pci->read(pci,2,0x40,1,&original))) break;
        field("q35.original_pmbase",original & ~127u);
        result = pci->write(pci,2,0x40,1,&new_base);
        if (FAILED(result)) break;
        result = pci->read(pci,2,0x40,1,&after);
        field("q35.test_pmbase",after & ~127u);
        if (FAILED(result) || (after & ~127u)!=0x500) { result=ERR(7); break; }
        uint32_t a,b;
        __asm__ volatile ("inl %w1,%0" : "=a"(a) : "Nd"(0x508));
        for (unsigned j=0; j<1000; ++j) __asm__ volatile ("pause");
        __asm__ volatile ("inl %w1,%0" : "=a"(b) : "Nd"(0x508));
        field("q35.timer_advances",a!=b);
        if (a==b) result=ERR(7);
        break;
    }
    bs->free_pool(handles);
    return result;
}

static UN layout_sections(void) {
    HANDLE *handles;
    UN total, found = 0;
    ES s = bs->locate_handles(2,&fv_guid,0,&total,&handles);
    if (FAILED(s)) { ++failures; return 0; }
    for (UN i = 0; i < total; ++i) {
        FV *fv;
        s = bs->handle_protocol(handles[i],&fv_guid,(void **)&fv);
        if (FAILED(s)) { ++failures; continue; }
        void *data = 0;
        UN n = 0;
        uint32_t auth = 0;
        s = fv->read_section(fv,&layout_guid,0x18,0,&data,&n,&auth);
        if (!FAILED(s)) {
            uint32_t crc = 0;
            ES cs = bs->crc32(data,n,&crc);
            field("layout.section_size",n);
            field("layout.section_crc32",crc);
            if (FAILED(cs) || n != SECTION_BYTES || crc != SECTION_CRC32) ++failures;
            ++found;
            bs->free_pool(data);
        }
    }
    bs->free_pool(handles);
    return found;
}

static void publish_data_only_fv(ST *st) {
    DXE *dxe = 0;
    for (UN i=0; i < st->table_count; ++i)
        if (same(&st->tables[i].guid,&dxe_guid,16)) dxe=st->tables[i].table;
    if (!dxe || dxe->hdr.size < offsetof(DXE,process_fv)+8) { ++failures; return; }
    uint64_t address = 0;
    ES s = bs->allocate_pages(0,4,LAYOUT_BYTES / 4096,&address);
    if (FAILED(s)) { ++failures; return; }
    copy((void *)(uintptr_t)address,layout_fv,LAYOUT_BYTES);
    HANDLE handle = 0;
    s = dxe->process_fv((void *)(uintptr_t)address,LAYOUT_BYTES,&handle);
    field("layout.process_fv",s);
    if (FAILED(s)) ++failures;
}

static void inspect_driver(HANDLE self, LOADED *app, C16 *path, GUID *module, GUID *deps, UN count) {
    uint8_t *dp = 0;
    ES s = append_filename(app->device,path,&dp);
    if (FAILED(s)) { ++failures; return; }
    HANDLE driver = 0;
    s = bs->load_image(0,self,dp,0,0,&driver);
    field("load_image",s);
    bs->free_pool(dp);
    if (FAILED(s)) { ++failures; return; }
    LOADED *original = 0;
    s = bs->handle_protocol(driver,&image_guid,(void **)&original);
    if (FAILED(s) || !original) { ++failures; return; }
    field("image_base",(UN)original->image_base);
    void *p = 0;
    s = bs->handle_protocol(driver,&image_path_guid,&p);
    field("loaded_image_device_path",s);
    if (FAILED(s)) ++failures;
    p = 0;
    s = bs->handle_protocol(driver,&hii_image_guid,&p);
    field("hii_package_on_image",s);
    if (!FAILED(s)) {
        int matches = p && same(module,p,16);
        field("package_list_guid_matches",matches);
        if (!matches) ++failures;
    }
    UN missing = 0;
    for (UN i=0; i < count; ++i) {
        p = 0;
        if (FAILED(bs->locate_protocol(&deps[i],0,&p))) missing |= (UN)1 << i;
    }
    field("missing_depex_mask",missing);
    if (missing) {
        s = bs->unload_image(driver);
        field("unload_unstarted_image",s);
        if (FAILED(s)) ++failures;
        return;
    }
    if (WITH_TIMER) {
        s = configure_q35_timer();
        field("q35.configure",s);
        if (FAILED(s)) { ++failures; return; }
    }
    observed = 0;
    field("enter_start_image",1);
    s = bs->start_image(driver,0,0);
    field("start_image_status",s);
    field("new_string_packages_during_start",observed);
}

ES EA efi_main(HANDLE self, ST *st) {
    if (!tcg()) return ERR(3);
    bs = st->bs;
    field("begin",1);
    LOADED *app = 0;
    ES s = bs->handle_protocol(self,&image_guid,(void **)&app);
    if (FAILED(s)) return s;
    bs->set_watchdog(0,0,0,0);
    s = bs->locate_protocol(&hii_guid,0,(void **)&hii);
    if (FAILED(s)) return s;
    HANDLE reg = 0;
    s = ((HII_REGISTER)hii->register_notify)(hii,4,0,notice,1,&reg);
    field("observe_new_strings",s);
    if (FAILED(s)) ++failures;
    inspect_token_spaces();
    field("layout.before",layout_sections());
    if (WITH_LAYOUT) publish_data_only_fv(st);
    field("layout.ready",layout_sections());
    for (UN i=0; i < 3; ++i) {
        field("module",i);
        inspect_driver(self,app,paths[i],&modules[i],deps[i],dep_counts[i]);
    }
    HANDLE *owners;
    UN owners_count = 0;
    s = bs->locate_handles(2,&config_guid,0,&owners_count,&owners);
    if (!FAILED(s)) bs->free_pool(owners);
    field("config_access_handles_all_vendors",owners_count);
    field("end",failures);
    __asm__ volatile ("outl %0,%w1" :: "a"(failures ? 0x11:0x10), "Nd"(0xf4));
    return 0;
}

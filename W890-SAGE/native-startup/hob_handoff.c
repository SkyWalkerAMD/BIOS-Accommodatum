/* Lab-only PEIM. Accept the measured, public IA32 initial HOB from QEMU fw_cfg.
 * Later board PEI stages can add machine addresses and are outside this format. */
#include <stdint.h>
#include <stddef.h>

typedef size_t STATUS;
typedef struct PEI PEI;
struct PEI {
    uint8_t header[24];
    void *install_ppi, *reinstall_ppi, *locate_ppi, *notify_ppi, *get_mode, *set_mode;
    STATUS (*get_list)(const PEI **, void **);
    STATUS (*create_hob)(const PEI **, uint16_t, uint16_t, void **);
};
_Static_assert(offsetof(PEI, get_list) == 0x48 && offsetof(PEI, create_hob) == 0x50,
               "x64 EFI_PEI_SERVICES table");
static const struct { uint8_t guid[16]; uint16_t bytes; } entries[] = {
    {{0xf2,0xa0,0x50,0x76,0x91,0x0d,0x0c,0x4b,0x92,0x3b,0xbd,0xcf,0x22,0xd1,0x64,0x35},0x390},
    {{0xff,0x26,0x15,0x3c,0x3e,0xd3,0xa8,0x4b,0x97,0x0d,0x4b,0x9f,0x28,0x92,0x50,0xa5},0x121},
    {{0x8f,0x64,0x80,0x70,0x0e,0x43,0x0c,0x43,0xbc,0x7a,0x66,0x25,0xd4,0x58,0x3b,0x74},0xa68},
    {{0xd6,0xd3,0x45,0xac,0x6e,0xa3,0xa6,0x43,0xad,0x17,0x0a,0x45,0xbb,0x47,0xbe,0xd6},0x15c}
};
enum { count = sizeof(entries)/sizeof(entries[0]), packed_size = 0x390 + 0x121 + 0xa68 + 0x15c };

static void select_item(uint16_t key) {
    __asm__ volatile("outw %0,%1" : : "a"(key), "d"((uint16_t)0x510));
}
static uint8_t next_byte(void) {
    uint8_t b;
    __asm__ volatile("inb %1,%0" : "=a"(b) : "d"((uint16_t)0x511));
    return b;
}
static uint32_t read_be(unsigned count) {
    uint32_t value = 0;
    for (unsigned i = 0; i < count; ++i) value = (value << 8) | next_byte();
    return value;
}
static int same(const uint8_t *a, const uint8_t *b, size_t size) {
    for (size_t i = 0; i < size; ++i) if (a[i] != b[i]) return 0;
    return 1;
}
static void mark(const char *s) {
    while (*s) { __asm__ volatile("outb %0,%1" : : "a"(*s), "d"((uint16_t)0x402)); ++s; }
    __asm__ volatile("outb %0,%1" : : "a"((uint8_t)'\n'), "d"((uint16_t)0x402));
}
static uint16_t find_input(void) {
    static const uint8_t name[56] = "opt/org.skywalkeramd/w890-initial-hob";
    uint32_t a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1), "c"(0));
    if (!(c & (1u << 31))) return 0;
    select_item(0);
    if (read_be(4) != UINT32_C(0x51454d55)) return 0;
    select_item(0x19);
    uint32_t count = read_be(4);
    if (count > 4096) return 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t size = read_be(4);
        uint16_t selector = (uint16_t)read_be(2);
        (void)read_be(2);
        uint8_t item[56];
        for (size_t j = 0; j < sizeof(item); ++j) item[j] = next_byte();
        if (size == packed_size && same(name, item, sizeof(item))) return selector;
    }
    return 0;
}

STATUS efi_main(void *file, const PEI **services) {
    (void)file;
    uint16_t selector = find_input();
    if (!selector || !services || !*services) return 0;
    uint8_t data[packed_size];
    select_item(selector);
    for (size_t i = 0; i < sizeof(data); ++i) {
        data[i] = next_byte();
        if (data[i] != (i == 0x2c5 ? 0xf5 : i == 0x2c6 ? 7 : 0)) {
            mark("W890_HANDOFF_REJECTED"); return 0;
        }
    }
    void *list = NULL;
    if ((*services)->get_list(services, &list) || !list) return 0;
    /* In PEI this is the active PHIT, before the DXE copy of the list. */
    uint8_t *p = list;
    if (*(uint16_t *)p != 1 || *(uint16_t *)(p + 2) != 56) return 0;
    uintptr_t end = *(uint64_t *)(p + 48);
    if (end < (uintptr_t)p || end - (uintptr_t)p > 16u * 1024 * 1024) return 0;
    while ((uintptr_t)p < end) {
        uint16_t type = *(uint16_t *)p, size = *(uint16_t *)(p + 2);
        if (size < 8 || (size & 7) || size > end - (uintptr_t)p) return 0;
        if (type == 4 && size >= 24) {
            for (unsigned i = 0; i < count; ++i) {
                if (same(p + 8, entries[i].guid, 16)) { mark("W890_HANDOFF_DUPLICATE"); return 0; }
            }
        }
        p += size;
    }
    if (*(uint16_t *)p != 0xffff) return 0;
    size_t offset = 0;
    for (unsigned i = 0; i < count; ++i) {
        void *hob = NULL;
        STATUS status = (*services)->create_hob(services, 4, entries[i].bytes + 24, &hob);
        if (status || !hob) { mark("W890_HANDOFF_INCOMPLETE"); return status; }
        p = hob;
        for (size_t j = 0; j < 16; ++j) p[8 + j] = entries[i].guid[j];
        for (size_t j = 0; j < entries[i].bytes; ++j) p[24 + j] = data[offset + j];
        offset += entries[i].bytes;
    }
    mark("W890_HANDOFF_REPLAYED");
    return 0;
}

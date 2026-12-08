/* IA32 OVMF observer. Only the public, pointer-free initial HOB may be exported. */
#include <stdint.h>
#include <stddef.h>

typedef struct { uint32_t first; uint16_t second, third; uint8_t end[8]; } GUID;
typedef struct { GUID guid; void *table; } TABLE;
typedef struct {
    uint32_t type, pad;
    uint64_t physical, virtual_address, pages, attributes;
} MEMORY_DESCRIPTOR;
typedef struct {
    uint8_t before_map[0x28];
    uint32_t (*get_map)(size_t *, void *, size_t *, size_t *, uint32_t *);
    uint32_t (*allocate_pool)(uint32_t, size_t, void **);
    uint32_t (*free_pool)(void *);
} BOOT_IA32;
typedef struct {
    uint8_t before_boot[0x3c];
    BOOT_IA32 *boot;
    size_t count;
    TABLE *tables;
} SYSTEM_IA32;
_Static_assert(sizeof(void *) == 4 && offsetof(SYSTEM_IA32, boot) == 0x3c &&
               offsetof(SYSTEM_IA32, tables) == 0x44, "IA32 EFI system table");
_Static_assert(offsetof(BOOT_IA32, get_map) == 0x28 &&
               offsetof(BOOT_IA32, free_pool) == 0x30, "IA32 EFI boot services");
_Static_assert(sizeof(MEMORY_DESCRIPTOR) == 40, "UEFI memory descriptor");
#define BUFFER_TOO_SMALL 0x80000005u
#define COMPROMISED_DATA 0x80000021u

static void log_char(char ch) {
    __asm__ volatile("outb %0,%1" : : "a"(ch), "d"((uint16_t)0x402));
}

static void message(const char *line) {
    while (*line) log_char(*line++);
    log_char('\n');
}

static int equal(const uint8_t *a, const uint8_t *b, size_t n) {
    for (size_t i = 0; i < n; ++i) if (a[i] != b[i]) return 0;
    return 1;
}

static int is_qemu(void) {
    uint32_t a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1), "c"(0));
    if (!(c & (1u << 31))) return 0;
    __asm__ volatile("outw %0,%1" : : "a"((uint16_t)0), "d"((uint16_t)0x510));
    const char signature[] = "QEMU";
    for (size_t i = 0; i < 4; ++i) {
        char ch;
        __asm__ volatile("inb %1,%0" : "=a"(ch) : "d"((uint16_t)0x511));
        if (ch != signature[i]) return 0;
    }
    return 1;
}

static int payload(const uint8_t *bytes, size_t count) {
    if (count != 0x390) { message("W890_HOB_UNEXPECTED_LENGTH"); return 0; }
    for (size_t i = 0; i < count; ++i) {
        uint8_t expected = i == 0x2c5 ? 0xf5 : i == 0x2c6 ? 7 : 0;
        if (bytes[i] != expected) { message("W890_HOB_DIFFERENT_CONTENT"); return 0; }
    }
    message("W890_HOB_INITIAL_CONTENT");
    const char *hex = "0123456789abcdef";
    const char *prefix = "W890_HOB_DATA ";
    while (*prefix) log_char(*prefix++);
    for (size_t i = 0; i < count; ++i) {
        log_char(hex[bytes[i] >> 4]); log_char(hex[bytes[i] & 15]);
    }
    log_char('\n');
    return 1;
}

typedef struct {
    GUID guid;
    size_t data_size;
    const char *marker;
} ZERO_HOB;
static const ZERO_HOB zero_hobs[] = {
    {{0x3c1526ff,0xd33e,0x4ba8,{0x97,0x0d,0x4b,0x9f,0x28,0x92,0x50,0xa5}},
     0x121, "W890_IA32_ZERO_3C15"},
    {{0x7080648f,0x430e,0x430c,{0xbc,0x7a,0x66,0x25,0xd4,0x58,0x3b,0x74}},
     0xa68, "W890_IA32_ZERO_7080"},
    {{0xac45d3d6,0xa36e,0x43a6,{0xad,0x17,0x0a,0x45,0xbb,0x47,0xbe,0xd6}},
     0x15c, "W890_IA32_ZERO_AC45"}
};
#define ZERO_HOB_COUNT (sizeof(zero_hobs) / sizeof(zero_hobs[0]))

/* A duplicate, a wrong rounded allocation size or a nonzero effective byte
 * suppresses only that marker. Padding bytes are neither read nor exported. */
static void observe_zero(const uint8_t *hob, size_t hob_size, uint8_t states[ZERO_HOB_COUNT]) {
    for (size_t i = 0; i < ZERO_HOB_COUNT; ++i) {
        const ZERO_HOB *spec = &zero_hobs[i];
        if (!equal(hob + 8, (const uint8_t *)&spec->guid, 16)) continue;
        size_t rounded = (24 + spec->data_size + 7) & ~(size_t)7;
        if (states[i] || hob_size != rounded) {
            states[i] = 2;
            return;
        }
        states[i] = 1;
        for (size_t j = 0; j < spec->data_size; ++j) {
            if (hob[24 + j]) { states[i] = 2; break; }
        }
        return;
    }
}

/* DXE publishes a copy of the list. The PHIT's PEI-phase physical end can
 * still refer to its former address. Bound reads by the actual memory
 * descriptor and stop at a complete logical END HOB in the copy. */
static uint32_t scan(const uint8_t *p, size_t remaining) {
    const GUID wanted = {0x7650a0f2,0x0d91,0x4b0c,{0x92,0x3b,0xbd,0xcf,0x22,0xd1,0x64,0x35}};
    if (remaining < 56 || *(const uint16_t *)p != 1 || *(const uint16_t *)(p + 2) != 56)
        return COMPROMISED_DATA;
    const uint8_t *found = NULL;
    size_t found_size = 0;
    uint8_t zero_states[ZERO_HOB_COUNT] = {0};
    while (remaining >= 8) {
        uint16_t kind = *(const uint16_t *)p, size = *(const uint16_t *)(p + 2);
        if (size < 8 || (size & 7) || size > remaining) return COMPROMISED_DATA;
        if (kind == 0xffff) {
            if (size != 8) return COMPROMISED_DATA;
            if (found && !payload(found, found_size)) return COMPROMISED_DATA;
            for (size_t i = 0; i < ZERO_HOB_COUNT; ++i) {
                if (zero_states[i] == 1) message(zero_hobs[i].marker);
            }
            message(found ? "W890_IA32_HOB_ONCE" : "W890_IA32_HOB_ABSENT");
            message("W890_IA32_DONE");
            return 0;
        }
        if (kind == 4) {
            if (size < 24) return COMPROMISED_DATA;
            if (equal(p + 8, (const uint8_t *)&wanted, 16)) {
                if (found) { message("W890_IA32_HOB_MULTIPLE"); return COMPROMISED_DATA; }
                found = p + 24;
                found_size = size - 24;
            } else observe_zero(p, size, zero_states);
        }
        if (size == remaining) break;
        p += size;
        remaining -= size;
    }
    return COMPROMISED_DATA;
}

static uint32_t scan_mapped(const uint8_t *hob, const uint8_t *map, size_t used, size_t stride) {
    if (stride < sizeof(MEMORY_DESCRIPTOR) || (stride & 7) || used % stride) return COMPROMISED_DATA;
    uint64_t address = (uintptr_t)hob;
    for (size_t off = 0; off < used; off += stride) {
        const MEMORY_DESCRIPTOR *desc = (const MEMORY_DESCRIPTOR *)(map + off);
        if (desc->physical > address || desc->pages > ((UINT64_MAX - desc->physical) >> 12)) continue;
        uint64_t end = desc->physical + (desc->pages << 12);
        if (address >= end) continue;
        /* Read only mapped guest RAM. An MMIO descriptor is invalid here. */
        if (desc->type != 2 && desc->type != 4 && desc->type != 6 && desc->type != 9 && desc->type != 10)
            return COMPROMISED_DATA;
        if (end > (UINT64_C(1) << 32)) end = UINT64_C(1) << 32;
        return scan(hob, (size_t)(end - address));
    }
    return COMPROMISED_DATA;
}

static uint32_t read_list(BOOT_IA32 *bs, const uint8_t *hob) {
    size_t needed = 0, key = 0, stride = 0;
    uint32_t version = 0;
    uint32_t status = bs->get_map(&needed, NULL, &key, &stride, &version);
    if (status != BUFFER_TOO_SMALL) return COMPROMISED_DATA;
    for (;;) {
        if (stride < sizeof(MEMORY_DESCRIPTOR) || stride > (SIZE_MAX - needed) / 2)
            return COMPROMISED_DATA;
        size_t capacity = needed + 2 * stride;
        void *map = NULL;
        status = bs->allocate_pool(2, capacity, &map);  /* EfiLoaderData */
        if (status) return status;
        needed = capacity;
        status = bs->get_map(&needed, map, &key, &stride, &version);
        int retry = status == BUFFER_TOO_SMALL && needed > capacity;
        if (!status)
            status = needed <= capacity ? scan_mapped(hob, map, needed, stride) : COMPROMISED_DATA;
        bs->free_pool(map);
        if (!retry) return status;
    }
}

uint32_t efi_main(void *image, SYSTEM_IA32 *system) {
    (void)image;
    if (!system || !system->boot || !system->tables || !is_qemu()) return 0x80000003u;
    const GUID list = {0x7739f24c,0x93d7,0x11d4,{0x9a,0x3a,0,0x90,0x27,0x3f,0xc1,0x4d}};
    const uint8_t *hob = NULL;
    for (size_t i = 0; i < system->count; ++i) {
        if (equal((const uint8_t *)&system->tables[i].guid, (const uint8_t *)&list, 16)) {
            if (hob || !system->tables[i].table) return COMPROMISED_DATA;
            hob = system->tables[i].table;
        }
    }
    if (!hob || ((uintptr_t)hob & 7)) return COMPROMISED_DATA;
    return read_list(system->boot, hob);
}

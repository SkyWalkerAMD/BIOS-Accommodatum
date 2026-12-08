/* A PI diagnostic driver. Read-only observers for the two required protocols
 * and the 0603 HII formset. The callbacks receive no password or form values. */
#include "vm.h"
#include "deps.h"
typedef struct {
    uint8_t before[0xa8];
    STATUS (*register_notify)(W890_GUID *, EVENT, void **);
} NOTIFY_BOOT;
typedef STATUS (*HII_NOTIFY)(uint8_t, const W890_GUID *, const uint8_t *, void *, uint32_t);
typedef struct DATABASE DATABASE;
struct DATABASE {
    void *first_five[5];
    STATUS (*watch)(DATABASE *, uint8_t, const W890_GUID *, HII_NOTIFY, uint32_t, void **);
};
static BOOT *boot;
static W890_GUID db_guid = {0xef9fc172,0xa1b2,0x4693,{0xb3,0x27,0x6d,0x32,0xfc,0x41,0x60,0x42}};
static W890_GUID services[] = {
    {0x83e72b1e,0x6842,0x407c,{0x96,0xc3,0x6b,0xde,0xe8,0x25,0x50,0x34}},
    {0xfd480a76,0xb134,0x4ef7,{0xad,0xfe,0xb0,0xe0,0x54,0x63,0x98,0x07}}
};
static const uint8_t formset[16] = {0x4a,0x10,0x59,0x7b,0x0d,0xc0,0x58,0x41,
                                    0x87,0xff,0xf0,0x4d,0x63,0x96,0xa9,0x15};
static void log_line(const char *s) {
    while (*s) { __asm__ volatile("outb %0,%1" : : "a"(*s), "d"((uint16_t)0x402)); ++s; }
    __asm__ volatile("outb %0,%1" : : "a"((uint8_t)'\n'), "d"((uint16_t)0x402));
}
static STATUS published(uint8_t type, const W890_GUID *vendor, const uint8_t *p,
                        void *handle, uint32_t action) {
    (void)vendor; (void)handle; (void)action;
    if (type != 2 || !p || p[3] != 2) return 0;
    size_t end = p[0] | ((size_t)p[1] << 8) | ((size_t)p[2] << 16);
    for (size_t offset = 4; end >= offset + 2;) {
        uint8_t op = p[offset], length = p[offset + 1] & 0x7f;
        if (length < 2 || length > end - offset) break;
        if (op == 0x0e && length >= 22) {
            size_t i = 0;
            while (i < sizeof(formset) && p[offset + 2 + i] == formset[i]) ++i;
            if (i == sizeof(formset)) log_line("W890_NATIVE_HII_FORMSET_ADDED");
        }
        offset += length;
    }
    return 0;
}
static void installed(EVENT event, void *ctx) {
    (void)event;
    size_t i = (size_t)ctx;
    void *interface = NULL;
    if (!boot->locate(&services[i], NULL, &interface)) {
        log_line(i == 0 ? "W890_NATIVE_DATA_LOCATED" : "W890_NATIVE_FUNCTION_LOCATED");
        char state[] = "W890_NATIVE_DEPEX_000000000";
        const size_t start = sizeof("W890_NATIVE_DEPEX_") - 1;
        _Static_assert(sizeof(original_deps) / sizeof(original_deps[0]) == 9, "0603 Setup DEPEX");
        for (size_t j = 0; j < 9; ++j) {
            STATUS status = boot->locate(&original_deps[j], NULL, &interface);
            state[start + j] = status == 0 ? '1' : status == EFI_ERROR(14) ? '0' : 'X';
        }
        log_line(state);
    }
}
STATUS efi_main(void *image, SYSTEM *system) {
    (void)image;
    if (!system || !system->bs || !vm_selected()) return EFI_ERROR(3);
    boot = system->bs;
    DATABASE *db = NULL;
    if (boot->locate(&db_guid, NULL, (void **)&db) || !db) return EFI_ERROR(14);
    void *handle = NULL;
    if (db->watch(db, 2, NULL, published, 1, &handle)) return EFI_ERROR(7);
    for (size_t i = 0; i < 2; ++i) {
        EVENT event = NULL;
        void *registration = NULL;
        if (boot->create_event(0x200, 8, installed, (void *)i, &event) ||
            ((NOTIFY_BOOT *)boot)->register_notify(&services[i], event, &registration)) {
            /* The earlier registration still owns a callback in this image. */
            log_line("W890_NATIVE_OBSERVER_PARTIAL");
            return 0;
        }
    }
    log_line("W890_NATIVE_OBSERVER_READY");
    return 0;
}

/* Offer the two unmodified 0603 service FFS files to OVMF's PI dispatcher. */
#include "vm.h"
#include "stock_services.h"

typedef struct {
    HEADER header;
    void *space_services[13];
    STATUS (*dispatch)(void);
    void *schedule, *trust;
    STATUS (*process_volume)(const void *, size_t, void **);
} DXE;
typedef struct { W890_GUID guid; void *table; } CONFIG_ENTRY;
typedef struct { SYSTEM system; size_t count; CONFIG_ENTRY *tables; } TABLES;
typedef struct {
    HEADER header;
    void *raise, *restore;
    STATUS (*allocate_pages)(uint32_t, uint32_t, size_t, uint64_t *);
} PAGE_SERVICES;
_Static_assert(offsetof(DXE, dispatch) == 0x80 && offsetof(DXE, process_volume) == 0x98, "DXE services");
_Static_assert(offsetof(TABLES, count) == 0x68, "Configuration tables");

static int same_guid(const W890_GUID *a, const W890_GUID *b) {
    const uint8_t *x = (const uint8_t *)a, *y = (const uint8_t *)b;
    for (size_t i = 0; i < sizeof(*a); ++i) if (x[i] != y[i]) return 0;
    return 1;
}

static void check_dependencies(VM *vm, const char *phase) {
    static W890_GUID required[] = {
        {0x83e72b1e,0x6842,0x407c,{0x96,0xc3,0x6b,0xde,0xe8,0x25,0x50,0x34}},
        {0xfd480a76,0xb134,0x4ef7,{0xad,0xfe,0xb0,0xe0,0x54,0x63,0x98,0x07}}
    };
    vm_status(vm, phase);
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i) {
        void *interface = NULL;
        STATUS status = vm->system->bs->locate(&required[i], NULL, &interface);
        vm_status(vm, status == 0 ? "W890_PRESENT" : status == EFI_ERROR(14) ? "W890_ABSENT" : "W890_QUERY_ERROR");
    }
}

STATUS efi_main(void *image, SYSTEM *system) {
    (void)image;
    if (!system || !system->bs || !system->out || !vm_selected()) return EFI_ERROR(3);
    VM vm;
    vm.system = system;
    check_dependencies(&vm, "W890_BEFORE_DISPATCH");
    static const W890_GUID dxe_id = {0x05ad34ba,0x6f02,0x4214,{0x95,0x2e,0x4d,0xa0,0x39,0x8e,0x2b,0xb9}};
    TABLES *tables = (TABLES *)system;
    DXE *dxe = NULL;
    for (size_t i = 0; i < tables->count; ++i) {
        if (same_guid(&tables->tables[i].guid, &dxe_id)) dxe = tables->tables[i].table;
    }
    uint64_t addr = 0;
    if (!dxe || ((PAGE_SERVICES *)system->bs)->allocate_pages(0, 4, sizeof(stock_volume)/4096, &addr) != 0) {
        vm_status(&vm, "W890_NO_VOLUME_SERVICE");
        return EFI_ERROR(3);
    }
    volatile uint8_t *buffer = (volatile uint8_t *)(uintptr_t)addr;
    for (size_t i = 0; i < sizeof(stock_volume); ++i) buffer[i] = stock_volume[i];
    void *handle = NULL;
    STATUS result = dxe->process_volume((const void *)(uintptr_t)addr, sizeof(stock_volume), &handle);
    if (result || !handle) {
        vm_status(&vm, "W890_VOLUME_REJECTED");
        return result;
    }
    vm_status(&vm, "W890_VOLUME_ACCEPTED");
    result = dxe->dispatch();
    vm_status(&vm, result == 0 ? "W890_DISPATCH_OK" : result == EFI_ERROR(14) ? "W890_DISPATCH_NOT_FOUND" : "W890_DISPATCH_ERROR");
    check_dependencies(&vm, "W890_AFTER_DISPATCH");
    vm_status(&vm, "W890_VOLUME_DONE");
    return 0;
}

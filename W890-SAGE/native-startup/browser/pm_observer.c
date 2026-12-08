/* Q35 guest experiment. Use the standard PCI Root Bridge I/O protocol to
 * configure the emulated ICH9's real ACPI timer before the existing stock
 * volume carrier submits the original board FFS files for PI dispatch. */
#define efi_main stock_dispatch
#include "../../platform/stock_volume.c"
#undef efi_main
#include "observer_mode.h"

typedef struct BRIDGE BRIDGE;
typedef STATUS (*TRANSFER)(BRIDGE *, uint32_t, uint64_t, size_t, void *);
typedef struct { TRANSFER read, write; } ACCESS;
struct BRIDGE {
    void *parent, *poll_mem, *poll_io;
    ACCESS memory, io, pci;
};
_Static_assert(offsetof(BRIDGE, io) == 0x28 && offsetof(BRIDGE, pci) == 0x38,
               "EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL");

typedef struct {
    void *set_sku, *get8, *get16, *get32, *get64, *get_ptr, *get_bool;
    size_t (*get_size)(size_t);
} LOCAL_PCD;
_Static_assert(offsetof(LOCAL_PCD, get_size) == 0x38, "EDK II PCD_PROTOCOL.GetSize");

static void field(VM *vm, const char *name, uint32_t value)
{
    static const char digits[] = "0123456789abcdef";
    char line[56];
    size_t n = 0;
    while (name[n] && n < sizeof(line) - 9) { line[n] = name[n]; ++n; }
    for (unsigned i = 0; i < 8; ++i)
        line[n++] = digits[(value >> ((7 - i) * 4)) & 15];
    line[n] = 0;
    vm_status(vm, line);
}

static STATUS sample(VM *vm, BRIDGE *bridge, uint16_t port, const char *first, const char *second)
{
    uint32_t value = 0;
    STATUS status = bridge->io.read(bridge, 2, port, 1, &value);
    if (status != 0) return status;
    field(vm, first, value);
    /* Independent of the PM timer being measured. */
    for (unsigned n = 0; n < 4000; ++n) __asm__ volatile("pause");
    status = bridge->io.read(bridge, 2, port, 1, &value);
    if (status == 0) field(vm, second, value);
    return status;
}

static int identified;

static STATUS run_guest(void *image, SYSTEM *system)
{
    static W890_GUID root_id = {0x2f707ebb, 0x4a1a, 0x11d4,
                                {0x9a,0x38,0x00,0x90,0x27,0x3f,0xc1,0x4d}};
    if (!system || !system->bs || !system->out || !vm_selected()) return EFI_ERROR(3);
    VM vm;
    vm.system = system;
    BRIDGE *bridge = NULL;
    if (system->bs->locate(&root_id, NULL, (void **)&bridge) != 0 || !bridge)
        return EFI_ERROR(14);
    const uint64_t lpc = 0x1f0000; /* PCI segment 0, bus 0, device 31, function 0 */
    uint32_t id = 0, before = 0, result = 0;
    uint8_t control = 0;
    if (bridge->pci.read(bridge, 2, lpc, 1, &id) != 0) return EFI_ERROR(7);
    field(&vm, "W890_BROWSER_LPC_", id);
    if (id != UINT32_C(0x29188086)) return EFI_ERROR(3); /* QEMU ICH9 LPC */
    identified = 1;
    static W890_GUID pcd_id = {0x11b34006,0xd85b,0x4d0a,{0xa2,0x90,0xd5,0xa5,0x71,0x31,0x0e,0xf7}};
    LOCAL_PCD *pcd = NULL;
    if (system->bs->locate(&pcd_id, NULL, (void **)&pcd) || !pcd || !pcd->get_size)
        return EFI_ERROR(14);
    /* Inspect the declared width only, using the firmware's public query. */
    field(&vm, "W890_BROWSER_PCD_TOKEN_20_SIZE_", (uint32_t)pcd->get_size(0x20));
    if (bridge->pci.read(bridge, 2, lpc + 0x40, 1, &before) != 0 ||
        bridge->pci.read(bridge, 0, lpc + 0x44, 1, &control) != 0)
        return EFI_ERROR(7);
    field(&vm, "W890_BROWSER_PM_BEFORE_", before);
    field(&vm, "W890_BROWSER_CONTROL_", control);
    if ((before & 0xff80) != 0x600 || !(control & 0x80)) return EFI_ERROR(3);
    if (sample(&vm, bridge, 0x608, "W890_BROWSER_608_BEFORE_A_", "W890_BROWSER_608_BEFORE_B_") ||
        sample(&vm, bridge, 0x508, "W890_BROWSER_508_BEFORE_A_", "W890_BROWSER_508_BEFORE_B_"))
        return EFI_ERROR(7);
    if (RELOCATE_GUEST_TIMER) {
        uint32_t target = (before & ~UINT32_C(0xff80)) | 0x500;
        if (bridge->pci.write(bridge, 2, lpc + 0x40, 1, &target) != 0)
            return EFI_ERROR(7);
    }
    if (bridge->pci.read(bridge, 2, lpc + 0x40, 1, &result) != 0)
        return EFI_ERROR(7);
    field(&vm, "W890_BROWSER_PM_AFTER_", result);
    if ((result & 0xff80) != (RELOCATE_GUEST_TIMER ? 0x500u : 0x600u))
        return EFI_ERROR(7);
    STATUS status = sample(&vm, bridge, 0x608, "W890_BROWSER_608_AFTER_A_", "W890_BROWSER_608_AFTER_B_");
    if (!status) status = sample(&vm, bridge, 0x508, "W890_BROWSER_508_AFTER_A_", "W890_BROWSER_508_AFTER_B_");
    if (!status) status = stock_dispatch(image, system);
    if (RELOCATE_GUEST_TIMER && bridge->pci.write(bridge, 2, lpc + 0x40, 1, &before) != 0)
        return EFI_ERROR(7);
    return status;
}

STATUS efi_main(void *image, SYSTEM *system)
{
    STATUS status = run_guest(image, system);
    if (status && identified) {
        VM vm;
        vm.system = system;
        field(&vm, "W890_BROWSER_EFI_ERROR_", (uint32_t)status);
        vm_status(&vm, "W890_BROWSER_ABORTED");
    }
    return status;
}

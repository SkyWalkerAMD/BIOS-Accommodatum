/* Evaluate stock Setup's DXE dependencies through the guest's Boot Services. */
#include "vm.h"
#include "setup_depex.h"

STATUS efi_main(void *image, SYSTEM *system) {
    (void)image;
    if (!system || !system->out || !system->bs || !vm_selected()) return EFI_ERROR(3);
    VM vm;
    vm.system = system;
    for (size_t i = 0; i < sizeof(protocols) / sizeof(protocols[0]); ++i) {
        void *protocol = NULL;
        STATUS status = system->bs->locate(&protocols[i], NULL, &protocol);
        char marker[] = "W890_DEP_0_ABSENT";
        marker[9] = (char)('0' + i);
        /* A marker protocol can have a NULL interface while satisfying DEPEX. */
        if (status == 0) {
            marker[11] = 'F'; marker[12] = 'O'; marker[13] = 'U';
            marker[14] = 'N'; marker[15] = 'D'; marker[16] = 0;
        } else if (status != EFI_ERROR(14)) {
            vm_status(&vm, "W890_PROBE_ERROR");
            return EFI_ERROR(7);
        }
        vm_status(&vm, marker);
    }
    vm_status(&vm, "W890_PROBE_DONE");
    return 0;
}

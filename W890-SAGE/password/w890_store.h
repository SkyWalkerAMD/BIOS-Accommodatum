/* Pro WS W890-SAGE preboot variable adapter. UEFI x64 uses the Microsoft ABI. */
#ifndef W890_SAGE_CREDENTIAL_STORE_H
#define W890_SAGE_CREDENTIAL_STORE_H

#include "password_core.h"

#define W890_CREDENTIAL_NAME u"W890SageAiTweakerCredential"
#define W890_CREDENTIAL_GUID \
    {0xf8cc3901u, 0x9791u, 0x5bd2u, {0xb9, 0x9b, 0x12, 0xf6, 0x8c, 0x6b, 0x21, 0x68}}
#define W890_CREDENTIAL_ATTRIBUTES 3u /* EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS */

typedef struct {
    uint32_t data1;
    uint16_t data2, data3;
    uint8_t data4[8];
} W890_GUID;

#if defined(__clang__) || defined(__GNUC__)
#define W890_EFIAPI __attribute__((ms_abi))
#else
#define W890_EFIAPI
#endif

typedef uint64_t (W890_EFIAPI *W890_GET_VARIABLE)(uint16_t *, W890_GUID *,
                                                  uint32_t *, size_t *, void *);
typedef uint64_t (W890_EFIAPI *W890_SET_VARIABLE)(uint16_t *, W890_GUID *,
                                                  uint32_t, size_t, void *);

typedef struct {
    AP_CORE *core;
    W890_GET_VARIABLE get_variable;
    W890_SET_VARIABLE set_variable;
    void *platform;
    AP_ENTROPY random_bytes;
    AP_NOW_MS clock_ms;
} W890_STORE;

/* Keep core and store alive for the resident Setup instance. Serialize access
 * at application TPL and provide an EFI_RNG_PROTOCOL entropy callback and a
 * monotonic millisecond clock. The return value matches ap_init().
 */
AP_API AP_STATUS w890_store_init(AP_CORE *core, W890_STORE *store,
                                 W890_GET_VARIABLE get_var, W890_SET_VARIABLE set_var,
                                 void *platform, AP_ENTROPY random_bytes,
                                 AP_NOW_MS clock_ms);

#endif

/* Fields used by this x64 test application, from the public UEFI interfaces. */
#ifndef W890_UI_EFI_H
#define W890_UI_EFI_H
#include "w890_store.h"

typedef uint64_t STATUS;
typedef void *EVENT;
typedef struct { uint64_t sig; uint32_t rev, size, crc, reserved; } HEADER;
typedef struct { uint16_t scan, ch; } KEY;
typedef struct INPUT INPUT;
struct INPUT { void *reset; STATUS (*read)(INPUT *, KEY *); EVENT wait; };
typedef struct OUTPUT OUTPUT;
struct OUTPUT { void *reset; STATUS (*print)(OUTPUT *, const uint16_t *); };
typedef void (*NOTIFY)(EVENT, void *);
typedef struct {
    HEADER hdr;
    void *memory[7];
    STATUS (*create_event)(uint32_t, size_t, NOTIFY, void *, EVENT *);
    STATUS (*set_timer)(EVENT, uint32_t, uint64_t);
    STATUS (*wait)(size_t, EVENT *, size_t *);
    void *signal;
    STATUS (*close)(EVENT);
    void *check_and_protocols[17];
    STATUS (*watchdog)(size_t, uint64_t, size_t, uint16_t *);
    void *controllers_and_handles[7];
    STATUS (*locate)(W890_GUID *, void *, void **);
} BOOT;
typedef struct {
    HEADER hdr;
    void *before_get_variable[6];
    W890_GET_VARIABLE get_variable;
    void *next_variable;
    W890_SET_VARIABLE set_variable;
} RUNTIME;
typedef struct {
    HEADER hdr;
    uint16_t *vendor;
    uint32_t revision;
    void *in_handle;
    INPUT *in;
    void *out_handle;
    OUTPUT *out;
    void *error_handle, *error;
    RUNTIME *rt;
    BOOT *bs;
} SYSTEM;
typedef struct RNG RNG;
struct RNG {
    void *info;
    STATUS (*get)(RNG *, W890_GUID *, size_t, uint8_t *);
};
#define EFI_ERROR(n) (UINT64_C(0x8000000000000000) | (n))
_Static_assert(offsetof(SYSTEM, rt) == 0x58 && offsetof(SYSTEM, bs) == 0x60, "System table");
_Static_assert(offsetof(RUNTIME, get_variable) == 0x48 && offsetof(RUNTIME, set_variable) == 0x58, "Variable services");
_Static_assert(offsetof(BOOT, create_event) == 0x50 && offsetof(BOOT, wait) == 0x60, "Timer services");
_Static_assert(offsetof(BOOT, watchdog) == 0x100 && offsetof(BOOT, locate) == 0x140, "Boot services");
#endif

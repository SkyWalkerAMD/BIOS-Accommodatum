#ifndef W890_RECORD_STORE_H
#define W890_RECORD_STORE_H

#include "runtime.h"

/* Per boot. The UEFI binding pins the two runtime service methods at bind time.
 * Both its AP_ENV and the host fixture use this same read/commit implementation.
 * active() checks the owning Setup session. alive() also works during ap_init.
 */
typedef struct {
    GETVAR get;
    SETVAR set;
    int (*alive)(void);
    int (*active)(void);
    int writing;
} W890_RECORD_STORE;

AP_READ_RESULT w890_record_read(void *store, uint8_t *out, size_t capacity,
                               size_t *length);
int w890_record_persist(void *store, const uint8_t *record, size_t length);

#endif

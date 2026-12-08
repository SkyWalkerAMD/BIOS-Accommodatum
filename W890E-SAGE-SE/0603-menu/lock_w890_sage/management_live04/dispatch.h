#ifndef W890_MANAGEMENT_DISPATCH_H
#define W890_MANAGEMENT_DISPATCH_H

#include "../password_runtime02/source/runtime.h"
#ifndef ERR
#define ERR(n) (UINT64_C(0x8000000000000000) | (n))
#endif

/* Management04 obtains these operations from its pinned native publisher
 * and observer. A browser integrating at source supplies its own equivalent
 * owner and publication context. The dispatcher never mints a ticket.
 */
typedef struct {
    void *context;
    CALLBACK original;
    int (*ready)(void *, CONFIG *);
    int (*published)(void *);
    int (*enter)(void *, void *, CONFIG *, UN, uint16_t, uint8_t, void *, UN *, uint64_t *);
    int (*valid)(void *, uint64_t);
    void (*leave)(void *, uint64_t);
} MP04_DISPATCH;

ES mp04_dispatch(const MP04_DISPATCH *, void *caller, CONFIG *, UN,
                 uint16_t, uint8_t, void *, UN *);
int mp04_provider_caller(void *address);

#endif

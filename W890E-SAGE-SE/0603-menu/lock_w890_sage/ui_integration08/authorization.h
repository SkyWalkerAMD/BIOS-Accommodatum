#ifndef W890_UI08_AUTHORIZATION_H
#define W890_UI08_AUTHORIZATION_H

#include "gate_adapter.h"
#include "../password/provider/provider.h"

typedef int (EA *UI08_OBSERVE)(void *, uint32_t, uintptr_t, uintptr_t, WG_SNAPSHOT *);

/* The two independent observations bracket the compiled provider and any
 * password prompt. Inline into n05_check so its native caller window remains
 * in the consumer that the board observer authenticates.
 */
static __attribute__((always_inline)) inline ES ui08_check_observed(
    UI08_OBSERVE observe, void *owner, uint32_t point, uintptr_t object, uintptr_t auxiliary)
{
    WG_SNAPSHOT first = {0}, last = {0};
    if (!observe(owner, point, object, auxiliary, &first)) return WG_DENIED;
    if (first.classification == W890_PROTECTED) {
        const uint32_t owned = W890_PROVIDER_READY | W890_PROVIDER_OWNED;
        const uint32_t bad = W890_PROVIDER_BUSY | W890_PROVIDER_FAULT | W890_PROVIDER_ENDED;
        const uint32_t admitted = W890_PROVIDER_GRANTED | W890_PROVIDER_DISABLED;
        uint32_t flags = w890_provider.query(&w890_provider);
        if ((flags & owned) != owned || (flags & bad)) return WG_DENIED;
        if (!(flags & admitted) && w890_provider.request(&w890_provider)) return WG_DENIED;
        flags = w890_provider.query(&w890_provider);
        if ((flags & owned) != owned || (flags & bad) || !(flags & admitted)) return WG_DENIED;
    } else if (first.classification != W890_UNPROTECTED) {
        return WG_DENIED;
    }
    if (!observe(owner, point, object, auxiliary, &last) ||
        !ap_constant_equal(&first, &last, sizeof(first))) return WG_DENIED;
    return 0;
}

#endif

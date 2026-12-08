#include "internal.h"
#include "dispatch.h"

int mp_provider_caller(void *address)
{
    uintptr_t end = (uintptr_t)address;
    return end >= 5 && w890_memory_present((void *)(end - 5), 5, 0) &&
           mp04_provider_caller(address);
}

int mp_management_scope(MP_STATE *s, uint16_t *qid, uint64_t *ticket, void **caller)
{
    if (!mp_live(s) || !s->management_busy || s->busy || s->stage != MP_PUBLISHED ||
        !s->management_ticket || !s->authority.management_valid(s->authority.context, s->management_ticket) ||
        !mp_live(s)) return 0;
    if (qid) {
        if (!w890_memory_present(qid, sizeof(*qid), 1)) return 0;
        *qid = s->management_qid;
    }
    if (ticket) {
        if (!w890_memory_present(ticket, sizeof(*ticket), 1)) return 0;
        *ticket = s->management_ticket;
    }
    if (caller) {
        if (!w890_memory_present(caller, sizeof(*caller), 1)) return 0;
        *caller = s->management_caller;
    }
    return 1;
}

static int ready(void *context, CONFIG *interface)
{
    MP_STATE *s = context;
    return mp_live(s) && interface == s->binding.config && !s->busy &&
           !s->management_busy && mp_identity(s, 1);
}

static int published(void *context)
{
    MP_STATE *s = context;
    return s->stage == MP_PUBLISHED && s->dirty == 1;
}

static int enter(void *context, void *caller, CONFIG *interface, UN action,
                 uint16_t question, uint8_t type, void *value, UN *request, uint64_t *ticket)
{
    MP_STATE *s = context;
    if (!s->authority.management_enter(s->authority.context, caller, interface, action,
                                       question, type, value, request, ticket) ||
        !mp_live(s) || !*ticket) return 0;
    s->management_busy = 1;
    s->management_ticket = *ticket;
    s->management_caller = caller;
    s->management_qid = question;
    return 1;
}

static int valid(void *context, uint64_t ticket)
{
    MP_STATE *s = context;
    return mp_live(s) && s->authority.management_valid(s->authority.context, ticket) &&
           mp_live(s) && mp_identity(s, 1);
}

static void leave(void *context, uint64_t ticket)
{
    MP_STATE *s = context;
    if (mp_live(s)) s->authority.management_leave(s->authority.context, ticket);
    s->management_ticket = 0;
    s->management_caller = 0;
    s->management_qid = 0;
    s->management_busy = 0;
}

ES EA mp_callback(CONFIG *interface, UN action, uint16_t question, uint8_t type,
                  void *value, UN *request)
{
    MP_STATE *s = mp_current;
    if (!mp_live(s)) return ERR(15);
    MP04_DISPATCH route = {s, s->original_callback, ready, published, enter, valid, leave};
    return mp04_dispatch(&route, __builtin_return_address(0), interface, action,
                         question, type, value, request);
}

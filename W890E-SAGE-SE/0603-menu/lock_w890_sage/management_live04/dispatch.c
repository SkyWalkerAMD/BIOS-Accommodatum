/* Shared ACTION and stock-callback dispatch from Management04 bridge.c. */
#include "dispatch.h"

__attribute__((noinline)) static ES call_provider(
    UN action, uint16_t question, uint8_t type, void *value, UN *request)
{
    ES status = w890_config_callback(&w890_management_config, action,
                                     question, type, value, request);
    __asm__ volatile("" ::: "memory");
    return status;
}

/* Validate the real x64 call to this image's own linked provider. */
int mp04_provider_caller(void *address)
{
    uintptr_t end = (uintptr_t)address;
    uintptr_t start = (uintptr_t)call_provider;
    if (end < start + 5 || end >= start + 128) return 0;
    const uint8_t *call = (const uint8_t *)(end - 5);
    uint32_t offset = (uint32_t)call[1] | (uint32_t)call[2] << 8 |
                      (uint32_t)call[3] << 16 | (uint32_t)call[4] << 24;
    return call[0] == 0xe8 && end + (intptr_t)(int32_t)offset == (uintptr_t)w890_config_callback;
}

ES mp04_dispatch(const MP04_DISPATCH *route, void *caller, CONFIG *interface,
                 UN action, uint16_t question, uint8_t type, void *value, UN *request)
{
    if (!route->ready(route->context, interface)) return ERR(15);
    if (question < W890_SET_QID || question > W890_VERIFY_QID)
        return route->original(interface, action, question, type, value, request);
    if (!route->published(route->context)) return ERR(15);
    if (action > 1 || type != 10) return ERR(3);

    uint64_t ticket = 0;
    if (!route->enter(route->context, caller, interface, action, question,
                      type, value, request, &ticket) || !ticket)
        return ERR(15);
    ES status = ERR(15);
    if (route->valid(route->context, ticket))
        status = call_provider(action, question, type, value, request);
    int valid = route->valid(route->context, ticket);
    route->leave(route->context, ticket);
    return valid ? status : ERR(15);
}

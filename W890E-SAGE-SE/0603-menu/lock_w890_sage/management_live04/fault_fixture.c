/* Windows host test only. The release archive contains identity.c instead.
 * Only the outer owner, HII database, allocations and notification replies
 * are modelled. Publication, restoration and the board package builder are
 * pulled from exactly the library under test.
 */
#include "internal.h"

enum { ALLOCATE, RELEASE, EXPORT, UPDATE, WINDOW, IDENTITY, ACCEPT, RESTORED };
typedef uint64_t (EA *FIXTURE_IO)(unsigned, uintptr_t, uintptr_t);
static FIXTURE_IO io;
static MP_STATE state;
static HII database;
MP_STATE *mp_current;

int mp_live(MP_STATE *s)
{
    return s == &state && s == mp_current && s->revision == MP_REVISION && !s->ended;
}

int mp_window(MP_STATE *s, uint64_t ticket)
{
    return mp_live(s) && ticket == 0x0603 && io(WINDOW, 0, 0) == 1;
}

int mp_identity(MP_STATE *s, int bridge)
{
    return mp_live(s) && io(IDENTITY, (uintptr_t)bridge, 0) == 1;
}

uint8_t *mp_alloc(MP_STATE *s, uint64_t ticket, UN n)
{
    if (!n || n > MP_MAX_PACKAGE || !mp_window(s, ticket)) return 0;
    return (uint8_t *)(uintptr_t)io(ALLOCATE, n, 0);
}

void mp_free(MP_STATE *s, void *memory)
{
    if (memory && mp_window(s, s->active_window)) io(RELEASE, (uintptr_t)memory, 0);
}

uint8_t *mp_export(MP_STATE *s, uint64_t ticket, UN *n)
{
    *n = 0;
    if (!mp_window(s, ticket)) return 0;
    return (uint8_t *)(uintptr_t)io(EXPORT, (uintptr_t)n, 0);
}

static ES EA update(HII *db, HANDLE hii, void *data)
{
    if (db != &database || hii != &state || !data || !mp_window(&state, state.active_window))
        return ERR(15);
    return io(UPDATE, (uintptr_t)data, mp_u32((uint8_t *)data + 16));
}

static int EA publication(void *context, uint64_t ticket, const uint16_t ids[6], const uint8_t digest[32])
{
    return context == &state && mp_window(&state, ticket) && io(ACCEPT, (uintptr_t)ids, (uintptr_t)digest);
}

static int EA restoration(void *context, uint64_t ticket)
{
    return context == &state && mp_window(&state, ticket) && io(RESTORED, 0, 0);
}

__declspec(dllexport) void native_fixture_bind(FIXTURE_IO callback)
{
    memset(&state, 0, sizeof(state));
    io = callback;
    mp_current = &state;
    database.update_list = update;
    state.revision = MP_REVISION;
    state.stage = MP_BOUND;
    state.binding.database = &database;
    state.binding.hii = &state;
    state.authority.context = &state;
    state.authority.publication_finished = publication;
    state.authority.restoration_finished = restoration;
}

__declspec(dllexport) int native_fixture_call(unsigned operation)
{
    switch (operation) {
    case 1: return mp_publish(&state, 0x0603);
    case 2: return mp_rollback(&state, 0x0603);
    case 3: return mp_dispose(&state, 0x0603);
    default: return MP_INVALID;
    }
}

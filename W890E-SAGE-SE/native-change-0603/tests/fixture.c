/* Host-only devices and session data around the original two Setup routines. */
#include "change.h"
#include "password_runtime02/source/record_store.h"
#include "profile.h"

extern ES EA native_register(uint16_t, W890_SETUP_HANDLER);
extern ES EA native_dispatch(CONFIG *, UN, uint16_t, uint8_t, void *, UN *);
extern ES EA tse_forward(HANDLE, uint16_t, uint8_t, void *, UN);
typedef int (*MEMORY_PROBE)(const void *, size_t, int);
void test_console_start(MEMORY_PROBE);

struct LIST_HEAD { void *first, *last; } native_head = {&native_head, &native_head};
const W890_SETUP_REQUEST *native_current;
uint8_t native_in_fixed;
static int hii, other_hii;
HANDLE native_hii = &hii;
uint8_t tse_busy, tse_in_callback, tse_pending;
UN tse_action;
static uint32_t empty_catalog;
void *tse_catalog = &empty_catalog, *tse_cache = &empty_catalog, *tse_ids = &empty_catalog;
static uint64_t pool[4];
static int allocation_enabled, allocated;
static ES EA allocate(uint32_t kind, UN size, void **out)
{
    if (!allocation_enabled || allocated || kind != 4 || size != sizeof(pool) || !out)
        return ERR(9);
    *out = pool;
    allocated = 1;
    return 0;
}
static BS boot_services = {.allocate_pool = allocate};
BS *native_bs = &boot_services;
static W890_MENU_PAGE selected;
static uint64_t login = 1;
static W890_RECORD_STORE store;
static uint32_t registration_checks;
static CALLBACK fixed_control;
static int extract_identity, route_identity;
static CONFIG config = {.extract = &extract_identity, .callback = native_dispatch};
static HANDLE package_driver = &extract_identity;
static unsigned driver_lookups, protocol_lookups;
static int lookup_failure;
static ES EA get_driver(HII *db, HANDLE handle, HANDLE *driver);
static HII database = {.get_driver = get_driver};
HII *tse_database = &database;
static ES EA get_driver(HII *db, HANDLE handle, HANDLE *driver)
{
    if (db != &database || handle != &hii || !driver || lookup_failure == 1) return ERR(14);
    ++driver_lookups;
    *driver = package_driver;
    return 0;
}
static ES EA handle_protocol(HANDLE driver, GUID *guid, void **out)
{
    static const GUID access = {0x330d4706,0xf2a0,0x4e4f,{0xa3,0x69,0xb6,0x6f,0xa8,0xd5,0x43,0x85}};
    if (driver != package_driver || !guid || memcmp(guid, &access, sizeof(access)) ||
        !out || lookup_failure == 2) return ERR(14);
    ++protocol_lookups;
    *out = &config;
    return 0;
}
static ES EA unused_route(CONFIG *self, C16 *input, C16 **progress)
{
    (void)self; (void)input; (void)progress;
    return ERR(3);
}
static int EA visit(void *context, W890_MENU_PAGE *page, uint64_t *id)
{
    if (context != &route_identity) return 0;
    *page = selected;
    *id = login;
    return 1;
}
static int EA profile(void) { return w890_profile_matches(setup_sha, tse_sha); }
static int EA application(void) { return 1; }
static int EA writable(void *p, size_t n) { return w890_memory_present(p, n, 1); }
static ES EA duplicate_handler(const W890_SETUP_REQUEST *req) { (void)req; return ERR(15); }

/* Terminal callback for fixed OEM question IDs. This unit does not run the
 * OEM password editor or ask the user for an actual platform credential.
 */
ES EA fixture_stock_handler(HANDLE h, UN one, UN zero, uint16_t qid)
{
    const W890_SETUP_REQUEST *q = native_current;
    if (!q || h != native_hii || one != 1 || zero || q->question != qid || !native_in_fixed)
        return ERR(15);
    return fixed_control(q->owner, q->action, q->question, q->type, q->value, q->request);
}

__declspec(dllexport) int test_start(MEMORY_PROBE probe, GETVAR get, SETVAR set,
                                    AP_ENTROPY entropy, AP_NOW_MS now, CALLBACK original)
{
    test_console_start(probe);
    config.route = unused_route;
    boot_services.handle_protocol = handle_protocol;
    fixed_control = original;
    W890_SETUP_OWNER setup = {&database, &boot_services, &hii, &config,
                              native_register, 0, &route_identity};
    if (w890_register_password_change(&setup) == ERR(2))
        registration_checks |= 1;
    setup.visit = visit;
    if (w890_register_password_change(&setup) == ERR(9) &&
        native_head.first == &native_head && native_head.last == &native_head)
        registration_checks |= 2;
    allocation_enabled = 1;
    if (w890_register_password_change(&setup))
        return -1;
    if (w890_register_password_change(&setup) == 0 &&
        native_register(W890_SET_QID, duplicate_handler) == ERR(3) &&
        native_register(W890_SET_QID, 0) == ERR(2))
        registration_checks |= 4;
    store = (W890_RECORD_STORE){.get = get, .set = set, .alive = w890_runtime_alive,
                               .active = w890_runtime_active};
    AP_ENV env = {&store, w890_record_read, w890_record_persist, entropy, now};
    W890_HOST owner = {1, sizeof(owner), profile, application, w890_menu_owner_caller,
                       w890_menu_owner_active, writable, w890_console_prompt, w890_menu_authorize};
    return w890_provider_initialize(&env, &owner, setup_sha, tse_sha);
}

__declspec(dllexport) void test_page(uint16_t form, uint64_t gen, uint8_t manage, int ours)
{
    selected.hii = ours ? &hii : &other_hii;
    selected.form = form;
    selected.generation = gen;
    selected.can_manage = manage;
    selected.question = 0;
    memcpy(selected.formset, formset, sizeof(formset));
}
__declspec(dllexport) void test_login(uint64_t id) { login = id; }
__declspec(dllexport) void test_fail_lookup(int which) { lookup_failure = which; }
__declspec(dllexport) unsigned test_lookup_pairs(void)
{
    return driver_lookups == protocol_lookups ? driver_lookups : 0;
}
__declspec(dllexport) void test_select(uint16_t qid) { selected.question = qid; }
__declspec(dllexport) CONFIG *test_config(void) { return &config; }
__declspec(dllexport) uint32_t test_registration(void) { return registration_checks; }
__declspec(dllexport) uint32_t test_flags(void) { return w890_provider.query(&w890_provider); }
__declspec(dllexport) int test_routing_intact(void)
{
    return config.callback == native_dispatch && config.route == unused_route &&
           config.extract == &extract_identity && !native_in_fixed && !native_current &&
           !tse_busy && !tse_in_callback && !tse_action;
}
__declspec(dllexport) ES test_action(UN action, uint16_t qid, uint8_t type, void *value, UN *out)
{
    if (qid == W890_SET_QID)
        return tse_forward(native_hii, qid, type, value, action);
    return config.callback(&config, action, qid, type, value, out);
}
__declspec(dllexport) ES test_other_owner(void)
{
    CONFIG other = config;
    UN out = 0;
    return other.callback(&other, 0, W890_SET_QID, 10, 0, &out);
}

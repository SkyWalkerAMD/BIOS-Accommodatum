/* Host-only browser observer, original callback and UEFI variable-service
 * wiring. Password decisions are made by the compiled board components. */
#include "../../lock_w890_sage/menu_flow/menu.h"
#include "../../lock_w890_sage/password_runtime02/source/record_store.h"
#include "../../lock_w890_sage/password_runtime02/source/runtime.h"

typedef int (*MEMORY_PROBE)(const void *, size_t, int);
void test_console_start(MEMORY_PROBE);
static CONFIG config;
static int hii_handle, different_hii_handle;
static W890_MENU_PAGE selected;
static W890_RECORD_STORE store;
/* Stock 0603 profile digests and formset in UEFI byte order. The policy
 * compiled into the implementation checks both digests at initialization. */
static const uint8_t setup_sha[32] = {
    0xc1,0xcf,0x9d,0x75,0x5c,0x2e,0xa0,0x43,0xd4,0x4f,0x19,0xfd,0xf4,0x00,0x9c,0xf8,
    0xb1,0x2b,0x03,0xf8,0x5e,0x89,0x39,0x03,0x4d,0xe1,0x9e,0xe1,0x82,0x51,0xb7,0x2e};
static const uint8_t tse_sha[32] = {
    0x43,0xf8,0x0b,0xf7,0x38,0xe0,0xb1,0x10,0x14,0x31,0xb7,0x31,0x9a,0x8a,0x9c,0x00,
    0x60,0x65,0x5e,0x70,0x8f,0x22,0xf5,0xb6,0x37,0x96,0x20,0xae,0xe8,0x62,0xe6,0xfe};
static const uint8_t setup_formset[16] = {
    0x4a,0x10,0x59,0x7b,0x0d,0xc0,0x58,0x41,0x87,0xff,0xf0,0x4d,0x63,0x96,0xa9,0x15};

static int EA observe(void *context, W890_MENU_PAGE *page) {
    if (context != &config || !page) return 0;
    *page = selected;
    return 1;
}

static int EA profile(void) { return w890_profile_matches(setup_sha, tse_sha); }
static int EA application_tpl(void) { return 1; }
static int EA writable(void *ptr, size_t size) { return w890_memory_present(ptr, size, 1); }

static ES EA original_extract(CONFIG *self, C16 *input, C16 **progress, C16 **results) {
    (void)self; (void)input; (void)progress; (void)results;
    return ERR(3);
}
static ES EA original_route(CONFIG *self, C16 *input, C16 **progress) {
    (void)self; (void)input; (void)progress;
    return ERR(3);
}

__declspec(dllexport) int test_start(MEMORY_PROBE probe, GETVAR get, SETVAR set,
                                    AP_ENTROPY entropy, AP_NOW_MS now, CALLBACK original) {
    test_console_start(probe);
    config.extract = (void *)original_extract;
    config.route = original_route;
    config.callback = w890_menu_callback;
    if (!w890_menu_bind(&config, &hii_handle, original, observe, &config)) return -1;
    store.get = get;
    store.set = set;
    store.alive = w890_runtime_alive;
    store.active = w890_runtime_active;
    AP_ENV environment = {&store, w890_record_read, w890_record_persist, entropy, now};
    W890_HOST owner = {1, sizeof(owner), profile, application_tpl,
                       w890_menu_owner_caller, w890_menu_owner_active, writable,
                       w890_console_prompt, w890_menu_authorize};
    return w890_provider_initialize(&environment, &owner, setup_sha, tse_sha);
}

__declspec(dllexport) void test_page(uint16_t form, uint64_t generation,
                                    uint8_t can_manage, int our_package) {
    selected.hii = our_package ? &hii_handle : &different_hii_handle;
    selected.form = form;
    selected.generation = generation;
    memcpy(selected.formset, setup_formset, sizeof(selected.formset));
    selected.can_manage = can_manage;
    selected.question = 0;
}

__declspec(dllexport) void test_select(uint16_t question) { selected.question = question; }
__declspec(dllexport) CONFIG *test_config(void) { return &config; }
__declspec(dllexport) int test_routing_intact(void) {
    return config.extract == (void *)original_extract && config.route == original_route;
}
__declspec(dllexport) uint32_t test_flags(void) { return w890_provider.query(&w890_provider); }
__declspec(dllexport) ES test_action(UN action, uint16_t question, uint8_t type,
                                    void *value, UN *request) {
    return config.callback(&config, action, question, type, value, request);
}

/* QEMU TCG only. OVMF supplies the HII database, Boot Services, RNG, GOP
 * and persistent variable services. Login, selection and key input are scripted.
 */
#include "change.h"
#include "profile.h"
#include "guest-input.h"

extern ES EA native_register(uint16_t, W890_SETUP_HANDLER);
extern ES EA native_dispatch(CONFIG *, UN, uint16_t, uint8_t, void *, UN *);
extern ES EA tse_forward(HANDLE, uint16_t, uint8_t, void *, UN);
extern const uint8_t test_package[];
typedef ES (EA *NEW_LIST)(HII *, const void *, HANDLE, HANDLE *);
typedef ES (EA *GET_STRING)(STRINGS *, const char *, HANDLE, uint16_t, C16 *, UN *, void **);
struct LIST_HEAD { void *first, *last; } native_head = {&native_head, &native_head};
const W890_SETUP_REQUEST *native_current;
uint8_t native_in_fixed, tse_busy, tse_in_callback, tse_pending;
UN tse_action;
static uint32_t no_entries;
void *tse_catalog = &no_entries, *tse_cache = &no_entries, *tse_ids = &no_entries;
HANDLE native_hii;
BS *native_bs;
HII *tse_database;
static CONFIG config = {.callback = native_dispatch};
static W890_MENU_PAGE selected;
static ST table;
static INPUT input;
static const char *keys;

#ifdef W890_EXISTING_ENROLLMENT
static RT observed_runtime;
static SETVAR real_set;
static unsigned writes;
static ES EA count_set(C16 *name, GUID *guid, uint32_t attributes, UN length, void *data)
{
    ++writes;
    if (!name || !guid) return ERR(2);
    UN i = 0;
    while (name[i] && name[i] == w890_credential_name[i]) ++i;
    if (name[i] != w890_credential_name[i] ||
        memcmp(guid, &w890_credential_guid, sizeof(*guid)) || attributes != 3 ||
        !data || length != AP_RECORD_BYTES || !ap_record_valid(data, length)) return ERR(2);
    return real_set(name, guid, attributes, length, data);
}
#endif

static void log_line(const char *s)
{
    while (*s) {
        __asm__ volatile("outb %0,%1" :: "a"((uint8_t)*s), "Nd"((uint16_t)0x402));
        ++s;
    }
}
static void stop(unsigned code)
{
    __asm__ volatile("outl %0,%1" :: "a"(code), "Nd"((uint16_t)0xf4));
    for (;;) __asm__ volatile("hlt");
}
static void check(int condition, const char *message)
{
    log_line(condition ? "PASS " : "FAIL ");
    log_line(message);
    log_line("\n");
    if (!condition) stop(0x11);
}
static int is_tcg(void)
{
    uint32_t a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0x40000000), "c"(0));
    return a >= 0x40000000 && b == 0x54474354 && c == 0x43544743 && d == 0x47435447;
}
ES EA fixture_stock_handler(HANDLE h, UN a, UN b, uint16_t id)
{
    (void)h; (void)a; (void)b; (void)id;
    check(0, "Unexpected fixed OEM control reached by private action");
    return ERR(3);
}
static int EA observe(void *context, W890_MENU_PAGE *out, uint64_t *login)
{
    if (context != &selected) return 0;
    *out = selected;
    *login = 1;
    return 1;
}
static ES EA read_key(INPUT *self, KEY *key)
{
    if (self != &input || !keys || !*keys) return ERR(7);
    key->ch = (uint8_t)*keys++;
    key->scan = key->ch == 27 ? 0x17 : 0;
    return 0;
}
static int EA profile(void) { return w890_profile_matches(setup_sha, tse_sha); }
static int EA application(void)
{
    UN old = native_bs->raise_tpl(31);
    native_bs->restore_tpl(old);
    return old == 4;
}
static int EA writable(void *p, size_t len) { return w890_memory_present(p, len, 1); }
static uint32_t package_size(const uint8_t *p)
{
    return p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}
static void publish(HANDLE image)
{
    GUID db_guid = {0xef9fc172,0xa1b2,0x4693,{0xb3,0x27,0x6d,0x32,0xfc,0x41,0x60,0x42}};
    GUID strings_guid = {0x0fd96974,0x23aa,0x4cdc,{0xb9,0xcb,0x98,0xd1,0x77,0x50,0x32,0x2a}};
    GUID access = {0x330d4706,0xf2a0,0x4e4f,{0xa3,0x69,0xb6,0x6f,0xa8,0xd5,0x43,0x85}};
    STRINGS *strings = 0;
    check(!native_bs->locate_protocol(&db_guid, 0, (void **)&tse_database) &&
          !native_bs->locate_protocol(&strings_guid, 0, (void **)&strings) &&
          !native_bs->install_protocol(&image, &access, 0, &config), "OVMF installs owner's ConfigAccess");
    check(!((NEW_LIST)tse_database->new_list)(tse_database, test_package, image, &native_hii) && native_hii,
          "NewPackageList publishes the single-action 0603 HII package");
    UN size = 0;
    uint8_t *exported = 0;
    check(tse_database->export_list(tse_database, native_hii, &size, 0) == ERR(5) &&
          size >= 20 + package_size(test_package + 20) && size <= 3*1024*1024 &&
          !native_bs->allocate_pool(4, size, (void **)&exported), "Size and allocate real HII export");
    check(!tse_database->export_list(tse_database, native_hii, &size, exported) &&
          !memcmp(exported, test_package, 16) && !memcmp(exported + 20, test_package + 20,
          package_size(test_package + 20)), "Exported owner and complete Security forms match the build");
    native_bs->free_pool(exported);
    C16 label[64] = {0};
    size = sizeof(label);
    check(!((GET_STRING)strings->get_string)(strings, "en-US", native_hii, 0x140f, label, &size, 0) &&
          size == sizeof(L"Ai Tweaker Password") && !memcmp(label, L"Ai Tweaker Password", size),
          "GetString resolves Ai Tweaker Password from the installed HII handle");
}
static ES protected_visit(const char *script)
{
    selected.question = 0;
    selected.form = 0x2713;
    selected.can_manage = 0;
    keys = script;
    return w890_menu_open();
}
ES EA efi_main(HANDLE image, ST *st)
{
    if (!is_tcg()) return ERR(3);
    table = *st;
    input = *st->in;
    input.read = read_key;
    table.in = &input;
    native_bs = st->bs;
    publish(image);
    uint8_t record[AP_RECORD_BYTES];
    UN n = sizeof(record);
    uint32_t attrs = 0;
    ES status = st->rt->get_variable(w890_credential_name, &w890_credential_guid, &attrs, &n, record);
#ifdef W890_EXISTING_ENROLLMENT
    check(!status && n == sizeof(record) && attrs == 3 && ap_record_valid(record, n),
          "Existing private variable read from the preceding boot");
    uint64_t generation;
    memcpy(&generation, record + 24, sizeof(generation));
    int first = generation == 1;
    check(first || generation == 2, "Existing credential generation is valid for this phase");
    observed_runtime = *st->rt;
    real_set = st->rt->set_variable;
    observed_runtime.set_variable = count_set;
    table.rt = &observed_runtime;
#else
    int first = status == ERR(14);
    if (first) {
        check(!st->rt->set_variable(w890_credential_name, &w890_credential_guid, 3, sizeof(seed_a),
                                    (void *)seed_a), "Test precondition installs existing A in private OVMF VARS");
    } else {
        check(!status && n == sizeof(record) && attrs == 3 && ap_record_valid(record, n) && record[24] == 2,
              "Cold GetVariable reads the saved generation-2 credential");
    }
#endif
    W890_SETUP_OWNER owner = {tse_database, native_bs, native_hii, &config, native_register, observe, &selected};
    check(!w890_register_password_change(&owner), "Setup registrar installs the handler using the real HII owner");
    W890_HOST host = {1, sizeof(host), profile, application, w890_menu_owner_caller, w890_menu_owner_active,
                      writable, w890_console_prompt, w890_menu_authorize};
    check(w890_runtime_bind(&table, &host, setup_sha, tse_sha) == AP_OK &&
          w890_password_core.mode == AP_MODE_ENABLED, "Runtime02 binds real EFI variable services");
    selected.hii = native_hii;
    selected.generation = 1;
    memcpy(selected.formset, formset, sizeof(formset));
    if (first) {
#ifdef W890_EXISTING_ENROLLMENT
        check(!protected_visit(TEST_A "\r") && !*keys && !writes,
              "Existing menu enrollment authorizes A on a fresh component visit");
#endif
        selected.form = 0x271d;
        selected.question = W890_SET_QID;
        selected.can_manage = 1;
        uint64_t value = 0;
        keys = TEST_A "\r" TEST_B "\r" TEST_B "\r!";
        check(!tse_forward(native_hii, W890_SET_QID, 10, &value, 0) && !*keys,
              "AMITSE resolves ConfigAccess and Setup dispatches current A, new B, confirmation B");
        n = sizeof(record);
        check(!st->rt->get_variable(w890_credential_name, &w890_credential_guid, &attrs, &n, record) &&
              attrs == 3 && n == sizeof(record) && ap_record_valid(record, n) &&
              !memcmp(record, w890_password_core.record, n) && record[24] == 2,
              "Independent EFI GetVariable matches every newly committed byte");
        check(!tse_forward(native_hii, W890_SET_QID, 10, &value, 1) && !*keys,
              "Stock AMITSE CHANGED completes with no additional input");
    }
    check(protected_visit(TEST_A "\r!") == ERR(15) && !*keys, "Ai Tweaker visit rejects A");
    check(!native_bs->stall(6500000), "Real firmware retry interval elapsed");
    check(!protected_visit(TEST_B "\r") && !*keys, "Fresh Ai Tweaker visit accepts B");
#ifdef W890_EXISTING_ENROLLMENT
    check(writes == (unsigned)first, "One private SetVariable on change and none on the verification boot");
#endif
    log_line(first ? "END change\n" : "END cold\n");
    stop(0x10);
    return ERR(7);
}

/* QEMU/TCG guest for the W790E 1904 readback. OVMF loads and starts the
 * delivered Provider. Only its public credential core runs on this fixture's
 * AP_CORE. The Provider's production protocol, owner and data stay separate. */
#include "efi.h"
#include "password_core.h"
#include "readback_inputs.h"

extern const uint8_t readback_provider[];
static GUID loaded_guid = {0x5b1b31a1,0x9562,0x11d2,{0x8e,0x3f,0,0xa0,0xc9,0x69,0x72,0x3b}};
static GUID private_guid = {0x39b4be19,0x1c2c,0x47d7,{0x88,0xd2,0xaa,0x7c,0x3f,0x23,0x49,0x12}};
static C16 private_name[] = L"W790EReadbackCoreTest";
static ST *system_table;
static uint8_t *provider_base;
static AP_CORE core;
static unsigned writes, salt_index;
static int reject_write;
static uint64_t fixture_clock;

/* The host only emits the listed ap_* RVAs once the full Provider and its
 * link map are reproduced byte for byte from the original objects. */
#define CORE(name) ((__typeof__(&name))(provider_base + RVA_##name))

static int is_tcg(void) {
    uint32_t a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0x40000000u), "c"(0));
    return b == 0x54474354 && c == 0x43544743 && d == 0x47435447;
}

static void log_text(const char *text) {
    while (*text) __asm__ volatile("outb %0,%1" :: "a"((uint8_t)*text++), "Nd"((uint16_t)0x402));
}

static void finish(unsigned value) {
    __asm__ volatile("outl %0,%1" :: "a"(value), "Nd"((uint16_t)0xf4));
    for (;;) __asm__ volatile("hlt");
}

static void check(int ok, const char *label) {
    log_text(ok ? "READBACK PASS " : "READBACK FAIL ");
    log_text(label);
    log_text("\n");
    if (!ok) finish(0x11);
}

static int equal(const uint8_t *left, const uint8_t *right, size_t count) {
    for (size_t i = 0; i < count; ++i)
        if (left[i] != right[i]) return 0;
    return 1;
}

static AP_READ_RESULT read_record(void *ctx, uint8_t *out, size_t capacity, size_t *length) {
    (void)ctx;
    UN size = capacity;
    uint32_t attrs = 0;
    ES status = system_table->rt->get_variable(private_name, &private_guid, &attrs, &size, out);
    *length = status == ERR(14) ? 0 : size;
    if (status == ERR(14)) return AP_READ_NOT_FOUND;
    return status == 0 && attrs == 3 && size == AP_RECORD_BYTES ? AP_READ_OK : AP_READ_ERROR;
}

static int persist_record(void *ctx, const uint8_t *data, size_t size) {
    (void)ctx;
    uint8_t copy[AP_RECORD_BYTES], before[AP_RECORD_BYTES];
    size_t bytes = 0;
    if (reject_write)
        check(read_record(0, before, sizeof(before), &bytes) == AP_READ_OK && bytes == sizeof(before),
              "OVMF read current record before refused write");
    ES status = system_table->rt->set_variable(private_name, &private_guid, reject_write ? 7 : 3, size, (void *)data);
    if (reject_write) {
        reject_write = 0;
        check(status == ERR(2), "OVMF refused the attempted attribute change on the private variable");
        check(read_record(0, copy, sizeof(copy), &bytes) == AP_READ_OK && bytes == sizeof(before) &&
              equal(copy, before, bytes), "OVMF returned the same record after refusing the change");
        return 1;
    }
    check(status == 0 && read_record(0, copy, sizeof(copy), &bytes) == AP_READ_OK &&
          bytes == size && equal(data, copy, bytes), "OVMF persisted and returned the exact record");
    ++writes;
    return 0;
}

/* Each run uses independent random fixture salts from the host CSPRNG. */
static int entropy(void *ctx, uint8_t *out, size_t n) {
    (void)ctx;
    if (n != AP_SALT_BYTES || salt_index >= sizeof(test_salts) / sizeof(test_salts[0])) return 1;
    for (size_t i = 0; i < n; ++i) out[i] = test_salts[salt_index][i];
    ++salt_index;
    return 0;
}

static int now(void *ctx, uint64_t *value) {
    (void)ctx;
    *value = fixture_clock;
    return 0;
}

static uint64_t reenter(void) {
    CORE(ap_session_end)(&core);
    check(!CORE(ap_can_enter)(&core), "ended core session has no entry permission");
    uint64_t session = CORE(ap_session_begin)(&core);
    check(session && !CORE(ap_can_enter)(&core), "new core session requires authentication");
    return session;
}

static void reject_a_accept_b(uint64_t session) {
    check(CORE(ap_unlock)(&core, session, test_a, sizeof(test_a)) == AP_DENIED &&
          !CORE(ap_can_enter)(&core), "A denied after change");
    fixture_clock += AP_RETRY_DELAY_MS;
    check(CORE(ap_unlock)(&core, session, test_b, sizeof(test_b)) == AP_OK &&
          CORE(ap_can_enter)(&core), "B accepted after change");
}

static void enroll_and_change(uint64_t session) {
    check(CORE(ap_can_enter)(&core), "absent record allows default entry");
    check(CORE(ap_set_password)(&core, session, 0, 0, test_a, sizeof(test_a)) == AP_OK &&
          writes == 1 && !CORE(ap_can_enter)(&core), "first enrollment of A commits and locks");
    session = reenter();
    check(CORE(ap_unlock)(&core, session, test_a, sizeof(test_a)) == AP_OK &&
          CORE(ap_can_enter)(&core), "A accepted after reentry");
    check(CORE(ap_set_password)(&core, session, test_b, sizeof(test_b), test_b, sizeof(test_b)) == AP_DENIED &&
          writes == 1, "wrong current password rejected without write");
    check(CORE(ap_cancel)(&core, session) == AP_CANCELLED && writes == 1, "core cancellation preserved A");
    fixture_clock += AP_RETRY_DELAY_MS;
    reject_write = 1;
    check(CORE(ap_set_password)(&core, session, test_a, sizeof(test_a), test_b, sizeof(test_b)) == AP_STORAGE_FAILED &&
          writes == 1 && !reject_write, "core reported the refused change");
    session = reenter();
    check(CORE(ap_unlock)(&core, session, test_a, sizeof(test_a)) == AP_OK &&
          CORE(ap_can_enter)(&core), "A still accepted after refused change");
    check(CORE(ap_set_password)(&core, session, test_a, sizeof(test_a), test_b, sizeof(test_b)) == AP_OK &&
          writes == 2 && !CORE(ap_can_enter)(&core), "authorized A to B change commits and locks");
    reject_a_accept_b(reenter());
}

ES EA efi_main(HANDLE image, ST *st) {
    if (!is_tcg()) return ERR(3);
    system_table = st;
    st->bs->set_watchdog(0, 0, 0, 0);
    HANDLE provider = 0;
    LOADED *loaded = 0;
    check(st->bs->load_image(0, image, 0, (void *)readback_provider, PROVIDER_BYTES, &provider) == 0 &&
          provider, "UEFI LoadImage loaded the extracted Provider");
    check(st->bs->start_image(provider, 0, 0) == 0, "UEFI StartImage started the extracted Provider");
    check(st->bs->handle_protocol(provider, &loaded_guid, (void **)&loaded) == 0 && loaded &&
          loaded->image_base && loaded->image_size == PROVIDER_IMAGE_SIZE, "UEFI returned the loaded Provider extent");
    provider_base = loaded->image_base;
    AP_ENV env = {0, read_record, persist_record, entropy, now};
    AP_STATUS state = CORE(ap_init)(&core, &env);
    uint64_t session = CORE(ap_session_begin)(&core);
    check(session != 0, "core began a new session");
    if (state == AP_UNCONFIGURED && core.mode == AP_MODE_UNCONFIGURED) {
        log_text("READBACK PHASE 1\n");
        enroll_and_change(session);
    } else if (state == AP_OK && core.mode == AP_MODE_ENABLED) {
        log_text("READBACK PHASE 2\n");
        check(!CORE(ap_can_enter)(&core), "fresh process reloads enabled credential locked");
        reject_a_accept_b(session);
        check(CORE(ap_clear_password)(&core, session, test_b, sizeof(test_b)) == AP_OK &&
              writes == 1 && CORE(ap_can_enter)(&core), "authorized clear by B restores entry");
    } else if (state == AP_OK && core.mode == AP_MODE_DISABLED) {
        log_text("READBACK PHASE 3\n");
        check(!writes && CORE(ap_can_enter)(&core), "fresh process reloads cleared credential and allows entry");
    } else {
        check(0, "unexpected persistent credential state");
    }
    log_text("READBACK COMPLETE\n");
    finish(0x10);
    return 0;
}

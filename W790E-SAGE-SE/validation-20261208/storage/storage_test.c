/* Host-only NATIVE12 storage tests. Both runtime service calls use this process's memory. */
#include "provider.h"

enum storage_behavior {
    NORMAL_WRITE, CLEAN_REFUSAL, WRITE_THEN_ERROR, SUCCESS_WITHOUT_WRITE,
    POST_WRITE_READ_ERROR, PRE_WRITE_READ_DISAGREES
};

typedef struct {
    uint32_t status, mode, active, unlocked, writes, reads, original_intact, old_authenticates;
} Result;

AP_CORE password_core;
ST *system_table;
int boot_services_ended;
static GUID credential_guid = {0x750e9d9d, 0xf2d8, 0x4e14, {0x9b,0x53,0x89,0x23,0xa7,0x19,0x04,0x61}};
static C16 credential_name[] = L"AiTweakerPassword1904";
static SETVAR persist_variable;
static uint8_t stored[AP_RECORD_BYTES];
static int present;
static unsigned reads, writes;
static enum storage_behavior behavior;

void *memcpy(void *dst, const void *src, size_t n) {
    for (size_t i = 0; i < n; ++i) ((uint8_t *)dst)[i] = ((const uint8_t *)src)[i];
    return dst;
}
void *memset(void *dst, int value, size_t n) {
    for (size_t i = 0; i < n; ++i) ((uint8_t *)dst)[i] = (uint8_t)value;
    return dst;
}

static ES EA get_test_variable(C16 *name, GUID *guid, uint32_t *attr, UN *n, void *out) {
    ++reads;
    if (name != credential_name || guid != &credential_guid) return ERR(2);
    if (!present) return ERR(14);
    if (*n < sizeof(stored)) return ERR(5);
    if (behavior == POST_WRITE_READ_ERROR && writes) return ERR(7);
    *attr = 3;
    *n = sizeof(stored);
    memcpy(out, stored, sizeof(stored));
    if (behavior == PRE_WRITE_READ_DISAGREES) ((uint8_t *)out)[0] ^= 1;
    return 0;
}

static ES EA set_test_variable(C16 *name, GUID *guid, uint32_t attr, UN n, void *data) {
    ++writes;
    if (name != credential_name || guid != &credential_guid || attr != 3 || n != sizeof(stored))
        return ERR(2);
    if (behavior == CLEAN_REFUSAL) return ERR(7);
    if (behavior == SUCCESS_WITHOUT_WRITE) return 0;
    memcpy(stored, data, n);
    present = 1;
    return behavior == WRITE_THEN_ERROR ? ERR(7) : 0;
}

int platform_session_owned(void) { return password_core.active; }
void provider_fault(void) { ap_fault(&password_core); }
void audit(uint32_t code, uint64_t value) { (void)code; (void)value; }

#include "storage-functions.inc"

/* The deterministic inputs only initialize the throwaway in-memory fixture. */
static int test_entropy(void *ctx, uint8_t *out, size_t n) {
    (void)ctx;
    for (size_t i = 0; i < n; ++i) out[i] = (uint8_t)(i + 1);
    return 0;
}
static int test_clock(void *ctx, uint64_t *ms) { (void)ctx; *ms = 100; return 0; }

__declspec(dllexport) int run_storage_case(unsigned test, Result *result) {
    static const uint8_t sample[] = "storage-example-only";
    RT runtime = {.get_variable = get_test_variable, .set_variable = set_test_variable};
    ST table = {.rt = &runtime};
    system_table = &table;
    persist_variable = runtime.set_variable;
    behavior = NORMAL_WRITE;
    present = 0;
    reads = writes = 0;
    AP_ENV env = {0, read_record, persist_record, test_entropy, test_clock};
    if (test > PRE_WRITE_READ_DISAGREES || ap_init(&password_core, &env) != AP_UNCONFIGURED) return 1;
    uint64_t session = ap_session_begin(&password_core);
    if (ap_set_password(&password_core, session, 0, 0, sample, sizeof(sample) - 1) != AP_OK) return 2;
    uint8_t before[sizeof(stored)];
    memcpy(before, stored, sizeof(stored));
    ap_session_end(&password_core);
    session = ap_session_begin(&password_core);
    behavior = (enum storage_behavior)test;
    reads = writes = 0;
    result->status = ap_clear_password(&password_core, session, sample, sizeof(sample) - 1);
    result->mode = password_core.mode;
    result->active = password_core.active;
    result->unlocked = password_core.unlocked;
    result->writes = writes;
    result->reads = reads;
    result->original_intact = ap_constant_equal(before, stored, sizeof(stored));
    result->old_authenticates = 0;
    if (test == CLEAN_REFUSAL) {
        result->old_authenticates = ap_unlock(&password_core, session, sample, sizeof(sample) - 1) == AP_OK
                                    && password_core.unlocked;
    }
    ap_session_end(&password_core);
    ap_secure_zero(stored, sizeof(stored));
    ap_secure_zero(&password_core, sizeof(password_core));
    system_table = 0;
    return 0;
}

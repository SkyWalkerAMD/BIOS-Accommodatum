/* Host fixture for the production variable adapter. Each invocation uses a fresh process. */
#include "provider.h"

ST *system_table;
#include "storage-adapter.inc"

enum outcome {
    CONFIRMED, WRITE_PROTECTED, ACKNOWLEDGED_NO_CHANGE, MISMATCHED_READ,
    FAILED_READ, COMMITTED_DESPITE_ERROR
};

typedef struct {
    unsigned status, mode, provider_flags, can_enter, call_order;
    unsigned kept_old_until_readback, audited_after_readback, fixture_valid;
    unsigned backing_old, backing_new, core_old, core_new;
    unsigned a_status, b_status;
} OBSERVATIONS;

static RT runtime_services;
static ST test_table;
static uint8_t backing[AP_RECORD_BYTES], prior[AP_RECORD_BYTES], attempted[AP_RECORD_BYTES];
static uint64_t token, clock_ms;
static enum outcome behavior;
static int present, measuring, salt_sequence;
static unsigned order, old_before_return, audited, fixture_valid;

static int same_record(const void *a, const void *b) {
    return ap_constant_equal(a, b, AP_RECORD_BYTES);
}

static void observe(unsigned operation) {
    if (!measuring) return;
    order = order * 10 + operation;
    if (!same_record(password_core.record, prior)) old_before_return = 0;
}

static int correct_key(const C16 *name, const GUID *guid) {
    const C16 *expected = U("AiTweakerPassword1904");
    static const GUID expected_guid = {
        0x750e9d9d, 0xf2d8, 0x4e14, {0x9b,0x53,0x89,0x23,0xa7,0x19,0x04,0x61}
    };
    if (!name || !guid || memcmp(guid, &expected_guid, sizeof(expected_guid))) return 0;
    while (*expected && *name == *expected) { name++; expected++; }
    return *expected == 0 && *name == 0;
}

static ES EA get_variable(C16 *name, GUID *guid, uint32_t *attributes, UN *length, void *data) {
    observe(1);
    if (!correct_key(name, guid) || !attributes || !length || !data || *length != sizeof(backing)) {
        fixture_valid = 0;
        return ERR(2);
    }
    if (!present) return ERR(14);  /* EFI_NOT_FOUND */
    if (measuring && order == 121 && behavior == FAILED_READ) return ERR(7); /* EFI_DEVICE_ERROR */
    memcpy(data, backing, sizeof(backing));
    if (measuring && order == 121 && behavior == MISMATCHED_READ)
        ((uint8_t *)data)[sizeof(backing)-1] ^= 1;
    *attributes = 3; /* NON_VOLATILE | BOOTSERVICE_ACCESS */
    *length = sizeof(backing);
    return 0;
}

static ES EA set_variable(C16 *name, GUID *guid, uint32_t attributes, UN length, void *data) {
    observe(2);
    if (!correct_key(name, guid) || attributes != 3 || length != sizeof(backing) ||
        !data || !ap_record_valid(data, length)) {
        fixture_valid = 0;
        return ERR(2);
    }
    if (measuring) {
        memcpy(attempted, data, length);
        if (behavior == WRITE_PROTECTED) return ERR(8); /* EFI_WRITE_PROTECTED */
        if (behavior == ACKNOWLEDGED_NO_CHANGE) return 0;
    }
    memcpy(backing, data, length);
    present = 1;
    return measuring && behavior == COMMITTED_DESPITE_ERROR ? ERR(7) : 0;
}

void audit(uint32_t code, uint64_t status) {
    if (measuring && code == 20 && order == 121) {
        ES expected = behavior == WRITE_PROTECTED ? ERR(8) :
            behavior == COMMITTED_DESPITE_ERROR ? ERR(7) : 0;
        audited = status == expected;
    }
}

static int test_entropy(void *ctx, uint8_t *out, size_t n) {
    (void)ctx;
    salt_sequence++;
    for (size_t i = 0; i < n; i++) out[i] = (uint8_t)(i + salt_sequence * 17);
    return 0;
}
static int test_clock(void *ctx, uint64_t *out) {
    (void)ctx;
    clock_ms += AP_RETRY_DELAY_MS + 1;
    *out = clock_ms;
    return 0;
}
static int EA application_tpl(void) { return 1; }
static int EA owner_caller(void *pc, unsigned op, uint64_t *out, uint64_t current, uint32_t depth) {
    return pc && op == 1 && out == &token && !current && !depth;
}
static int EA owner_active(uint64_t current, uint32_t depth) {
    return current && current == token && depth == 1;
}
static int EA writable(void *p, UN length) { return p == &token && length == sizeof(token); }
static int EA no_prompt(int operation) { (void)operation; return 0; }

__declspec(dllexport) int check_storage(unsigned scenario, const uint8_t *a, size_t a_size,
        const uint8_t *b, size_t b_size, OBSERVATIONS *out) {
    AP_ENV env = {0, read_record, persist_record, test_entropy, test_clock};
    PROVIDER_HOST hooks = {application_tpl, owner_caller, owner_active, writable, no_prompt};
    if (scenario > COMMITTED_DESPITE_ERROR || !out || !a || !b) return 1;
    runtime_services.get_variable = get_variable;
    runtime_services.set_variable = set_variable;
    test_table.rt = &runtime_services;
    system_table = &test_table;
    persist_variable = set_variable;
    fixture_valid = 1;
    if (provider_initialize(&env, &hooks) != AP_UNCONFIGURED) return 2;
    if (native_provider.begin(&native_provider, &token) || !platform_session_owned()) return 3;
    if (ap_set_password(&password_core, token, 0, 0, a, a_size) != AP_OK) return 4;
    if (!present || !same_record(password_core.record, backing) || platform_can_enter()) return 5;
    memcpy(prior, backing, sizeof(prior));
    old_before_return = 1;
    behavior = (enum outcome)scenario;
    measuring = 1;
    out->status = ap_set_password(&password_core, token, a, a_size, b, b_size);
    measuring = 0;
    out->mode = password_core.mode;
    out->provider_flags = native_provider.query(&native_provider);
    out->can_enter = platform_can_enter();
    out->call_order = order;
    out->kept_old_until_readback = old_before_return;
    out->audited_after_readback = audited;
    out->fixture_valid = fixture_valid && !same_record(prior, attempted);
    out->backing_old = same_record(backing, prior);
    out->backing_new = same_record(backing, attempted);
    out->core_old = same_record(password_core.record, prior);
    out->core_new = same_record(password_core.record, attempted);
    native_provider.leave_page(&native_provider);
    out->a_status = ap_unlock(&password_core, token, a, a_size);
    native_provider.leave_page(&native_provider);
    out->b_status = ap_unlock(&password_core, token, b, b_size);
    ap_secure_zero(prior, sizeof(prior));
    ap_secure_zero(backing, sizeof(backing));
    ap_secure_zero(attempted, sizeof(attempted));
    provider_end_boot();
    return 0;
}

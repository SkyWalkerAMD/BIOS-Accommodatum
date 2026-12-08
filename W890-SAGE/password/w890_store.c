#include "w890_store.h"

#define W890_EFI_NOT_FOUND UINT64_C(0x800000000000000e)

_Static_assert(sizeof(W890_GUID) == 16 && sizeof(size_t) == 8, "x64 UEFI ABI");

static uint16_t variable_name[] = W890_CREDENTIAL_NAME;
static W890_GUID variable_guid = W890_CREDENTIAL_GUID;

static AP_READ_RESULT read_record(void *context, uint8_t *record,
                                  size_t capacity, size_t *actual)
{
    W890_STORE *store = context;
    uint32_t attributes = 0;
    size_t size = capacity;
    uint64_t status = store->get_variable(variable_name, &variable_guid,
                                          &attributes, &size, record);

    if (status == W890_EFI_NOT_FOUND) {
        *actual = 0;
        return AP_READ_NOT_FOUND;
    }
    *actual = size;
    if (status != 0 || attributes != W890_CREDENTIAL_ATTRIBUTES ||
        size != AP_RECORD_BYTES || size > capacity)
        return AP_READ_ERROR;
    return AP_READ_OK;
}

static int persist_record(void *context, const uint8_t *candidate, size_t size)
{
    W890_STORE *store = context;
    AP_CORE *core = store->core;
    uint64_t session_token = core->session_token;
    uint8_t actual[AP_RECORD_BYTES];
    size_t actual_size = 0;
    int error = 1;

    if (!ap_record_valid(candidate, size)) {
        ap_fault(core);
        return error;
    }

    /* The single resident instance owns this key. Detect a stale snapshot or
     * changed attributes before writing. A fault requires a fresh read/init. */
    AP_READ_RESULT read = read_record(store, actual, sizeof(actual), &actual_size);
    if (!ap_snapshot_matches(core, read, actual, actual_size)) {
        ap_fault(core);
        goto done;
    }
    if (!core->active || core->session_token != session_token)
        goto done;

    uint64_t status = store->set_variable(variable_name, &variable_guid,
                                          W890_CREDENTIAL_ATTRIBUTES, size,
                                          (void *)candidate);
    read = read_record(store, actual, sizeof(actual), &actual_size);
    if (status == 0 && read == AP_READ_OK && actual_size == size &&
        ap_constant_equal(actual, candidate, size)) {
        error = 0;
    } else if (!ap_snapshot_matches(core, read, actual, actual_size)) {
        /* This includes a changed record on an EFI error, torn data, or a
         * post-write read error. A retained cached credential is unsafe. */
        ap_fault(core);
    }

done:
    ap_secure_zero(actual, sizeof(actual));
    return error;
}

static int fill_random(void *context, uint8_t *bytes, size_t size)
{
    W890_STORE *store = context;
    return store->random_bytes(store->platform, bytes, size);
}

static int read_clock(void *context, uint64_t *now_ms)
{
    W890_STORE *store = context;
    return store->clock_ms(store->platform, now_ms);
}

AP_API AP_STATUS w890_store_init(AP_CORE *core, W890_STORE *store,
                                 W890_GET_VARIABLE get_var, W890_SET_VARIABLE set_var,
                                 void *platform, AP_ENTROPY random_bytes,
                                 AP_NOW_MS clock_ms)
{
    if (!core)
        return AP_BAD_ARGUMENT;
    if (!store || !get_var || !set_var || !random_bytes || !clock_ms) {
        ap_secure_zero(core, sizeof(*core));
        ap_fault(core);
        return AP_BAD_ARGUMENT;
    }
    store->core = core;
    store->get_variable = get_var;
    store->set_variable = set_var;
    store->platform = platform;
    store->random_bytes = random_bytes;
    store->clock_ms = clock_ms;

    AP_ENV env = {store, read_record, persist_record, fill_random, read_clock};
    return ap_init(core, &env);
}

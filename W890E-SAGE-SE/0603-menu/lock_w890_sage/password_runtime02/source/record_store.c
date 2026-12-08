#include "record_store.h"

/* Boot-service-only private variable. A clear is a complete disabled record. */
GUID w890_credential_guid = {0x7aa1505b, 0xef11, 0x4c41,
                             {0x90, 0x02, 0x42, 0x7f, 0x82, 0x69, 0x03, 0xe6}};
C16 w890_credential_name[] = L"AiTweakerPasswordW890V1";
enum { CREDENTIAL_ATTRIBUTES = 3 }; /* NON_VOLATILE | BOOTSERVICE_ACCESS */

AP_READ_RESULT w890_record_read(void *context, uint8_t *out, size_t capacity,
                               size_t *length) {
    W890_RECORD_STORE *store = context;
    if (!length) return AP_READ_ERROR;
    *length = 0;
    if (!out || capacity != AP_RECORD_BYTES) return AP_READ_ERROR;
    ap_secure_zero(out, capacity);
    if (!store || !store->get || !store->alive || !store->alive()) {
        return AP_READ_ERROR;
    }

    UN size = capacity;
    uint32_t attributes = 0;
    ES status = store->get(w890_credential_name, &w890_credential_guid,
                           &attributes, &size, out);
    AP_READ_RESULT result = AP_READ_ERROR;
    if (store->alive()) {
        if (status == ERR(14)) {
            result = AP_READ_NOT_FOUND;
        } else {
            *length = size;
            if (status == 0 && attributes == CREDENTIAL_ATTRIBUTES && size == capacity) {
                return AP_READ_OK;
            }
        }
    }
    ap_secure_zero(out, capacity);
    return result;
}

int w890_record_persist(void *context, const uint8_t *record, size_t length) {
    W890_RECORD_STORE *store = context;
    AP_CORE *core = &w890_password_core;
    if (!store || !store->get || !store->set || !store->alive || !store->active ||
        store->writing || !core->busy || !core->active ||
        !ap_record_valid(record, length)) {
        return 1;
    }

    uint8_t before[AP_RECORD_BYTES], after[AP_RECORD_BYTES];
    size_t before_size, after_size;
    uint64_t session = core->session_token;
    int success = 0;
    store->writing = 1;
    if (!store->active() || !core->active || session != core->session_token) goto done;
    AP_READ_RESULT initial = w890_record_read(store, before, sizeof(before), &before_size);
    int expected = core->mode == AP_MODE_UNCONFIGURED
                       ? initial == AP_READ_NOT_FOUND
                       : (core->mode == AP_MODE_ENABLED || core->mode == AP_MODE_DISABLED) &&
                         initial == AP_READ_OK &&
                         ap_constant_equal(before, core->record, AP_RECORD_BYTES);
    if (!expected) {
        w890_provider_storage_fault();
        goto done;
    }
    if (!store->active() || !core->active || session != core->session_token) goto done;

    ES status = store->set(w890_credential_name, &w890_credential_guid,
                           CREDENTIAL_ATTRIBUTES, length, (void *)record);
    /* SetVariable can report an error after updating the variable. Only an
     * exact before/after readback makes a rejected write safely retryable.
     * An unreadable, changed, or falsely acknowledged result closes the
     * provider for this boot. Never attempt a blind compensating write. */
    AP_READ_RESULT final = w890_record_read(store, after, sizeof(after), &after_size);
    if (core->mode != AP_MODE_FAULT && status == 0 && final == AP_READ_OK &&
        ap_constant_equal(after, record, length)) {
        success = 1;
    } else {
        int unchanged = final == initial && after_size == before_size &&
                        (initial == AP_READ_NOT_FOUND ||
                         (initial == AP_READ_OK && ap_constant_equal(before, after, before_size)));
        if (!FAILED(status) || !unchanged) w890_provider_storage_fault();
    }
done:
    ap_secure_zero(before, sizeof(before));
    ap_secure_zero(after, sizeof(after));
    store->writing = 0;
    return success ? 0 : 1;
}

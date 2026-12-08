/* The QA build redirects two source-level calls from our own VM UI here.
 * OVMF's Runtime Services and the system table remain owned by the firmware. */
#include "../ui/vm.h"

static VM *console;
static AP_CORE *ui_core;
static W890_SET_VARIABLE firmware_write;
static const uint16_t expected_name[] = W890_CREDENTIAL_NAME;
static const W890_GUID expected_guid = W890_CREDENTIAL_GUID;
static const uint16_t sample_name[] = u"W890SageUiSample";
static const W890_GUID sample_guid = {0xf28fd585, 0xe1c0, 0x47b9,
                                      {0x8b, 0x0f, 0x17, 0xcc, 0x2a, 0x80, 0x36, 0x52}};

static int is_expected_name(const uint16_t *name, const uint16_t *expected)
{
    if (!name)
        return 0;
    for (size_t i = 0; ; ++i) {
        if (name[i] != expected[i])
            return 0;
        if (!expected[i])
            return 1;
    }
}

static STATUS inject_invalid_attributes(uint16_t *name, W890_GUID *guid, size_t size,
                                       void *data, const char *expected_marker)
{
    /* UEFI requires BOOTSERVICE_ACCESS when RUNTIME_ACCESS is requested.
     * For our two test keys only, make the call with that invalid combination
     * and return the real error from OVMF. No variables on the host are used. */
    STATUS status = firmware_write(name, guid, 4, size, data);
    vm_status(console, status == EFI_ERROR(2) ? expected_marker : "QA_UNEXPECTED_WRITE_STATUS");
    return status;
}

static STATUS W890_EFIAPI reject_credential(uint16_t *name, W890_GUID *guid,
                                            uint32_t attrs, size_t size, void *data)
{
    if (!is_expected_name(name, expected_name) || !guid || attrs != 3 || !data || size != AP_RECORD_BYTES ||
        !ap_constant_equal(guid, &expected_guid, sizeof(expected_guid)) ||
        !ap_record_valid(data, size)) {
        vm_status(console, "QA_UNEXPECTED_WRITE");
        return EFI_ERROR(2);
    }
    const uint8_t *record = data;
    return inject_invalid_attributes(name, guid, size, data,
                                     record[12] ? "QA_CHANGE_WRITE_REJECTED" : "QA_CLEAR_WRITE_REJECTED");
}

AP_STATUS qa_fault_store_init(AP_CORE *core, W890_STORE *store,
                              W890_GET_VARIABLE read, W890_SET_VARIABLE write,
                              void *platform, AP_ENTROPY entropy, AP_NOW_MS now)
{
    console = platform;
    ui_core = core;
    firmware_write = write;
    return w890_store_init(core, store, read, reject_credential, platform, entropy, now);
}

static STATUS W890_EFIAPI reject_sample(uint16_t *name, W890_GUID *guid,
                                        uint32_t attrs, size_t size, void *data)
{
    if (!is_expected_name(name, sample_name) || !guid || !ap_constant_equal(guid, &sample_guid, 16) ||
        attrs != 3 || size != 1 || !data || *(const uint8_t *)data > 1) {
        vm_status(console, "QA_UNEXPECTED_WRITE");
        return EFI_ERROR(2);
    }
    return inject_invalid_attributes(name, guid, size, data, "QA_F10_WRITE_REJECTED");
}

STATUS qa_fault_write_sample(VM *vm, uint8_t value)
{
    /* Supply a private adapter context to just our one field writer. It uses
     * the production name, GUID, attributes and payload before fault injection. */
    RUNTIME local_rt;
    SYSTEM local_st;
    VM local_vm;
    ap_secure_zero(&local_rt, sizeof(local_rt));
    ap_secure_zero(&local_st, sizeof(local_st));
    ap_secure_zero(&local_vm, sizeof(local_vm));
    local_rt.set_variable = reject_sample;
    local_st.rt = &local_rt;
    local_vm.system = &local_st;
    if (vm != console)
        return EFI_ERROR(2);
    return vm_write_sample(&local_vm, value);
}

static size_t get_fixture_input(VM *vm, const char *marker, uint8_t *out)
{
    vm_status(vm, marker);
    size_t size = 0;
    KEY key;
    while (vm_key(vm, &key)) {
        if (key.ch == '\r')
            return size;
        if (key.scan || key.ch < 0x20 || key.ch > 0x7e || size == AP_PASSWORD_MAX)
            break;
        out[size++] = (uint8_t)key.ch;
    }
    return 0;
}

/* On a QA-only F9 request, rotate the synthetic credential through a separate
 * resident instance. Both the live grant and the actual current password are
 * required. Production navigation then receives the next real UEFI keystroke. */
int qa_observer_key(VM *vm, KEY *key)
{
    if (!vm_key(vm, key))
        return 0;
    if (key->scan != 0x13)
        return 1;
    if (vm != console || !ap_can_enter(ui_core)) {
        vm_status(vm, "QA_SECOND_OWNER_DENIED");
        return vm_key(vm, key);
    }
    AP_CORE other;
    W890_STORE store;
    uint8_t old[AP_PASSWORD_MAX], next[AP_PASSWORD_MAX];
    AP_STATUS status = w890_store_init(&other, &store, vm->system->rt->get_variable,
                                       firmware_write, vm, vm_entropy, vm_now);
    if (status == AP_OK && other.mode == AP_MODE_ENABLED) {
        size_t old_len = get_fixture_input(vm, "QA_SECOND_OWNER_OLD", old);
        size_t next_len = get_fixture_input(vm, "QA_SECOND_OWNER_NEW", next);
        uint64_t session = ap_session_begin(&other);
        status = ap_set_password(&other, session, old, old_len, next, next_len);
    } else {
        status = AP_DENIED;
    }
    ap_secure_zero(old, sizeof(old));
    ap_secure_zero(next, sizeof(next));
    ap_secure_zero(&other, sizeof(other));
    ap_secure_zero(&store, sizeof(store));
    vm_status(vm, status == AP_OK ? "QA_SECOND_OWNER_COMMITTED" : "QA_SECOND_OWNER_DENIED");
    return vm_key(vm, key);
}

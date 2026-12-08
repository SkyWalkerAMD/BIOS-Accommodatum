/* Test-only OVMF browser owner. The EFI entry and QEMU marker stay out of the OEM library. */
#include "policy.h"
#include "vm.h"

static VM vm;
static W890_POLICY policy;
static W890_GUID setup = {0x7b59104a,0xc00d,0x4158,{0x87,0xff,0xf0,0x4d,0x63,0x96,0xa9,0x15}};
static W890_GUID other;
static char owner_handle, other_handle;
static uint8_t old_password[16], new_password[16];
static const uint8_t *answer[4];
static unsigned prompts;
static int role, cancel = -1, revoke_on_confirm, exit_on_prompt;
static const uint8_t sample = 1, other_sample = 2;
static uint16_t credential_name[] = W890_CREDENTIAL_NAME;
static W890_GUID credential_guid = W890_CREDENTIAL_GUID;
static unsigned credential_reads;

/* Observe only the services passed to our test owner. Direct snapshots below
 * use the original OVMF runtime table independently of these observers. */
static struct {
    int active, reject, awaiting_read, read_back, valid_write;
    unsigned writes, dialogs, role_checks;
    STATUS write_status;
    W890_PROMPT order[3];
    uint8_t candidate[AP_RECORD_BYTES], returned[AP_RECORD_BYTES];
} audit;

static int credential_key(const uint16_t *name, const W890_GUID *guid)
{
    if (!name || !guid || !ap_constant_equal(guid, &credential_guid, sizeof(*guid))) return 0;
    for (size_t i = 0; i < sizeof(credential_name)/sizeof(credential_name[0]); i++)
        if (name[i] != credential_name[i]) return 0;
    return 1;
}

static STATUS W890_EFIAPI observe_get(uint16_t *name, W890_GUID *guid, uint32_t *attrs,
                                      size_t *size, void *data)
{
    STATUS status = vm.system->rt->get_variable(name, guid, attrs, size, data);
    int valid = status == 0 && credential_key(name, guid) && attrs &&
                *attrs == W890_CREDENTIAL_ATTRIBUTES && *size == AP_RECORD_BYTES && ap_record_valid(data, *size);
    if (valid) credential_reads++;
    if (audit.active && audit.awaiting_read) {
        audit.awaiting_read = 0;
        audit.read_back = valid;
        if (audit.read_back)
            for (size_t i = 0; i < *size; i++) audit.returned[i] = ((uint8_t *)data)[i];
    }
    return status;
}

static STATUS W890_EFIAPI observe_set(uint16_t *name, W890_GUID *guid, uint32_t attrs,
                                      size_t size, void *data)
{
    if (!audit.active) return vm.system->rt->set_variable(name, guid, attrs, size, data);
    audit.writes++;
    audit.valid_write = credential_key(name, guid) && attrs == W890_CREDENTIAL_ATTRIBUTES &&
                        ap_record_valid(data, size);
    if (!audit.valid_write) return EFI_ERROR(2);
    for (size_t i = 0; i < size; i++) audit.candidate[i] = ((uint8_t *)data)[i];
    /* Runtime access without boot-service access asks OVMF to reject this one write. */
    audit.write_status = vm.system->rt->set_variable(name, guid, audit.reject ? 4 : attrs, size, data);
    audit.awaiting_read = 1;
    return audit.write_status;
}

static int snapshot(uint8_t record[AP_RECORD_BYTES])
{
    uint32_t attrs = 0;
    size_t size = AP_RECORD_BYTES;
    return vm.system->rt->get_variable(credential_name, &credential_guid, &attrs, &size, record) == 0 &&
           attrs == W890_CREDENTIAL_ATTRIBUTES && ap_record_valid(record, size);
}

#define CHECK(id, test) do { if (!(test)) { vm_status(&vm, "QA_FAIL_" #id); return 0; } \
                             vm_status(&vm, "QA_PASS_" #id); } while (0)

static W890_PAGE page(uint16_t form)
{
    W890_PAGE destination = {&owner_handle, &setup, form};
    return destination;
}

static int current_role(void *context)
{
    (void)context;
    if (audit.active) audit.role_checks++;
    return role;
}

static AP_STATUS dialog(void *context, W890_PROMPT kind, uint8_t *out, size_t capacity, size_t *length)
{
    (void)context;
    prompts++;
    if (audit.active) {
        if (audit.dialogs < 3) audit.order[audit.dialogs] = kind;
        audit.dialogs++;
    }
    if ((int)kind == cancel) return AP_CANCELLED;
    if (!answer[kind] || capacity < sizeof(old_password)) return AP_BAD_ARGUMENT;
    *length = sizeof(old_password);
    for (size_t i = 0; i < *length; i++) out[i] = answer[kind][i];
    if (kind == W890_CONFIRM && revoke_on_confirm) role = 0;
    if (exit_on_prompt) w890_end_browser(&policy);
    return AP_OK;
}

static int input(uint8_t out[16])
{
    KEY key;
    for (size_t i = 0; i < 16; i++) {
        if (!vm_key(&vm, &key) || key.ch < 0x20 || key.ch > 0x7e) return 0;
        out[i] = (uint8_t)key.ch;
    }
    return vm_key(&vm, &key) && key.ch == '\r';
}

static AP_STATUS action(uint16_t q)
{
    AP_STATUS status = AP_BAD_ARGUMENT;
    if (!w890_security_action(&policy, page(SAGE_SECURITY), 0, q, &status)) return AP_BAD_ARGUMENT;
    return status;
}

typedef enum { AS_USER, ROLE_REVOKED, WRONG_OLD, MISMATCH, CANCEL_NEW, REJECT_WRITE, SUCCESSFUL_CHANGE } CHANGE_CASE;

/* Every case starts on Security with the same live generation-one record.
 * Authenticate both inputs from a locked Ai Tweaker visit after the action. */
static int check_change(CHANGE_CASE scenario, AP_STATUS expected, const uint8_t original[AP_RECORD_BYTES])
{
    uint8_t actual[AP_RECORD_BYTES] = {0};
    if (!snapshot(actual) || !ap_constant_equal(actual, original, sizeof(actual))) return 0;
    answer[W890_CURRENT] = scenario == WRONG_OLD ? new_password : old_password;
    answer[W890_NEW] = new_password;
    answer[W890_CONFIRM] = scenario == MISMATCH ? old_password : new_password;
    cancel = scenario == CANCEL_NEW ? W890_NEW : -1;
    role = scenario == AS_USER ? 2 : 1;
    revoke_on_confirm = scenario == ROLE_REVOKED;
    ap_secure_zero(&audit, sizeof(audit));
    audit.active = 1;
    audit.reject = scenario == REJECT_WRITE;
    AP_STATUS status = action(W890_SET_PASSWORD);
    audit.active = 0;
    cancel = -1;
    role = 1;
    revoke_on_confirm = 0;

    int changed = scenario == SUCCESSFUL_CHANGE;
    unsigned dialogs = 3;
    if (scenario == CANCEL_NEW) dialogs = 2;
    if (scenario == AS_USER) dialogs = 0;
    unsigned role_checks = (scenario == AS_USER || scenario == MISMATCH || scenario == CANCEL_NEW) ? 1 : 2;
    int valid = status == expected && audit.dialogs == dialogs && audit.role_checks == role_checks &&
                snapshot(actual) && policy.core.mode == AP_MODE_ENABLED;
    if (dialogs) valid = valid && audit.order[0] == W890_CURRENT && audit.order[1] == W890_NEW;
    if (dialogs == 3) valid = valid && audit.order[2] == W890_CONFIRM;
    if (changed || scenario == REJECT_WRITE) {
        valid = valid && audit.writes == 1 && audit.valid_write && audit.read_back &&
                audit.write_status == (changed ? 0 : EFI_ERROR(2)) &&
                ap_constant_equal(actual, audit.returned, sizeof(actual)) &&
                !ap_constant_equal(original, audit.candidate, sizeof(actual));
        if (changed) valid = valid && ap_constant_equal(actual, audit.candidate, sizeof(actual));
    } else {
        valid = valid && audit.writes == 0;
    }
    if (!changed) valid = valid && ap_constant_equal(actual, original, sizeof(actual));
    ap_secure_zero(actual, sizeof(actual));
    ap_secure_zero(&audit, sizeof(audit));
    if (!valid) return 0;
    /* Advance the fixture clock past any previous failed authentication. Require
     * an actual prompt for each visit so a cached grant cannot pass these checks. */
    vm.milliseconds += AP_RETRY_DELAY_MS + 1;
    unsigned previous = prompts;
    answer[W890_UNLOCK] = changed ? old_password : new_password;
    if (w890_enter_page(&policy, page(SAGE_TWEAKER)) != AP_DENIED || prompts != previous + 1) return 0;
    vm.milliseconds += AP_RETRY_DELAY_MS + 1;
    answer[W890_UNLOCK] = changed ? new_password : old_password;
    if (w890_enter_page(&policy, page(SAGE_TWEAKER)) != AP_OK || prompts != previous + 2) return 0;
    return w890_enter_page(&policy, page(SAGE_SECURITY)) == AP_OK;
}

static int enroll_and_rotate(void)
{
    AP_STATUS unchanged = AP_BUSY;
    W890_EDIT edit = {0};
    const uint16_t protected_forms[] = SAGE_PROTECTED_FORMS;
    W890_PAGE foreign = {&other_handle, &other, SAGE_TWEAKER};
    W890_PAGE wrong_owner = {&other_handle, &setup, SAGE_TWEAKER};
    CHECK(EMPTY, w890_enter_page(&policy, page(SAGE_TWEAKER)) == AP_UNCONFIGURED);
    CHECK(OWNER, w890_enter_page(&policy, wrong_owner) == AP_DENIED &&
                 w890_enter_page(&policy, foreign) == AP_OK);
    CHECK(SECURITY, w890_enter_page(&policy, page(SAGE_SECURITY)) == AP_OK);
    CHECK(STOCK_PASSWORDS, !w890_security_action(&policy, page(SAGE_SECURITY), 0, 0x17, &unchanged) &&
                           !w890_security_action(&policy, page(SAGE_SECURITY), 0, 0x18, &unchanged) &&
                           unchanged == AP_BUSY);
    CHECK(ACTION_PHASE, !w890_security_action(&policy, page(SAGE_SECURITY), 1, W890_SET_PASSWORD, &unchanged) &&
                        !w890_security_action(&policy, page(SAGE_SECURITY), 3, W890_CLEAR_PASSWORD, &unchanged) &&
                        unchanged == AP_BUSY && !prompts);
    role = 2;
    CHECK(ROLE, action(W890_SET_PASSWORD) == AP_DENIED && !prompts);
    role = 1;
    answer[W890_NEW] = old_password;
    answer[W890_CONFIRM] = new_password;
    CHECK(CONFIRM, action(W890_SET_PASSWORD) == AP_BAD_ARGUMENT && policy.core.mode == AP_MODE_UNCONFIGURED);
    answer[W890_CONFIRM] = old_password;
    revoke_on_confirm = 1;
    CHECK(ROLE_LOST, action(W890_SET_PASSWORD) == AP_DENIED && policy.core.mode == AP_MODE_UNCONFIGURED);
    role = 1;
    revoke_on_confirm = 0;
    CHECK(ENROLL, action(W890_SET_PASSWORD) == AP_OK);
    answer[W890_UNLOCK] = new_password;
    CHECK(WRONG, w890_enter_page(&policy, page(SAGE_SAMPLE_CHILD)) == AP_DENIED);
    vm.milliseconds += AP_RETRY_DELAY_MS + 1;
    answer[W890_UNLOCK] = old_password;
    CHECK(UNLOCK, w890_enter_page(&policy, page(SAGE_SAMPLE_CHILD)) == AP_OK);
    unsigned previous = prompts;
    for (size_t i = 0; i < sizeof(protected_forms)/sizeof(protected_forms[0]); i++)
        if (w890_enter_page(&policy, page(protected_forms[i])) != AP_OK) return 0;
    CHECK(SUBTREE, prompts == previous && sizeof(protected_forms)/sizeof(protected_forms[0]) == 27);
    CHECK(UNTAGGED, !w890_can_submit(&policy, page(SAGE_SAMPLE_CHILD), 1, &sample, 1, NULL));
    CHECK(EDIT, w890_prepare_edit(&policy, page(SAGE_SAMPLE_CHILD), 1, &sample, 1, &edit) == AP_OK);
    CHECK(LEAVE, w890_enter_page(&policy, page(SAGE_ADVANCED)) == AP_OK &&
                 w890_prepare_edit(&policy, page(SAGE_SAMPLE_CHILD), 1, &sample, 1, NULL) == AP_DENIED);
    CHECK(SUBMIT, w890_can_submit(&policy, page(SAGE_SAMPLE_CHILD), 1, &sample, 1, &edit) &&
                  !w890_can_submit(&policy, page(SAGE_SAMPLE_CHILD), 2, &sample, 1, &edit) &&
                  !w890_can_submit(&policy, page(SAGE_SAMPLE_CHILD), 1, &other_sample, 1, &edit) &&
                  w890_can_submit(&policy, page(SAGE_ADVANCED), 0, NULL, 0, NULL));
    cancel = W890_UNLOCK;
    CHECK(RELOCK, w890_enter_page(&policy, page(SAGE_TWEAKER)) == AP_CANCELLED);
    cancel = -1;
    CHECK(RETURN_SECURITY, w890_enter_page(&policy, page(SAGE_SECURITY)) == AP_OK);
    uint8_t original[AP_RECORD_BYTES];
    CHECK(ENABLED_SNAPSHOT, snapshot(original) && original[12] == 1 && original[24] == 1);
    W890_PAGE wrong_security = {&other_handle, &setup, SAGE_SECURITY};
    W890_PAGE foreign_security = {&owner_handle, &other, SAGE_SECURITY};
    previous = prompts;
    CHECK(CHANGE_ORIGIN, !w890_security_action(&policy, wrong_security, 0, W890_SET_PASSWORD, &unchanged) &&
                         !w890_security_action(&policy, foreign_security, 0, W890_SET_PASSWORD, &unchanged) &&
                         !w890_security_action(&policy, page(SAGE_ADVANCED), 0, W890_SET_PASSWORD, &unchanged) &&
                         unchanged == AP_BUSY && previous == prompts);
    CHECK(CHANGE_USER, check_change(AS_USER, AP_DENIED, original));
    CHECK(CHANGE_ROLE_LOST, check_change(ROLE_REVOKED, AP_DENIED, original));
    CHECK(WRONG_CHANGE, check_change(WRONG_OLD, AP_DENIED, original));
    CHECK(CHANGE_MISMATCH, check_change(MISMATCH, AP_BAD_ARGUMENT, original));
    CHECK(CHANGE_CANCEL, check_change(CANCEL_NEW, AP_CANCELLED, original));
    CHECK(CHANGE_REJECTED_WRITE, check_change(REJECT_WRITE, AP_STORAGE_FAILED, original));
    CHECK(ROTATE, check_change(SUCCESSFUL_CHANGE, AP_OK, original));
    ap_secure_zero(original, sizeof(original));
    CHECK(STALE_SUBMIT, !w890_can_submit(&policy, page(SAGE_SAMPLE_CHILD), 1, &sample, 1, &edit));

    /* Close the whole synthetic browser. The replacement starts with its own
     * handle and reloads from OVMF; it has no copy of the old owner's grant. */
    w890_end_browser(&policy);
    W890_POLICY reopened;
    W890_SERVICES services = policy.services;
    char reopened_handle;
    services.setup_hii_handle = &reopened_handle;
    W890_PAGE tweaker = {&reopened_handle, &setup, SAGE_TWEAKER};
    unsigned reads = credential_reads;
    CHECK(REOPEN_RECORD, w890_init(&reopened, &services) == AP_OK &&
                         reopened.core.mode == AP_MODE_ENABLED && credential_reads > reads &&
                         snapshot(original) && ap_constant_equal(reopened.core.record, original, sizeof(original)) &&
                         w890_enter_page(&reopened, page(SAGE_TWEAKER)) == AP_DENIED);
    ap_secure_zero(original, sizeof(original));
    previous = prompts;
    answer[W890_UNLOCK] = old_password;
    CHECK(REOPEN_OLD, w890_enter_page(&reopened, tweaker) == AP_DENIED && prompts == previous + 1);
    vm.milliseconds += AP_RETRY_DELAY_MS + 1;
    reads = credential_reads;
    answer[W890_UNLOCK] = new_password;
    CHECK(REOPEN_NEW, w890_enter_page(&reopened, tweaker) == AP_OK && prompts == previous + 2 &&
                      credential_reads > reads);
    w890_end_browser(&reopened);
    ap_secure_zero(&reopened, sizeof(reopened));
    return 1;
}

static int clear_after_restart(void)
{
    W890_EDIT edit = {0};
    answer[W890_UNLOCK] = old_password;
    CHECK(COLD_OLD, w890_enter_page(&policy, page(SAGE_TWEAKER)) == AP_DENIED);
    vm.milliseconds += AP_RETRY_DELAY_MS + 1;
    answer[W890_UNLOCK] = new_password;
    exit_on_prompt = 1;
    CHECK(MODAL_EXIT, w890_enter_page(&policy, page(SAGE_TWEAKER)) == AP_STALE_SESSION);
    exit_on_prompt = 0;
    unsigned before = prompts, reads = credential_reads;
    CHECK(COLD_ROOT_NEW, w890_enter_page(&policy, page(SAGE_TWEAKER)) == AP_OK &&
                         prompts == before + 1 && credential_reads > reads);
    CHECK(COLD_NEW, w890_enter_page(&policy, page(SAGE_SECURITY)) == AP_OK &&
                    w890_enter_page(&policy, page(SAGE_SAMPLE_CHILD)) == AP_OK && prompts == before + 2);
    CHECK(STAGE, w890_prepare_edit(&policy, page(SAGE_SAMPLE_CHILD), 3, &sample, 1, &edit) == AP_OK);
    W890_POLICY other_reader;
    W890_EDIT other_edit;
    CHECK(OTHER_READER, w890_init(&other_reader, &policy.services) == AP_OK &&
                        w890_enter_page(&other_reader, page(SAGE_SAMPLE_CHILD)) == AP_OK &&
                        w890_prepare_edit(&other_reader, page(SAGE_SAMPLE_CHILD), 3, &sample, 1, &other_edit) == AP_OK);
    w890_end_browser(&policy);
    CHECK(EXIT_DISCARD, !w890_can_submit(&policy, page(SAGE_SAMPLE_CHILD), 3, &sample, 1, &edit));
    CHECK(SECURITY_AGAIN, w890_enter_page(&policy, page(SAGE_SECURITY)) == AP_OK);
    role = 1;
    answer[W890_CURRENT] = old_password;
    CHECK(WRONG_CLEAR, action(W890_CLEAR_PASSWORD) == AP_DENIED);
    vm.milliseconds += AP_RETRY_DELAY_MS + 1;
    role = 0;
    CHECK(USER_CLEAR, action(W890_CLEAR_PASSWORD) == AP_DENIED);
    role = 1;
    answer[W890_CURRENT] = new_password;
    CHECK(CLEAR, action(W890_CLEAR_PASSWORD) == AP_OK && policy.core.mode == AP_MODE_DISABLED);
    CHECK(LIVE_RECHECK, !w890_can_submit(&other_reader, page(SAGE_SAMPLE_CHILD), 3, &sample, 1, &other_edit) &&
                        other_reader.core.mode == AP_MODE_FAULT);
    return 1;
}

STATUS efi_main(void *image, SYSTEM *system)
{
    (void)image;
    if (!vm_selected() || !vm_start(&vm, system)) return EFI_ERROR(3);
    W890_SERVICES services = {&vm, &owner_handle, current_role, dialog, observe_get,
                              observe_set, vm_entropy, vm_now};
    AP_STATUS init = w890_init(&policy, &services);
    int success = 0;
    if (init == AP_OK && policy.core.mode == AP_MODE_DISABLED) {
        success = w890_enter_page(&policy, page(SAGE_TWEAKER)) == AP_OK && prompts == 0;
        if (success) vm_status(&vm, "QA_PASS_COLD_CLEAR");
    } else if (init == AP_UNCONFIGURED || (init == AP_OK && policy.core.mode == AP_MODE_ENABLED)) {
        vm_status(&vm, "QA_INPUT_OLD");
        if (input(old_password)) {
            vm_status(&vm, "QA_INPUT_NEW");
            if (input(new_password))
                success = init == AP_UNCONFIGURED ? enroll_and_rotate() : clear_after_restart();
        }
    }
    ap_secure_zero(old_password, sizeof(old_password));
    ap_secure_zero(new_password, sizeof(new_password));
    vm_status(&vm, success ? "QA_LIB_OK" : "QA_LIB_FAILED");
    vm_stop(&vm);
    return success ? 0 : EFI_ERROR(7);
}

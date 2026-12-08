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
    return role;
}

static AP_STATUS dialog(void *context, W890_PROMPT kind, uint8_t *out, size_t capacity, size_t *length)
{
    (void)context;
    prompts++;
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
    answer[W890_CURRENT] = new_password;
    answer[W890_NEW] = answer[W890_CONFIRM] = new_password;
    CHECK(WRONG_CHANGE, action(W890_SET_PASSWORD) == AP_DENIED);
    vm.milliseconds += AP_RETRY_DELAY_MS + 1;
    answer[W890_CURRENT] = old_password;
    CHECK(ROTATE, action(W890_SET_PASSWORD) == AP_OK);
    CHECK(STALE_SUBMIT, !w890_can_submit(&policy, page(SAGE_SAMPLE_CHILD), 1, &sample, 1, &edit));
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
    CHECK(COLD_NEW, w890_enter_page(&policy, page(SAGE_SAMPLE_CHILD)) == AP_OK);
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
    W890_SERVICES services = {&vm, &owner_handle, current_role, dialog, system->rt->get_variable,
                              system->rt->set_variable, vm_entropy, vm_now};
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

#include "policy.h"

static const W890_GUID setup_formset = {
    0x7b59104a, 0xc00d, 0x4158, {0x87, 0xff, 0xf0, 0x4d, 0x63, 0x96, 0xa9, 0x15}
};

typedef enum { UNRESOLVED, FOREIGN, STOCK, CHILD } PAGE_OWNER;

static PAGE_OWNER page_owner(const W890_POLICY *policy, W890_PAGE page)
{
    if (!page.hii_handle || !page.formset || !page.form) return UNRESOLVED;
#ifdef W890_SUBPAGE_0603
    static const W890_GUID child_formset = {0xa5710603,0x7be5,0x46e1,{0xb8,0xc7,0x24,0x1d,0x36,0x29,0xa2,0x02}};
    if (ap_constant_equal(page.formset, &child_formset, sizeof(child_formset)))
        return page.form == 0x7001 && page.hii_handle == policy->services.child_hii_handle ? CHILD : UNRESOLVED;
#endif
    if (!ap_constant_equal(page.formset, &setup_formset, sizeof(setup_formset))) return FOREIGN;
    return page.hii_handle == policy->services.setup_hii_handle ? STOCK : UNRESOLVED;
}

static AP_STATUS read_secret(W890_POLICY *policy, W890_PROMPT kind,
                             uint8_t secret[W890_INPUT_BYTES], size_t *length)
{
    *length = 0;
    if (!policy->services.read_masked) return AP_DENIED;
    AP_STATUS status = policy->services.read_masked(policy->services.context, kind, secret,
                                                   W890_INPUT_BYTES, length);
    if (status != AP_OK) return status;
    if (*length < AP_PASSWORD_MIN || *length > W890_INPUT_BYTES) return AP_BAD_ARGUMENT;
    for (size_t i = 0; i < *length; i++) {
        if (secret[i] < 0x20 || secret[i] > 0x7e) return AP_BAD_ARGUMENT;
    }
    return AP_OK;
}

AP_STATUS w890_init(W890_POLICY *policy, const W890_SERVICES *services)
{
    if (!policy || !services) return AP_BAD_ARGUMENT;
    ap_secure_zero(policy, sizeof(*policy));
    policy->gate.credentials = &policy->core;
    policy->gate.form = SAGE_ROOT;
    policy->browser_epoch = 1;
    policy->services = *services;
    return w890_store_init(&policy->core, &policy->store, services->get_variable,
                           services->set_variable, services->context, services->random_bytes,
                           services->clock_ms);
}

AP_STATUS w890_enter_page(W890_POLICY *policy, W890_PAGE page)
{
    uint16_t previous = policy->gate.form;
    uint64_t attempt = ++policy->navigation;
    PAGE_OWNER owner = page_owner(policy, page);
#ifdef W890_SUBPAGE_0603
    if (owner == CHILD) return sage_visit(&policy->gate, page.form, NULL, 0);
#endif
    if (owner != STOCK) {
        sage_leave(&policy->gate);
        return owner == FOREIGN ? AP_OK : AP_DENIED;
    }
    uint8_t secret[W890_INPUT_BYTES] = {0};
    size_t length = 0;
    AP_STATUS status = AP_OK;
    if (sage_is_protected(page.form) && !sage_may_edit(&policy->gate) &&
        policy->core.mode == AP_MODE_ENABLED) {
        status = read_secret(policy, W890_UNLOCK, secret, &length);
        if (policy->navigation != attempt) {
            ap_secure_zero(secret, sizeof(secret));
            return AP_STALE_SESSION;
        }
    }
    if (status == AP_OK)
        status = sage_visit(&policy->gate, page.form, secret, length);
    else
        sage_leave(&policy->gate);
    if (status != AP_OK && !sage_is_protected(previous) && status != AP_STALE_SESSION)
        sage_visit(&policy->gate, previous, NULL, 0);
    ap_secure_zero(secret, sizeof(secret));
    return status;
}

static int administrator(const W890_POLICY *policy)
{
    return policy->services.is_administrator &&
           policy->services.is_administrator(policy->services.context) == 1;
}

#ifdef W890_SUBPAGE_0603
static AP_STATUS management_input(W890_POLICY *policy, W890_PROMPT kind,
                                  uint8_t secret[W890_INPUT_BYTES], size_t *length)
{
    if (!administrator(policy)) return AP_DENIED;
    return read_secret(policy, kind, secret, length);
}
#else
#define management_input read_secret
#endif

int w890_security_action(W890_POLICY *policy, W890_PAGE page, size_t browser_action,
                         uint16_t question, AP_STATUS *status)
{
#ifdef W890_SUBPAGE_0603
    if (browser_action != 0 || page_owner(policy, page) != CHILD || page.form != 0x7001 ||
        (question != 0x70f4 && question != W890_CLEAR_PASSWORD)) return 0;
    *status = AP_DENIED;
    if (policy->gate.form != page.form || !administrator(policy)) return 1;
#else
    if (browser_action != 0 /* EFI_BROWSER_ACTION_CHANGING */ ||
        page_owner(policy, page) != STOCK || page.form != SAGE_SECURITY ||
        (question != W890_SET_PASSWORD && question != W890_CLEAR_PASSWORD)) return 0;
    *status = AP_DENIED;
    if (policy->gate.form != SAGE_SECURITY || !administrator(policy)) return 1;
#endif
    if (policy->core.mode == AP_MODE_FAULT) {
        *status = AP_CREDENTIAL_ERROR;
        return 1;
    }
    uint8_t old[W890_INPUT_BYTES] = {0}, next[W890_INPUT_BYTES] = {0}, confirm[W890_INPUT_BYTES] = {0};
    size_t old_len = 0, next_len = 0, confirm_len = 0;
    uint64_t visit = policy->gate.visit;
    int clear = question == W890_CLEAR_PASSWORD;
    *status = AP_OK;
    if (policy->core.mode == AP_MODE_ENABLED)
        *status = management_input(policy, W890_CURRENT, old, &old_len);
    if (*status == AP_OK && !clear) *status = management_input(policy, W890_NEW, next, &next_len);
    if (*status == AP_OK && !clear) *status = management_input(policy, W890_CONFIRM, confirm, &confirm_len);
    if (*status == AP_OK && !clear &&
        (next_len != confirm_len || !ap_constant_equal(next, confirm, next_len)))
        *status = AP_BAD_ARGUMENT;
    if (*status == AP_OK && (!visit || policy->gate.visit != visit)) *status = AP_STALE_SESSION;
    if (*status == AP_OK)
        *status = sage_manage(&policy->gate, administrator(policy), clear, old, old_len, next, next_len);
    ap_secure_zero(old, sizeof(old));
    ap_secure_zero(next, sizeof(next));
    ap_secure_zero(confirm, sizeof(confirm));
    return 1;
}

AP_STATUS w890_prepare_edit(W890_POLICY *policy, W890_PAGE page, uint16_t question,
                            const uint8_t *value, size_t size, W890_EDIT *edit)
{
    PAGE_OWNER owner = page_owner(policy, page);
    if (owner == UNRESOLVED) return AP_DENIED;
    if (owner == FOREIGN || !sage_is_protected(page.form)) return AP_OK;
    if (!question || !edit || !value || !size || policy->browser_epoch == UINT64_MAX ||
        !sage_may_edit(&policy->gate)) return AP_DENIED;
    edit->owner = policy;
    edit->browser_epoch = policy->browser_epoch;
    edit->form = page.form;
    edit->question = question;
    for (size_t i = 0; i < sizeof(edit->credential_digest); i++)
        edit->credential_digest[i] = policy->core.record[96 + i];
    ap_sha256(value, size, edit->value_digest);
    return AP_OK;
}

int w890_can_submit(W890_POLICY *policy, W890_PAGE page, uint16_t question,
                    const uint8_t *value, size_t size, const W890_EDIT *edit)
{
    PAGE_OWNER owner = page_owner(policy, page);
    if (owner == UNRESOLVED) return 0;
    if (owner == FOREIGN || !sage_is_protected(page.form)) return 1;
    if (!question || !edit || !value || !size || edit->owner != policy || edit->browser_epoch != policy->browser_epoch ||
        edit->form != page.form || edit->question != question ||
        !(policy->core.mode == AP_MODE_ENABLED || policy->core.mode == AP_MODE_DISABLED
#ifdef W890_SUBPAGE_0603
          || policy->core.mode == AP_MODE_UNCONFIGURED
#endif
        ) ||
        !ap_constant_equal(edit->credential_digest, policy->core.record + 96, 32)) return 0;
    uint8_t value_digest[32];
    ap_sha256(value, size, value_digest);
    if (!ap_constant_equal(value_digest, edit->value_digest, sizeof(value_digest))) return 0;
    uint8_t actual[AP_RECORD_BYTES];
    size_t actual_size = 0;
    AP_READ_RESULT read = policy->core.env.read(policy->core.env.opaque, actual, sizeof(actual), &actual_size);
    int matches = ap_snapshot_matches(&policy->core, read, actual, actual_size);
    ap_secure_zero(actual, sizeof(actual));
    if (!matches) ap_fault(&policy->core);
    return matches && edit->browser_epoch == policy->browser_epoch;
}

void w890_end_browser(W890_POLICY *policy)
{
    policy->navigation++;
    sage_leave(&policy->gate);
    if (policy->browser_epoch != UINT64_MAX) policy->browser_epoch++;
}

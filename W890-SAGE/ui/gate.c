#include "gate.h"

static int management_form(uint16_t form) {
#ifdef W890_SUBPAGE_0603
    return form == SAGE_SECURITY || form == 0x7001;
#else
    return form == SAGE_SECURITY;
#endif
}

int sage_is_protected(uint16_t form) {
    static const uint16_t protected_forms[] = SAGE_PROTECTED_FORMS;
    for (size_t i = 0; i < sizeof(protected_forms) / sizeof(protected_forms[0]); ++i) {
        if (protected_forms[i] == form) return 1;
    }
    return 0;
}

void sage_leave(SAGE_GATE *gate) {
    ap_session_end(gate->credentials);
    gate->visit = 0;
    gate->form = SAGE_ROOT;
}

int sage_may_edit(const SAGE_GATE *gate) {
    return sage_is_protected(gate->form) && gate->visit != 0 &&
           gate->visit == gate->credentials->session_token && ap_can_enter(gate->credentials);
}

AP_STATUS sage_visit(SAGE_GATE *gate, uint16_t form, const uint8_t *secret, size_t length) {
    if (sage_is_protected(form) && sage_may_edit(gate)) {
        gate->form = form;
        return AP_OK;
    }
    sage_leave(gate);
    if (!sage_is_protected(form) && !management_form(form)) {
        gate->form = form;
        return AP_OK;
    }
    gate->visit = ap_session_begin(gate->credentials);
    if (management_form(form)) {
        gate->form = form;
        return AP_OK;  /* Public settings stay reachable even on a credential fault. */
    }
    AP_STATUS status = ap_unlock(gate->credentials, gate->visit, secret, length);
    if (status == AP_OK && ap_can_enter(gate->credentials)) {
        gate->form = form;
        return AP_OK;
    }
    sage_leave(gate);
    return status == AP_OK ? AP_DENIED : status;
}

AP_STATUS sage_manage(SAGE_GATE *gate, int owner_may_manage, int clear,
                      const uint8_t *old, size_t old_len, const uint8_t *next, size_t next_len) {
    if (!owner_may_manage || !management_form(gate->form)) return AP_DENIED;
    if (clear) return ap_clear_password(gate->credentials, gate->visit, old, old_len);
    return ap_set_password(gate->credentials, gate->visit, old, old_len, next, next_len);
}

/* Interactive OVMF owner. All changes are made to the selected guest's variables. */
#include "vm.h"
#include "gate.h"

#define UI_MAX 64
#define SCAN_F10 0x14
#define SCAN_ESC 0x17

typedef struct {
    VM vm;
    AP_CORE core;
    W890_STORE store;
    SAGE_GATE gate;
    uint8_t saved, staged;
    int sample_valid;
} APP;

static int escape(KEY key) { return key.scan == SCAN_ESC || key.ch == 0x1b; }

static AP_STATUS prompt(APP *app, const char *label, uint8_t buf[UI_MAX], size_t *length) {
    *length = 0;
    vm_status(&app->vm, label);
    /* Keep overflow count so a long input can never authenticate as its prefix. */
    size_t overflow = 0;
    KEY key;
    while (vm_key(&app->vm, &key)) {
        if (escape(key)) return AP_CANCELLED;
        if (key.ch == '\r') {
            if (overflow || *length < AP_PASSWORD_MIN) return AP_BAD_ARGUMENT;
            return AP_OK;
        }
        if (key.ch == '\b') {
            if (overflow) --overflow;
            else if (*length) buf[--*length] = 0;
        } else if (key.ch >= 0x20 && key.ch <= 0x7e) {
            if (*length < UI_MAX) buf[(*length)++] = (uint8_t)key.ch;
            else if (overflow < SIZE_MAX) ++overflow;
        } else if (key.ch) {
            /* Reject an unsupported character rather than silently omitting it. */
            return AP_BAD_ARGUMENT;
        }
    }
    return AP_CANCELLED;
}

static void report(APP *app, AP_STATUS status) {
    const char *marker;
    switch (status) {
        case AP_OK: marker = "W890_OK"; break;
        case AP_DENIED: marker = "W890_DENIED"; break;
        case AP_BAD_ARGUMENT: marker = "W890_INVALID_INPUT"; break;
        case AP_CANCELLED: marker = "W890_CANCELLED"; break;
        case AP_UNCONFIGURED: marker = "W890_ENROLL_REQUIRED"; break;
        case AP_RATE_LIMITED: marker = "W890_RATE_LIMITED"; break;
        case AP_ENTROPY_FAILED: marker = "W890_ENTROPY_FAILED"; break;
        case AP_STORAGE_FAILED: marker = "W890_STORAGE_FAILED"; break;
        case AP_CLOCK_FAILED: marker = "W890_CLOCK_FAILED"; break;
        default: marker = "W890_CREDENTIAL_FAULT"; break;
    }
    vm_status(&app->vm, marker);
}

static void menu(APP *app) {
    VM *vm = &app->vm;
    uint16_t page = app->gate.form;
    if (sage_is_protected(page) && !sage_may_edit(&app->gate)) {
        sage_leave(&app->gate);
        app->staged = app->saved;
        page = app->gate.form;
        vm_status(vm, "W890_VISIT_REVOKED");
    }
    if (page == SAGE_SECURITY) {
        vm_print(vm, u"Security | P Set/change Ai Tweaker password | C Clear | Esc Back\r\n");
        vm_print(vm, u"Use 8-64 printable ASCII characters. Esc cancels an input.\r\n");
        vm_status(vm, "W890_MENU_SECURITY");
    } else if (sage_is_protected(page)) {
        vm_print(vm, u"Ai Tweaker VM sample | E Toggle | R Child | F10 Save | Esc Back\r\n");
        if (app->sample_valid)
            vm_status(vm, app->staged ? "W890_SAMPLE_1" : "W890_SAMPLE_0");
        vm_status(vm, page == SAGE_TWEAKER ? "W890_MENU_TWEAKER" : "W890_MENU_CHILD");
    } else if (page == SAGE_FAVORITES) {
        vm_print(vm, u"My Favorites | D Open a sample shortcut to an Ai Tweaker child | Esc Back\r\n");
        vm_status(vm, "W890_MENU_FAVORITES");
    } else if (page == SAGE_ADVANCED) {
        vm_print(vm, u"Advanced | Esc Back\r\n");
        vm_status(vm, "W890_MENU_ADVANCED");
    } else {
        vm_print(vm, u"S Security | T Ai Tweaker | A Advanced | V My Favorites | Q Quit\r\n");
        vm_status(vm, "W890_MENU_MAIN");
    }
}

static AP_STATUS enter_form(APP *app, uint16_t form) {
    uint8_t secret[UI_MAX] = {0};
    size_t length = 0;
    AP_STATUS status = AP_OK;
    if (sage_is_protected(form) && !sage_may_edit(&app->gate) &&
        app->core.mode == AP_MODE_ENABLED) {
        status = prompt(app, "W890_UNLOCK", secret, &length);
    }
    if (status == AP_OK) status = sage_visit(&app->gate, form, secret, length);
    else sage_leave(&app->gate);
    ap_secure_zero(secret, sizeof(secret));
    if (!sage_is_protected(app->gate.form)) app->staged = app->saved;
    return status;
}

static AP_STATUS manage(APP *app, int clear) {
    uint8_t old[UI_MAX] = {0}, next[UI_MAX] = {0}, confirm[UI_MAX] = {0};
    size_t old_len = 0, next_len = 0, confirm_len = 0;
    AP_STATUS status = AP_OK;
    if (app->core.mode == AP_MODE_FAULT) return AP_CREDENTIAL_ERROR;
    if (app->core.mode == AP_MODE_ENABLED)
        status = prompt(app, "W890_OLD", old, &old_len);
    if (!clear && status == AP_OK) status = prompt(app, "W890_NEW", next, &next_len);
    if (!clear && status == AP_OK) status = prompt(app, "W890_CONFIRM", confirm, &confirm_len);
    if (status == AP_OK &&
        (next_len != confirm_len || !ap_constant_equal(next, confirm, next_len))) {
        status = AP_BAD_ARGUMENT;
    }
    /* The fixture models a Setup owner with management rights. Its caller in
     * a source-integrated browser must supply that owner's actual privilege. */
    if (status == AP_OK)
        status = sage_manage(&app->gate, 1, clear, old, old_len, next, next_len);
    ap_secure_zero(old, sizeof(old));
    ap_secure_zero(next, sizeof(next));
    ap_secure_zero(confirm, sizeof(confirm));
    return status;
}

static void save_and_exit(APP *app) {
    if (app->staged != app->saved) {
        uint8_t readback;
        if (!sage_may_edit(&app->gate) || !app->sample_valid ||
            vm_write_sample(&app->vm, app->staged) != 0 ||
            vm_read_sample(&app->vm, &readback) != 0 || readback != app->staged) {
            vm_status(&app->vm, "W890_F10_FAILED");
            return;
        }
        app->saved = readback;
    }
    sage_leave(&app->gate);
    vm_status(&app->vm, "W890_F10_SAVED");
}

static int dispatch(APP *app, KEY key) {
    uint16_t page = app->gate.form, ch = key.ch;
    if (sage_is_protected(page) && !sage_may_edit(&app->gate)) {
        sage_leave(&app->gate);
        app->staged = app->saved;
        vm_status(&app->vm, key.scan == SCAN_F10 ? "W890_F10_FAILED" : "W890_VISIT_REVOKED");
        menu(app);
        return 1;
    }
    if (ch >= 'a' && ch <= 'z') ch -= 'a' - 'A';
    if (key.scan == SCAN_F10) {
        save_and_exit(app);
    } else if (escape(key)) {
        uint16_t back = sage_is_protected(page) && page != SAGE_TWEAKER ? SAGE_TWEAKER : SAGE_ROOT;
        report(app, enter_form(app, back));
    } else if (page == SAGE_SECURITY && (ch == 'P' || ch == 'C')) {
        report(app, manage(app, ch == 'C'));
    } else if (page == SAGE_ROOT && ch == 'Q') {
        return 0;
    } else if (ch == 'S' || ch == 'A' || ch == 'T' || ch == 'V') {
        uint16_t target = ch == 'S' ? SAGE_SECURITY : ch == 'A' ? SAGE_ADVANCED :
                          ch == 'T' ? SAGE_TWEAKER : SAGE_FAVORITES;
        report(app, enter_form(app, target));
    } else if ((page == SAGE_FAVORITES && ch == 'D') || (sage_may_edit(&app->gate) && ch == 'R')) {
        report(app, enter_form(app, SAGE_SAMPLE_CHILD));
    } else if (ch == 'E' && sage_may_edit(&app->gate) && app->sample_valid) {
        app->staged ^= 1;
        vm_status(&app->vm, "W890_EDITED");
    } else return 1;
    /* Input without a state change needs no redraw. */
    menu(app);
    return 1;
}

STATUS efi_main(void *image, SYSTEM *system) {
    (void)image;
    if (!system || !system->in || !system->out || !system->rt || !system->bs)
        return EFI_ERROR(2);
    if (!vm_selected()) return EFI_ERROR(3);
    APP app;
    ap_secure_zero(&app, sizeof(app));
    if (!vm_start(&app.vm, system)) return EFI_ERROR(7);
    vm_print(&app.vm, u"W890-SAGE 0603 | Ai Tweaker offline VM fixture\r\n");
    AP_STATUS status = w890_store_init(&app.core, &app.store, system->rt->get_variable,
                                       system->rt->set_variable, &app.vm, vm_entropy, vm_now);
    app.gate.credentials = &app.core;
    sage_leave(&app.gate);
    report(&app, status);
    app.sample_valid = vm_read_sample(&app.vm, &app.saved) == 0;
    app.staged = app.saved;
    menu(&app);
    KEY key;
    while (vm_key(&app.vm, &key) && dispatch(&app, key)) {}
    sage_leave(&app.gate);
    vm_stop(&app.vm);
    ap_secure_zero(&app, sizeof(app));
    return 0;
}

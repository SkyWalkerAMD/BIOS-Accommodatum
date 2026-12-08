/* This EFI application is an automated QEMU TCG test driver. The synthetic
 * browser owns only this application's ConfigAccess instance and test keys. */
#include "fixture.h"

#define OLD_TEST "Example-Old1"
#define NEW_TEST "Example-New2"
#define FINAL_TEST "Example-Final3"
#define WRONG_TEST "Example-Wrong4"
#define CHANGE(a,b) a "\r" b "\r" b "\r!"

enum { MAIN_FORM=0x2712, AI_FORM=0x2713, SECURITY_FORM=0x271d, ADMIN_QID=0x271e };
enum { WRITE_NORMAL, WRITE_REFUSED, STOP_BEFORE_SET, STOP_AFTER_SET, ACKNOWLEDGED_WITHOUT_WRITE };
static GUID fixture_guid = {0xb1c167d4,0x11d0,0x4a9a,{0x8f,0x96,0x0f,0x61,0x77,0x23,0xb8,0x81}};
static const uint8_t formset[] = {0x4a,0x10,0x59,0x7b,0x0d,0xc0,0x58,0x41,0x87,0xff,0xf0,0x4d,0x63,0x96,0xa9,0x15};
static const uint8_t setup_sha[] = {0xc1,0xcf,0x9d,0x75,0x5c,0x2e,0xa0,0x43,0xd4,0x4f,0x19,0xfd,0xf4,0x00,0x9c,0xf8,0xb1,0x2b,0x03,0xf8,0x5e,0x89,0x39,0x03,0x4d,0xe1,0x9e,0xe1,0x82,0x51,0xb7,0x2e};
static const uint8_t tse_sha[] = {0x43,0xf8,0x0b,0xf7,0x38,0xe0,0xb1,0x10,0x14,0x31,0xb7,0x31,0x9a,0x8a,0x9c,0x00,0x60,0x65,0x5e,0x70,0x8f,0x22,0xf5,0xb6,0x37,0x96,0x20,0xae,0xe8,0x62,0xe6,0xfe};
static ST *firmware;
static ST test_table;
static RT test_rt;
static INPUT input;
static CONFIG config;
static W890_MENU_PAGE selected;
static const char *keys;
static unsigned keys_read, writes, write_mode, native_calls, native_admin;
static int tcg_guest;
static uint64_t browser_value, browser_request;
static const char *const stages[] = {"enroll", "old_after_interruption", "new_after_change",
                                    "committed_before_readback", "cleared"};
static unsigned stage;

static void trace(const char *s) {
    while (*s) {
        __asm__ volatile("outb %0,%1" :: "a"((uint8_t)*s), "Nd"((uint16_t)0x402));
        ++s;
    }
}

static void finish(unsigned code) {
    __asm__ volatile("outl %0,%1" :: "a"(code), "Nd"((uint16_t)0xf4));
    for (;;) __asm__ volatile("hlt");
}

void lab_check(int ok, const char *label) {
    trace(ok ? "W890 PASS " : "W890 FAIL ");
    trace(label);
    trace("\n");
    if (!ok) finish(0x11);
}

static void end_stage(void) {
    trace("W890 COLD_BOOT ");
    trace(stages[stage]);
    trace("\n");
    finish(0x10);
}

static int is_tcg(void) {
    uint32_t max, b, c, d;
    __asm__ volatile("cpuid" : "=a"(max), "=b"(b), "=c"(c), "=d"(d) : "a"(0x40000000), "c"(0));
    return max >= 0x40000000 && b == 0x54474354 && c == 0x43544743 && d == 0x47435447;
}

static int same_name(const C16 *a, const C16 *b) {
    for (unsigned i = 0; i < 128; ++i) {
        if (a[i] != b[i]) return 0;
        if (!a[i]) return 1;
    }
    return 0;
}

static ES EA set_credential(C16 *name, GUID *guid, uint32_t attributes, UN size, void *data) {
    lab_check(tcg_guest && same_name(name, w890_credential_name) &&
              !memcmp(guid, &w890_credential_guid, sizeof(*guid)) && attributes == 3 &&
              size == AP_RECORD_BYTES && data && ap_record_valid(data, size),
              "Runtime02 SetVariable uses only the independent credential and its exact schema");
    ++writes;
    if (write_mode == WRITE_REFUSED) return ERR(9);
    if (write_mode == ACKNOWLEDGED_WITHOUT_WRITE) return 0;
    if (write_mode == STOP_BEFORE_SET) {
        lab_check(1, "power removed before real credential SetVariable");
        end_stage();
    }
    ES status = firmware->rt->set_variable(name, guid, attributes, size, data);
    if (write_mode == STOP_AFTER_SET) {
        lab_check(status == 0, "power removed after real SetVariable returned success and before Runtime02 readback");
        end_stage();
    }
    return status;
}

static ES EA read_key(INPUT *self, KEY *key) {
    if (self != &input || !keys || !*keys) return ERR(7);
    ++keys_read;
    key->ch = (uint8_t)*keys++;
    key->scan = key->ch == 27 ? 0x17 : 0;
    return 0;
}

static void queue(const char *text) { keys = text; keys_read = 0; }
static int consumed(void) { return keys && !*keys && keys_read; }

static int EA observe(void *context, W890_MENU_PAGE *out) {
    if (context != &selected || !tcg_guest || !selected.form || !out) return 0;
    *out = selected;
    out->generation = lab_hii_generation;
    return 1;
}

static int EA profile_bound(void) { return tcg_guest && config.callback == w890_menu_callback; }
static int EA application_tpl(void) {
    UN old = firmware->bs->raise_tpl(31);
    firmware->bs->restore_tpl(old);
    return old == 4;
}
static int EA writable(void *p, size_t n) { return w890_memory_present(p, n, 1); }

static ES EA original_callback(CONFIG *self, UN action, uint16_t qid, uint8_t type, void *value, UN *request) {
    if (self != &config || action != 0 || qid != ADMIN_QID || type != 10 ||
        value != &browser_value || request != &browser_request) return ERR(2);
    ++native_calls;
    *request = 5;
    return native_admin ? 0 : ERR(15);
}

static ES open_page(uint16_t form) {
    w890_menu_invalidate();
    selected.form = form;
    selected.question = 0;
    return w890_menu_open();
}

static ES action(UN action_type, uint16_t qid) {
    selected.question = qid;
    CONFIG *bound = lab_hii_config();
    if (bound != &config) return ERR(7);
    browser_request = 0x8473;
    return bound->callback(bound, action_type, qid, 10, &browser_value, &browser_request);
}

static void load_record(uint8_t out[AP_RECORD_BYTES]) {
    uint32_t attributes = 0;
    UN n = AP_RECORD_BYTES;
    lab_check(!firmware->rt->get_variable(w890_credential_name, &w890_credential_guid, &attributes, &n, out) &&
              n == AP_RECORD_BYTES && attributes == 3 && ap_record_valid(out, n),
              "real GetVariable returns a valid 128-byte boot-service credential");
}

static void unchanged(const uint8_t before[AP_RECORD_BYTES], const char *label) {
    uint8_t data[AP_RECORD_BYTES];
    load_record(data);
    lab_check(!memcmp(data, before, sizeof(data)), label);
    ap_secure_zero(data, sizeof(data));
}

static void next_stage(void) {
    uint8_t next = (uint8_t)(stage + 1);
    lab_check(!firmware->rt->set_variable(U("W890LabStage"), &fixture_guid, 3, sizeof(next), &next),
              "commit next boot number in the separate test namespace");
}

static void configure(void) {
    test_table = *firmware;
    test_rt = *firmware->rt;
    input = *firmware->in;
    input.read = read_key;
    test_rt.set_variable = set_credential;
    test_table.in = &input;
    test_table.rt = &test_rt;
    selected.hii = lab_hii_handle;
    memcpy(selected.formset, formset, sizeof(formset));
    selected.can_manage = 1;
    selected.form = MAIN_FORM;
    lab_check(w890_menu_bind(&config, lab_hii_handle, original_callback, observe, &selected),
              "bind one ConfigAccess and observer to the menu flow");
    W890_HOST host = {1, sizeof(W890_HOST), profile_bound, application_tpl, w890_menu_owner_caller,
                      w890_menu_owner_active, writable, w890_console_prompt, w890_menu_authorize};
    AP_STATUS status = w890_runtime_bind(&test_table, &host, setup_sha, tse_sha);
    lab_check(status == (!stage ? AP_UNCONFIGURED : AP_OK), "bind one Runtime02 provider to OVMF variable services");
}

static void ordinary_and_admin(void) {
    queue("");
    lab_check(!open_page(MAIN_FORM) && !w890_menu_check() && !keys_read, "ordinary Main opens without a credential prompt");
    lab_check(!open_page(SECURITY_FORM), "ordinary Security form opens");
    native_admin = 0;
    lab_check(action(0, ADMIN_QID) == ERR(15) && native_calls == 1 && browser_request == 5,
              "simulated platform administrator callback keeps deny status and its output");
    native_admin = 1;
    lab_check(!action(0, ADMIN_QID) && native_calls == 2 && browser_request == 5 &&
              !keys_read && !writes, "simulated platform administrator callback keeps success and its output");
    native_admin = 0;
    const uint64_t expected = 0xc28715ef518f4565ULL;
    uint64_t value = expected;
    if (!stage) {
        lab_check(!firmware->rt->set_variable(U("LabPlatformControl"), &fixture_guid, 3, sizeof(value), &value),
                  "create separate platform-control sentinel");
    }
    value = 0;
    UN bytes = sizeof(value);
    uint32_t attributes = 0;
    lab_check(!firmware->rt->get_variable(U("LabPlatformControl"), &fixture_guid, &attributes, &bytes, &value) &&
              attributes == 3 && bytes == sizeof(value) && value == expected,
              "real OVMF retains the independent platform-control sentinel");
}

static void wait_retry(void) {
    /* The original core's five-second retry window spans page transitions. */
    lab_check(!firmware->bs->stall(6500000), "wait out the password retry window through real EFI Stall");
}

static void enroll_and_interrupt(void) {
    uint8_t before[AP_RECORD_BYTES];
    queue(OLD_TEST "\r" OLD_TEST "\r!");
    lab_check(!action(0, W890_SET_QID) && consumed() && writes == 1, "Security ACTION sets the independent password");
    load_record(before);
    queue("");
    lab_check(!action(1, W890_SET_QID) && !keys_read && writes == 1, "CHANGED acknowledgement performs no second write");
    queue(CHANGE(WRONG_TEST, NEW_TEST));
    lab_check(action(0, W890_SET_QID) == ERR(15) && consumed() && writes == 1, "Security change rejects the wrong old password");
    unchanged(before, "rejected change preserves the committed credential");
    wait_retry();
    queue(OLD_TEST "\r" NEW_TEST "\r\x1b");
    lab_check(action(0, W890_SET_QID) == ERR(15) && consumed() && writes == 1, "cancel at new-password confirmation leaves the record alone");
    write_mode = WRITE_REFUSED;
    queue(CHANGE(OLD_TEST, NEW_TEST));
    lab_check(action(0, W890_SET_QID) == ERR(15) && consumed() && writes == 2,
              "refused EFI SetVariable propagates through the Security callback");
    unchanged(before, "refused EFI write preserves the previous OVMF credential");
    next_stage();
    write_mode = STOP_BEFORE_SET;
    queue(CHANGE(OLD_TEST, NEW_TEST));
    action(0, W890_SET_QID);
    lab_check(0, "write-boundary stop must terminate the process");
}

static void cold_old_and_change(void) {
    queue(NEW_TEST "\r!");
    lab_check(open_page(AI_FORM) == ERR(15) && consumed(), "after pre-commit interruption the proposed new password is rejected");
    wait_retry();
    queue(OLD_TEST "\r");
    lab_check(!open_page(AI_FORM) && consumed() && !w890_menu_check(), "old password survives the write-before-commit interruption");
    lab_check(!open_page(SECURITY_FORM), "return to Security to change the password");
    queue(CHANGE(OLD_TEST, NEW_TEST));
    lab_check(!action(0, W890_SET_QID) && consumed() && writes == 1, "correct old password changes the real OVMF credential");
    uint8_t record[AP_RECORD_BYTES];
    load_record(record);
    ap_secure_zero(record, sizeof(record));
    next_stage();
    end_stage();
}

static void cold_new_and_refresh(void) {
    queue(OLD_TEST "\r!");
    lab_check(open_page(AI_FORM) == ERR(15) && consumed(), "old password is rejected on a cold boot after the completed change");
    wait_retry();
    queue(NEW_TEST "\r");
    lab_check(!open_page(AI_FORM) && consumed(), "new password opens Ai Tweaker after cold boot");
    queue("");
    lab_check(!w890_menu_check() && !keys_read, "repeat rendering within one live visit keeps its grant");
    lab_check(!open_page(MAIN_FORM), "leave an authorized Ai Tweaker visit for Main");
    queue("\x1b");
    lab_check(open_page(AI_FORM) == ERR(15) && consumed(), "the grant from the previous visit cannot re-open Ai Tweaker");
    queue(NEW_TEST "\r");
    lab_check(!open_page(AI_FORM) && consumed(), "fresh input reauthorizes the protected form before refresh");
    lab_hii_refresh();
    lab_check(w890_menu_check() == ERR(15), "refreshed Ai Tweaker cannot render using the previous grant");
    queue("\x1b");
    lab_check(open_page(AI_FORM) == ERR(15) && consumed(), "Escape at the refreshed Ai Tweaker prompt rejects entry");
    lab_check(!open_page(MAIN_FORM), "user can exit to Main while Ai Tweaker remains locked");
    queue(NEW_TEST "\r");
    lab_check(!open_page(AI_FORM) && consumed(), "after refresh and cancellation a new visit accepts the current password");
    lab_check(!open_page(SECURITY_FORM), "return to the original Security form for the durable-write test");
    next_stage();
    write_mode = STOP_AFTER_SET;
    queue(CHANGE(NEW_TEST, FINAL_TEST));
    action(0, W890_SET_QID);
    lab_check(0, "post-commit stop must terminate the process before readback");
}

static void cold_committed_and_clear(void) {
    queue(NEW_TEST "\r!");
    lab_check(open_page(AI_FORM) == ERR(15) && consumed(),
              "old credential is denied after power removal between SetVariable and readback");
    wait_retry();
    queue(FINAL_TEST "\r");
    lab_check(!open_page(AI_FORM) && consumed(), "committed credential opens Ai Tweaker after interrupted readback");
    lab_check(!open_page(SECURITY_FORM), "Security opens for authorized clear");
    uint8_t before[AP_RECORD_BYTES];
    load_record(before);
    queue(FINAL_TEST "\rn");
    lab_check(action(0, W890_CLEAR_QID) == ERR(15) && consumed() && !writes, "declining clear confirmation cancels without writing");
    queue(WRONG_TEST "\ry!");
    lab_check(action(0, W890_CLEAR_QID) == ERR(15) && consumed() && !writes, "wrong current password cannot clear the credential");
    unchanged(before, "both declined and denied clears preserve the exact active credential");
    wait_retry();
    queue(FINAL_TEST "\ry!");
    lab_check(!action(0, W890_CLEAR_QID) && consumed() && writes == 1, "current password clears protection through the original Security action");
    uint8_t disabled[AP_RECORD_BYTES];
    load_record(disabled);
    lab_check(memcmp(disabled, before, sizeof(disabled)) && w890_password_core.mode == AP_MODE_DISABLED,
              "clear persists the disabled record and keeps the variable present");
    next_stage();
    end_stage();
}

static uint32_t screen_crc(void) {
    GUID gop_guid = {0x9042a9de,0x23dc,0x4a38,{0x96,0xfb,0x7a,0xde,0xd0,0x80,0x51,0x6a}};
    GOP *gop = 0;
    if (firmware->bs->locate_protocol(&gop_guid, 0, (void **)&gop) || !gop || !gop->mode || !gop->mode->info)
        lab_check(0, "real GOP available for framebuffer verification");
    UN width = gop->mode->info->width, height = gop->mode->info->height;
    if (!width || width > 4096 || !height || height > 2160) lab_check(0, "bounded guest framebuffer");
    UN n = width*height*sizeof(PIXEL);
    PIXEL *pixels = 0;
    uint32_t crc = 0;
    if (firmware->bs->allocate_pool(4, n, (void **)&pixels) || !pixels ||
        gop->blt(gop, pixels, BLT_VIDEO_TO_BUFFER, 0, 0, 0, 0, width, height, 0) ||
        firmware->bs->crc32(pixels, n, &crc)) lab_check(0, "capture original guest framebuffer");
    firmware->bs->free_pool(pixels);
    return crc;
}

static void cold_disabled_and_fault(void) {
    queue("");
    lab_check(w890_password_core.mode == AP_MODE_DISABLED && !open_page(AI_FORM) &&
              !w890_menu_check() && !keys_read && !writes,
              "authenticated clear persists through a fresh QEMU process without a prompt or rewrite");
    lab_check(!open_page(SECURITY_FORM), "Security remains available after authorized clear");
    uint8_t disabled[AP_RECORD_BYTES];
    load_record(disabled);
    firmware->out->enable_cursor(firmware->out, 0);
    firmware->out->out(firmware->out, U("W890 Security screen restoration marker\r\n"));
    OUTMODE previous = *firmware->out->mode;
    uint32_t pixels = screen_crc();
    queue(FINAL_TEST "\r" FINAL_TEST "\r!");
    write_mode = ACKNOWLEDGED_WITHOUT_WRITE;
    lab_check(action(0, W890_SET_QID) == ERR(15) && keys_read && writes == 1 &&
              w890_password_core.mode == AP_MODE_FAULT,
              "success-without-write is detected on real OVMF readback and revokes the credential provider");
    OUTMODE current = *firmware->out->mode;
    lab_check(screen_crc() == pixels && current.attribute == previous.attribute && current.mode == previous.mode &&
              current.column == previous.column && current.row == previous.row && current.cursor == previous.cursor,
              "the failed write restores the actual GOP pixels, text attributes and cursor");
    unchanged(disabled, "false success leaves the original disabled record intact");
    queue("");
    lab_check(open_page(AI_FORM) == ERR(15) && !keys_read, "ambiguous storage result closes the protected page");
    lab_check(!open_page(MAIN_FORM) && !open_page(SECURITY_FORM) && !keys_read,
              "Main and Security remain accessible following a storage fault");
    native_admin = 1;
    lab_check(!action(0, ADMIN_QID) && native_calls == 3 && browser_request == 5 && !keys_read,
              "the existing administrator handler still receives its own callback after storage fault");
    end_stage();
}

ES EA efi_main(HANDLE image, ST *st) {
    /* No port I/O, callbacks, reads or writes to NVRAM before the TCG guard. */
    if (!is_tcg()) return ERR(3);
    tcg_guest = 1;
    firmware = st;
    uint8_t value = 0;
    UN bytes = sizeof(value);
    uint32_t attributes = 0;
    ES status = st->rt->get_variable(U("W890LabStage"), &fixture_guid, &attributes, &bytes, &value);
    lab_check(status == ERR(14) || (status == 0 && bytes == 1 && attributes == 3 && value > 0 && value < 5),
              "TCG guest reads its bounded phase from the private VARS image");
    stage = status == 0 ? value : 0;
    config.callback = w890_menu_callback;
    lab_hii_install(st, image, &config, stage == 0);
    configure();
    ordinary_and_admin();
    switch (stage) {
        case 0: enroll_and_interrupt(); break;
        case 1: cold_old_and_change(); break;
        case 2: cold_new_and_refresh(); break;
        case 3: cold_committed_and_clear(); break;
        case 4: cold_disabled_and_fault(); break;
    }
    return ERR(7);
}

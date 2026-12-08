/* OVMF application. Load and challenge the unmodified CAP Provider separately
 * from the production objects linked to the fixture-owned browser session. */
#include "provider.h"
#include "navigation.h"
#include "fixture.h"

ST *system_table;
#include "fixture_io.inc"

static C16 optional_checkpoint[] = L"SageOptionalPageCycleQaV1";
static const uint8_t final_provider_hash[32] = FINAL_PROVIDER_SHA256;
static uint64_t fixture_token;
static unsigned fixture_session, fixture_call, password_prompts, write_attempts;

static int EA fixture_tpl(void) {
    UN saved = system_table->bs->raise_tpl(31);
    system_table->bs->restore_tpl(saved);
    return saved == 4;
}

static int EA fixture_caller(void *caller, unsigned operation, uint64_t *out,
                             uint64_t token, uint32_t depth) {
    if (!fixture_session || !caller || operation != fixture_call) return 0;
    if (operation == 1) return out == &fixture_token && !token && !depth;
    return operation == 2 && !out && token && token == fixture_token && depth == 1;
}

static int EA fixture_owner(uint64_t token, uint32_t depth) {
    return fixture_session && token && token == fixture_token && depth == 1;
}

static int EA fixture_writable(void *address, UN length) {
    return address == &fixture_token && length == sizeof(fixture_token);
}

static int EA fixture_prompt(int operation) {
    ++password_prompts;
    qa_nav_note_prompt(operation);
    return operation < 0 ? ensure_unlocked() : manage_password(operation);
}

static int record_write(void *ctx, const uint8_t *bytes, size_t size) {
    ++write_attempts;
    return persist(ctx, bytes, size);
}

static void begin_session(void) {
    fixture_token = 0;
    fixture_session = 1;
    fixture_call = 1;
    ES status = native_provider.begin(&native_provider, &fixture_token);
    fixture_call = 0;
    check(!status && fixture_token && platform_session_owned() && !password_core.unlocked,
          "new fixture browser session starts with no inherited password grant");
    qa_nav_reset(QA_SECURITY);
    check(qa_nav_current() == QA_SECURITY, "starting Security page selected");
}

static void end_session(void) {
    fixture_call = 2;
    ES status = native_provider.end(&native_provider, fixture_token);
    fixture_call = 0;
    fixture_session = 0;
    fixture_token = 0;
    check(!status && !password_core.active && !password_core.unlocked && !platform_can_enter(),
          "complete browser session exit revokes ownership and grant");
}

static void cold_cap_provider(HANDLE image, uint32_t expected) {
    LOADED *loaded = 0;
    FileSystem *fs = 0;
    File *root = 0, *file = 0;
    BS *bs = system_table->bs;
    check(!bs->handle_protocol(image, &loaded_guid, (void **)&loaded) && loaded &&
          !bs->handle_protocol(loaded->device, &fs_guid, (void **)&fs) && fs &&
          !fs->open(fs, &root) && root, "open test boot volume");
    check(!root->open(root, &file, U("\\NATIVE12.EFI"), 1, 0) && file, "open Provider extracted from final CAP");
    UN size = FINAL_PROVIDER_BYTES + 1;
    uint8_t *bytes = alloc(size);
    check(bytes && !file->read(file, &size, bytes) && size == FINAL_PROVIDER_BYTES &&
          !file->close(file) && !root->close(root), "complete CAP Provider file read");
    uint8_t digest[32];
    ap_sha256(bytes, size, digest);
    check(ap_constant_equal(digest, final_provider_hash, sizeof(digest)), "CAP Provider SHA-256 verified in guest");
    HANDLE driver = 0;
    check(!bs->load_image(0, image, 0, bytes, size, &driver) && driver, "OVMF LoadImage accepted final CAP Provider");
    release(bytes);
    check(!bs->start_image(driver, 0, 0), "OVMF started final CAP Provider");
    GATE_PROVIDER *p = 0;
    check(!bs->locate_protocol(&provider_guid, 0, (void **)&p) && p && p != &native_provider &&
          p->magic == PROVIDER_MAGIC && p->revision == 3 && p->size == sizeof(*p),
          "actual DXE publishes its own page-scoped protocol");
    check(p->query(p) == expected, "actual DXE cold state matches persistent credential and contains no browser owner");
    trace("FROZEN_PROVIDER_FLAGS "); decimal(p->query(p)); trace("\n");
    uint64_t token = 0;
    check(p->begin(p, &token) == ERR(15) && !token, "actual DXE rejects unrelated application as browser owner");
    check(p->request(p) == ERR(15) && p->manage(p, 0) == ERR(15) && p->manage(p, 1) == ERR(15),
          "actual DXE rejects unowned unlock, change and clear");
    check(p->visit && p->visit(p, GATE_VISIT_PREPARE, 0x2714) == ERR(15) &&
          p->visit(p, GATE_VISIT_CHECK, 0x2714) == ERR(15) &&
          p->visit(p, GATE_VISIT_ACCEPT, 0x2714) == ERR(15) &&
          p->visit(p, GATE_VISIT_CANCEL, 0x2714) == ERR(15),
          "actual DXE rejects every unowned page-visit operation");
    check(p->query(p) == expected, "unowned requests leave actual DXE policy unchanged");
}

static void absent(void) {
    uint8_t data[AP_RECORD_BYTES];
    size_t size = sizeof(data);
    check(read_record(0, data, sizeof(data), &size) == AP_READ_NOT_FOUND && size == 0 &&
          password_core.mode == AP_MODE_UNCONFIGURED, "variable absent and first-enrollment mode preserved");
    check(write_attempts == 0, "no credential write attempted on blank storage");
}

static void digest_record(unsigned generation, unsigned enabled, uint8_t out[32]) {
    uint8_t data[AP_RECORD_BYTES];
    size_t size = 0;
    check(read_record(0, data, sizeof(data), &size) == AP_READ_OK && size == sizeof(data) &&
          ap_record_valid(data, size), "whole boot-service nonvolatile record read back and validated");
    uint32_t flag;
    uint64_t gen;
    memcpy(&flag, data + 12, sizeof(flag));
    memcpy(&gen, data + 24, sizeof(gen));
    check(gen == generation && flag == enabled && ap_constant_equal(data, password_core.record, size),
          "credential generation, enabled flag and committed bytes match");
    ap_sha256(data, size, out);
    ap_secure_zero(data, sizeof(data));
}

static void preserved(unsigned generation, unsigned enabled, const uint8_t expected[32]) {
    uint8_t digest[32];
    digest_record(generation, enabled, digest);
    check(ap_constant_equal(digest, expected, sizeof(digest)), "prior durable credential preserved byte for byte");
}

static void quiet(enum QA_PAGE page, enum QA_ROUTE route) {
    unsigned requests = qa_nav_prompts(), dialogs = password_prompts;
    check(qa_nav_to(page, route) && qa_nav_current() == (int)page, "selected requested page");
    check(qa_nav_prompts() == requests && password_prompts == dialogs, "no repeated password request or dialog");
    if (page == QA_MAIN || page == QA_SECURITY || page == QA_ADVANCED)
        check(!password_core.unlocked, "leaving protected visit revokes its grant");
}

static void keyboard_step(const char *prefix, const char *tag) {
    trace(prefix); trace(tag); trace("\n");
}

static void protected_entry(const char *tag, enum QA_PAGE target, enum QA_ROUTE route,
                            int direction, AP_STATUS expected) {
    int previous = qa_nav_current();
    int previous_parent = qa_nav_history_parent();
    unsigned requests = qa_nav_prompts(), dialogs = password_prompts, writes = write_attempts;
    keyboard_step("STEP ", tag);
    ui_operation = 0;
    ui_status = UINT64_MAX;
    int accepted = direction ? qa_nav_tab(direction) : qa_nav_to(target, route);
    check(accepted == (expected == AP_OK) && ui_operation == 10 && ui_status == (uint64_t)expected,
          "navigation followed production credential result");
    check(qa_nav_prompts() == requests + 1 && password_prompts == dialogs + 1,
          "one independent credential prompt for this entry");
    int selected = accepted ? (int)target : previous;
    check(qa_nav_current() == selected && qa_nav_history_current() == selected,
          "selected page and navigation history agree after successful or rejected entry");
    if (!accepted)
        check(qa_nav_history_parent() == previous_parent, "denied entry preserves the source page parent");
    check(write_attempts == writes, "navigation never writes credentials");
    if (accepted || (previous != QA_FAVORITES && previous != QA_TWEAKER && previous != QA_CHILD))
        check(password_core.unlocked == accepted, "credential grant reflects the result of ordinary-page entry");
    keyboard_step("DONE ", tag);
}

static void navigation(const char *tag, enum QA_ROUTE route, AP_STATUS expected) {
    protected_entry(tag, QA_TWEAKER, route, 0, expected);
}

static void blocked_exit(void) {
    unsigned vetoes = qa_nav_vetoes(), dialogs = password_prompts, requests = qa_nav_prompts();
    int previous_parent = qa_nav_history_parent();
    qa_nav_veto_next();
    check(!qa_nav_to(QA_MAIN, QA_MENU) && qa_nav_vetoes() == vetoes + 1 &&
          qa_nav_current() == QA_TWEAKER && qa_nav_history_current() == QA_TWEAKER,
          "fixture navigation callback veto retains the authorized page and history");
    check(qa_nav_history_parent() == previous_parent, "vetoed exit preserves the source page parent");
    check(password_prompts == dialogs && qa_nav_prompts() == requests,
          "vetoed departure does not ask for the password");
    quiet(QA_TWEAKER, QA_MENU);
}

static void manage(const char *tag, int clear, AP_STATUS expected) {
    unsigned writes = write_attempts, dialogs = password_prompts;
    check(qa_nav_current() == QA_SECURITY, "test application invokes management in its own Security session");
    keyboard_step("STEP ", tag);
    ui_operation = 0;
    ui_status = UINT64_MAX;
    unsigned short id = clear ? 0xffe1 : 0xffe0;
    unsigned int action_request = 0xffffffffu;
    ES status = qa_security_action(0, id, &action_request);
    check(status == (expected == AP_OK ? 0 : ERR(15)) && !action_request &&
          ui_operation == (unsigned)(11 + clear) && ui_status == (uint64_t)expected,
          "production Security CHANGING callback, Provider and console report the expected result");
    if (!status) {
        action_request = 0xffffffffu;
        check(!qa_security_action(1, id, &action_request) && !action_request,
              "production Security CHANGED callback acknowledges the completed action");
    }
    check(password_prompts == dialogs + 1, "one management transaction");
    unsigned should_write = expected == AP_OK || expected == AP_STORAGE_FAILED;
    check(write_attempts == writes + should_write, "only a confirmed authorized operation reaches storage");
    check(!password_core.unlocked, "management action leaves no Ai Tweaker grant");
    keyboard_step("DONE ", tag);
}

static void verify_A_after_failure(const char *tag, const uint8_t previous[32]) {
    preserved(1, 1, previous);
    navigation(tag, QA_MENU, AP_OK);
    quiet(QA_SECURITY, QA_TAB);
}

static void first_cycle(uint8_t saved[32]) {
    absent();
    quiet(QA_TWEAKER, QA_MENU);
    quiet(QA_CHILD, QA_MENU);
    quiet(QA_SECURITY, QA_TAB);
    quiet(QA_TWEAKER, QA_TAB);
    quiet(QA_SECURITY, QA_MENU);
    absent();
    manage("enroll_mismatch", 0, AP_CANCELLED);
    absent();
    manage("enroll_cancel", 0, AP_CANCELLED);
    absent();
    manage("enroll_A", 0, AP_OK);
    uint8_t a[32];
    digest_record(1, 1, a);
    check(!platform_can_enter(), "successful first registration locks entry immediately");
    navigation("menu_wrong_B", QA_MENU, AP_DENIED);
    cooldown();
    navigation("menu_accept_A", QA_MENU, AP_OK);
    blocked_exit();
    quiet(QA_TWEAKER, QA_MENU);
    quiet(QA_CHILD, QA_MENU);
    quiet(QA_TWEAKER, QA_TAB);
    quiet(QA_ADVANCED, QA_TAB);
    protected_entry("tab_wrong_B", QA_TWEAKER, QA_TAB, -1, AP_DENIED);
    cooldown();
    quiet(QA_MAIN, QA_MENU);
    protected_entry("tab_accept_A", QA_TWEAKER, QA_TAB, 1, AP_OK);
    quiet(QA_CHILD, QA_TAB);
    quiet(QA_SECURITY, QA_TAB);
    protected_entry("favorites_accept_A", QA_FAVORITES, QA_MENU, 0, AP_OK);
    navigation("favorites_reject_B", QA_TAB, AP_DENIED);
    quiet(QA_FAVORITES, QA_MENU);
    quiet(QA_SECURITY, QA_TAB);
    cooldown();

    manage("change_wrong_old", 0, AP_DENIED);
    cooldown();
    verify_A_after_failure("after_wrong_A", a);
    manage("change_mismatch", 0, AP_CANCELLED);
    verify_A_after_failure("after_mismatch_A", a);
    manage("change_cancel", 0, AP_CANCELLED);
    verify_A_after_failure("after_cancel_A", a);
    reject_next_write = 1;
    manage("change_refused", 0, AP_STORAGE_FAILED);
    check(!reject_next_write && rejected_count == 1, "one explicit OVMF credential write refusal observed");
    verify_A_after_failure("after_refused_A", a);

    manage("change_A_to_B", 0, AP_OK);
    digest_record(2, 1, saved);
    check(!ap_constant_equal(a, saved, 32), "authorized change commits a new durable record");
    end_session();
    begin_session();
    navigation("session_reject_A", QA_MENU, AP_DENIED);
    cooldown();
    navigation("session_accept_B", QA_TAB, AP_OK);
    preserved(2, 1, saved);
}

static void second_cycle(const uint8_t before[32], uint8_t after[32]) {
    preserved(2, 1, before);
    navigation("cold_reject_A", QA_TAB, AP_DENIED);
    cooldown();
    navigation("cold_accept_B", QA_MENU, AP_OK);
    quiet(QA_SECURITY, QA_TAB);
    manage("clear_wrong_A", 1, AP_DENIED);
    preserved(2, 1, before);
    cooldown();
    manage("clear_B", 1, AP_OK);
    digest_record(3, 0, after);
    quiet(QA_TWEAKER, QA_TAB);
    quiet(QA_MAIN, QA_TAB);
    quiet(QA_TWEAKER, QA_MENU);
}

static ES checkpoint_read(C16 *name, Checkpoint *out) {
    UN size = sizeof(*out);
    uint32_t attrs = 0;
    ES status = system_table->rt->get_variable(name, &checkpoint_guid, &attrs, &size, out);
    check(status == ERR(14) || (!status && size == sizeof(*out) && attrs == 3 && out->version == 1),
          "test checkpoint absent or valid");
    return status;
}

ES EA efi_main(HANDLE image, ST *st) {
    if (!tcg()) return ERR(3);
    system_table = st;
    check(!st->bs->set_watchdog(0, 0, 0, 0), "watchdog disabled for guest keyboard tests");
    Checkpoint current = {0}, legacy = {0};
    ES have_current = checkpoint_read(optional_checkpoint, &current);
    ES have_legacy = checkpoint_read(checkpoint_name, &legacy);
    if (!have_current) {
        check(have_legacy == ERR(14) && (current.completed == 1 || current.completed == 2),
              "new guest checkpoint identifies the preceding independent boot");
        phase = current.completed == 1 ? 2 : 4;
    } else if (!have_legacy) {
        check(legacy.completed == 1, "upgrade uses original NATIVE12 first-boot checkpoint");
        phase = 3;
    } else phase = 1;

    trace("PHASE "); decimal(phase); trace("\n");
    cold_cap_provider(image, PROVIDER_READY | ((phase == 1 || phase == 4) ? PROVIDER_DISABLED : 0));
    start_clock();
    AP_ENV env = {0, read_record, record_write, entropy, now};
    PROVIDER_HOST hooks = {fixture_tpl, fixture_caller, fixture_owner, fixture_writable, fixture_prompt};
    check(provider_initialize(&env, &hooks) == (phase == 1 ? AP_UNCONFIGURED : AP_OK),
          "production objects initialized from the guest's own real OVMF variable store");
    check(!platform_session_owned() && !platform_can_enter() && !password_core.unlocked,
          "cold guest has no inherited session or grant");
    begin_session();
    uint8_t digest[32];
    if (phase == 1) first_cycle(digest);
    else if (phase == 2) second_cycle(current.digest, digest);
    else if (phase == 3) {
        preserved(2, 1, legacy.digest);
        navigation("upgrade_reject_A", QA_MENU, AP_DENIED);
        cooldown();
        navigation("upgrade_accept_B", QA_TAB, AP_OK);
        preserved(2, 1, legacy.digest);
        check(!write_attempts, "upgrade accepts old B without rewriting the original credential");
    } else {
        preserved(3, 0, current.digest);
        quiet(QA_TWEAKER, QA_MENU);
        quiet(QA_MAIN, QA_TAB);
        quiet(QA_TWEAKER, QA_TAB);
        check(!write_attempts, "cleared policy stays password-free after cold boot without rewriting it");
    }
    end_session();
    if (phase == 1 || phase == 2) {
        current.version = 1;
        current.completed = phase;
        memcpy(current.digest, digest, sizeof(digest));
        check(!st->rt->set_variable(optional_checkpoint, &checkpoint_guid, 3, sizeof(current), &current),
              "distinct test checkpoint written for next QEMU boot");
    }
    trace("CHECKS "); decimal(checks); trace("\n");
    finish(1);
    return 0;
}

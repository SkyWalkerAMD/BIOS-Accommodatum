/* OVMF-only test application. The frozen provider and this application's
 * separately linked password core have separate state and session lifetimes. */
#include "provider.h"

typedef struct File File;
struct File {
    uint64_t revision;
    ES (EA *open)(File *, File **, C16 *, uint64_t, uint64_t);
    ES (EA *close)(File *);
    void *del;
    ES (EA *read)(File *, UN *, void *);
};
typedef struct FileSystem FileSystem;
struct FileSystem { uint64_t revision; ES (EA *open)(FileSystem *, File **); };
typedef struct { uint32_t version, completed; uint8_t digest[32]; } Checkpoint;

static GUID loaded_guid = {0x5b1b31a1,0x9562,0x11d2,{0x8e,0x3f,0,0xa0,0xc9,0x69,0x72,0x3b}};
static GUID fs_guid = {0x964e5b22,0x6459,0x11d2,{0x8e,0x39,0,0xa0,0xc9,0x69,0x72,0x3b}};
static GUID provider_guid = {0xf29d11ab,0xc12a,0x455a,{0x95,0xd3,0x9a,0x8e,0xcf,0x04,0x5c,0x04}};
static GUID credential_guid = {0x750e9d9d,0xf2d8,0x4e14,{0x9b,0x53,0x89,0x23,0xa7,0x19,0x04,0x61}};
static GUID checkpoint_guid = {0x8855f295,0xbc0e,0x4b87,{0xb6,0x26,0xc1,0xeb,0x91,0x04,0x11,0x24}};
static GUID rng_guid = {0x3152bca5,0xeade,0x433d,{0x86,0x2e,0xc0,0x1c,0xdc,0x29,0x1f,0x44}};
static GUID cpu_guid = {0x26baccb1,0x6f42,0x11d4,{0xbc,0xe7,0,0x80,0xc7,0x3c,0x88,0x81}};
static C16 credential_name[] = L"AiTweakerPassword1904";
static C16 checkpoint_name[] = L"SagePasswordCycleQaV1";
static const uint8_t provider_hash[] = {
    0xd7,0x1f,0x28,0x91,0xd2,0x5f,0x52,0xdd,0xf1,0x9a,0x7b,0x8b,0x86,0x22,0x2b,0x3d,
    0x7d,0xf4,0x98,0xeb,0xdb,0xc8,0xc8,0xc0,0x5f,0xe7,0xca,0xfa,0x0f,0x49,0xa3,0x05
};
/* One public, disposable example, used to distinguish disabled mode from an
 * authenticated session. The host uses the same example at the console. */
static const uint8_t retired_b[] = "example1904b";

AP_CORE password_core;
ST *system_table;
int boot_services_ended;
static unsigned checks, ui_operation;
static uint64_t ui_status, tick_origin, ticks_per_ms;
static CPU *cpu;
static int reject_next_write;
static unsigned rejected_count;
static uint32_t phase;

void *memcpy(void *dst, const void *src, size_t size) {
    uint8_t *out = dst;
    const uint8_t *in = src;
    for (size_t i = 0; i < size; ++i) out[i] = in[i];
    return dst;
}
void *memset(void *dst, int byte, size_t size) {
    uint8_t *out = dst;
    for (size_t i = 0; i < size; ++i) out[i] = (uint8_t)byte;
    return dst;
}
void *alloc(UN size) {
    void *out = 0;
    return system_table->bs->allocate_pool(4, size, &out) == 0 ? out : 0;
}
void release(void *p) { if (p) system_table->bs->free_pool(p); }
int platform_session_owned(void) { return password_core.active; }
int platform_can_enter(void) { return ap_can_enter(&password_core); }
void audit(uint32_t op, uint64_t status) { ui_operation = op; ui_status = status; }

static void trace(const char *s) {
    while (*s) {
        __asm__ volatile("outb %0,%1" :: "a"((uint8_t)*s++), "Nd"((uint16_t)0x402));
    }
}
static void decimal(unsigned value) {
    char number[12];
    unsigned i = sizeof(number) - 1;
    number[i] = 0;
    do { number[--i] = (char)('0' + value % 10); value /= 10; } while (value);
    trace(&number[i]);
}
static void finish(int ok) {
    trace(ok ? "SAGE_CYCLE_PASS\n" : "SAGE_CYCLE_FAIL\n");
    __asm__ volatile("outl %0,%1" :: "a"(ok ? 0x10u : 0x11u), "Nd"((uint16_t)0xf4));
    for (;;) __asm__ volatile("hlt");
}
static void check(int condition, const char *label) {
    ++checks;
    trace(condition ? "PASS " : "FAIL "); trace(label); trace("\n");
    if (!condition) finish(0);
}
static int tcg(void) {
    uint32_t a,b,c,d;
    __asm__ volatile("cpuid" : "=a"(a),"=b"(b),"=c"(c),"=d"(d) : "a"(0x40000000),"c"(0));
    return b == 0x54474354 && c == 0x43544743 && d == 0x47435447;
}

static AP_READ_RESULT read_record(void *ctx, uint8_t *out, size_t capacity, size_t *length) {
    (void)ctx;
    UN size = capacity;
    uint32_t attributes = 0;
    ES status = system_table->rt->get_variable(credential_name, &credential_guid, &attributes, &size, out);
    *length = status == ERR(14) ? 0 : size;
    if (status == ERR(14)) return AP_READ_NOT_FOUND;
    return status == 0 && attributes == 3 ? AP_READ_OK : AP_READ_ERROR;
}
static int persist(void *ctx, const uint8_t *data, size_t size) {
    (void)ctx;
    uint8_t actual[AP_RECORD_BYTES];
    size_t length = 0;
    if (!platform_session_owned() || !ap_record_valid(data, size)) return 1;
    /* Test the firmware's real error return on one attempted write. OVMF
     * rejects attribute changes to an existing variable. The ordinary
     * path uses its original NV | BOOTSERVICE_ACCESS attributes. */
    int inject = reject_next_write;
    reject_next_write = 0;
    ES status = system_table->rt->set_variable(credential_name, &credential_guid, inject ? 7 : 3, size, (void *)data);
    if (inject) {
        check(status == ERR(2), "one-shot SetVariable rejected attribute change with EFI_INVALID_PARAMETER");
        ++rejected_count;
    }
    if (status) return 1;
    if (read_record(0, actual, sizeof(actual), &length) != AP_READ_OK ||
        length != size || !ap_constant_equal(actual, data, size)) {
        ap_fault(&password_core);
        return 1;
    }
    return 0;
}
static int entropy(void *ctx, uint8_t *out, size_t n) {
    (void)ctx;
    RNG *rng = 0;
    ES status = system_table->bs->locate_protocol(&rng_guid, 0, (void **)&rng);
    if (status == ERR(14)) return cpu_entropy(out, n);
    return status || !rng || !rng->get || rng->get(rng, 0, n, out);
}
static void start_clock(void) {
    uint64_t first = 0, last = 0;
    check(!system_table->bs->locate_protocol(&cpu_guid, 0, (void **)&cpu) && cpu && cpu->timer_count,
          "UEFI CPU timer is available");
    check(!cpu->timer(cpu,0,&first,0) && !system_table->bs->stall(200000) &&
          !cpu->timer(cpu,0,&last,0) && last >= first + 200, "monotonic timer calibrated against UEFI Stall");
    tick_origin = last;
    ticks_per_ms = (last - first + 199) / 200;
}
static int now(void *ctx, uint64_t *value) {
    (void)ctx;
    uint64_t tick = 0;
    if (cpu->timer(cpu,0,&tick,0) || tick < tick_origin) return 1;
    *value = (tick - tick_origin) / ticks_per_ms;
    return 0;
}
static void cooldown(void) {
    for (unsigned i = 0; i < 150; ++i) {
        if (ap_retry_remaining_ms(&password_core) == 0) {
            check(1, "retry deadline elapsed on the UEFI timer");
            return;
        }
        system_table->bs->stall(100000);
    }
    check(0, "retry deadline elapsed on the UEFI timer");
}

static void cold_provider(HANDLE image, unsigned expected) {
    FileSystem *fs = 0;
    File *root = 0, *file = 0;
    LOADED *loaded = 0;
    BS *bs = system_table->bs;
    check(!bs->handle_protocol(image, &loaded_guid, (void **)&loaded) && loaded &&
          !bs->handle_protocol(loaded->device, &fs_guid, (void **)&fs) && fs &&
          !fs->open(fs,&root) && root, "open test application's read-only boot volume");
    check(!root->open(root,&file,U("\\NATIVE12.EFI"),1,0) && file, "open the 1904 review-image provider");
    uint8_t *bytes = alloc(38913);
    UN size = 38913;
    check(bytes && !file->read(file,&size,bytes) && size == 38912 && !file->close(file) && !root->close(root),
          "provider file has exactly the reviewed length");
    uint8_t digest[32];
    ap_sha256(bytes,size,digest);
    check(ap_constant_equal(digest,provider_hash,sizeof(digest)), "guest independently verifies provider PE32 SHA-256");
    HANDLE driver = 0;
    check(!bs->load_image(0,image,0,bytes,size,&driver) && driver, "UEFI LoadImage accepts the frozen provider");
    release(bytes);
    check(!bs->start_image(driver,0,0), "UEFI StartImage starts the frozen provider");
    GATE_PROVIDER *p = 0;
    check(!bs->locate_protocol(&provider_guid,0,(void **)&p) && p && p->magic == PROVIDER_MAGIC &&
          p->revision == 1 && p->size == sizeof(*p), "frozen provider publishes its named v1 protocol");
    check(p->query(p) == expected, "frozen provider cold flags agree with previous durable record and contain no owner or grant");
    trace("FROZEN_PROVIDER_FLAGS "); decimal(p->query(p)); trace("\n");
    uint64_t token = 0;
    check(p->begin(p,&token) == ERR(15) && !token, "frozen provider denies Begin from the ordinary test application");
    check(p->request(p) == ERR(15), "frozen provider denies an unowned request");
    check(p->manage(p,0) == ERR(15) && p->manage(p,1) == ERR(15), "frozen provider denies unowned change and clear");
    check(p->query(p) == expected, "rejected requests leave frozen provider flags unchanged");
}
static void record_digest(unsigned generation, unsigned enabled, uint8_t digest[32]) {
    uint8_t record[AP_RECORD_BYTES];
    size_t size = 0;
    check(read_record(0,record,sizeof(record),&size) == AP_READ_OK && size == sizeof(record),
          "read back complete NV and boot-service-only record");
    check(ap_record_valid(record,size), "read-back record passes production format and checksum validation");
    uint32_t flag;
    uint64_t gen;
    memcpy(&flag,record+12,sizeof(flag)); memcpy(&gen,record+24,sizeof(gen));
    check(gen == generation && flag == enabled, "on-disk credential generation and enabled flag match expectation");
    check(ap_constant_equal(password_core.record,record,sizeof(record)), "in-memory and durable credential records agree byte for byte");
    ap_sha256(record,sizeof(record),digest);
}
static void unchanged(unsigned generation, const uint8_t expected[32]) {
    uint8_t actual[32];
    record_digest(generation,1,actual);
    check(ap_constant_equal(actual,expected,32), "operation preserved the exact previous durable credential");
    check(!password_core.unlocked && !platform_can_enter(), "operation granted no authorization");
}
static uint64_t open_page(void) {
    uint64_t token = ap_session_begin(&password_core);
    check(token && password_core.active && !password_core.unlocked, "new test UI session starts without authentication");
    return token;
}
static void leave_page(void) {
    ap_session_end(&password_core);
    check(!password_core.active && !password_core.unlocked && !platform_can_enter(), "leaving the page revokes the session");
}
static void step(const char *name, int op, AP_STATUS expected) {
    trace("STEP "); trace(name); trace("\n");
    ui_operation = 0;
    ui_status = UINT64_MAX;
    int ok = op < 0 ? ensure_unlocked() : manage_password(op);
    check(ok == (expected == AP_OK), "console operation returned the expected outcome");
    check(ui_operation == (unsigned)(op < 0 ? 10 : 11 + op) && ui_status == (uint64_t)expected,
          "frozen console reports the expected password-core status");
    trace("DONE "); trace(name); trace("\n");
}

static void first_boot(uint8_t digest[32]) {
    open_page();
    check(!platform_can_enter(), "initial unconfigured state denies Ai Tweaker entry");
    step("enroll_a",0,AP_OK);
    record_digest(1,1,digest);
    step("unlock_a",-1,AP_OK);
    check(platform_can_enter() && password_core.unlocked, "first password authorizes this session");
    leave_page();
    open_page();
    check(!platform_can_enter(), "reentering the protected page requires fresh authorization");
    step("change_to_b",0,AP_OK);
    check(!password_core.unlocked && !platform_can_enter(), "changing a password clears the session grant");
    record_digest(2,1,digest);
}
static void second_boot(const uint8_t previous[32], uint8_t digest[32]) {
    open_page();
    step("retired_a",-1,AP_DENIED);
    unchanged(2,previous);
    cooldown();
    step("wrong_old_change",0,AP_DENIED);
    unchanged(2,previous);
    cooldown();
    step("wrong_old_clear",1,AP_DENIED);
    unchanged(2,previous);
    cooldown();
    step("cancel_change",0,AP_CANCELLED);
    unchanged(2,previous);
    step("cancel_clear",1,AP_CANCELLED);
    unchanged(2,previous);
    reject_next_write = 1;
    step("failed_change",0,AP_STORAGE_FAILED);
    check(!reject_next_write && rejected_count == 1, "change exercised its single requested storage error");
    unchanged(2,previous);
    reject_next_write = 1;
    step("failed_clear",1,AP_STORAGE_FAILED);
    check(!reject_next_write && rejected_count == 2, "clear exercised a second independent storage error");
    unchanged(2,previous);
    step("unchanged_b_unlocks",-1,AP_OK);
    check(password_core.unlocked && platform_can_enter(), "previous credential still authorizes after rejected writes");
    leave_page();
    open_page();
    check(!platform_can_enter(), "a new protected session cannot inherit the successful unlock");
    step("authorized_clear",1,AP_OK);
    check(password_core.mode == AP_MODE_DISABLED && !password_core.unlocked && platform_can_enter(),
          "authorized clear permits entry under disabled policy without an authentication grant");
    record_digest(3,0,digest);
}
static void third_boot(const uint8_t previous[32], uint8_t digest[32]) {
    uint64_t token = open_page();
    check(platform_can_enter() && !password_core.unlocked, "cold cleared policy permits entry with no password grant");
    check(ensure_unlocked() && !password_core.unlocked, "disabled policy enters without prompting or authenticating");
    check(ap_unlock(&password_core,token,retired_b,sizeof(retired_b)-1) == AP_OK && !password_core.unlocked,
          "offering the retired password to the disabled core creates no authenticated state");
    check(ap_clear_password(&password_core,token,retired_b,sizeof(retired_b)-1) == AP_BAD_ARGUMENT,
          "the former password is not an accepted current credential for a disabled record");
    record_digest(3,0,digest);
    check(ap_constant_equal(digest,previous,32), "the retired credential did not alter the tombstone");
    step("enroll_c",0,AP_OK);
    check(!password_core.unlocked && !platform_can_enter(), "reenrollment returns to a locked protected page");
    record_digest(4,1,digest);
}
static void fourth_boot(const uint8_t previous[32], uint8_t digest[32]) {
    open_page();
    step("retired_a_again",-1,AP_DENIED);
    unchanged(4,previous);
    cooldown();
    step("retired_b_again",-1,AP_DENIED);
    unchanged(4,previous);
    cooldown();
    step("new_c_unlocks",-1,AP_OK);
    check(password_core.unlocked && platform_can_enter(), "only the newly enrolled credential passed this cold-start sequence");
    leave_page();
    open_page();
    check(!platform_can_enter(), "reentry after the fourth-boot unlock is locked");
    record_digest(4,1,digest);
}

ES EA efi_main(HANDLE image, ST *st) {
    if (!tcg()) return ERR(3);
    system_table = st;
    check(!st->bs->set_watchdog(0,0,0,0), "watchdog disabled for guest-side PBKDF2 checks");
    Checkpoint checkpoint = {0};
    UN size = sizeof(checkpoint);
    uint32_t attrs = 0;
    ES status = st->rt->get_variable(checkpoint_name,&checkpoint_guid,&attrs,&size,&checkpoint);
    if (status == ERR(14)) {
        phase = 1;
    } else {
        check(!status && attrs == 3 && size == sizeof(checkpoint) && checkpoint.version == 1 &&
              checkpoint.completed >= 1 && checkpoint.completed <= 3, "read checkpoint from the preceding QEMU process");
        phase = checkpoint.completed + 1;
    }
    trace("PHASE "); decimal(phase); trace("\n");
    cold_provider(image,PROVIDER_READY | (phase == 3 ? PROVIDER_DISABLED : 0));
    start_clock();
    AP_ENV env = {0,read_record,persist,entropy,now};
    AP_STATUS init = ap_init(&password_core,&env);
    check(init == (phase == 1 ? AP_UNCONFIGURED : AP_OK), "frozen lifecycle core initialized from the shared OVMF variable");
    check(!password_core.active && !password_core.unlocked && !platform_can_enter(),
          "a new process inherits no active session or password grant");
    uint8_t digest[32];
    if (phase != 1) {
        record_digest(phase == 2 ? 2 : phase == 3 ? 3 : 4,phase != 3,digest);
        check(ap_constant_equal(checkpoint.digest,digest,32), "durable credential matches the preceding process checkpoint");
    }
    if (phase == 1) first_boot(digest);
    else if (phase == 2) second_boot(checkpoint.digest,digest);
    else if (phase == 3) third_boot(checkpoint.digest,digest);
    else fourth_boot(checkpoint.digest,digest);
    leave_page();
    checkpoint.version = 1;
    checkpoint.completed = phase;
    memcpy(checkpoint.digest,digest,sizeof(digest));
    check(!st->rt->set_variable(checkpoint_name,&checkpoint_guid,3,sizeof(checkpoint),&checkpoint),
          "completion checkpoint persisted in shared OVMF VARS");
    trace("CHECKS "); decimal(checks); trace("\n");
    finish(1);
    return 0;
}

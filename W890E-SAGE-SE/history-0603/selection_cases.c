/* Host-only test of the archived observer's ticket functions. The selected
 * index lives in frame memory. The native page identity and UI are fixtures. */
#include <stdint.h>
#include <stddef.h>

static void copy(void *dst, const void *src, size_t n) {
    uint8_t *out = dst;
    const uint8_t *in = src;
    while (n--) *out++ = *in++;
}

#define EA
#define NO_READ 1
#define NO_WRITE 2
#define NO_MANAGE 3
typedef uintptr_t UN;
typedef struct { int unused; } CONFIG;
typedef struct {
    uint64_t sequence;
    uintptr_t object, app, page;
    uint32_t index, active;
} TICKET;
static struct {
    int published;
    struct { uintptr_t base; } tse;
    TICKET manage;
    CONFIG *config;
    uint16_t management_qid;
    uint64_t provider_token;
    uint32_t loops;
} s;
static uint8_t tse[0xb1000], pages[2][0x68], frames[2][0x50];
static uintptr_t frame_list[2], controls[2], current_page, app;
static CONFIG config;
static UN request;
static uint16_t value;
static uint32_t index;
static uint64_t serial;
static int live;

static uint16_t u16(const void *p) { uint16_t x; copy(&x, p, 2); return x; }
static uint32_t u32(const void *p) { uint32_t x; copy(&x, p, 4); return x; }
static uint64_t u64(const void *p) { uint64_t x; copy(&x, p, 8); return x; }
static void put32(void *p, uint32_t x) { copy(p, &x, sizeof(x)); }
static void put64(void *p, uintptr_t x) { copy(p, &x, sizeof(x)); }
static int no_range(uintptr_t p, UN n, unsigned access) { (void)access; return p != 0 && n != 0; }
static uint64_t readg(uint32_t rva) { return u64(tse + rva); }
static int frame_active(void) { return live; }
static int identity_live(int mode) { (void)mode; return live; }
static int app_read(uintptr_t *a, uint32_t *i, uintptr_t *p) { *a=app; *i=index; *p=current_page; return 1; }
static int page_identity(uintptr_t p, uint32_t i) { return p == current_page && i == index; }
static int management_control(uintptr_t page, uintptr_t c, uint16_t qid) {
    return page == current_page && c == controls[0] && qid == 0xffd0;
}
static void mint(TICKET *t, unsigned kind, uintptr_t obj, uintptr_t caller) {
    (void)kind; (void)caller; t->sequence=++serial; t->active=1; t->object=obj;
}
static int ticket_valid(TICKET *t) { return t->active != 0; }

#include "ticket-functions.inc"

/* The archived persist function runs unchanged. The host supplies record I/O,
 * record validity, and the outer runtime services. host_active is the actual
 * observer callback used by w890_session_owned on the pre-write check. */
#define AP_RECORD_BYTES 128
#define AP_MODE_UNCONFIGURED 0
#define FAILED(status) ((status) != 0)
typedef enum { AP_READ_NOT_FOUND, AP_READ_OK } AP_READ_RESULT;
typedef uint64_t ES;
static struct { int mode; uint8_t record[AP_RECORD_BYTES]; } w890_password_core;
static uint8_t stored[AP_RECORD_BYTES], replacement[AP_RECORD_BYTES];
static char w890_credential_name[1], w890_credential_guid;
static int reads, writes, change_during_read;
static int w890_runtime_active(void) { return host_active(1, 1); }
static int w890_runtime_alive(void) { return 1; }
static void w890_provider_fault(void) {}
static void ap_secure_zero(void *p, size_t n) { volatile uint8_t *out=p; while (n--) *out++=0; }
static int ap_record_valid(const uint8_t *record, size_t n) { return record && n == sizeof(stored); }
static int ap_constant_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t different=0; while (n--) different |= *a++ ^ *b++; return different == 0;
}
static AP_READ_RESULT w890_read_record(void *ctx, uint8_t *out, size_t cap, size_t *n) {
    (void)ctx; copy(out, stored, cap); *n=cap; ++reads;
    if (change_during_read && reads == 1) put32(frames[0]+0x44, 1);
    return AP_READ_OK;
}
static ES original_set(void *name, void *guid, unsigned attrs, size_t n, void *record) {
    (void)name; (void)guid; (void)attrs; ++writes; copy(stored, record, n); return 0;
}
#include "persist-function.inc"

static uint64_t enter(void) {
    uint64_t ticket = 0;
    return no_management_enter(0, tse + 0x3e4f0, &config, 0, 0xffd0, 10,
                               &value, &request, &ticket) ? ticket : 0;
}
/* Each call starts from a new native-style page selection and ticket. */
__declspec(dllexport) int run_case(unsigned which) {
    uint64_t ticket;
    s.manage=(TICKET){0}; s.management_qid=0; s.provider_token=1; s.loops=1;
    s.config=&config; s.published=1; s.tse.base=(uintptr_t)tse;
    tse[0xafd88]=tse[0xafff8]=1;
    app=1; index=0; live=1; current_page=(uintptr_t)pages[0];
    controls[0]=1; controls[1]=2;
    for (int i=0; i<2; ++i) {
        put32(pages[i]+0x2a, 0x271d); put32(pages[i]+0x4c, 1);
        put64(pages[i]+0x50, (uintptr_t)frame_list);
        frame_list[i]=(uintptr_t)frames[i]; put32(frames[i]+0x3c, 2);
        put32(frames[i]+0x44, 0); put64(frames[i]+0x48, (uintptr_t)controls);
    }
    if (which == 1) put32(frames[0]+0x44, 1);
    if (which == 2) put32(pages[0]+0x4c, 2);
    ticket=enter();
    if (which == 1 || which == 2) return ticket == 0;
    if (!ticket || !no_management_valid(0,ticket)) return 0;
    switch (which) {
    case 0: return no_management_valid(0,ticket); /* ordinary repaint */
    case 3: put32(frames[0]+0x44, 1); break;
    case 4: current_page=(uintptr_t)pages[1]; break;
    case 5: ++app; break;
    case 6: ++index; break;
    case 7: put32(pages[0]+0x4c, 2); break;
    case 8:
        put32(frames[0]+0x44, 1);
        if (no_management_valid(0,ticket)) return 0;
        put32(frames[0]+0x44, 0); break;
    case 9:
        if (no_management_valid(0,ticket+1)) return 0;
        return no_management_valid(0,ticket);
    case 10: live=0; break;
    case 11:
    case 12: {
        reads=writes=0; change_during_read=(which == 12);
        stored[0]=w890_password_core.record[0]=1; replacement[0]=2; w890_password_core.mode=1;
        int status=w890_persist_record(0,replacement,sizeof(replacement));
        return which == 11 ? !status && reads == 2 && writes == 1 && stored[0] == 2
                           : status && reads == 1 && !writes && stored[0] == 1;
    }
    case 13:
        put32(frames[0]+0x44, 1);
        if (host_active(1,1)) return 0;
        put32(frames[0]+0x44, 0); no_management_leave(0,ticket+1);
        return !host_active(1,1) && !enter();
    case 14:
        no_management_leave(0,ticket); put32(frames[0]+0x44, 1);
        return host_active(1,1) && !no_management_valid(0,ticket);
    default: return 0;
    }
    return !no_management_valid(0,ticket);
}

/* Windows host test only. Runtime02 ui.c supplies the entire dialog and input
 * parser. These devices consume scripted keys and preserve a small framebuffer. */
#include "../../lock_w890_sage/password_runtime02/source/runtime.h"

typedef int (*MEMORY_PROBE)(const void *, size_t, int);
static MEMORY_PROBE host_probe;
static INPUT keyboard;
static TEXTOUT terminal;
static OUTMODE mode;
static GOP graphics, replacement_graphics;
static GOP *live_graphics;
static GOPMODE display;
static GOPINFO resolution;
static BS services;
static ST system_table;
ST *w890_system_table;
int w890_runtime_ended;

enum { PIXELS = 16, MAX_KEYS = 512, MAX_TEXT = 3072 };
static PIXEL video[PIXELS], original_video[PIXELS], saved[PIXELS];
static OUTMODE original_mode;
static C16 keys[MAX_KEYS], log_text[MAX_TEXT];
static size_t key_count, consumed, log_size;
static unsigned allocations, releases, unwiped_releases, underflows, stale_transfers;
static void (*key_event)(void);
static size_t key_event_index;

void *memcpy(void *dest, const void *source, size_t len) {
    uint8_t *d = dest;
    const uint8_t *s = source;
    while (len--) *d++ = *s++;
    return dest;
}

void *memset(void *dest, int value, size_t len) {
    uint8_t *d = dest;
    while (len--) *d++ = (uint8_t)value;
    return dest;
}

int memcmp(const void *first, const void *second, size_t len) {
    const uint8_t *a = first, *b = second;
    for (size_t i = 0; i < len; ++i)
        if (a[i] != b[i]) return (int)a[i] - b[i];
    return 0;
}

int w890_runtime_alive(void) {
    return w890_system_table && !w890_runtime_ended;
}

int w890_runtime_active(void) {
    return w890_runtime_alive() && w890_session_owned();
}

int w890_memory_present(const void *ptr, UN len, int write) {
    return host_probe && host_probe(ptr, len, write);
}

void *w890_alloc(UN len) {
    if (len != sizeof(saved) || allocations != releases) return 0;
    ++allocations;
    return saved;
}

void w890_release(void *ptr) {
    if (ptr == saved && allocations == releases + 1) {
        PIXEL zero[PIXELS] = {0};
        if (memcmp(saved, zero, sizeof(saved))) ++unwiped_releases;
        ++releases;
    }
}

static ES EA read_key(INPUT *self, KEY *out) {
    if (self != &keyboard || !out || consumed == key_count) {
        ++underflows;
        return ERR(7);
    }
    if (key_event && consumed == key_event_index) {
        void (*event)(void) = key_event;
        key_event = 0;
        event();
    }
    *out = (KEY){0, keys[consumed++]};
    return 0;
}

static ES EA print_string(TEXTOUT *self, C16 *text) {
    if (self != &terminal || !text) return ERR(2);
    while (*text && log_size + 1 < MAX_TEXT) log_text[log_size++] = *text++;
    log_text[log_size] = 0;
    video[0].r ^= 0x55;
    return *text ? ERR(5) : 0;
}

static ES EA set_attribute(TEXTOUT *self, UN attr) {
    if (self != &terminal) return ERR(2);
    mode.attribute = (int32_t)attr;
    return 0;
}

static ES EA clear_display(TEXTOUT *self) {
    if (self != &terminal) return ERR(2);
    memset(video, 0, sizeof(video));
    mode.column = mode.row = 0;
    return 0;
}

static ES EA set_cursor(TEXTOUT *self, UN column, UN row) {
    if (self != &terminal) return ERR(2);
    mode.column = (int32_t)column;
    mode.row = (int32_t)row;
    return 0;
}

static ES EA transfer(GOP *self, PIXEL *buffer, uint32_t op, UN sx, UN sy,
                      UN dx, UN dy, UN width, UN height, UN delta) {
    if (self != live_graphics) {
        ++stale_transfers;
        return ERR(15);
    }
    if (buffer != saved || sx || sy || dx || dy ||
        width != 4 || height != 4 || delta) return ERR(2);
    if (op == BLT_VIDEO_TO_BUFFER) memcpy(buffer, video, sizeof(video));
    else if (op == BLT_BUFFER_TO_VIDEO) memcpy(video, buffer, sizeof(video));
    else return ERR(3);
    return 0;
}

static ES EA locate(GUID *guid, void *registration, void **out) {
    static const GUID gop_guid = {0x9042a9de,0x23dc,0x4a38,{0x96,0xfb,0x7a,0xde,0xd0,0x80,0x51,0x6a}};
    if (!guid || registration || !out || memcmp(guid, &gop_guid, sizeof(GUID))) return ERR(14);
    *out = live_graphics;
    return 0;
}

void test_console_start(MEMORY_PROBE probe) {
    host_probe = probe;
    mode = (OUTMODE){1, 0, 7, 2, 1, 1};
    original_mode = mode;
    for (unsigned i = 0; i < PIXELS; ++i) video[i] = (PIXEL){(uint8_t)(i+1),0x31,0x2b,0};
    memcpy(original_video, video, sizeof(video));
    keyboard.read = read_key;
    terminal.out = print_string;
    terminal.attribute = set_attribute;
    terminal.clear = clear_display;
    terminal.cursor = set_cursor;
    terminal.mode = &mode;
    resolution.width = resolution.height = 4;
    display.info = &resolution;
    graphics.mode = &display;
    graphics.blt = transfer;
    live_graphics = &graphics;
    services.locate_protocol = locate;
    system_table.bs = &services;
    system_table.in = &keyboard;
    system_table.out = &terminal;
    w890_system_table = &system_table;
}

__declspec(dllexport) int test_keys(const C16 *script, size_t length) {
    if (length > MAX_KEYS || (!script && length)) return 0;
    ap_secure_zero(keys, sizeof(keys));
    if (length) memcpy(keys, script, length * sizeof(C16));
    key_count = length;
    consumed = log_size = 0;
    log_text[0] = 0;
    return 1;
}

__declspec(dllexport) const C16 *test_text(void) { return log_text; }
__declspec(dllexport) size_t test_used(void) { return consumed; }
__declspec(dllexport) unsigned test_dialogs(void) { return allocations; }
__declspec(dllexport) void test_key_event(size_t index, void (*event)(void)) {
    key_event_index = index;
    key_event = event;
}
__declspec(dllexport) void test_repaint(void) {
    mode = (OUTMODE){1, 0, 3, 1, 1, 1};
    original_mode = mode;
    memset(video, 0x6d, sizeof(video));
    memcpy(original_video, video, sizeof(video));
}
__declspec(dllexport) void test_replace_gop(void) {
    replacement_graphics = graphics;
    live_graphics = &replacement_graphics;
    test_repaint();
}
__declspec(dllexport) unsigned test_console_errors(void) {
    unsigned flags = 0;
    if (underflows) flags |= 1;
    if (unwiped_releases || allocations != releases) flags |= 2;
    if (memcmp(&mode, &original_mode, sizeof(mode))) flags |= 4;
    if (memcmp(video, original_video, sizeof(video))) flags |= 8;
    if (stale_transfers) flags |= 16;
    return flags;
}

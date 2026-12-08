/* OVMF test application. Page selection uses the same access and visit functions
 * as the compiled guard. The application supplies the page table, original
 * navigation outcome and its own linked Provider; the installed DXE is separate. */
#include "gate.h"
#include "navigation.h"
#include "policy_data.h"

extern GATE_PROVIDER native_provider;

typedef struct {
    uint8_t prefix[0x28];
    uint32_t current, count;
    uint8_t **pages;
    uint8_t unused[0x20];
    uint8_t redraw;
    uint8_t tail[7];
} QA_APP;

typedef struct {
    HANDLE hii;
    uint32_t form_id;
    uint32_t reserved;
    HANDLE parent_hii;
    uint32_t parent_id, reserved2;
} QA_HISTORY_ENTRY;

typedef struct {
    uint64_t reserved;
    GATE_FRAME *head;
    uint8_t unused[0x83598 - 16];
    uint32_t capacity, reserved2;
    QA_HISTORY_ENTRY *history;
    uint8_t reserved3[16];
    uint32_t used;
} QA_IMAGE;

_Static_assert(offsetof(QA_APP, current) == 0x28, "AMITSE selected page");
_Static_assert(offsetof(QA_APP, pages) == 0x30, "AMITSE page table");
_Static_assert(offsetof(QA_APP, redraw) == 0x58, "AMITSE redraw flag");
_Static_assert(sizeof(QA_APP) == 0x60, "AMITSE application prefix");
_Static_assert(sizeof(QA_HISTORY_ENTRY) == 32, "AMITSE navigation history entry");
_Static_assert(offsetof(QA_IMAGE, capacity) == 0x83598, "AMITSE history capacity");
_Static_assert(offsetof(QA_IMAGE, history) == 0x835a0, "AMITSE history table");
_Static_assert(offsetof(QA_IMAGE, used) == 0x835b8, "AMITSE history tail");

static const uint16_t forms[QA_PAGE_COUNT] = {
    [QA_MAIN] = 0x2713, [QA_SECURITY] = 0x271e, [QA_TWEAKER] = 0x2714,
    [QA_CHILD] = 0x2eb8, [QA_ADVANCED] = 0x2715, [QA_FAVORITES] = 0x2712
};
static uint8_t pages[QA_PAGE_COUNT][0x58];
static uint8_t *page_table[QA_PAGE_COUNT];
static GATE_FRAME frame;
static QA_IMAGE image;
static QA_HISTORY_ENTRY history[128];
static QA_APP application;
static unsigned requests;
static unsigned veto_count;
static int veto_pending;
static BROWSER_ACTION_REQUEST action_request;
static GUID setup_formset = {0x7b59104a,0xc00d,0x4158,{0x87,0xff,0xf0,0x4d,0x63,0x96,0xa9,0x15}};
static uint16_t source_form, destination_form;

const volatile GATE_BINDING gate_binding = {
    .image_size = sizeof(QA_IMAGE), .context_rva = offsetof(QA_IMAGE, head)
};

uint8_t *gate_base(void) { return (uint8_t *)&image; }

static int contains(const void *base, size_t length, const void *p, UN n) {
    uintptr_t start = (uintptr_t)base, address = (uintptr_t)p;
    return n <= length && address >= start && address - start <= length - n;
}

int gate_memory(const void *p, UN n, int write) {
    if (contains(&frame, sizeof(frame), p, n) || contains(&application, sizeof(application), p, n))
        return 1;
    if (contains(&image.used, sizeof(image.used), p, n)) return 1;
    if (contains(&action_request, sizeof(action_request), p, n)) return 1;
    return !write && (contains(&image, sizeof(image), p, n) ||
                      contains(history, sizeof(history), p, n) ||
                      contains(&setup_formset, sizeof(setup_formset), p, n) ||
                      contains(&source_form, sizeof(source_form), p, n) ||
                      contains(&destination_form, sizeof(destination_form), p, n));
}

static uint32_t d(const void *p) {
    uint32_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static uint16_t w(const void *p) {
    uint16_t value;
    memcpy(&value, p, sizeof(value));
    return value;
}

int memcmp(const void *a, const void *b, size_t length) {
    const uint8_t *left = a, *right = b;
    for (size_t i = 0; i < length; ++i) {
        if (left[i] != right[i]) return left[i] - right[i];
    }
    return 0;
}

static void *ptr(const void *p) {
    void *value;
    memcpy(&value, p, sizeof(value));
    return value;
}

static uint8_t *app(void) { return (uint8_t *)&application; }

static uint8_t *page_at(uint8_t *a, uint32_t index) {
    return a == app() && index < application.count ? application.pages[index] : 0;
}

static int page_form(uint8_t *page, uint16_t *id) {
    for (unsigned i = 0; i < QA_PAGE_COUNT; ++i) {
        if (page_table[i] == page && page) {
            *id = forms[i];
            return 1;
        }
    }
    return 0;
}

static int form(uint16_t id) {
    for (unsigned i = 0; i < sizeof(protected_forms) / sizeof(protected_forms[0]); ++i) {
        if (id == protected_forms[i]) return 1;
    }
    return 0;
}

static int page_protected(uint8_t *page) {
    uint16_t id;
    return page_form(page, &id) ? form(id) : -1;
}

/* A valid, previously recorded page is available in every denied-input case.
 * A production fall back to gate_redirect is therefore a failed restoration. */
int gate_redirect(void) { return 0; }

static GATE_PROVIDER *provider(void) { return &native_provider; }

/* The runner extracts the unchanged state/granted/allow functions directly
 * from the same gate.c that supplies the final CAP. */
#include "qa_gate_access.inc"
#include "visit.inc"

static ES EA qa_original_navigation(GUID *old, uint16_t *of, GUID *next, uint16_t *nf) {
    if (old != &setup_formset || next != &setup_formset ||
        of != &source_form || nf != &destination_form) return ERR(2);
    if (veto_pending) {
        veto_pending = 0;
        ++veto_count;
        return ERR(15);
    }
    return 0;
}

/* This is the production gate_navigation function with only its call to
 * the board's original navigation routine directed to qa_original_navigation. */
#include "qa_gate_navigation.inc"
#include "qa_gate_callback.inc"

uint64_t qa_security_action(unsigned int action, unsigned short id, unsigned int *request) {
    if (!request || (id != 0xffe0 && id != 0xffe1) || qa_nav_current() != QA_SECURITY)
        return ERR(2);
    action_request = *request;
    ES result = gate_callback(0, action, id, 0, 0, &action_request);
    *request = (unsigned int)action_request;
    return result;
}

/* 0x10220 uses the first matching HII/page identity, retaining that entry and
 * its parent when it trims later records. A new entry inherits the old tail. */
static int select_history(enum QA_PAGE page) {
    uint16_t id = w(pages[page] + 0x2a);
    for (uint32_t i = 0; i < image.used; ++i) {
        if (history[i].hii == &setup_formset && history[i].form_id == id) {
            image.used = i + 1;
            memset(history + image.used, 0, (image.capacity - image.used) * sizeof(*history));
            return 1;
        }
    }
    if (image.used >= image.capacity) return 0;
    history[image.used].hii = &setup_formset;
    history[image.used].form_id = id;
    if (image.used) {
        history[image.used].parent_hii = history[image.used - 1].hii;
        history[image.used].parent_id = history[image.used - 1].form_id;
    }
    ++image.used;
    return 1;
}

void qa_nav_reset(enum QA_PAGE start) {
    if (image.head) native_provider.leave_page(&native_provider);
    memset(&application, 0, sizeof(application));
    memset(&frame, 0, sizeof(frame));
    HANDLE hii = &setup_formset;
    for (unsigned i = 0; i < QA_PAGE_COUNT; ++i) {
        uint16_t page_id = (uint16_t)(0x100 + i);
        page_table[i] = pages[i];
        memcpy(pages[i] + 0x20, &hii, sizeof(hii));
        memcpy(pages[i] + 0x2a, &page_id, sizeof(page_id));
    }
    application.pages = page_table;
    application.count = QA_PAGE_COUNT;
    application.current = start;
    frame.magic = GATE_FRAME_MAGIC;
    frame.revision = 3;
    frame.size = sizeof(frame);
    frame.flags = GATE_FRAME_OPEN;
    frame.depth = 1;
    frame.provider = &native_provider;
    image.head = &frame;
    image.history = history;
    image.capacity = sizeof(history) / sizeof(history[0]);
    image.used = 0;
    memset(history, 0, sizeof(history));
    requests = 0;
    veto_count = 0;
    veto_pending = 0;
    if ((unsigned)start >= QA_PAGE_COUNT || page_protected(page_at(app(), start)) ||
        !select_history(start) || !selected_page(app(), 0)) application.current = QA_PAGE_COUNT;
}

int qa_nav_to(enum QA_PAGE target, enum QA_ROUTE route) {
    if (!image.head || application.current >= QA_PAGE_COUNT || (unsigned)target >= QA_PAGE_COUNT)
        return 0;
    if (route != QA_MENU && route != QA_TAB) return 0;
    uint32_t previous = application.current;
    source_form = forms[previous];
    destination_form = forms[target];
    if (route == QA_MENU &&
        gate_navigation(&setup_formset, &source_form, &setup_formset, &destination_form) != 0) {
        selected_page(app(), 0);
        return 0;
    }
    /* The fixture's direct tab selector proposes app.current. Its poll callback
     * does not independently edit native history. Native PageInput consults
     * gate_navigation before 0x10220 on a normal menu selection. */
    application.current = target;
    if (route == QA_TAB && !probe_page(app(), 1)) {
        selected_page(app(), 0);
        return 0;
    }
    if (route == QA_TAB && veto_pending &&
        gate_navigation(&setup_formset, &source_form, &setup_formset, &destination_form) != 0) {
        application.current = previous;
        selected_page(app(), 0);
        return 0;
    }
    if (!select_history(target)) return 0;
    uint8_t *page = page_at(app(), target);
    return may_use_page(page) && (!page_protected(page) || allow(0));
}

int qa_nav_tab(int direction) {
    static const enum QA_PAGE tabs[] = { QA_FAVORITES, QA_MAIN, QA_TWEAKER, QA_ADVANCED };
    if (direction != -1 && direction != 1) return 0;
    int current = qa_nav_current();
    if (current == QA_CHILD) current = QA_TWEAKER;
    for (int i = 0; i < (int)(sizeof(tabs) / sizeof(tabs[0])); ++i) {
        if (current == (int)tabs[i]) {
            int target = i + direction;
            return target >= 0 && target < (int)(sizeof(tabs) / sizeof(tabs[0])) &&
                   qa_nav_to(tabs[target], QA_TAB);
        }
    }
    return 0;
}

int qa_nav_current(void) { return (int)application.current; }
static int history_page(int parent) {
    if (image.used && image.used <= image.capacity) {
        const QA_HISTORY_ENTRY *tail = &history[image.used - 1];
        HANDLE hii = parent ? tail->parent_hii : tail->hii;
        uint32_t id = parent ? tail->parent_id : tail->form_id;
        for (int i = 0; i < QA_PAGE_COUNT; ++i) {
            if (hii == &setup_formset && id == w(pages[i] + 0x2a)) return i;
        }
    }
    return QA_PAGE_COUNT;
}
int qa_nav_history_current(void) { return history_page(0); }
int qa_nav_history_parent(void) { return history_page(1); }
unsigned qa_nav_prompts(void) { return requests; }
void qa_nav_note_prompt(int operation) { if (operation < 0) ++requests; }
void qa_nav_veto_next(void) { veto_pending = 1; }
unsigned qa_nav_vetoes(void) { return veto_count; }

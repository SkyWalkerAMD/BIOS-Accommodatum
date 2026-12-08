#include "menu.h"
#include "../management_live04/dispatch.h"
#include "../ui_integration08/authorization.h"

#define SECURITY_FORM 0x271d

enum MENU_OPERATION { MENU_IDLE, MENU_NAVIGATING, MENU_CALLBACK };

/* Runtime02 has one resident provider. This is its browser-owned visit.
 * Nothing in this state is persisted. Notifications only revoke it.
 */
static struct {
    CONFIG *interface;
    HANDLE hii;
    CALLBACK original;
    W890_MENU_OBSERVE observe;
    void *context;
    W890_MENU_PAGE page;
    uint64_t epoch, token;
    uint16_t management_question;
    enum MENU_OPERATION operation;
    int tracking, opened, observing, starting;
} menu;

static void revoke_token(void)
{
    uint64_t token = menu.token;
    menu.token = 0;
    w890_provider_revoke_visit(token);
}

void w890_menu_invalidate(void)
{
    menu.opened = 0;
    menu.tracking = 0;
    menu.management_question = 0;
    if (menu.epoch != UINT64_MAX) ++menu.epoch;
    revoke_token();
}

int w890_menu_bind(CONFIG *interface, HANDLE hii, CALLBACK original,
                   W890_MENU_OBSERVE observe, void *context)
{
    if (menu.interface || !interface || !hii || !original || !observe ||
        original == w890_menu_callback || interface->callback != w890_menu_callback)
        return 0;
    menu.interface = interface;
    menu.hii = hii;
    menu.original = original;
    menu.observe = observe;
    menu.context = context;
    return 1;
}

static int read_page(W890_MENU_PAGE *page)
{
    uint64_t epoch = menu.epoch;
    if (menu.observing || !menu.interface || menu.interface->callback != w890_menu_callback ||
        epoch == UINT64_MAX) return 0;
    ap_secure_zero(page, sizeof(*page));
    menu.observing = 1;
    int ok = menu.observe(menu.context, page);
    menu.observing = 0;
    return ok && menu.epoch == epoch && menu.interface->callback == w890_menu_callback &&
           page->hii == menu.hii && page->generation && page->can_manage <= 1 && !page->reserved;
}

static int same_page(W890_MENU_PAGE *page)
{
    if (!menu.tracking) return 0;
    if (read_page(page) && page->generation == menu.page.generation &&
        page->form == menu.page.form && ap_constant_equal(page->formset, menu.page.formset, 16))
        return 1;
    w890_menu_invalidate();
    return 0;
}

static int start_session(void)
{
    if (menu.token) return 1;
    uint64_t epoch = menu.epoch;
    menu.starting = 1;
    ES status = w890_provider.begin(&w890_provider, &menu.token);
    menu.starting = 0;
    if (status || !menu.token || menu.epoch != epoch || !menu.tracking) {
        revoke_token();
        return 0;
    }
    return 1;
}

int EA w890_menu_owner_caller(void *caller, unsigned operation, uint64_t *out,
                              uint64_t token, uint32_t depth)
{
    return caller && operation == 1 && menu.starting && menu.tracking &&
           out == &menu.token && !token && !depth;
}

int EA w890_menu_owner_active(uint64_t token, uint32_t depth)
{
    W890_MENU_PAGE page;
    if (!token || token != menu.token || depth != 1 || !same_page(&page)) return 0;
    if (menu.management_question &&
        (!page.can_manage || page.question != menu.management_question)) {
        w890_menu_invalidate();
        return 0;
    }
    return 1;
}

int EA w890_menu_authorize(void *caller, int operation, uint64_t token, uint32_t depth)
{
    if (!caller || !w890_menu_owner_active(token, depth)) return 0;
    if (menu.operation == MENU_NAVIGATING)
        return operation == -1 && w890_classify_form(menu.page.formset, menu.page.form) == W890_PROTECTED;
    if (menu.operation != MENU_CALLBACK || !menu.opened || menu.page.form != SECURITY_FORM ||
        !mp04_provider_caller(caller)) return 0;
    return (menu.management_question == W890_SET_QID && operation == 0) ||
           (menu.management_question == W890_CLEAR_QID && operation == 1) ||
           (menu.management_question == W890_VERIFY_QID && operation == -1);
}

static int EA observe_navigation(void *context, uint32_t point, uintptr_t object,
                                 uintptr_t auxiliary, WG_SNAPSHOT *snapshot)
{
    W890_MENU_PAGE page;
    (void)context;
    (void)point;
    (void)object;
    (void)auxiliary;
    if (!same_page(&page)) return 0;
    snapshot->session = menu.epoch;
    snapshot->hii = (uintptr_t)page.hii;
    snapshot->catalog_generation = page.generation;
    snapshot->form = page.form;
    for (size_t i = 0; i < sizeof(page.formset); ++i) snapshot->formset[i] = page.formset[i];
    snapshot->classification = w890_classify_form(page.formset, page.form);
    return 1;
}

static ES navigation(uint32_t point)
{
    /* A safe page stays available when the independent credential is damaged. */
    if (w890_classify_form(menu.page.formset, menu.page.form) == W890_PROTECTED && !start_session())
        return WG_DENIED;
    return ui08_check_observed(observe_navigation, 0, point, 0, 0);
}

ES w890_menu_open(void)
{
    /* Even an open of the same numeric FormId denotes a new browser visit. */
    w890_menu_invalidate();
    if (menu.operation != MENU_IDLE) return WG_DENIED;
    menu.operation = MENU_NAVIGATING;
    ES status = WG_DENIED;
    if (read_page(&menu.page)) {
        menu.tracking = 1;
        status = navigation(WG_FORM_OPEN);
    }
    if (status) w890_menu_invalidate();
    else menu.opened = 1;
    menu.operation = MENU_IDLE;
    return status;
}

ES w890_menu_check(void)
{
    if (menu.operation != MENU_IDLE || !menu.opened) return WG_DENIED;
    menu.operation = MENU_NAVIGATING;
    ES status = navigation(WG_RENDER);
    if (status) w890_menu_invalidate();
    menu.operation = MENU_IDLE;
    return status;
}

static int bridge_ready(void *context, CONFIG *interface)
{
    W890_MENU_PAGE page;
    (void)context;
    if (interface != menu.interface) return 0;
    if (menu.opened) return same_page(&page);
    /* Some stock browser callbacks precede FORM_OPEN. Original handlers on
     * independently classified safe pages retain their own platform rules.
     */
    return read_page(&page) && w890_classify_form(page.formset, page.form) == W890_UNPROTECTED;
}

static int bridge_published(void *context)
{
    (void)context;
    return menu.opened && menu.page.form == SECURITY_FORM;
}

static int bridge_enter(void *context, void *caller, CONFIG *interface, UN action,
                        uint16_t question, uint8_t type, void *value, UN *request,
                        uint64_t *ticket)
{
    W890_MENU_PAGE page;
    (void)context;
    (void)interface;
    (void)action;
    (void)type;
    (void)value;
    (void)request;
    if (!caller || !same_page(&page) || !page.can_manage || page.question != question) return 0;
    menu.management_question = question;
    if (!start_session()) return 0;
    *ticket = menu.epoch;
    return 1;
}

static int bridge_valid(void *context, uint64_t ticket)
{
    (void)context;
    return ticket == menu.epoch && menu.opened && menu.management_question &&
           w890_menu_owner_active(menu.token, 1);
}

static void bridge_leave(void *context, uint64_t ticket)
{
    (void)context;
    (void)ticket;
    menu.management_question = 0;
}

ES EA w890_menu_callback(CONFIG *interface, UN action, uint16_t question,
                         uint8_t type, void *value, UN *request)
{
    if (!interface || interface != menu.interface || menu.operation != MENU_IDLE) return WG_DENIED;
    if (menu.opened && w890_classify_form(menu.page.formset, menu.page.form) == W890_PROTECTED &&
        w890_menu_check()) return WG_DENIED;
    menu.operation = MENU_CALLBACK;
    MP04_DISPATCH route = {0, menu.original, bridge_ready, bridge_published,
                           bridge_enter, bridge_valid, bridge_leave};
    ES status = mp04_dispatch(&route, __builtin_return_address(0), interface, action,
                              question, type, value, request);
    if (menu.page.form == SECURITY_FORM && question >= W890_SET_QID && question <= W890_VERIFY_QID) {
        /* Checking a password on Security cannot grant access to a later
         * visit or skip a subsequent Security verification.
         */
        menu.management_question = 0;
        revoke_token();
    }
    menu.operation = MENU_IDLE;
    return status;
}

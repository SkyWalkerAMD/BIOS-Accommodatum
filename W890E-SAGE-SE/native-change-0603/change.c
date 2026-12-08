#include "change.h"

_Static_assert(sizeof(W890_SETUP_REQUEST) == 48 &&
               offsetof(W890_SETUP_REQUEST, action) == 8 &&
               offsetof(W890_SETUP_REQUEST, question) == 16 &&
               offsetof(W890_SETUP_REQUEST, type) == 18 &&
               offsetof(W890_SETUP_REQUEST, value) == 24 &&
               offsetof(W890_SETUP_REQUEST, request) == 32 &&
               offsetof(W890_SETUP_REQUEST, hii) == 40, "Setup 0603 callback ABI");

static const uint8_t setup_formset[16] = {
    0x4a,0x10,0x59,0x7b,0x0d,0xc0,0x58,0x41,0x87,0xff,0xf0,0x4d,0x63,0x96,0xa9,0x15
};
static CONFIG menu_endpoint = {.callback = w890_menu_callback};
static struct {
    W890_SETUP_OWNER owner;
    CALLBACK callback;
    uint64_t login, generation;
    int registered, running;
} binding;

static int owns_package(const W890_SETUP_OWNER *owner)
{
    static GUID access = {0x330d4706,0xf2a0,0x4e4f,{0xa3,0x69,0xb6,0x6f,0xa8,0xd5,0x43,0x85}};
    HANDLE driver = 0;
    void *config = 0;
    return owner->database->get_driver(owner->database, owner->hii, &driver) == 0 && driver &&
           owner->services->handle_protocol(driver, &access, &config) == 0 && config == owner->config;
}

static int live_page(W890_MENU_PAGE *page, uint64_t *login)
{
    return binding.registered && binding.owner.config->callback == binding.callback &&
           binding.owner.visit(binding.owner.context, page, login) && page->hii == binding.owner.hii &&
           page->generation && !page->reserved &&
           ap_constant_equal(page->formset, setup_formset, sizeof(setup_formset));
}

static int is_change(const W890_MENU_PAGE *page, uint64_t login)
{
    return login && page->can_manage == 1 && page->form == 0x271d &&
           page->question == W890_SET_QID;
}

static int EA observe(void *context, W890_MENU_PAGE *page)
{
    (void)context;
    uint64_t login = 0;
    if (!live_page(page, &login)) return 0;
    if (binding.running) {
        return is_change(page, login) && login == binding.login &&
               page->generation == binding.generation;
    }
    page->can_manage = 0;
    return 1;
}

/* Private endpoint for just one registered QID. Firmware dispatches all its
 * own controls directly. None of the original ConfigAccess methods change.
 */
static ES EA unsupported(CONFIG *self, UN action, uint16_t question, uint8_t type,
                         void *value, UN *request)
{
    (void)self; (void)action; (void)question; (void)type; (void)value; (void)request;
    return ERR(3);
}

static ES EA change_password(const W890_SETUP_REQUEST *request)
{
    if (!binding.registered || !request || request->owner != binding.owner.config || request->hii != binding.owner.hii ||
        request->question != W890_SET_QID || binding.running) return ERR(15);
    if (request->action > 1 || request->type != 10) return ERR(3);
    if (w890_password_core.mode != AP_MODE_ENABLED) return ERR(15);

    binding.running = 1;
    W890_MENU_PAGE page = {0};
    uint64_t login = 0;
    ES result = ERR(15);
    if (owns_package(&binding.owner) && live_page(&page, &login) && is_change(&page, login)) {
        binding.login = login;
        binding.generation = page.generation;
        result = w890_menu_open();
        if (!result)
            result = w890_menu_callback(&menu_endpoint, request->action, request->question,
                                        request->type, request->value, request->request);
    }
    w890_menu_invalidate();
    binding.generation = binding.login = 0;
    binding.running = 0;
    return result;
}

ES w890_register_password_change(const W890_SETUP_OWNER *source)
{
    if (!source || !source->config || !source->config->callback || !source->hii ||
        !source->install || !source->visit || !source->database || !source->database->get_driver ||
        !source->services || !source->services->handle_protocol) return ERR(2);
    if (!owns_package(source)) return ERR(15);
    if (!binding.owner.config) {
        ES result = source->install(W890_SET_QID, change_password);
        if (result) return result;
        binding.owner = *source;
        binding.callback = source->config->callback;
    }
    const W890_SETUP_OWNER *owner = &binding.owner;
    if (owner->config != source->config || binding.callback != source->config->callback ||
        owner->hii != source->hii || owner->database != source->database || owner->services != source->services ||
        owner->install != source->install || owner->visit != source->visit || owner->context != source->context)
        return ERR(15);
    if (binding.registered) return 0;
    if (!w890_menu_bind(&menu_endpoint, source->hii, unsupported, observe, 0)) return ERR(15);
    binding.registered = 1;
    return 0;
}

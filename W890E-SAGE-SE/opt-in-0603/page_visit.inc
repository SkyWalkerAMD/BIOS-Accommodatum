/* One grant belongs to a destination within one HII generation and native
 * browser visit. Validate the destination before the original navigation call. */
typedef struct {
    uint64_t session, epoch;
    uintptr_t application, hii;
    uint16_t form;
} AI_PAGE_VISIT;

static AI_PAGE_VISIT authorized_page;

static void forget_page(void)
{
    authorized_page = (AI_PAGE_VISIT){0};
    w890_password_core.unlocked = 0;
}

static void select_page(const NO_IDENTITY *id, const WG_SNAPSHOT *view, uint32_t point)
{
    uint16_t form = view->form;
    int entering = point == WG_MENU && view->application_index != view->page_index;
    if (point == WG_CONTROL_INPUT && view->ifr_size >= 15 && view->ifr[0] == 0x0f &&
        w890_classify_form(view->formset, form) == W890_UNPROTECTED) {
        uint16_t target = (uint16_t)(view->ifr[13] | ((uint16_t)view->ifr[14] << 8));
        if (target != form && w890_classify_form(view->formset, target) == W890_PROTECTED) {
            form = target;
            entering = 1;
        }
    }
    if (entering || authorized_page.session != view->session || authorized_page.epoch != id->epoch ||
        authorized_page.application != view->application || authorized_page.hii != view->hii ||
        authorized_page.form != form) {
        forget_page();
        authorized_page = (AI_PAGE_VISIT){view->session, id->epoch, view->application, view->hii, form};
    }
}


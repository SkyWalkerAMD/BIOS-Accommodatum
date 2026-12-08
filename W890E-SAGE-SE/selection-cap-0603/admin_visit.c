#include "admin_visit.h"
#include "owner_api/change.h"

/* Implemented by the board build. A live firmware owner can supply this
 * only when it owns both this HII package and the platform login lifetime. */
extern const W890_SETUP_OWNER *w890_0603_platform_owner(void);

int w890_0603_current_admin(void *config, void *hii, uint16_t question, W890_ADMIN_VISIT *out)
{
    static const uint8_t formset[16] = {0x4a,0x10,0x59,0x7b,0x0d,0xc0,0x58,0x41,
                                        0x87,0xff,0xf0,0x4d,0x63,0x96,0xa9,0x15};
    if (!out) return 0;
    *out = (W890_ADMIN_VISIT){0};
    const W890_SETUP_OWNER *owner = w890_0603_platform_owner();
    if (!owner || !config || !hii || owner->config != config || owner->hii != hii ||
        !owner->visit || (question != 0xffd0 && question != 0xffd1)) return 0;
    W890_MENU_PAGE page = {0};
    uint64_t login = 0;
    if (!owner->visit(owner->context, &page, &login) || !login || page.can_manage != 1 ||
        page.hii != hii || page.reserved || page.form != 0x271d || page.question != question ||
        !page.generation || !ap_constant_equal(page.formset, formset, sizeof(formset))) return 0;
    out->login = login;
    out->generation = page.generation;
    return 1;
}

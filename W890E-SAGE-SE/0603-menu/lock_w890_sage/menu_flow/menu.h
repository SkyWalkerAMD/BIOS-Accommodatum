/* Source-level browser adapter for the W890E-SAGE SE 0603 menu.
 * The owner observes its selected, live form before rendering or dispatching.
 * Its management privilege is the existing Setup privilege for Security.
 * A caller-supplied snapshot is not proof of a native AMI browser session.
 */
#ifndef W890_MENU_FLOW_H
#define W890_MENU_FLOW_H

#include "../password_runtime02/source/runtime.h"
#ifndef ERR
#define ERR(n) (UINT64_C(0x8000000000000000) | (n))
#endif

typedef struct {
    HANDLE hii;
    uint64_t generation;
    uint8_t formset[16];
    uint16_t form;
    uint8_t can_manage;
    uint8_t reserved;
    uint16_t question;
} W890_MENU_PAGE;

typedef int (EA *W890_MENU_OBSERVE)(void *, W890_MENU_PAGE *);

/* Bind one front end per resident provider before initializing Runtime02.
 * The owner supplies a ConfigAccess object whose Callback is w890_menu_callback.
 * original is its stock callback. ExtractConfig and RouteConfig belong to it.
 */
AP_API int w890_menu_bind(CONFIG *, HANDLE hii, CALLBACK original,
                          W890_MENU_OBSERVE observe, void *context);
/* Call at TPL_APPLICATION for each new form before rendering it. Each call
 * starts a fresh visit. check guards a repaint or input within that visit.
 */
AP_API ES w890_menu_open(void);
AP_API ES w890_menu_check(void);
/* Service-free. Call on form close, Escape from the page, HII package
 * changes and owner exit. Repaint a refreshed form through open().
 */
AP_API void w890_menu_invalidate(void);
AP_API ES EA w890_menu_callback(CONFIG *, UN, uint16_t, uint8_t, void *, UN *);

/* These guards bind operations to the current single-owner visit. The owner
 * supplies TPL, extent and trusted browser/profile checks to Runtime02.
 */
AP_API int EA w890_menu_owner_caller(void *, unsigned, uint64_t *, uint64_t, uint32_t);
AP_API int EA w890_menu_owner_active(uint64_t, uint32_t);
AP_API int EA w890_menu_authorize(void *, int, uint64_t, uint32_t);

#endif

/* Native x64 Setup link interface. Calls and masked dialogs are synchronous,
 * at application TPL. The OEM browser supplies the resolved origin of pages
 * and aliased questions, its current Administrator role and its own dialogs. */
#ifndef W890_NATIVE_SETUP_POLICY_H
#define W890_NATIVE_SETUP_POLICY_H
#include "gate.h"
#include "w890_store.h"
#include "questions.h"

typedef enum { W890_UNLOCK, W890_CURRENT, W890_NEW, W890_CONFIRM } W890_PROMPT;
#define W890_INPUT_BYTES 64u
typedef struct {
    void *context;
    const void *setup_hii_handle;
    int (*is_administrator)(void *); /* Exactly 1 for a verified administrator. */
    AP_STATUS (*read_masked)(void *, W890_PROMPT, uint8_t *, size_t capacity, size_t *length);
    W890_GET_VARIABLE get_variable;
    W890_SET_VARIABLE set_variable;
    AP_ENTROPY random_bytes;
    AP_NOW_MS clock_ms;
#ifdef W890_SUBPAGE_0603
    const void *child_hii_handle; /* Returned by the A5710 subpage driver's NewPackageList. */
#endif
} W890_SERVICES;

typedef struct {
    const void *hii_handle;
    const W890_GUID *formset;
    uint16_t form;
} W890_PAGE;

typedef struct {
    AP_CORE core;
    W890_STORE store;
    SAGE_GATE gate;
    W890_SERVICES services;
    uint64_t browser_epoch;
    uint64_t navigation;
} W890_POLICY;

/* Keep this alongside the originating dirty entry. Discard on revert, successful
 * submit, Setup exit or reinitialization. No password or edit value is stored. */
typedef struct {
    const W890_POLICY *owner;
    uint64_t browser_epoch;
    uint16_t form, question;
    uint8_t credential_digest[32];
    uint8_t value_digest[32];
} W890_EDIT;

AP_STATUS w890_init(W890_POLICY *, const W890_SERVICES *); /* Once per resident instance. */
AP_STATUS w890_enter_page(W890_POLICY *, W890_PAGE); /* Before content is exposed. */
/* Pass EFI_BROWSER_ACTION through unchanged. Only CHANGING activates a button. */
int w890_security_action(W890_POLICY *, W890_PAGE, size_t browser_action, uint16_t question, AP_STATUS *status);
/* Supply the owner's canonical bytes of the proposed value and of the pending
 * value at commit. Both calls use the resolved question's original page. */
AP_STATUS w890_prepare_edit(W890_POLICY *, W890_PAGE origin, uint16_t question,
                            const uint8_t *value, size_t size, W890_EDIT *edit);
int w890_can_submit(W890_POLICY *, W890_PAGE origin, uint16_t question,
                    const uint8_t *value, size_t size, const W890_EDIT *edit);
void w890_end_browser(W890_POLICY *); /* Full exit/discard. Preserves retry delay. */
#endif

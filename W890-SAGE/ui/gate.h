#ifndef W890_SAGE_VISIT_H
#define W890_SAGE_VISIT_H

#include "password_core.h"
#include "sage_profile.h"

typedef struct {
    AP_CORE *credentials;
    uint64_t visit;
    uint16_t form;
} SAGE_GATE;

int sage_is_protected(uint16_t form);
void sage_leave(SAGE_GATE *gate);
AP_STATUS sage_visit(SAGE_GATE *gate, uint16_t form, const uint8_t *secret, size_t length);
int sage_may_edit(const SAGE_GATE *gate);
AP_STATUS sage_manage(SAGE_GATE *gate, int owner_may_manage, int clear,
                      const uint8_t *old, size_t old_len, const uint8_t *next, size_t next_len);

#endif

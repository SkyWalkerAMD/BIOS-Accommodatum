/* Between the Static05 browser observer and the linked Setup owner. */
#ifndef W890_ADMIN_VISIT_0603_H
#define W890_ADMIN_VISIT_0603_H
#include <stdint.h>

typedef struct {
    uint64_t login;
    uint64_t generation;
} W890_ADMIN_VISIT;

int w890_0603_current_admin(void *config, void *hii, uint16_t question, W890_ADMIN_VISIT *out);
#endif

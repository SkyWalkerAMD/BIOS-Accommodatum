#ifndef W890_MENU_PACKAGE_H
#define W890_MENU_PACKAGE_H

#include "../password/w890_policy.h"

/* Transform the original 0603 Setup package list in caller-owned memory.
 * Pass NULL and zero capacity to validate the input and obtain the size.
 * The input and output cannot overlap. Return 1 on success.
 */
AP_API int w890_menu_package(const uint8_t *stock, size_t size,
                             uint8_t *out, size_t capacity, size_t *written,
                             uint16_t tokens[6]);

#endif

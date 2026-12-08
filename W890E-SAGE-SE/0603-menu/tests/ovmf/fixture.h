/* Test carrier only. All functions below execute after the QEMU TCG check. */
#ifndef W890_OVMF_FIXTURE_H
#define W890_OVMF_FIXTURE_H
#include "password_runtime02/source/runtime.h"
#include "menu_flow/menu.h"

void lab_check(int ok, const char *label);
void lab_hii_install(ST *st, HANDLE image, CONFIG *config, int test_publication);
void lab_hii_refresh(void);
CONFIG *lab_hii_config(void);
uint8_t *lab_guest_file(C16 *name, size_t expected);
void lab_verify_installed(const uint8_t *stock, size_t stock_size);
void lab_publication(ST *, HII *, STRINGS *, CONFIG *, HANDLE, const uint8_t *, size_t,
                     const uint16_t[6], const uint8_t *, size_t);
extern HANDLE lab_hii_handle;
extern uint64_t lab_hii_generation;
#endif

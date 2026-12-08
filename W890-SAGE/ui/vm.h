#ifndef W890_UI_VM_H
#define W890_UI_VM_H
#include "efi.h"

typedef struct {
    SYSTEM *system;
    EVENT timer;
    volatile uint64_t milliseconds;
    RNG *rng;
} VM;
int vm_selected(void);
int vm_start(VM *, SYSTEM *);
void vm_stop(VM *);
int vm_entropy(void *, uint8_t *, size_t);
int vm_now(void *, uint64_t *);
int vm_key(VM *, KEY *);
void vm_print(VM *, const uint16_t *);
void vm_status(VM *, const char *);
STATUS vm_read_sample(VM *, uint8_t *);
STATUS vm_write_sample(VM *, uint8_t);
#endif

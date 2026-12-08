#include "vm.h"

static uint8_t in_byte(uint16_t port) {
    uint8_t value;
    __asm__ volatile("inb %1,%0" : "=a"(value) : "d"(port));
    return value;
}

static void select_fw_cfg(uint16_t selector) {
    __asm__ volatile("outw %0,%1" : : "a"(selector), "d"((uint16_t)0x510));
}

static uint32_t read_big(size_t count) {
    uint32_t value = 0;
    while (count--) value = (value << 8) | in_byte(0x511);
    return value;
}

int vm_selected(void) {
    static const char name[] = "opt/org.skywalkeramd/w890-sage-qa";
    unsigned int a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1u), "c"(0u));
    if (!(c & (1u << 31))) return 0;
    select_fw_cfg(0);
    if (read_big(4) != 0x51454d55u) return 0;  /* QEMU */
    select_fw_cfg(0x19);
    uint32_t files = read_big(4);
    if (files > 4096) return 0;
    for (uint32_t i = 0; i < files; ++i) {
        uint32_t size = read_big(4);
        uint16_t key = (uint16_t)read_big(2);
        (void)read_big(2);
        int match = 1;
        for (size_t j = 0; j < 56; ++j) {
            uint8_t ch = in_byte(0x511);
            if (j < sizeof(name) && ch != (uint8_t)name[j]) match = 0;
        }
        if (match && (size == 5 || size == 6)) {
            select_fw_cfg(key);
            if (read_big(4) != 0x75692d76 || read_big(1) != '1') return 0;
            return size == 5 || read_big(1) == 0;
        }
    }
    return 0;
}

static void tick(EVENT event, void *context) {
    (void)event;
    VM *vm = context;
    if (vm->milliseconds <= UINT64_MAX - 10) vm->milliseconds += 10;
}

int vm_start(VM *vm, SYSTEM *system) {
    static W890_GUID rng_guid = {0x3152bca5, 0xeade, 0x433d, {0x86,0x2e,0xc0,0x1c,0xdc,0x29,0x1f,0x44}};
    vm->system = system;
    if (system->bs->create_event(0x80000200u, 8, tick, vm, &vm->timer) != 0) return 0;
    if (system->bs->set_timer(vm->timer, 1, 100000) != 0) {
        system->bs->close(vm->timer);
        return 0;
    }
    system->bs->locate(&rng_guid, NULL, (void **)&vm->rng);
    system->bs->watchdog(0, 0, 0, NULL);
    return 1;
}

void vm_stop(VM *vm) {
    vm->system->bs->close(vm->timer);
}

int vm_entropy(void *context, uint8_t *output, size_t size) {
    VM *vm = context;
    return !vm->rng || vm->rng->get(vm->rng, NULL, size, output) != 0;
}

int vm_now(void *context, uint64_t *milliseconds) {
    VM *vm = context;
    *milliseconds = vm->milliseconds;
    return 0;
}

int vm_key(VM *vm, KEY *key) {
    INPUT *in = vm->system->in;
    for (;;) {
        STATUS status = in->read(in, key);
        if (status == 0) return 1;
        if (status != EFI_ERROR(6)) return 0;  /* EFI_NOT_READY */
        size_t index = 0;
        if (vm->system->bs->wait(1, &in->wait, &index) != 0) return 0;
    }
}

void vm_print(VM *vm, const uint16_t *message) {
    vm->system->out->print(vm->system->out, message);
}

void vm_status(VM *vm, const char *message) {
    uint16_t line[64];
    size_t n = 0;
    for (; message[n] && n < 60; ++n) {
        char ch = message[n];
        line[n] = (uint8_t)ch;
        __asm__ volatile("outb %0,%1" : : "a"(ch), "d"((uint16_t)0x402));
    }
    __asm__ volatile("outb %0,%1" : : "a"((uint8_t)'\n'), "d"((uint16_t)0x402));
    line[n++] = '\r';
    line[n++] = '\n';
    line[n] = 0;
    vm_print(vm, line);
}

static uint16_t sample_name[] = u"W890SageUiSample";
static W890_GUID sample_guid = {0xf28fd585,0xe1c0,0x47b9,{0x8b,0x0f,0x17,0xcc,0x2a,0x80,0x36,0x52}};

STATUS vm_read_sample(VM *vm, uint8_t *value) {
    uint32_t attributes = 0;
    size_t size = 1;
    *value = 0;
    STATUS result = vm->system->rt->get_variable(sample_name, &sample_guid, &attributes, &size, value);
    if (result == EFI_ERROR(14)) { *value = 0; return 0; }  /* EFI_NOT_FOUND */
    if (result != 0) return result;
    return attributes == 3 && size == 1 && *value <= 1 ? 0 : EFI_ERROR(33);
}

STATUS vm_write_sample(VM *vm, uint8_t value) {
    return vm->system->rt->set_variable(sample_name, &sample_guid, 3, 1, &value);
}

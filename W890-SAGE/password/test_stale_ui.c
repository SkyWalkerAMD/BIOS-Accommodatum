/* Compile the same key dispatcher into the host test. The console is recorded
 * in memory; private guest credential services are supplied by the test. */
#include "../ui/main.c"

typedef void (*QA_TRACE)(const char *);
static APP guest;
static QA_TRACE trace;
static unsigned sample_writes;
static uint8_t sample_value;

typedef struct {
    uint32_t at_root, credential_mode, active_visit, saved, staged, writes;
} QA_ACTION;

AP_API AP_STATUS qa_open_and_edit(W890_GET_VARIABLE get_var, W890_SET_VARIABLE set_var,
                                  AP_ENTROPY random_bytes, AP_NOW_MS clock_ms,
                                  const uint8_t *secret, size_t length)
{
    ap_secure_zero(&guest, sizeof(guest));
    sample_writes = 0;
    sample_value = 0;
    AP_STATUS status = w890_store_init(&guest.core, &guest.store, get_var, set_var, NULL,
                                       random_bytes, clock_ms);
    if (status != AP_OK)
        return status;
    guest.gate.credentials = &guest.core;
    sage_leave(&guest.gate);
    guest.sample_valid = 1;
    status = sage_visit(&guest.gate, SAGE_TWEAKER, secret, length);
    if (status != AP_OK)
        return status;
    dispatch(&guest, (KEY){0, 'E'});
    return guest.staged == 1 && guest.saved == 0 && sample_writes == 0 ? AP_OK : AP_DENIED;
}

AP_API void qa_next_key(uint16_t scan, uint16_t ch, QA_TRACE capture, QA_ACTION *result)
{
    trace = capture;
    dispatch(&guest, (KEY){scan, ch});
    trace = NULL;
    result->at_root = guest.gate.form == SAGE_ROOT;
    result->credential_mode = guest.core.mode;
    result->active_visit = guest.core.active;
    result->saved = guest.saved;
    result->staged = guest.staged;
    result->writes = sample_writes;
}

AP_API AP_STATUS qa_direct_visit(AP_CORE *core, uint16_t target, uint16_t *actual, int *editable)
{
    SAGE_GATE gate = {core, 0, SAGE_ROOT};
    AP_STATUS status = sage_visit(&gate, target, NULL, 0);
    *actual = gate.form;
    *editable = sage_may_edit(&gate);
    sage_leave(&gate);
    return status;
}

void vm_status(VM *vm, const char *marker)
{
    (void)vm;
    if (trace)
        trace(marker);
}

STATUS vm_read_sample(VM *vm, uint8_t *value)
{
    (void)vm;
    *value = sample_value;
    return 0;
}

STATUS vm_write_sample(VM *vm, uint8_t value)
{
    (void)vm;
    sample_value = value;
    ++sample_writes;
    return 0;
}

/* The host drives the static dispatcher directly. efi_main remains linked
 * with inert entry/console services; host hardware I/O is never required. */
int vm_selected(void) { return 0; }
int vm_start(VM *vm, SYSTEM *system) { (void)vm; (void)system; return 0; }
void vm_stop(VM *vm) { (void)vm; }
int vm_entropy(void *vm, uint8_t *out, size_t size)
{
    (void)vm; (void)out; (void)size;
    return 1;
}
int vm_now(void *vm, uint64_t *now) { (void)vm; (void)now; return 1; }
int vm_key(VM *vm, KEY *key) { (void)vm; (void)key; return 0; }
void vm_print(VM *vm, const uint16_t *line) { (void)vm; (void)line; }

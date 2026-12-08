/* A5710 Security subpage owner. The probe build counts selections without applying policy. */
#include "efi.h"
#ifndef W890_COUNTER_PROBE
#include "policy.h"
#endif

typedef struct ACCESS ACCESS;
typedef STATUS (*EXTRACT)(const ACCESS *, const uint16_t *, uint16_t **, uint16_t **);
typedef STATUS (*ROUTE)(const ACCESS *, const uint16_t *, uint16_t **);
typedef STATUS (*CALLBACK)(const ACCESS *, size_t, uint16_t, uint8_t, void *, size_t *);
struct ACCESS { EXTRACT extract; ROUTE route; CALLBACK callback; };
typedef struct DATABASE DATABASE;
struct DATABASE { STATUS (*publish)(DATABASE *, const void *, void *, void **); };
typedef struct {
    BOOT base;
    STATUS (*install)(void **, ...);
    STATUS (*uninstall)(void *, ...);
} BOOT_INTERFACES;
_Static_assert(offsetof(BOOT_INTERFACES, install) == 0x148, "InstallMultipleProtocolInterfaces");
_Static_assert(offsetof(BOOT_INTERFACES, uninstall) == 0x150, "UninstallMultipleProtocolInterfaces");

static W890_GUID database_id = {0xef9fc172,0xa1b2,0x4693,{0xb3,0x27,0x6d,0x32,0xfc,0x41,0x60,0x42}};
static W890_GUID access_id = {0x330d4706,0xf2a0,0x4e4f,{0xa3,0x69,0xb6,0x6f,0xa8,0xd5,0x43,0x85}};
static W890_GUID device_path_id = {0x09576e91,0x6d3f,0x11d2,{0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static const struct {
    uint8_t header[4];
    W890_GUID formset;
    uint8_t end[4];
} path = {{1,4,20,0}, {0xa5710603,0x7be5,0x46e1,{0xb8,0xc7,0x24,0x1d,0x36,0x29,0xa2,0x02}}, {0x7f,0xff,4,0}};
_Static_assert(sizeof(path) == 24, "Device path length");
static const uint8_t packages[] = {
#include "child_package.inc"
};

static void *driver_handle;
static void *published_hii;
static volatile uint32_t activation_count;
static const ACCESS access;
void state_refresh(void);

#ifndef W890_COUNTER_PROBE
static W890_POLICY policy;
static SYSTEM *platform;
static volatile uint64_t milliseconds;
static int timer_ready;
static const W890_GUID formset = {0xa5710603,0x7be5,0x46e1,{0xb8,0xc7,0x24,0x1d,0x36,0x29,0xa2,0x02}};
static W890_GUID rng_guid = {0x3152bca5,0xeade,0x433d,{0x86,0x2e,0xc0,0x1c,0xdc,0x29,0x1f,0x44}};

static int entropy(void *context, uint8_t *buffer, size_t size)
{
    (void)context;
    RNG *rng = 0;
    if (platform->bs->locate(&rng_guid,0,(void **)&rng) || !rng) return -1;
    return rng->get(rng,0,size,buffer) ? -1 : 0;
}

static void tick(EVENT event, void *context)
{
    (void)event; (void)context;
    if (milliseconds <= UINT64_MAX - 10) milliseconds += 10;
}

static int now(void *context, uint64_t *value)
{
    (void)context;
    if (!timer_ready) return -1;
    *value = milliseconds;
    return 0;
}

static void start_policy(SYSTEM *system)
{
    EVENT timer = 0;
    platform = system;
    if (!system->bs->create_event(0x80000200u,8,tick,0,&timer)) {
        if (system->bs->set_timer(timer,1,100000)==0) timer_ready=1;
        else system->bs->close(timer);
    }
    W890_SERVICES services = {0};
    services.child_hii_handle = published_hii;
    services.get_variable = system->rt->get_variable;
    services.set_variable = system->rt->set_variable;
    services.random_bytes = entropy;
    services.clock_ms = now;
    /* The authenticated ASUS session and modal input have no established A5710 provider yet. */
    w890_init(&policy,&services);
}
#endif

static STATUS extract(const ACCESS *self, const uint16_t *request, uint16_t **progress, uint16_t **results)
{
    if (self != &access || !progress || !results) return EFI_ERROR(2);
    *progress = (uint16_t *)request;
    *results = 0;
    return EFI_ERROR(14);
}

static STATUS route(const ACCESS *self, const uint16_t *request, uint16_t **progress)
{
    if (self != &access || !request || !progress) return EFI_ERROR(2);
    *progress = (uint16_t *)request;
    return EFI_ERROR(14);
}

static STATUS selected(const ACCESS *self, size_t phase, uint16_t question, uint8_t type,
                       void *value, size_t *action_request)
{
    (void)value;
    if (self != &access || !published_hii || !action_request) return EFI_ERROR(2);
    if (question != 0x70f4) return EFI_ERROR(3);
#ifndef W890_COUNTER_PROBE
    W890_PAGE page = {published_hii,&formset,0x7001};
    if (phase == 3) {
        *action_request = 0;
        return w890_enter_page(&policy,page) == AP_OK ? 0 : EFI_ERROR(15);
    }
    if (phase == 4) {
        w890_end_browser(&policy);
        *action_request = 0;
        return 0;
    }
#endif
    if (type != 0x0a || phase > 1) return EFI_ERROR(3);
    *action_request = 0;
    if (phase == 0) {
        ++activation_count;
#ifndef W890_COUNTER_PROBE
        AP_STATUS status = AP_DENIED;
        /* This AMITSE can select the unique question without first emitting FORM_OPEN. */
        if (policy.gate.form != page.form && w890_enter_page(&policy,page) != AP_OK)
            return EFI_ERROR(15);
        if (!w890_security_action(&policy,page,phase,question,&status) || status != AP_OK)
            return status == AP_CANCELLED ? EFI_ERROR(21) : EFI_ERROR(15);
        state_refresh();
#endif
    }
    return 0;
}

static const ACCESS access = {extract, route, selected};
void state_start(SYSTEM *system, void *db, void *child);

STATUS efi_main(void *image, SYSTEM *system)
{
    (void)image;
    if (!system || !system->bs || driver_handle) return EFI_ERROR(2);
    BOOT_INTERFACES *boot = (BOOT_INTERFACES *)system->bs;
    DATABASE *db = 0;
    STATUS status = boot->base.locate(&database_id, 0, (void **)&db);
    if (status) return status;
    status = boot->install(&driver_handle, &device_path_id, &path, &access_id, &access, (void *)0);
    if (status) return status;
    status = db->publish(db, packages, driver_handle, &published_hii);
    if (status) {
        /* If removal fails, the installed protocol still references this image. */
        if (boot->uninstall(driver_handle, &device_path_id, &path, &access_id, &access, (void *)0)) return 0;
        driver_handle = 0;
    } else {
#ifndef W890_COUNTER_PROBE
        start_policy(system);
#endif
        state_start(system, db, published_hii);
    }
    return status;
}

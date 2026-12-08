/* Update only the labels reserved by this A5710 build. HII string changes are volatile. */
#include "efi.h"

typedef STATUS (*HII_NOTIFY)(uint8_t, const W890_GUID *, const uint8_t *, void *, size_t);
typedef struct DATA DATA;
struct DATA {
    void *before_list[3];
    STATUS (*list)(DATA *, uint8_t, const W890_GUID *, size_t *, void **);
    void *export_lists;
    STATUS (*subscribe)(DATA *, uint8_t, const W890_GUID *, HII_NOTIFY, size_t, void **);
    void *before_owner[4];
    STATUS (*owner)(DATA *, void *, void **);
};
typedef struct STRINGS STRINGS;
struct STRINGS {
    void *new_string;
    STATUS (*get)(STRINGS *, const char *, void *, uint16_t, uint16_t *, size_t *, void **);
    STATUS (*set)(STRINGS *, void *, uint16_t, const char *, const uint16_t *, const void *);
    STATUS (*languages)(STRINGS *, void *, char *, size_t *);
};
typedef struct {
    HEADER hdr;
    void *before_pool[5];
    STATUS (*allocate)(uint32_t, size_t, void **);
    STATUS (*free)(void *);
    void *before_signal[3];
    STATUS (*signal)(EVENT);
    void *before_handle[5];
    STATUS (*handle)(void *, const W890_GUID *, void **);
} SERVICES;
_Static_assert(offsetof(DATA,owner)==0x50 && offsetof(SERVICES,handle)==0x98 &&
               offsetof(SERVICES,signal)==0x68 && offsetof(SERVICES,allocate)==0x40 &&
               offsetof(STRINGS,languages)==0x18, "UEFI protocol layout");

static SYSTEM *system_table;
static DATA *database;
static STRINGS *strings;
static void *child_handle;
static EVENT change_event;
static W890_GUID strings_guid = {0x0fd96974,0x23aa,0x4cdc,{0xb9,0xcb,0x98,0xd1,0x77,0x50,0x32,0x2a}};
static const W890_GUID dp_guid = {0x09576e91,0x6d3f,0x11d2,{0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static const W890_GUID stock_formset = {0x7b59104a,0xc00d,0x4158,{0x87,0xff,0xf0,0x4d,0x63,0x96,0xa9,0x15}};
static W890_GUID key_guid = W890_CREDENTIAL_GUID;
static uint16_t key_name[] = W890_CREDENTIAL_NAME;
static const uint16_t *const english[] = {L"Ai Tweaker password [Not set]", L"Ai Tweaker password [Set]",
                                         L"Ai Tweaker password [Status unavailable]"};
static const uint16_t *const chinese[] = {L"Ai Tweaker 密码 [未设置]", L"Ai Tweaker 密码 [已设置]",
                                         L"Ai Tweaker 密码 [状态不可用]"};

static unsigned current_state(void)
{
    uint8_t data[AP_RECORD_BYTES] = {0};
    size_t size = sizeof(data);
    uint32_t attributes = 0;
    STATUS result = system_table->rt->get_variable(key_name, &key_guid, &attributes, &size, data);
    unsigned state = 2;
    if (result == EFI_ERROR(14)) state = 0;
    else if (!result && attributes == W890_CREDENTIAL_ATTRIBUTES && ap_record_valid(data,size))
        state = data[12] != 0;
    ap_secure_zero(data,sizeof(data));
    return state;
}

static int equal_text(const uint16_t *a, const uint16_t *b)
{
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static void label(void *handle, uint16_t token, unsigned state)
{
    SERVICES *bs = (SERVICES *)system_table->bs;
    char *languages = 0;
    size_t size = 0;
    if (strings->languages(strings,handle,0,&size) != EFI_ERROR(5) || !size ||
        bs->allocate(4,size,(void **)&languages)) return;
    size_t capacity = size;
    if (!strings->languages(strings,handle,languages,&size) && size && size <= capacity &&
        languages[size-1] == 0) {
        char *tag = languages;
        while (*tag) {
            char *end = tag;
            while (*end && *end != ';') ++end;
            int more = *end == ';';
            *end = 0;
            /* The private AMI language package contains question metadata. */
            if (*tag && !((tag[0] == 'x' || tag[0] == 'X') && tag[1] == '-')) {
                int is_chinese = end-tag == 6 && ap_constant_equal(tag,"zh-chs",6);
                strings->set(strings,handle,token,tag,is_chinese ? chinese[state] : english[state],0);
            }
            if (!more) break;
            tag = end+1;
        }
    }
    bs->free(languages);
}

static int is_setup_path(const uint8_t *path)
{
    int matches = 0;
    /* Setup appends a MEDIA_VENDOR_DP to its loaded-image path before installing ConfigAccess. */
    size_t remaining = UINT16_MAX;
    while (remaining >= 4) {
        size_t length = path[2] | ((size_t)path[3] << 8);
        if (length < 4 || length > remaining) return 0;
        if (path[0] == 0x7f && path[1] == 0xff) return length == 4 && matches;
        matches = path[0] == 4 && path[1] == 3 && length == 20 &&
                  ap_constant_equal(path+4,&stock_formset,sizeof(stock_formset));
        path += length;
        remaining -= length;
    }
    return 0;
}

static void refresh(EVENT event, void *context)
{
    (void)event; (void)context;
    SERVICES *bs = (SERVICES *)system_table->bs;
    unsigned state = current_state();
    label(child_handle,2,state);
    size_t size = 0;
    void **handles = 0;
    if (database->list(database,2,0,&size,0) != EFI_ERROR(5) || size == 0 ||
        bs->allocate(4,size,(void **)&handles)) return;
    if (!database->list(database,2,0,&size,handles)) {
        for (size_t i = 0; i < size / sizeof(*handles); ++i) {
            void *owner = 0;
            const uint8_t *path = 0;
            if (database->owner(database,handles[i],&owner) ||
                bs->handle(owner,&dp_guid,(void **)&path) || !path) continue;
            if (!is_setup_path(path)) continue;
            /* Stock 0603 has no such token. Accept only this build's label or a previous state. */
            uint16_t value[64] = {0};
            size_t bytes = sizeof(value);
            if (strings->get(strings,"en-US",handles[i],0x13a8,value,&bytes,0) ||
                bytes < 2 || bytes > sizeof(value) || (bytes & 1) || value[bytes/2-1]) continue;
            if (equal_text(value,L"Ai Tweaker password") || equal_text(value,english[0]) ||
                equal_text(value,english[1]) || equal_text(value,english[2]))
                label(handles[i],0x13a8,state);
        }
    }
    bs->free(handles);
}

static STATUS forms_added(uint8_t kind, const W890_GUID *guid, const uint8_t *pkg, void *handle, size_t cause)
{
    (void)guid; (void)handle; (void)cause;
    if (kind == 2 && pkg && (pkg[2] || pkg[1] || pkg[0] >= 26) && pkg[4] == 0x0e &&
        ap_constant_equal(pkg+6,&stock_formset,sizeof(stock_formset))) {
        ((SERVICES *)system_table->bs)->signal(change_event);
    }
    return 0;
}

void state_refresh(void)
{
    if (strings && child_handle) refresh(0,0);
}

void state_start(SYSTEM *system, void *interface, void *child)
{
    DATA *db = interface;
    system_table = system;
    database = db;
    child_handle = child;
    if (!system->rt || !system->rt->get_variable ||
        system->bs->locate(&strings_guid,0,(void **)&strings) || !strings) return;
    /* Observe late Setup publication as well as a Setup already in the database. */
    if (!system->bs->create_event(0x200,8,refresh,0,&change_event)) {
        void *registration = 0;
        STATUS new_status = db->subscribe(db,2,0,forms_added,1,&registration);
        STATUS add_status = db->subscribe(db,2,0,forms_added,8,&registration);
        if (new_status && add_status)
            system->bs->close(change_event);
    }
    refresh(0,0);
}

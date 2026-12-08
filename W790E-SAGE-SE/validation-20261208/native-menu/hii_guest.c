/* Read-only boot media. All HII changes below belong to an independent test handle. */
#include "efi.h"
#include "native_inputs.h"

#define LOCK_QID       0xffe0u
#define LOCK_CLEAR_QID 0xffe1u

extern const uint8_t test_package[], frozen_provider[];
static BS *bs;
static unsigned passes;
static GUID database_guid = {0xef9fc172,0xa1b2,0x4693,{0xb3,0x27,0x6d,0x32,0xfc,0x41,0x60,0x42}};
static GUID strings_guid = {0x0fd96974,0x23aa,0x4cdc,{0xb9,0xcb,0x98,0xd1,0x77,0x50,0x32,0x2a}};
static GUID config_guid = {0x330d4706,0xf2a0,0x4e4f,{0xa3,0x69,0xb6,0x6f,0xa8,0xd5,0x43,0x85}};
static GUID provider_guid = {0xf29d11ab,0xc12a,0x455a,{0x95,0xd3,0x9a,0x8e,0xcf,0x04,0x5c,0x04}};

void *memcpy(void *destination, const void *source, size_t count) {
    uint8_t *to = destination;
    const uint8_t *from = source;
    for (size_t i = 0; i < count; i++) to[i] = from[i];
    return destination;
}

int memcmp(const void *left, const void *right, size_t count) {
    const uint8_t *a = left, *b = right;
    for (size_t i = 0; i < count; i++) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

/* Verbatim pure IFR transformation from the frozen NATIVE12 policy.c. */
#include "policy_ifr.inc"

static void trace(const char *s) {
    for (; *s; s++) __asm__ volatile ("outb %0, %w1" :: "a"((uint8_t)*s), "Nd"(0x402));
}

static void stop(unsigned value) {
    __asm__ volatile ("outl %0, %w1" :: "a"(value), "Nd"(0xf4));
    for (;;) __asm__ volatile ("hlt");
}

static void check(int ok, const char *what) {
    trace(ok ? "MENU PASS " : "MENU FAIL ");
    trace(what);
    trace("\n");
    if (!ok) stop(17);
    passes++;
}

static void *buffer(UN size) {
    void *data = 0;
    if (!size || bs->allocate_pool(4, size, &data) || !data) {
        check(0, "allocate boot services data");
    }
    return data;
}

typedef ES (EA *NEW_LIST)(HII *,void *,HANDLE,HANDLE *);
typedef ES (EA *REMOVE_LIST)(HII *,HANDLE);
typedef ES (EA *GET_STRING)(STRINGS *,char *,HANDLE,uint16_t,C16 *,UN *,void **);

/* Inert ConfigAccess solely identifies the test driver and denies every operation. */
static ES EA extract(CONFIG *self, C16 *request, C16 **progress, C16 **out) {
    (void)self; (void)request; (void)progress; (void)out;
    return ERR(3);
}
static ES EA route(CONFIG *self, C16 *request, C16 **progress) {
    (void)self; (void)request; (void)progress;
    return ERR(3);
}
static ES EA callback(CONFIG *self, UN action, uint16_t question, uint8_t type, void *value, UN *request) {
    (void)self; (void)action; (void)question; (void)type; (void)value; (void)request;
    return ERR(3);
}
static CONFIG inert = {(void *)extract, route, callback};
typedef struct PROVIDER PROVIDER;
struct PROVIDER {
    uint64_t magic;
    uint32_t revision, size;
    void *begin, *end;
    uint32_t (EA *query)(PROVIDER *);
    ES (EA *request)(PROVIDER *);
    ES (EA *manage)(PROVIDER *, int);
};

static uint8_t *export_list(HII *db, HANDLE h, UN *n) {
    *n = 0;
    if (db->export_list(db,h,n,0) != ERR(5) || *n < 24 || *n > 4*1024*1024) {
        check(0, "measure package list");
    }
    uint8_t *data = buffer(*n);
    if (db->export_list(db,h,n,data) || get32(data + 16) != *n) check(0, "export complete package list");
    return data;
}

static const uint8_t *forms_of(const uint8_t *package, UN n, UN *bytes) {
    const uint8_t *forms = 0;
    *bytes = 0;
    for (UN p=20; p<n;) {
        if (n-p < 4) return 0;
        UN size = get32(package+p) & 0xffffffu;
        if (size < 4 || size > n-p) return 0;
        if (package[p+3] == 2) {
            if (forms) return 0;
            forms = package+p;
            *bytes = size;
        }
        p += size;
    }
    return forms;
}

static int string_equals(STRINGS *strings, HANDLE h, char *lang, uint16_t id, C16 *expected) {
    C16 value[192];
    UN bytes = sizeof(value), wanted = 2;
    while (expected[wanted/2-1]) wanted += 2;
    return !((GET_STRING)strings->get_string)(strings,lang,h,id,value,&bytes,0)
        && bytes == wanted && !memcmp(value, expected, bytes);
}

static C16 *labels[] = {
    U("Ai Tweaker Password"),
    U("Set or change the independent Ai Tweaker password. Current password is required to change it."),
    U("Clear Ai Tweaker Password"),
    U("Authenticate the current password to explicitly disable Ai Tweaker protection.")
};

static void check_native_strings(STRINGS *strings, HANDLE h) {
    check(string_equals(strings,h,"en-US",SECURITY_TITLE,U("Security")), "original Security form title");
    check(string_equals(strings,h,"en-US",TWEAKER_TITLE,U("Ai Tweaker")), "original Ai Tweaker form title");
    check(string_equals(strings,h,"en-US",FAVORITES_TITLE,U("My Favorites"))
          && string_equals(strings,h,"en-US",PROFILE_TITLE,U("ASUS User Profile")), "extra policy form titles My Favorites and ASUS User Profile");
    check(string_equals(strings,h,"en-US",ADMIN_PROMPT,U("Administrator Password")), "original Administrator Password prompt");
    check(string_equals(strings,h,"en-US",USER_PROMPT,U("User Password")), "original User Password prompt");
}

static void allocate_labels(STRINGS *strings, HANDLE h, uint16_t ids[4]) {
    UN size = 0;
    check(strings->languages(strings,h,0,&size) == ERR(5) && size > 0 && size <= 4096,
          "measure real HII languages");
    char *languages = buffer(size);
    check(!strings->languages(strings,h,languages,&size) && !languages[size-1], "read real HII languages");
    UN count = 0;
    for (UN start=0; start<size;) {
        UN end = start;
        while (end<size && languages[end] && languages[end]!=';') end++;
        check(start<end && end<size, "well-formed HII language");
        char last = languages[end];
        languages[end] = 0;
        for (unsigned i=0; i<4; i++) {
            ES status = ids[i]
                ? strings->set_string(strings,h,ids[i],languages+start,labels[i],0)
                : strings->new_string(strings,h,&ids[i],languages+start,0,labels[i],0);
            if (status || !ids[i]) check(0, "allocate or populate management string ID");
        }
        count++;
        if (!last) break;
        start = end+1;
    }
    check(count == LANGUAGE_COUNT, "all original language packages registered");
    bs->free_pool(languages);
}

static void check_labels(STRINGS *strings, HANDLE h, const uint16_t ids[4]) {
    for (unsigned j=0; j<LANGUAGE_COUNT; j++) {
        for (unsigned i=0; i<4; i++) {
            if (!string_equals(strings,h,native_languages[j],ids[i],labels[i])) {
                check(0, "management string round trip");
            }
        }
        trace("MENU LANG ");
        trace(native_languages[j]);
        trace("\n");
    }
    check(1, "all four management strings resolve in every original language");
}

static void verify_actions(const uint8_t *old, const uint8_t *updated, UN old_len,
                           UN new_len, const uint16_t ids[4]) {
    check(new_len == old_len + 30 && old_len == FORMS_BYTES && SECURITY_END + 2 <= old_len
          && old[SECURITY_END] == 0x29 && old[SECURITY_END+1] == 2, "Security insertion point and exact growth");
    check(updated[3] == 2 && !memcmp(old+4,updated+4,SECURITY_END-4)
          && !memcmp(old+SECURITY_END,updated+SECURITY_END+30,old_len-SECURITY_END),
          "all original IFR opcodes survive in place around the two actions");
    for (unsigned i=0; i<2; i++) {
        const uint8_t *a = updated + SECURITY_END + 15*i;
        check(a[0] == 0x0c && a[1] == 15 && get16(a+2) == ids[2*i] && get16(a+4) == ids[2*i+1]
              && get16(a+6) == 0xffe0+i && get16(a+8) == 0 && get16(a+10) == 0xffff
              && a[12] == 4 && get16(a+13) == 0,
              i ? "clear is a callback-only action with no variable storage" : "set/change is a callback-only action with no variable storage");
    }
}

ES EA efi_main(HANDLE image, ST *st) {
    bs = st->bs;
    HII *db = 0;
    STRINGS *strings = 0;
    HANDLE driver = 0, hii = 0, owner = 0, pe = 0;
    CONFIG *config = 0;
    PROVIDER *provider = 0;
    trace("MENU BEGIN\n");
    check(!bs->locate_protocol(&database_guid,0,(void **)&db) && db, "locate real OVMF HII database");
    check(!bs->locate_protocol(&strings_guid,0,(void **)&strings) && strings, "locate real OVMF HII strings");
    check(!bs->install_protocol(&driver,&config_guid,0,&inert) && driver, "independent inert ConfigAccess handle");
    check(!((NEW_LIST)db->new_list)(db,(void *)test_package,driver,&hii) && hii, "register full OEM IFR and ten string packages under test GUID");
    check(!db->get_driver(db,hii,&owner) && owner == driver && !bs->handle_protocol(owner,&config_guid,(void **)&config)
          && config == &inert, "resolve registered owner through HII and Boot Services");
    UN before_n = 0, after_n = 0;
    uint8_t *before = export_list(db,hii,&before_n);
    UN forms_n = 0, input_forms_n = 0;
    const uint8_t *forms = forms_of(before,before_n,&forms_n);
    const uint8_t *input_forms = forms_of(test_package,PACKAGE_BYTES,&input_forms_n);
    check(forms && input_forms && forms_n == input_forms_n && !memcmp(forms,input_forms,forms_n),
          "OVMF exported the reviewed full IFR byte-for-byte");
    check_native_strings(strings,hii);
    /* Exercise the real provider's normal start, without assigning any OEM device path
       or starting an OEM Setup or AMITSE program. */
    check(!bs->load_image(0,image,0,(void *)frozen_provider,PROVIDER_BYTES,&pe) && pe, "load SHA-bound NATIVE12 provider");
    check(!bs->start_image(pe,0,0), "start NATIVE12 through standard UEFI StartImage");
    check(!bs->locate_protocol(&provider_guid,0,(void **)&provider) && provider && provider->size == sizeof(*provider)
          && provider->magic == 0x3430393152504741ULL && provider->revision == 1, "resolve actual provider ABI");
    check(provider->query(provider)==1 && provider->manage(provider,0)==ERR(15) && provider->manage(provider,1)==ERR(15)
          && provider->request(provider)==ERR(15), "independent handle acquires no management or page authorization");
    check(!bs->stall(300000), "allow multiple provider discovery timer periods");
    uint8_t *after = export_list(db,hii,&after_n);
    check(after_n == before_n && !memcmp(before,after,before_n), "actual provider left the independent handle byte-identical");
    bs->free_pool(after);
    uint16_t ids[4] = {0};
    allocate_labels(strings,hii,ids);
    bs->free_pool(before);
    before = export_list(db,hii,&before_n);
    forms = forms_of(before,before_n,&forms_n);
    check(forms && forms_n == input_forms_n && !memcmp(forms,input_forms,forms_n), "string allocation preserved native IFR");
    uint8_t *desired = buffer(before_n+30);
    UN written = 0;
    check(policy_ifr_insert(before,before_n,ids[0],ids[1],ids[2],ids[3],desired,before_n+30,&written)
          && written == before_n+30, "frozen NATIVE12 pure policy adds two Security actions");
    check(!db->update_list(db,hii,desired), "real HII database accepted the independent list update");
    after = export_list(db,hii,&after_n);
    check(after_n == written && !memcmp(desired,after,written), "full package-list readback equals requested bytes");
    UN new_len = 0;
    const uint8_t *updated = forms_of(after,after_n,&new_len);
    check(updated != 0, "single updated forms package");
    verify_actions(forms,updated,forms_n,new_len,ids);
    check_native_strings(strings,hii);
    check_labels(strings,hii,ids);
    check(!db->get_driver(db,hii,&owner) && owner == driver
          && !bs->handle_protocol(owner,&config_guid,(void **)&config) && config == &inert
          && config->route == route && config->callback == callback, "inert ConfigAccess owner and routing unchanged");
    uint8_t *retry = buffer(after_n+30);
    UN retry_n = 1;
    check(!policy_ifr_insert(after,after_n,ids[0],ids[1],ids[2],ids[3],retry,after_n+30,&retry_n)
          && !retry_n, "repeat insertion rejected without emitting a duplicate action");
    check(!db->update_list(db,hii,before), "restore independent package list");
    uint8_t *restored = export_list(db,hii,&after_n);
    check(before_n == after_n && !memcmp(before,restored,after_n), "restored package readback equals pre-update list");
    check(!((REMOVE_LIST)db->remove_list)(db,hii), "remove independent package list");
    bs->free_pool(before); bs->free_pool(desired); bs->free_pool(after); bs->free_pool(restored); bs->free_pool(retry);
    check(provider->query(provider)==1, "native provider remains ready without an owner");
    trace("MENU COMPLETE\n");
    stop(16);
    return 0;
}

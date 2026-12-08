/* Real OVMF HII database, HII strings and ConfigAccess protocol discovery.
 * The ASUS HII input is a separate file on the read-only guest ESP. */
#include "fixture.h"
#include "menu_flow/package.h"

typedef struct LAB_FILE LAB_FILE;
struct LAB_FILE {
    uint64_t revision;
    ES (EA *open)(LAB_FILE *, LAB_FILE **, C16 *, uint64_t, uint64_t);
    ES (EA *close)(LAB_FILE *);
    void *delete_file;
    ES (EA *read)(LAB_FILE *, UN *, void *);
};
typedef struct LAB_FS LAB_FS;
struct LAB_FS { uint64_t revision; ES (EA *open_volume)(LAB_FS *, LAB_FILE **); };
typedef ES (EA *NEW_PACKAGE_LIST)(HII *, const void *, HANDLE, HANDLE *);
typedef ES (EA *HII_NOTIFY)(uint8_t, GUID *, void *, HANDLE, UN);
typedef ES (EA *REGISTER_NOTIFY)(HII *, uint8_t, GUID *, HII_NOTIFY, UN, HANDLE *);
typedef ES (EA *GET_STRING)(STRINGS *, const char *, HANDLE, uint16_t, C16 *, UN *, void **);

static GUID loaded_guid = {0x5b1b31a1,0x9562,0x11d2,{0x8e,0x3f,0,0xa0,0xc9,0x69,0x72,0x3b}};
static GUID fs_guid = {0x964e5b22,0x6459,0x11d2,{0x8e,0x39,0,0xa0,0xc9,0x69,0x72,0x3b}};
static GUID db_guid = {0xef9fc172,0xa1b2,0x4693,{0xb3,0x27,0x6d,0x32,0xfc,0x41,0x60,0x42}};
static GUID string_guid = {0x0fd96974,0x23aa,0x4cdc,{0xb9,0xcb,0x98,0xd1,0x77,0x50,0x32,0x2a}};
static GUID config_guid = {0x330d4706,0xf2a0,0x4e4f,{0xa3,0x69,0xb6,0x6f,0xa8,0xd5,0x43,0x85}};

static ST *guest;
static HII *database;
static STRINGS *strings;
static HANDLE config_handle;
static LAB_FILE *volume_root;
static uint8_t *updated;
static uint16_t tokens[6];
static size_t updated_size;
static unsigned changes;
HANDLE lab_hii_handle;
uint64_t lab_hii_generation = 1;

static const char *const labels[] = {
    "Ai Tweaker Password", "Set or change the independent password.",
    "Clear Ai Tweaker Password", "Current password is required to clear protection.",
    "Verify Ai Tweaker Password", "Verify the independent password."
};

static uint8_t *allocate(UN size) {
    void *memory = 0;
    if (guest->bs->allocate_pool(4, size, &memory) != 0 || !memory)
        lab_check(0, "guest pool allocation");
    return memory;
}

static void open_volume(HANDLE image) {
    LOADED *loaded = 0;
    LAB_FS *fs = 0;
    lab_check(!guest->bs->handle_protocol(image, &loaded_guid, (void **)&loaded) && loaded &&
              !guest->bs->handle_protocol(loaded->device, &fs_guid, (void **)&fs) && fs &&
              !fs->open_volume(fs, &volume_root), "guest opens its removable read-only ESP");
}

uint8_t *lab_guest_file(C16 *name, size_t expected) {
    LAB_FILE *file = 0;
    UN size = expected+1;
    uint8_t *data = allocate(size);
    if (volume_root->open(volume_root, &file, name, 1, 0) || !file || file->read(file, &size, data) ||
        size != expected) lab_check(0, "exact length of guest input file");
    file->close(file);
    return data;
}

/* The service-free menu invalidation is safe in this notification. */
static ES EA changed(uint8_t kind, GUID *guid, void *package, HANDLE hii, UN what) {
    (void)guid;
    (void)package;
    if (hii == lab_hii_handle && kind == 2 && (what == 1 || what == 2 || what == 8)) {
        ++lab_hii_generation;
        changes |= (unsigned)what;
        w890_menu_invalidate();
    }
    return 0;
}

static uint32_t u24(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
}

static int same_ascii(const char *a, const char *b, size_t limit) {
    for (size_t i = 0; i < limit; ++i) {
        if (a[i] != b[i]) return 0;
        if (!a[i]) return 1;
    }
    return 0;
}

static const uint8_t *part(const uint8_t *list, size_t size, unsigned type, const char *language) {
    for (size_t offset = 20; offset + 4 <= size;) {
        const uint8_t *pkg = list + offset;
        size_t n = u24(pkg);
        if (n < 4 || n > size-offset) return 0;
        if (pkg[3] == type && (!language || (n > 46 && same_ascii((const char *)pkg+46, language, n-46))))
            return pkg;
        offset += n;
    }
    return 0;
}

static int text_matches(const C16 *value, const char *ascii) {
    for (size_t i = 0; i < 80; ++i) {
        if (value[i] != (uint8_t)ascii[i]) return 0;
        if (!value[i]) return 1;
    }
    return 0;
}

/* EDK II can append EFI_HII_SIBT_SKIP blocks to the short language when it
 * normalizes all languages to the same highest token. Prove that the entire
 * old keyword block stream survives and exactly the new six IDs are skipped. */
static int keyword_export_matches(const uint8_t *old, const uint8_t *actual) {
    if (!old || !actual) return 0;
    size_t old_size = u24(old), actual_size = u24(actual);
    if (actual_size == old_size) return !memcmp(old, actual, old_size);
    if (old_size < 48 || actual_size < old_size || old[old_size-1] || actual[actual_size-1] ||
        memcmp(old+3, actual+3, old_size-4)) return 0;
    size_t pos = old_size-1;
    unsigned skipped = 0;
    while (pos < actual_size-1) {
        uint8_t block = actual[pos++];
        if (block == 0x21 && actual_size-1-pos >= 2) {
            skipped += (unsigned)actual[pos] | (unsigned)actual[pos+1] << 8;
            pos += 2;
        } else if (block == 0x22 && pos < actual_size-1) {
            skipped += actual[pos++];
        } else {
            return 0;
        }
        if (skipped > 6) return 0;
    }
    return pos == actual_size-1 && skipped == 6;
}

static uint8_t *export_package(UN *size) {
    *size = 0;
    if (database->export_list(database, lab_hii_handle, size, 0) != ERR(5) || *size < 1000000 ||
        *size >= 4*1024*1024) lab_check(0, "sane OVMF HII export size");
    uint8_t *actual = allocate(*size);
    if (database->export_list(database, lab_hii_handle, size, actual)) lab_check(0, "export OVMF Setup package list");
    return actual;
}

void lab_verify_installed(const uint8_t *stock, size_t stock_size) {
    UN size;
    uint8_t *actual = export_package(&size);
    const uint8_t *forms = part(actual, size, 2, 0);
    const uint8_t *wanted = part(updated, updated_size, 2, 0);
    lab_check(forms && wanted && u24(forms) == u24(wanted) && !memcmp(forms, wanted, u24(forms)),
              "exported 0603 FORMS bytes equal the verified Security insertion");
    const uint8_t *kw = part(actual, size, 4, "x-UEFI-AMI");
    const uint8_t *original_kw = part(stock, stock_size, 4, "x-UEFI-AMI");
    const uint8_t *input_kw = part(updated, updated_size, 4, "x-UEFI-AMI");
    lab_check(input_kw && original_kw && u24(input_kw) == u24(original_kw) &&
              !memcmp(input_kw, original_kw, u24(input_kw)), "submitted x-UEFI-AMI keyword package is byte-identical to stock");
    lab_check(keyword_export_matches(original_kw, kw),
              "OVMF export preserves every old keyword byte and gives the six new tokens no keyword");
    for (unsigned i = 0; i < 6; ++i) {
        C16 value[80] = {0};
        UN bytes = sizeof(value);
        ES status = ((GET_STRING)strings->get_string)(strings, "x-UEFI-AMI", lab_hii_handle, tokens[i], value, &bytes, 0);
        if (status != ERR(14) && status != ERR(32)) lab_check(0, "no EFI keyword string for any inserted UI token");
    }
    unsigned languages = 0;
    for (size_t offset = 20; offset + 4 <= updated_size;) {
        const uint8_t *pkg = updated + offset;
        size_t n = u24(pkg);
        if (n < 4 || n > updated_size-offset) lab_check(0, "valid expected package extents");
        if (pkg[3] == 4 && n > 46 && !same_ascii((const char *)pkg+46, "x-UEFI-AMI", n-46)) {
            char *language = (char *)pkg+46;
            const uint8_t *installed = part(actual, size, 4, language);
            if (!installed || u24(installed) != n || memcmp(pkg, installed, n))
                lab_check(0, "all original and appended UI string bytes survive OVMF");
            for (unsigned i = 0; i < 6; ++i) {
                C16 value[80] = {0};
                UN bytes = sizeof(value);
                if (((GET_STRING)strings->get_string)(strings, language, lab_hii_handle, tokens[i], value, &bytes, 0)
                        || bytes > sizeof(value) || !text_matches(value, labels[i]))
                    lab_check(0, "HII GetString resolves the installed label");
            }
            ++languages;
        }
        offset += n;
    }
    lab_check(languages == 9, "all six Security strings resolve through OVMF in all nine UI languages");
    guest->bs->free_pool(actual);
}

CONFIG *lab_hii_config(void) {
    HANDLE owner = 0;
    CONFIG *config = 0;
    if (database->get_driver(database, lab_hii_handle, &owner) || owner != config_handle ||
        guest->bs->handle_protocol(owner, &config_guid, (void **)&config)) return 0;
    return config;
}

void lab_hii_install(ST *st, HANDLE image, CONFIG *config, int test_publication) {
    guest = st;
    open_volume(image);
    UN size = 1779284;
    uint8_t *stock = lab_guest_file(U("\\W890LAB.PKG"), size);
    lab_check(!st->bs->locate_protocol(&db_guid, 0, (void **)&database) && database &&
              !st->bs->locate_protocol(&string_guid, 0, (void **)&strings) && strings,
              "OVMF HII Database and HII String protocols discovered");
    config_handle = image;
    lab_check(!st->bs->install_protocol(&config_handle, &config_guid, 0, config) && config_handle == image,
              "install lab ConfigAccess on the package owner");
    lab_check(!((NEW_PACKAGE_LIST)database->new_list)(database, stock, config_handle, &lab_hii_handle) &&
              lab_hii_handle, "register the original ASUS 0603 Setup package list in OVMF");
    UN original_size;
    uint8_t *original = export_package(&original_size);
    lab_check(original_size == size && !memcmp(stock, original, size),
              "first OVMF export is byte-identical to the entire original HII package list");
    guest->bs->free_pool(original);
    lab_check(lab_hii_config() == config, "HII owner resolves to the installed ConfigAccess instance");
    lab_check(w890_menu_package(stock, size, 0, 0, &updated_size, tokens) && updated_size > size,
              "shared board builder sizes the stock Security insertion");
    updated = allocate(updated_size);
    lab_check(w890_menu_package(stock, size, updated, updated_size, &updated_size, tokens),
              "shared board builder installs the three reviewed action IDs");
    const UN kinds[] = {1, 2, 8};
    for (unsigned i = 0; i < 3; ++i) {
        HANDLE registration = 0;
        if (((REGISTER_NOTIFY)database->register_notify)(database, 2, 0, changed, kinds[i], &registration) || !registration)
            lab_check(0, "register FORM package notification");
    }
    if (test_publication) {
        const uint8_t *forms = part(updated, updated_size, 2, 0);
        lab_publication(guest, database, strings, config, config_handle, stock, size, tokens, forms, u24(forms));
    }
    volume_root->close(volume_root);
    volume_root = 0;
    changes = 0;
    lab_check(!database->update_list(database, lab_hii_handle, updated) && changes,
              "OVMF updates the original list and emits a FORM package notification");
    lab_verify_installed(stock, size);
    guest->bs->free_pool(stock);
}

void lab_hii_refresh(void) {
    uint64_t previous = lab_hii_generation;
    changes = 0;
    lab_check(!database->update_list(database, lab_hii_handle, updated) &&
              lab_hii_generation > previous && (changes & 2) && (changes & 8),
              "actual OVMF package refresh delivers REMOVE and ADD for the active HII handle");
}

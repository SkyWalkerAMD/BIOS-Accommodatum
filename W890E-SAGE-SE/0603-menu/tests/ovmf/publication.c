/* Exercise the library's actual native identity, publication, readback and
 * rollback code on inert stock data. The TCG application supplies LoadedImage
 * metadata and a private cold-window authority. No ASUS instructions execute. */
#include "fixture.h"
#include "management_live04/internal.h"

static GUID loaded_guid = {0x5b1b31a1,0x9562,0x11d2,{0x8e,0x3f,0,0xa0,0xc9,0x69,0x72,0x3b}};
static const GUID setup_guid = {0x899407d7,0x99fe,0x43d8,{0x9a,0x21,0x79,0xec,0x32,0x8c,0xac,0x21}};
static const GUID tse_guid = {0xb1da0adf,0x4f77,0x4070,{0xa8,0x8e,0xbf,0xfe,0x1c,0x60,0x52,0x9a}};
static const uint64_t ticket = 0x6e8522af;
static MP_STATE publication;
static ST *real_st, private_st;
static BS private_bs;
static LOADED setup_view, tse_view;
static uint8_t setup_path[24], tse_path[24];
static HANDLE package_owner;
static uint16_t expected_tokens[6];
static uint8_t expected_forms_sha[32];
static unsigned published, restored;

static ES EA fixture_handle_protocol(HANDLE handle, GUID *guid, void **out) {
    if (!memcmp(guid, &loaded_guid, sizeof(*guid))) {
        if (handle == package_owner) { *out = &setup_view; return 0; }
        if (handle == &tse_view) { *out = &tse_view; return 0; }
    }
    return real_st->bs->handle_protocol(handle, guid, out);
}

static void load_view(LOADED *view, C16 *file, size_t text_size, size_t image_size, uint8_t path[24], const GUID *guid) {
    uint8_t *input = lab_guest_file(file, 4096+text_size);
    /* EfiBootServicesData. The only consumers of the stock bytes are the
     * original module-shape, .text and ConfigAccess identity comparisons. */
    if (real_st->bs->allocate_pool(4, image_size, &view->image_base) || !view->image_base)
        lab_check(0, "allocate non-executed stock profile data");
    view->revision = 0x1000;
    view->image_size = image_size;
    memset(view->image_base, 0, image_size);
    memcpy(view->image_base, input, text_size+4096);
    real_st->bs->free_pool(input);
    const uint8_t file_node[4] = {4,6,20,0}, end_node[4] = {0x7f,0xff,4,0};
    memcpy(path, file_node, 4);
    memcpy(path+4, guid, sizeof(*guid));
    memcpy(path+20, end_node, 4);
    view->filepath = path;
}

static int EA valid_window(void *context, uint64_t value) {
    return context == &publication && value == ticket && !publication.ended;
}

static int EA published_ok(void *context, uint64_t value, const uint16_t ids[6], const uint8_t digest[32]) {
    if (!valid_window(context, value) || memcmp(ids, expected_tokens, sizeof(expected_tokens)) ||
        memcmp(digest, expected_forms_sha, sizeof(expected_forms_sha))) return 0;
    ++published;
    return 1;
}

static int EA restored_ok(void *context, uint64_t value) {
    if (!valid_window(context, value)) return 0;
    ++restored;
    return 1;
}

/* This fixture supplies a publication window only. Management callbacks are
 * dispatched separately through the source-level menu owner and real runtime. */
static int EA deny_management(void *context, void *caller, CONFIG *interface, UN action, uint16_t question,
                              uint8_t type, void *value, UN *request, uint64_t *out) {
    (void)context; (void)caller; (void)interface; (void)action; (void)question;
    (void)type; (void)value; (void)request; (void)out;
    return 0;
}

static int EA deny_ticket(void *context, uint64_t value) { (void)context; (void)value; return 0; }
static void EA leave_ticket(void *context, uint64_t value) { (void)context; (void)value; }

void lab_publication(ST *st, HII *db, STRINGS *strings, CONFIG *config, HANDLE owner, const uint8_t *stock,
                     size_t stock_size, const uint16_t tokens[6], const uint8_t *forms, size_t forms_size) {
    real_st = st;
    private_st = *st;
    private_bs = *st->bs;
    private_bs.handle_protocol = fixture_handle_protocol;
    private_st.bs = &private_bs;
    package_owner = owner;
    load_view(&setup_view, U("\\SETUP.PRF"), 174073, 2154496, setup_path, &setup_guid);
    load_view(&tse_view, U("\\AMITSE.PRF"), 597466, 909312, tse_path, &tse_guid);
    memcpy(expected_tokens, tokens, sizeof(expected_tokens));
    ap_sha256(forms, forms_size, expected_forms_sha);

    CONFIG previous = *config;
    uint8_t *setup = setup_view.image_base;
    /* Only this application's own ConfigAccess object receives these identity
     * values, and none of the three inert baseline pointers is called. */
    config->extract = setup+0x2240;
    config->route = (ROUTE)(setup+0x2248);
    config->callback = (CALLBACK)(setup+0x2250);
    MP_BINDING binding = {&private_st, db, strings, lab_hii_handle, owner, config, setup, setup_view.image_size,
                         &tse_view, tse_view.image_base, tse_view.image_size, 0, 0, 0};
    MP_AUTHORITY authority = {MP_REVISION, sizeof(MP_AUTHORITY), &publication, valid_window, published_ok, restored_ok,
                              deny_management, deny_ticket, leave_ticket};
    lab_check(mp_bind(&publication, &binding, &authority) == MP_OK,
              "Management04 binds both original 0603 PE text digests and the real HII owner");
    config->callback = mp_callback;
    lab_check(mp_publish(&publication, ticket+1) == MP_DENIED && publication.stage == MP_BOUND &&
              !publication.dirty && !published, "Management04 refuses publication outside the simulated cold window");
    lab_check(mp_native_publish(&publication, ticket) == 0 && publication.stage == MP_PUBLISHED && published == 1,
              "real Management04 publishes the checked 0603 menu through the OVMF database");
    lab_verify_installed(stock, stock_size);
    lab_check(mp_rollback(&publication, ticket) == MP_OK && !publication.dirty &&
              publication.stage == MP_RESTORED && restored == 1,
              "real Management04 rolls back the published HII transaction");
    UN n = 0;
    uint8_t *actual = mp_export(&publication, ticket, &n);
    lab_check(actual && n == stock_size && !memcmp(actual, stock, n),
              "rollback restores every byte of the original HII package list on OVMF");
    mp_free(&publication, actual);
    config->callback = (CALLBACK)(setup+0x2250);
    lab_check(mp_dispose(&publication, ticket) == MP_OK && !mp_current,
              "Management04 disposes snapshots after verified rollback");
    *config = previous;
    st->bs->free_pool(setup_view.image_base);
    st->bs->free_pool(tse_view.image_base);
}

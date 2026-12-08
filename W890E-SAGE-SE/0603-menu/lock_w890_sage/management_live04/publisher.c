#include "internal.h"
#include "../menu_flow/package.h"

#define PART_COUNT 12u   /* FORMS, ten language packages, END */
#define KEYWORD_PART 10u /* x-UEFI-AMI in the hash-bound stock list */

typedef struct {
    const uint8_t *header;
    const uint8_t *part[PART_COUNT];
    const uint8_t *device_path;
    UN size;
} PACKAGE_VIEW;

static const uint8_t setup_list_guid[16] = {
    0xd7,0x07,0x94,0x89,0xfe,0x99,0xd8,0x43,0x9a,0x21,0x79,0xec,0x32,0x8c,0xac,0x21
};

static UN part_size(const uint8_t *p)
{
    return mp_u32(p) & 0xffffff;
}

/* An HII database may export its driver-owned DEVICE_PATH. Save and compare
 * it as part of the snapshot. It is never included in an update request.
 */
static int view(const uint8_t *data, UN size, PACKAGE_VIEW *v)
{
    if (!data || size < 24 || size > MP_MAX_PACKAGE || mp_u32(data + 16) != size ||
        memcmp(data, setup_list_guid, sizeof(setup_list_guid))) return 0;
    v->header = data;
    v->device_path = 0;
    v->size = size;
    unsigned count = 0;
    for (UN offset = 20; offset < size; ) {
        if (size - offset < 4) return 0;
        const uint8_t *p = data + offset;
        UN bytes = part_size(p);
        if (bytes < 4 || bytes > size - offset) return 0;
        if (p[3] == 8) {
            if (v->device_path || bytes < 8) return 0;
            v->device_path = p;
        } else {
            unsigned kind = count == 0 ? 2 : count == PART_COUNT - 1 ? 0xdf : 4;
            if (count == PART_COUNT || p[3] != kind) return 0;
            if (kind == 0xdf && (bytes != 4 || offset + bytes != size)) return 0;
            v->part[count++] = p;
        }
        offset += bytes;
    }
    return count == PART_COUNT;
}

static int same_part(const uint8_t *a, const uint8_t *b)
{
    if (!a || !b) return a == b;
    UN bytes = part_size(a);
    return bytes == part_size(b) && !memcmp(a, b, bytes);
}

static int same_keyword(const uint8_t *expected, const uint8_t *actual)
{
    if (same_part(expected, actual)) return 1;
    /* EDK II aligns token ranges in its export. This is the exact SKIP2(6)
     * expansion seen on OVMF. It defines no strings for the six new IDs.
     */
    static const uint8_t tail[] = {0x21, 6, 0, 0};
    UN n = part_size(expected);
    return n >= 48 && part_size(actual) == n + 3 && !expected[n - 1] &&
           !memcmp(expected + 3, actual + 3, n - 4) && !memcmp(actual + n - 1, tail, sizeof(tail));
}

static int compare_export(const PACKAGE_VIEW *stock, const PACKAGE_VIEW *updated,
                          const uint8_t *bytes, UN length, int allow_partial)
{
    PACKAGE_VIEW current;
    if (!view(bytes, length, &current) || !same_part(current.device_path, stock->device_path)) return 0;
    for (unsigned i = 0; i < PART_COUNT; ++i) {
        if (allow_partial && same_part(stock->part[i], current.part[i])) continue;
        if (i == KEYWORD_PART) {
            if (!same_keyword(updated->part[i], current.part[i])) return 0;
        } else if (!same_part(updated->part[i], current.part[i])) {
            return 0;
        }
    }
    return 1;
}

static const uint8_t *update_data(MP_STATE *s, uint64_t ticket, const PACKAGE_VIEW *v,
                                  uint8_t **allocation, UN *size)
{
    *allocation = 0;
    *size = v->size;
    if (!v->device_path) return v->header;
    *size -= part_size(v->device_path);
    uint8_t *data = mp_alloc(s, ticket, *size);
    if (!data) return 0;
    memcpy(data, v->header, 20);
    mp_put32(data + 16, (uint32_t)*size);
    UN offset = 20;
    for (unsigned i = 0; i < PART_COUNT; ++i) {
        UN n = part_size(v->part[i]);
        memcpy(data + offset, v->part[i], n);
        offset += n;
    }
    *allocation = data;
    return data;
}

static int authorized(MP_STATE *s, uint64_t ticket)
{
    return mp_window(s, ticket) && mp_identity(s, 1) && mp_window(s, ticket);
}

static int original_export(MP_STATE *s, uint64_t ticket)
{
    UN size = 0;
    uint8_t *data = mp_export(s, ticket, &size);
    int original = data && size == s->original_size && !memcmp(data, s->original_package, size);
    mp_free(s, data);
    return original;
}

static MP_RESULT dirty(MP_STATE *s)
{
    s->stage = s->ended ? MP_TERMINAL : MP_RECOVERY_REQUIRED;
    return s->ended ? MP_ENDED : MP_DIRTY;
}

static int release_snapshots(MP_STATE *s, uint64_t ticket)
{
    if (!mp_window(s, ticket)) return 0;
    uint8_t *buffer = s->original_package;
    s->original_package = 0;
    s->original_size = 0;
    mp_free(s, buffer);
    if (!mp_window(s, ticket)) return 0;
    buffer = s->published_package;
    s->published_package = 0;
    s->published_size = 0;
    mp_free(s, buffer);
    return mp_window(s, ticket);
}

static MP_RESULT restore(MP_STATE *s, uint64_t ticket)
{
    PACKAGE_VIEW stock, updated;
    if (!authorized(s, ticket) || !view(s->original_package, s->original_size, &stock) ||
        !view(s->published_package, s->published_size, &updated)) return dirty(s);
    UN n = 0;
    uint8_t *current = mp_export(s, ticket, &n);
    int already = current && n == s->original_size && !memcmp(current, s->original_package, n);
    /* An unrelated edit, missing package or reassigned handle cannot be
     * overwritten. A proven mixture of our old/new packages can be restored.
     */
    int ours = already || compare_export(&stock, &updated, current, n, 1);
    if (!ours || !authorized(s, ticket)) {
        mp_free(s, current);
        return dirty(s);
    }
    ES status = 0;
    if (!already) {
        uint8_t *allocation = 0;
        UN bytes;
        const uint8_t *data = update_data(s, ticket, &stock, &allocation, &bytes);
        UN fresh_size = 0;
        uint8_t *fresh = data ? mp_export(s, ticket, &fresh_size) : 0;
        if (!fresh || fresh_size != n || memcmp(current, fresh, n) || !mp_window(s, ticket)) {
            mp_free(s, fresh);
            mp_free(s, allocation);
            mp_free(s, current);
            return dirty(s);
        }
        status = s->binding.database->update_list(s->binding.database, s->binding.hii, (void *)data);
        mp_free(s, fresh);
        mp_free(s, allocation);
    }
    mp_free(s, current);
    if (!authorized(s, ticket) || !original_export(s, ticket) || !mp_window(s, ticket) ||
        !s->authority.restoration_finished(s->authority.context, ticket) || !mp_window(s, ticket))
        return dirty(s);
    s->dirty = 0;
    s->stage = MP_RESTORED;
    return FAILED(status) ? MP_ROLLED_BACK : MP_OK;
}

MP_RESULT mp_publish(MP_STATE *s, uint64_t ticket)
{
    if (!mp_live(s)) return s && s == mp_current && s->ended ? MP_ENDED : MP_INVALID;
    if (s->busy || s->management_busy) return MP_BUSY;
    if (s->stage != MP_BOUND || s->original_package || s->published_package) return MP_INVALID;
    s->busy = 1;
    s->active_window = ticket;
    PACKAGE_VIEW stock, updated;
    uint8_t *canonical = 0, *readback = 0;
    const uint8_t *source;
    UN n = 0, source_size;
    size_t wanted;
    MP_RESULT result = MP_DENIED;
    if (!authorized(s, ticket)) goto done;
    result = MP_IO;
    s->original_package = mp_export(s, ticket, &s->original_size);
    if (!view(s->original_package, s->original_size, &stock)) goto done;
    source = update_data(s, ticket, &stock, &canonical, &source_size);
    if (!source || !w890_menu_package(source, source_size, 0, 0, &wanted, s->tokens)) goto done;
    s->published_package = mp_alloc(s, ticket, wanted);
    if (!s->published_package ||
        !w890_menu_package(source, source_size, s->published_package, wanted, &wanted, s->tokens)) goto done;
    s->published_size = wanted;
    if (!view(s->published_package, s->published_size, &updated)) goto done;
    ap_sha256(updated.part[0], part_size(updated.part[0]), s->published_forms_sha256);
    /* Check the complete live export again immediately before committing. */
    if (!authorized(s, ticket) || !original_export(s, ticket) || !mp_window(s, ticket)) goto done;
    s->dirty = 1;
    s->stage = MP_UPDATING;
    ES status = s->binding.database->update_list(s->binding.database, s->binding.hii, s->published_package);
    if (!authorized(s, ticket) || FAILED(status)) goto done;
    readback = mp_export(s, ticket, &n);
    if (!compare_export(&stock, &updated, readback, n, 0) || !authorized(s, ticket)) goto done;
    if (!s->authority.publication_finished(s->authority.context, ticket, s->tokens, s->published_forms_sha256) ||
        !mp_window(s, ticket)) goto done;
    s->stage = MP_PUBLISHED;
    result = MP_OK;
done:
    mp_free(s, readback);
    mp_free(s, canonical);
    if (result != MP_OK && s->dirty) {
        MP_RESULT restored = restore(s, ticket);
        result = restored == MP_OK || restored == MP_ROLLED_BACK ? MP_ROLLED_BACK : restored;
    } else if (result != MP_OK && s->stage == MP_BOUND && (s->original_package || s->published_package)) {
        /* No HII mutation has begun. A valid owner may retry immediately. */
        release_snapshots(s, ticket);
    }
    if (s->ended) result = MP_ENDED;
    s->busy = 0;
    return result;
}

MP_RESULT mp_rollback(MP_STATE *s, uint64_t ticket)
{
    if (!mp_live(s)) return s && s == mp_current && s->ended ? MP_ENDED : MP_INVALID;
    if (s->busy || s->management_busy) return MP_BUSY;
    if (!s->original_package || !s->dirty) return MP_INVALID;
    s->busy = 1;
    s->active_window = ticket;
    MP_RESULT result = restore(s, ticket);
    s->busy = 0;
    return result;
}

ES EA mp_native_publish(void *context, uint64_t ticket)
{
    return mp_publish(context, ticket) == MP_OK ? 0 : ERR(15);
}

MP_RESULT mp_dispose(MP_STATE *s, uint64_t ticket)
{
    if (!mp_live(s)) return MP_DENIED;
    if (s->busy || s->management_busy) return MP_BUSY;
    if (s->dirty || (s->stage != MP_BOUND && s->stage != MP_RESTORED)) return MP_DENIED;
    s->busy = 1;
    s->active_window = ticket;
    if (!mp_window(s, ticket) || !mp_identity(s, 0) || !release_snapshots(s, ticket)) {
        s->busy = 0;
        return s->ended ? MP_ENDED : MP_DENIED;
    }
    memset(s, 0, sizeof(*s));
    mp_current = 0;
    return MP_OK;
}

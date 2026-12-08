/* Build in private memory before the owner calls UpdatePackageList. Existing
 * string IDs and the complete keyword package stay byte-for-byte intact.
 */
#include "package.h"

#define STOCK_BYTES 1779284u
#define PACKAGE_COUNT 12u
#define ACTION_BYTES 45u

static const uint8_t stock_digest[32] = {
    0x75,0xa7,0x27,0x40,0x14,0x71,0xa1,0x7e,0xee,0xc7,0xd8,0xf9,0x65,0x47,0x33,0x2f,
    0xaf,0x38,0xa5,0x8d,0xfa,0xe3,0x07,0x50,0xa1,0xf8,0x11,0x17,0xa2,0x30,0xb4,0xfa
};
static const char *const labels[6] = {
    "Ai Tweaker Password", "Set or change the independent password.",
    "Clear Ai Tweaker Password", "Current password is required to clear protection.",
    "Verify Ai Tweaker Password", "Verify the independent password."
};
static const char keyword[] = "x-UEFI-AMI";

typedef struct {
    const uint8_t *bytes;
    size_t size;
    uint16_t last_token;
    int display_language;
} PACKAGE;

static uint16_t read16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (uint16_t)p[1] << 8);
}

static uint32_t read32(const uint8_t *p)
{
    return (uint32_t)read16(p) | (uint32_t)read16(p + 2) << 16;
}

static void write32(uint8_t *p, uint32_t n)
{
    for (unsigned i = 0; i < 4; ++i) p[i] = (uint8_t)(n >> (i * 8));
}

static void copy(uint8_t *dst, const uint8_t *src, size_t n)
{
    while (n--) *dst++ = *src++;
}

static int overlap(const void *left, size_t a, const void *right, size_t b)
{
    uintptr_t x = (uintptr_t)left, y = (uintptr_t)right;
    if (a > UINTPTR_MAX - x || b > UINTPTR_MAX - y) return 1;
    return x < y + b && y < x + a;
}

/* Management04's string_max walker. Counts includes duplicate and skipped
 * tokens. The original 0603 language packages use UCS-2 string blocks.
 */
static int string_inventory(PACKAGE *package)
{
    const uint8_t *p = package->bytes;
    size_t n = package->size;
    if (n < 48) return 0;
    size_t start = read32(p + 8);
    if (start < 47 || start >= n || start != read32(p + 4)) return 0;
    size_t language_end = 46;
    while (language_end < start && p[language_end]) ++language_end;
    if (language_end == 46 || language_end == start) return 0;
    package->display_language = language_end - 46 != sizeof(keyword) - 1 ||
                                 !ap_constant_equal(p + 46, keyword, sizeof(keyword));

    uint32_t next = 1;
    for (size_t pos = start; pos < n; ) {
        size_t begin = pos;
        uint8_t block = p[pos++];
        if (block == 0) {
            if (pos != n) return 0;
            package->last_token = (uint16_t)(next - 1);
            return 1;
        }
        uint32_t count = 0;
        if (block >= 0x14 && block <= 0x17) {
            if (block == 0x15 || block == 0x17) {
                if (pos == n) return 0;
                ++pos;
            }
            count = 1;
            if (block >= 0x16) {
                if (n - pos < 2) return 0;
                count = read16(p + pos);
                pos += 2;
                if (!count) return 0;
            }
            for (uint32_t i = 0; i < count; ++i) {
                uint16_t character;
                do {
                    if (n - pos < 2) return 0;
                    character = read16(p + pos);
                    pos += 2;
                } while (character);
            }
        } else if (block == 0x20) {
            if (n - pos < 2 || !read16(p + pos) || read16(p + pos) >= next) return 0;
            pos += 2;
            count = 1;
        } else if (block == 0x21 || block == 0x22) {
            size_t width = block == 0x21 ? 2 : 1;
            if (n - pos < width) return 0;
            count = width == 2 ? read16(p + pos) : p[pos];
            pos += width;
        } else if (block >= 0x30 && block <= 0x32) {
            size_t width = (size_t)1 << (block - 0x30);
            if (n - begin < 2 + width) return 0;
            size_t length = width == 4 ? read32(p + begin + 2) :
                            width == 2 ? read16(p + begin + 2) : p[begin + 2];
            if (length < 2 + width || length > n - begin) return 0;
            pos = begin + length;
        } else {
            return 0;
        }
        if (count > 65536u - next) return 0;
        next += count;
    }
    return 0;
}

static size_t append_labels(uint8_t *dst)
{
    size_t pos = 0;
    for (unsigned i = 0; i < 6; ++i) {
        if (dst) dst[pos] = 0x14; /* EFI_HII_SIBT_STRING_UCS2 */
        ++pos;
        const char *text = labels[i];
        do {
            if (dst) { dst[pos] = (uint8_t)*text; dst[pos + 1] = 0; }
            pos += 2;
        } while (*text++);
    }
    return pos;
}

int w890_menu_package(const uint8_t *stock, size_t size, uint8_t *out, size_t capacity,
                      size_t *written, uint16_t tokens[6])
{
    if (!written || !tokens || !stock || size != STOCK_BYTES ||
        overlap(stock, size, written, sizeof(*written)) ||
        overlap(stock, size, tokens, 6 * sizeof(*tokens)) ||
        overlap(tokens, 6 * sizeof(*tokens), written, sizeof(*written)) ||
        (out && (overlap(stock, size, out, capacity) ||
                 overlap(tokens, 6 * sizeof(*tokens), out, capacity) ||
                 overlap(written, sizeof(*written), out, capacity)))) return 0;
    *written = 0;
    if (!out && capacity) return 0;
    uint8_t digest[32];
    ap_sha256(stock, size, digest);
    if (!ap_constant_equal(stock_digest, digest, sizeof(digest))) return 0;

    PACKAGE packages[PACKAGE_COUNT] = {0};
    size_t offset = 20;
    uint16_t maximum = 0;
    unsigned forms = 0, displays = 0, keywords = 0;
    for (unsigned i = 0; i < PACKAGE_COUNT; ++i) {
        if (size - offset < 4) return 0;
        PACKAGE *p = &packages[i];
        p->bytes = stock + offset;
        p->size = read32(p->bytes) & 0xffffff;
        if (p->size < 4 || p->size > size - offset) return 0;
        switch (p->bytes[3]) {
        case 2:
            ++forms;
            break;
        case 4:
            if (!string_inventory(p)) return 0;
            if (p->last_token > maximum) maximum = p->last_token;
            if (p->display_language) ++displays;
            else ++keywords;
            break;
        case 0xdf:
            if (i != PACKAGE_COUNT - 1 || p->size != 4) return 0;
            break;
        default:
            return 0;
        }
        offset += p->size;
    }
    if (offset != size || forms != 1 || displays != 9 || keywords != 1 || maximum > UINT16_MAX - 6)
        return 0;
    size_t label_bytes = append_labels(0);
    size_t result_size = size + ACTION_BYTES + displays * label_bytes;
    /* In the hash-bound stock packages all languages have the same last ID. */
    for (unsigned i = 0; i < PACKAGE_COUNT; ++i)
        if (packages[i].display_language && packages[i].last_token != maximum) return 0;
    if (out && capacity < result_size) return 0;
    uint16_t ids[6];
    for (unsigned i = 0; i < 6; ++i) ids[i] = (uint16_t)(maximum + i + 1);

    if (out) {
        copy(out, stock, 20);
        write32(out + 16, (uint32_t)result_size);
        offset = 20;
        for (unsigned i = 0; i < PACKAGE_COUNT; ++i) {
            const PACKAGE *p = &packages[i];
            size_t bytes = p->size;
            if (p->bytes[3] == 2) {
                if (!w890_security_insert(p->bytes, p->size, ids, out + offset,
                                          p->size + ACTION_BYTES, &bytes)) return 0;
            } else if (p->display_language) {
                copy(out + offset, p->bytes, bytes - 1);
                append_labels(out + offset + bytes - 1);
                bytes += label_bytes;
                out[offset + bytes - 1] = 0;
                write32(out + offset, (4u << 24) | (uint32_t)bytes);
            } else {
                copy(out + offset, p->bytes, bytes);
            }
            offset += bytes;
        }
    }
    for (unsigned i = 0; i < 6; ++i) tokens[i] = ids[i];
    *written = result_size;
    return 1;
}

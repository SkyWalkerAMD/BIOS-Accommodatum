/* IA32 EFI application. Inspect the live PI HOB list using the memory map of
 * the DXE copy. Only target sizes and digests are printed, never payload bytes. */
#include <stddef.h>
#include <stdint.h>
#include "password_core.h"

typedef struct { uint32_t a; uint16_t b, c; uint8_t d[8]; } Guid;
typedef struct { Guid guid; void *data; } Table;
typedef struct {
    uint32_t type, pad;
    uint64_t physical, virtual_address, pages, attributes;
} Descriptor;
typedef struct {
    uint8_t prefix[0x28];
    uint32_t (*map)(size_t *, void *, size_t *, size_t *, uint32_t *);
    uint32_t (*allocate)(uint32_t, size_t, void **);
    uint32_t (*release)(void *);
} Boot;
typedef struct { uint8_t prefix[0x3c]; Boot *boot; size_t count; Table *tables; } System;
_Static_assert(sizeof(void *)==4 && offsetof(System,tables)==0x44 &&
               offsetof(Boot,release)==0x30 && sizeof(Descriptor)==40,"IA32 EFI layout");
static const Guid hob_list={0x7739f24c,0x93d7,0x11d4,{0x9a,0x3a,0,0x90,0x27,0x3f,0xc1,0x4d}};
static const Guid target={0x7650a0f2,0x0d91,0x4b0c,{0x92,0x3b,0xbd,0xcf,0x22,0xd1,0x64,0x35}};
#define BAD 0x80000021u
#define SMALL 0x80000005u

static int tcg(void) {
    uint32_t a,b,c,d;
    __asm__ volatile("cpuid" : "=a"(a),"=b"(b),"=c"(c),"=d"(d) : "a"(1),"c"(0));
    if (!(c & (1u<<31))) return 0;
    __asm__ volatile("cpuid" : "=a"(a),"=b"(b),"=c"(c),"=d"(d) : "a"(0x40000000),"c"(0));
    return b==0x54474354 && c==0x43544743 && d==0x47435447;
}
static void put(char ch) {
    __asm__ volatile("outb %0,%1" :: "a"(ch),"Nd"((uint16_t)0x402));
}
static void text(const char *s) { while (*s) put(*s++); }
static void hex(uint32_t n, unsigned width) {
    while (width) put("0123456789abcdef"[(n>>(4*--width))&15]);
}
static void field(uint32_t n) { put(' '); hex(n,8); }
static uint16_t u16(const uint8_t *p) { return p[0] | ((uint16_t)p[1]<<8); }
static int same(const void *left, const void *right) {
    const uint8_t *a=left,*b=right;
    for (unsigned i=0;i<16;++i) if (a[i]!=b[i]) return 0;
    return 1;
}
static uint32_t walk(const uint8_t *start, size_t limit) {
    if (limit<56 || u16(start)!=1 || u16(start+2)!=56) return BAD;
    uint32_t count=0,hits=0;
    text("SE32 LIST"); field((uintptr_t)start); field(limit); put('\n');
    for (size_t pos=0; limit-pos>=8; ) {
        const uint8_t *p=start+pos;
        uint16_t kind=u16(p), size=u16(p+2);
        if (size<8 || size%8 || size>limit-pos) return BAD;
        if (kind==4) {
            if (size<24) return BAD;
            if (same(p+8,&target)) {
                uint8_t result[32];
                ap_sha256(p+24,size-24,result);
                text("SE32 MATCH"); field(hits); field(size); field(size-24); put(' ');
                for (size_t j=0;j<sizeof(result);++j) hex(result[j],2);
                put('\n'); ++hits;
            }
        }
        pos+=size; ++count;
        if (kind==0xffff) {
            if (size!=8) return BAD;
            text("SE32 END"); field(count); field(pos); field(hits); put('\n');
            return 0;
        }
    }
    return BAD;
}
static uint32_t bounded(const uint8_t *hob, const uint8_t *map, size_t used, size_t stride) {
    if (stride<sizeof(Descriptor) || stride%8 || used%stride) return BAD;
    uintptr_t addr=(uintptr_t)hob;
    for (size_t off=0;off<used;off+=stride) {
        const Descriptor *desc=(const Descriptor *)(map+off);
        if (desc->physical>addr || desc->pages>((UINT64_MAX-desc->physical)>>12)) continue;
        uint64_t end=desc->physical+(desc->pages<<12);
        if (end<=addr) continue;
        if (desc->type!=2 && desc->type!=4 && desc->type!=6 && desc->type!=9 && desc->type!=10)
            return BAD;
        if (end>(UINT64_C(1)<<32)) end=UINT64_C(1)<<32;
        return walk(hob,(size_t)(end-addr));
    }
    return BAD;
}
static uint32_t inspect(System *st) {
    const uint8_t *hob=NULL;
    for (size_t i=0;i<st->count;++i) {
        if (same(&st->tables[i].guid,&hob_list)) {
            if (hob || !st->tables[i].data) return BAD;
            hob=st->tables[i].data;
        }
    }
    if (!hob || (uintptr_t)hob%8) return BAD;
    size_t length=0,key=0,stride=0;
    uint32_t version=0;
    Boot *bs=st->boot;
    if (bs->map(&length,NULL,&key,&stride,&version)!=SMALL) return BAD;
    for (;;) {
        if (stride<sizeof(Descriptor) || stride>(SIZE_MAX-length)/2) return BAD;
        size_t allocated=length+2*stride;
        void *map=NULL;
        uint32_t s=bs->allocate(2,allocated,&map);
        if (s) return s;
        length=allocated;
        s=bs->map(&length,map,&key,&stride,&version);
        int retry=s==SMALL && length>allocated;
        if (!s) s=length<=allocated ? bounded(hob,map,length,stride) : BAD;
        bs->release(map);
        if (!retry) return s;
    }
}
uint32_t efi_main(void *image, System *st) {
    (void)image;
    if (!st || !st->boot || !st->tables || !tcg()) return 0x80000003u;
    uint32_t s=inspect(st);
    text("SE32 DONE"); field(s); put('\n');
    /* Keep boot services and the observed RAM live for the host's passive
     * physical-memory readback. The isolated QEMU process ends through QMP. */
    for (;;) __asm__ volatile("hlt");
}

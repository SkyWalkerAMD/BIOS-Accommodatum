/* QEMU-only, read-only observer. The complete original DXE is dispatched from an FV. */
#include "efi.h"
#include "password_core.h"
#include "sizes.h"

typedef struct { HDR header; void *gcd[13]; ES (EA *dispatch)(void);
    void *schedule,*trust; ES (EA *process)(void *,UN,HANDLE *); } DXE;
typedef struct FV FV;
struct FV { void *attributes[2],*read_file;
    ES (EA *read_section)(FV *,GUID *,uint8_t,UN,void **,UN *,uint32_t *); };
typedef struct FILE_HANDLE FILE_HANDLE;
struct FILE_HANDLE { uint64_t rev; ES (EA *open)(FILE_HANDLE *,FILE_HANDLE **,C16 *,UN,UN);
    ES (EA *close)(FILE_HANDLE *); void *delete_file; ES (EA *read)(FILE_HANDLE *,UN *,void *); };
typedef struct FS FS;
struct FS { UN rev; ES (EA *open)(FS *,FILE_HANDLE **); };
typedef struct { uint16_t header_size,size; GUID guid; } STATUS_DATA;
typedef ES (EA *LISTENER)(uint32_t,uint32_t,uint32_t,GUID *,STATUS_DATA *);
typedef struct { ES (EA *subscribe)(LISTENER,UN); ES (EA *unsubscribe)(LISTENER); } RSC;
OFF(DXE,dispatch,0x80); OFF(DXE,process,0x98); OFF(FV,read_section,0x18);

static GUID dxe_id={0x05ad34ba,0x6f02,0x4214,{0x95,0x2e,0x4d,0xa0,0x39,0x8e,0x2b,0xb9}};
static GUID fv_id={0x220e73b6,0x6bdb,0x4413,{0x84,0x05,0xb9,0x74,0xb1,0x08,0x61,0x9a}};
static GUID fs_id={0x964e5b22,0x6459,0x11d2,{0x8e,0x39,0,0xa0,0xc9,0x69,0x72,0x3b}};
static GUID loaded_id={0x5b1b31a1,0x9562,0x11d2,{0x8e,0x3f,0,0xa0,0xc9,0x69,0x72,0x3b}};
static GUID rsc_id={0x86212936,0x0e76,0x41c8,{0xa0,0x3a,0x2a,0xf2,0xfc,0x1c,0x39,0xe2}};
static GUID hoblist_id={0x7739f24c,0x93d7,0x11d4,{0x9a,0x3a,0,0x90,0x27,0x3f,0xc1,0x4d}};
static GUID hob_id={0x7650a0f2,0x0d91,0x4b0c,{0x92,0x3b,0xbd,0xcf,0x22,0xd1,0x64,0x35}};
static GUID interface_id={0x83e72b1e,0x6842,0x407c,{0x96,0xc3,0x6b,0xde,0xe8,0x25,0x50,0x34}};
static GUID stock_id={0xfe9af6aa,0x17f9,0x4a67,{0xb0,0x09,0xe3,0x75,0x79,0x38,0x5d,0xe5}};
static GUID pcd_id={0x13a3f0f6,0x264a,0x3ef0,{0xf2,0xe0,0xde,0xc5,0x12,0x34,0x2f,0x34}};
static BS *bs;
static int in_dispatch,entry_active;
static UN starts, ends, notifications, notifications_in_entry,sequence,begin_at,installed_at,end_at;
static void *registration,*image_registration;
static HANDLE input_volume,stock_image;

static void out(const char *s) {
    for (;*s;++s) __asm__ volatile("outb %0,%1"::"a"((uint8_t)*s),"Nd"((uint16_t)0x402));
}
static void nybble(unsigned v) { char s[2]={"0123456789abcdef"[v&15],0}; out(s); }
static void record(const char *name,UN v) {
    out("HANDOFF "); out(name); out(" ");
    for (int p=60; p>=0; p-=4) nybble((unsigned)(v>>p));
    out("\n");
}
static void hash_record(const char *name,const void *data,UN n) {
    uint8_t hash[32]; ap_sha256(data,n,hash); out("HANDOFF ");out(name);out(" ");
    for (unsigned i=0;i<32;++i) { nybble(hash[i]>>4); nybble(hash[i]); }
    out("\n");
}
static void finish(unsigned n) {
    __asm__ volatile("outl %0,%1"::"a"(n),"Nd"((uint16_t)0xf4)); for (;;) __asm__ volatile("hlt");
}
static void need(int ok,const char *name) { if (!ok) {record(name,1);finish(0x11);} }
static int eq(const void *av,const void *bv,UN n) {
    const uint8_t *a=av,*b=bv; while(n--) if (*a++!=*b++) return 0; return 1;
}
static unsigned u16(const uint8_t *p) { return (unsigned)p[0] | (unsigned)p[1]<<8; }
static void *table(ST *s,const GUID *g) {
    for (UN i=0;i<s->table_count;i++) if(eq(&s->tables[i].guid,g,16)) return s->tables[i].table;
    return 0;
}
static int stock_handle(HANDLE h) {
    LOADED *li=0;
    if (!h || bs->handle_protocol(h,&loaded_id,(void **)&li) || !li || li->device!=input_volume) return 0;
    const uint8_t *p=li->filepath;
    for (UN off=0;p && off+4<=1024;) {
        unsigned n=u16(p+off+2); if(n<4 || off+n>1024 || p[off]==0x7f) return 0;
        if(p[off]==4 && p[off+1]==6 && n==20 && eq(p+off+4,&stock_id,16)) return 1;
        off+=n;
    }
    return 0;
}
static void EA on_image(EVENT event,void *context) {
    (void)event;(void)context;
    HANDLE *handles=0;UN count=0;
    while(!bs->locate_handles(1,0,image_registration,&count,&handles)) {
        for(UN i=0;i<count;i++)
            if(in_dispatch && stock_handle(handles[i])) stock_image=handles[i];
        bs->free_pool(handles); if(!count) break;
    }
}
static ES EA on_status(uint32_t type,uint32_t value,uint32_t i,GUID *g,STATUS_DATA *data) {
    (void)i;(void)g;
    if (!in_dispatch || type!=1 || (value!=0x03040002 && value!=0x03040003) ||
        !data || data->header_size<sizeof *data || data->size!=sizeof(HANDLE)) return 0;
    HANDLE h=0;
    uint8_t *to=(uint8_t*)&h, *src=(uint8_t *)data+data->header_size;
    for (UN j=0;j<sizeof h;j++) to[j]=src[j];
    /* RSC may call at HIGH_LEVEL. The TPL_CALLBACK image notification already
       checked the device and FFS path. Only touch local state in this callback. */
    if(h && h==stock_image) {
        if(value==0x03040002){starts++;entry_active=1;begin_at=++sequence;}
        else{ends++;entry_active=0;end_at=++sequence;}
    }
    return 0;
}
static void EA on_install(EVENT event,void *context) {
    (void)event;(void)context;
    HANDLE *handles=0; UN count=0;
    while (!bs->locate_handles(1,0,registration,&count,&handles)) {
        notifications+=count;
        if(count) installed_at=++sequence;
        if(entry_active) notifications_in_entry+=count;
        bs->free_pool(handles);
        if(!count) break;
    }
}
static unsigned matching_hobs(ST *s,const uint8_t **payload,UN *length) {
    const uint8_t *base=table(s,&hoblist_id);
    need(base && u16(base)==1 && u16(base+2)>=56,"error_hob_list");
    /* The DXE core may relocate the list while its PEI HIT contains the old
       physical end. Bound the walk by the containing current memory descriptor. */
    UN bytes=0,key=0,stride=0,end=0;
    uint32_t version=0;
    uint8_t *map=0;
    need(bs->memory_map(&bytes,0,&key,&stride,&version)==ERR(5) && stride>=40,"error_map_size");
    bytes+=8*stride;
    need(!bs->allocate_pool(4,bytes,(void **)&map) &&
         !bs->memory_map(&bytes,map,&key,&stride,&version),"error_map");
    for(UN off=0;off+stride<=bytes;off+=stride){
        UN start=0,pages=0;
        for(unsigned j=0;j<8;j++){
            start|=(UN)map[off+8+j]<<(j*8);pages|=(UN)map[off+24+j]<<(j*8);
        }
        if((UN)base>=start && ((UN)base-start)/4096<pages) end=start+pages*4096;
    }
    bs->free_pool(map);
    need(end>(UN)base,"error_hob_bounds");
    unsigned count=0;
    for (UN off=0;off+8<=end-(UN)base && off<64u*1024*1024;) {
        const uint8_t *p=base+off; unsigned type=u16(p),n=u16(p+2);
        if(type==0xffff) {need(n==8,"error_hob_end");return count;}
        need(n>=8 && n%8==0 && n<=end-(UN)p,"error_hob_length");
        if(type==4 && n>=24 && eq(p+8,&hob_id,16)){
            *payload=p+24;*length=n-24;count++;
        }
        off+=n;
    }
    need(0,"error_missing_end");return 0;
}
static void observe(ST *s,int after) {
    const uint8_t *payload=0; UN n=0;
    unsigned count=matching_hobs(s,&payload,&n);
    record(after?"after_hobs":"before_hobs",count);
    record(after?"after_hob_bytes":"before_hob_bytes",n);
    if(count==1) hash_record(after?"after_hob_sha256":"before_hob_sha256",payload,n);
    void *iface=0; ES status=bs->locate_protocol(&interface_id,0,&iface);
    record(after?"after_locate":"before_locate",status);
    HANDLE *handles=0; UN number=0;
    ES hs=bs->locate_handles(2,&interface_id,0,&number,&handles);
    record(after?"after_handles":"before_handles",hs?0:number);
    if(!hs) bs->free_pool(handles);
    if(!after || status || !iface || count!=1) return;
    /* This stock driver publishes one separately allocated page. Only compare bytes
       when that page can contain the entire GUID HOB payload, with no payload export. */
    need(n>0 && n<=4096 && ((UN)iface&4095)==0,"error_protocol_page");
    record("separate_storage",iface!=payload);
    record("compared_bytes",n);
    record("payload_matches",eq(payload,iface,n));
    hash_record("protocol_sha256",iface,n);
}
ES EA efi_main(HANDLE image,ST *s) {
    uint32_t a,b,c,d;
    __asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(0x40000000),"c"(0));
    if(b!=0x54474354 || c!=0x43544743 || d!=0x47435447) return ERR(3);
    bs=s->bs;DXE *dxe=table(s,&dxe_id);need(dxe && dxe->header.size>=0xa0,"error_dxe");
    observe(s,0);
    void *pcd=0;record("pi_pcd",bs->locate_protocol(&pcd_id,0,&pcd));
    EVENT installed=0,loaded=0;
    need(!bs->create_event(0x200,8,on_install,0,&installed) &&
         !bs->register_notify(&interface_id,installed,&registration),"error_notify");
    need(!bs->create_event(0x200,8,on_image,0,&loaded) &&
         !bs->register_notify(&loaded_id,loaded,&image_registration),"error_image_notify");
    RSC *rsc=0;ES listener=bs->locate_protocol(&rsc_id,0,(void **)&rsc);
    if (!listener) listener=rsc->subscribe(on_status,31);
    record("entry_listener",listener);
    LOADED *li=0;FS *fs=0;FILE_HANDLE *root=0,*file=0;
    need(!bs->handle_protocol(image,&loaded_id,(void**)&li) && li &&
         !bs->handle_protocol(li->device,&fs_id,(void**)&fs) && fs && !fs->open(fs,&root) &&
         !root->open(root,&file,U("\\TOPOLOGY.FV"),1,0),"error_file");
    uint64_t address=0;UN size=FV_LENGTH;
    need(!bs->allocate_pages(0,4,(size+4095)/4096,&address) && !file->read(file,&size,(void*)address) &&
         size==FV_LENGTH && !file->close(file),"error_volume_read");
    FV *fv=0;
    ES status=dxe->process((void*)address,size,&input_volume);record("process_fv",status);
    need(!status && input_volume && !bs->handle_protocol(input_volume,&fv_id,(void**)&fv),"error_fv");
    void *pe=0;UN len=0;uint32_t auth=0;
    need(!fv->read_section(fv,&stock_id,0x10,0,&pe,&len,&auth) && len==FFS_IMAGE_LENGTH,"error_pe");
    uint8_t hash[32];ap_sha256(pe,len,hash);need(eq(hash,expected_pe,32),"error_stock_hash");
    record("pe_readback",1);bs->free_pool(pe);
    in_dispatch=1;status=dxe->dispatch();in_dispatch=0;
    record("dispatch_status",status);record("stock_entry_begin",starts);record("stock_entry_end",ends);
    record("install_notifications",notifications);record("notifications_during_stock_entry",notifications_in_entry);
    record("stock_begin_order",begin_at);record("install_order",installed_at);record("stock_end_order",end_at);
    HANDLE *images=0;UN ni=0,match=0;
    need(!bs->locate_handles(2,&loaded_id,0,&ni,&images),"error_images");
    for(UN i=0;i<ni;i++) if(stock_handle(images[i])) match++;
    bs->free_pool(images);record("resident_stock_from_input_fv",match);
    observe(s,1);
    if(!listener) rsc->unsubscribe(on_status);
    bs->close_event(loaded);bs->close_event(installed);record("complete",1);finish(0x10);return 0;
}

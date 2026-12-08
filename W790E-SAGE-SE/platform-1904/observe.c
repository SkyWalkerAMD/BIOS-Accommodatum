/* Normal DXE dispatch of complete, original firmware files; passive observation on QEMU TCG. */
/* Reuse the pinned ba967f6 guest's PI declarations, FV reader, HII/DEPEX observer and timer control. */
#define efi_main baseline_probe_entry
#include "dispatch.c"
#undef efi_main

#ifndef SETUP_CALLBACK_RVA
#define SETUP_CALLBACK_RVA 0x1a75f8
#define SETUP_ROUTE_RVA 0x1a7aa4
#define PROVIDER_HANDLE_RVA 0xb620
#define PROVIDER_STATE_RVA 0xb618
#endif

static GUID hob_table_guid={0x7739f24c,0x93d7,0x11d4,{0x9a,0x3a,0,0x90,0x27,0x3f,0xc1,0x4d}};
static GUID pcd_protocol={0x13a3f0f6,0x264a,0x3ef0,{0xf2,0xe0,0xde,0xc5,0x12,0x34,0x2f,0x34}};
static GUID pcd_namespace={0x914aebe7,0x4635,0x459b,{0xaa,0x1c,0x11,0xe2,0x19,0xb0,0x3a,0x10}};
static GUID browser2={0xb9d4c360,0xbcfb,0x4f9b,{0x92,0x98,0x53,0xc1,0x36,0x98,0x22,0x58}};
static GUID bds_arch={0x665e3ff6,0x46cc,0x11d4,{0x9a,0x38,0,0x90,0x27,0x3f,0xc1,0x4d}};
static GUID all_connected={0xdbc9fd21,0xfad8,0x45b0,{0x9e,0x78,0x27,0x15,0x88,0x67,0xcc,0x93}};
static uintptr_t setup_base;
#if TRACE_MENU_UPDATE
static HANDLE original_setup_owner;
static CONFIG *original_setup_config;
#endif
typedef struct {
    void *set_sku,*get8,*get16,*get32;
    uint64_t (EA *get64)(GUID *,UN);
    void *(EA *get_ptr)(GUID *,UN);
    void *get_bool;
    UN (EA *get_size)(GUID *,UN);
} Pcd64;

static void inventory_hobs(void) {
    for (UN t=0;t<table->table_count;++t) {
        if (!same(&table->tables[t].guid,&hob_table_guid,16)) continue;
        uint8_t *pos=table->tables[t].table;
        unsigned mask=0;
        for (unsigned n=0;n<8192;++n) {
            unsigned typ=pos[0]|((unsigned)pos[1]<<8), len=pos[2]|((unsigned)pos[3]<<8);
            if (typ==0xffff) {event("BOARD_HOB_MASK",mask);return;}
            need(len>=8 && !(len&7),"HOB bounds");
            if (typ==4 && len>=24) {
                for (unsigned i=0;i<sizeof(board_hobs)/sizeof(*board_hobs);++i)
                    if (same(pos+8,&board_hobs[i],16)) mask |= 1u<<i;
            }
            pos+=len;
        }
        break;
    }
    need(0,"PI HOB list terminator");
}

static void EA notification(EVENT event_handle,void *context) {
    (void)event_handle;
    event("PROTOCOL_NOTIFICATION",(uintptr_t)context);
    if (REMAP_ON_CONNECT && (uintptr_t)context==4) {
        static int moved;
        if (!moved) {moved=1;configure_timer();}
    }
    if ((uintptr_t)context==5 && setup_base) {
        UN count=0; HANDLE *owners=0;
        if (!table->bs->locate_handles(2,&config_guid,0,&count,&owners)) {
            for (UN i=0;i<count;++i) {
                CONFIG *access=0;
                if (!table->bs->handle_protocol(owners[i],&config_guid,(void **)&access) && access &&
                    (uintptr_t)access->callback==setup_base+SETUP_CALLBACK_RVA &&
                    (uintptr_t)access->route==setup_base+SETUP_ROUTE_RVA) {
                    event("REAL_SETUP_CONFIG_ACCESS",1);
#if TRACE_MENU_UPDATE
                    need(!original_setup_owner || original_setup_owner==owners[i],"unique native Setup owner");
                    original_setup_owner=owners[i];
                    original_setup_config=access;
#endif
                }
            }
            table->bs->free_pool(owners);
        }
    }
}

typedef ES (EA *PkgNotify)(uint8_t,const GUID *,const void *,HANDLE,UN);
typedef ES (EA *RegisterPkg)(HII *,uint8_t,const GUID *,PkgNotify,UN,HANDLE *);

#if TRACE_MENU_UPDATE
#include "menu_update.inc"
#endif

static ES EA form_arrival(uint8_t type,const GUID *guid,const void *package,HANDLE handle,UN changes) {
    (void)handle;
    if (type!=2 || guid) return 0;
    const uint8_t *p=package;
    if (!p) return 0;
    UN size=p[0]|((UN)p[1]<<8)|((UN)p[2]<<16);
    const GUID formset={0x7b59104a,0xc00d,0x4158,{0x87,0xff,0xf0,0x4d,0x63,0x96,0xa9,0x15}};
    if (size<22 || size>4u<<20 || p[4]!=0x0e || !same(p+6,&formset,16)) return 0;
    unsigned security=0,actions=0,form=0;
    for (UN off=4;off+2<=size;) {
        const uint8_t *op=p+off;
        UN len=op[1]&127;
        if (len<2 || len>size-off) break;
        if (op[0]==1 && len>=6) {
            form=op[2]|((unsigned)op[3]<<8);
            if (form==0x271e) ++security;
        }
        if (form==0x271e && op[0]==0x0c && len>=13) {
            unsigned q=op[6]|((unsigned)op[7]<<8);
            if (q==0xffe0) actions|=1;
            if (q==0xffe1) actions|=2;
        }
        off+=len;
    }
    event("SETUP_HII_FORM_NOTIFY",changes);
    event("SECURITY_FORM_IN_PACKAGE",security);
    event("MANAGEMENT_ACTIONS_IN_SECURITY",actions);
#if TRACE_MENU_UPDATE
    remember_forms(handle,changes,p,size,security,actions);
#endif
    return 0;
}

static void monitor_protocols(void) {
    for (unsigned i=0;i<4;++i) {
        EVENT signal=0; void *registration=0;
        need(!table->bs->create_event(0x200,8,notification,(void *)(uintptr_t)i,&signal) &&
             !table->bs->register_notify(&watched[i],signal,&registration),"register protocol observer");
    }
    EVENT signal=0; void *registration=0;
    need(!table->bs->create_event(0x200,8,notification,(void *)(uintptr_t)4,&signal) &&
         !table->bs->register_notify(&all_connected,signal,&registration),"observe BDS connection notification");
    need(!table->bs->create_event(0x200,16,notification,(void *)(uintptr_t)5,&signal) &&
         !table->bs->register_notify(&config_guid,signal,&registration),"observe ConfigAccess installation");
    HII *db=0; HANDLE subscribed=0;
    need(!table->bs->locate_protocol(&db_guid,0,(void **)&db) && db &&
         !((RegisterPkg)db->register_notify)(db,2,0,form_arrival,1,&subscribed) &&
         !((RegisterPkg)db->register_notify)(db,2,0,form_arrival,8,&subscribed),"observe new and added HII forms");
}

static void *owned_protocol(GUID *protocol,uintptr_t low,uintptr_t high) {
    UN count=0; HANDLE *handles=0; void *owned=0;
    ES status=table->bs->locate_handles(2,protocol,0,&count,&handles);
    if (status==ERR(14)) return 0;
    need(!status,"locate public protocol handles");
    for (UN i=0;i<count;++i) {
        uintptr_t *iface=0;
        if (!table->bs->handle_protocol(handles[i],protocol,(void **)&iface) &&
            iface && iface[0]>=low && iface[0]<high) {
            need(!owned,"unique original protocol owner"); owned=iface;
        }
    }
    table->bs->free_pool(handles);
    return owned;
}

static void *resident_images(void) {
    UN count=0; HANDLE *handles=0; void *native_bds=0;
    unsigned native_browser=0;
    need(!table->bs->locate_handles(2,&loaded_guid,0,&count,&handles),"resident image list");
    for (UN i=0;i<count;++i) {
        LOADED *li=0;
        if (table->bs->handle_protocol(handles[i],&loaded_guid,(void **)&li) || !li || !li->filepath) continue;
        const uint8_t *node=li->filepath;
        for (UN n=0;n<4096;) {
            UN len=node[2]|((UN)node[3]<<8);
            if (len<4 || len>4096-n || node[0]==0x7f) break;
            if (node[0]==4 && node[1]==6 && len==20) {
                for (unsigned j=0;j<sizeof(tracked_ids)/sizeof(*tracked_ids);++j) {
                    if (!same(node+4,&tracked_ids[j],16)) continue;
                    uintptr_t low=(uintptr_t)li->image_base,high=low+li->image_size;
                    string("NP IMAGE ");hex(j);string(" ");hex(low);string(" ");hex(li->image_size);string("\n");
                    if (j==2) native_browser=owned_protocol(&browser2,low,high)!=0;
#if TRACE_MENU_UPDATE
                    if (j==0) observer_provider_base=low;
#endif
                    if (j==1) setup_base=low;
                    if (j+1==sizeof(tracked_ids)/sizeof(*tracked_ids)) native_bds=owned_protocol(&bds_arch,low,high);
                }
                break;
            }
            n+=len;node+=len;
        }
    }
    table->bs->free_pool(handles);
    event("AMITSE_OWNS_FORM_BROWSER2",native_browser);
    return native_bds;
}

static void restore_q35_timer(void) {
    HANDLE *handles=0; UN count=0; unsigned matches=0;
    need(!table->bs->locate_handles(2,&pci_guid,0,&count,&handles),"Q35 PCI handles");
    for (UN i=0;i<count;++i) {
        Pci *pci=0; UN segment,bus,dev,fun;
        if (table->bs->handle_protocol(handles[i],&pci_guid,(void **)&pci) || !pci ||
            pci->location(pci,&segment,&bus,&dev,&fun) || segment || bus || dev!=31 || fun) continue;
        uint32_t id=0,base=0;
        need(!pci->read(pci,2,0,1,&id) && id==0x29188086 && !pci->read(pci,2,0x40,1,&base) &&
             base==0x501,"Q35 LPC at the board timer base");
        base=0x601;
        need(!pci->write(pci,2,0x40,1,&base) && !pci->read(pci,2,0x40,1,&base) && base==0x601,"restore Q35 timer");
        event("RESTORED_Q35_PMBASE",base);++matches;
    }
    table->bs->free_pool(handles);
    need(matches==1,"single Q35 LPC");
}

static void *read_fv(C16 *name,UN length) {
    File *file=0; UN got=length; uint64_t pages=0;
    need(!root->open(root,&file,name,1,0) && file,"open FV");
    need(!table->bs->allocate_pages(0,4,(length+4095)/4096,&pages),"allocate FV");
    void *data=(void *)(uintptr_t)pages;
    need(!file->read(file,&got,data) && got==length && !file->close(file),"read FV before timer move");
    return data;
}

static void submit(void *bytes,UN length,unsigned phase) {
    HANDLE h=0; Fv *fv=0;
    need(!dxe->process(bytes,length,&h) && h &&
         !table->bs->handle_protocol(h,&fv_guid,(void **)&fv) && fv,"ProcessFirmwareVolume");
    event("PHASE",phase);
    ES status=dxe->dispatch();
    event("DXE_RETURN",status);
    need(!status||status==ERR(14),"DXE dispatch status");
    observe();
    resident_images();
}

ES EA efi_main(HANDLE image,ST *st) {
    if (!is_tcg()) return ERR(3);
    table=st; LOADED *loaded=0; FS *fs=0;
    need(!st->bs->handle_protocol(image,&loaded_guid,(void **)&loaded) &&
         !st->bs->handle_protocol(loaded->device,&fs_guid,(void **)&fs) && !fs->open(fs,&root),"test media");
    for (UN i=0;i<st->table_count;++i)
        if (same(&st->tables[i].guid,&dxe_guid,16)) dxe=st->tables[i].table;
    need(dxe && dxe->hdr.size>=offsetof(Dxe,process)+sizeof(dxe->process),"DXE services");
    need(!table->bs->set_watchdog(0,0,0,0),"disable guest boot watchdog");
    inventory_hobs(); check_depex(); hii_state(); pcd_spaces(); monitor_protocols();
    if (TEST_PCD) {
        Pcd64 *p=0;
        need(!table->bs->locate_protocol(&pcd_protocol,0,(void **)&p) && p && p->get64,"PI PCD");
        event("PLATFORM_ECAM",p->get64(&pcd_namespace,10));
        if (TEST_PTR) {
            GUID space={0xe7ccb2db,0xc180,0x4b42,{0x86,4,0x46,0x89,0xa7,0xf6,0x10,0xad}};
            UN length=p->get_size(&space,2);
            uint8_t *ptr=p->get_ptr(&space,2);
            need(ptr && length==152,"board pointer default size");
            for (UN i=0;i<length;++i) need(!ptr[i],"board pointer default bytes");
            event("PLATFORM_PTR_DEFAULT_BYTES",length);
        }
    }
    void *fv[PHASE_COUNT];
    for (unsigned i=0;i<PHASE_COUNT;++i) fv[i]=read_fv(fv_names[i],fv_lengths[i]);
    for (unsigned i=0;i<PHASE_COUNT;++i) {
        if (i==TIMER_PHASE) configure_timer();
        submit(fv[i],fv_lengths[i],i);
    }
#if TRACE_MENU_UPDATE
    need(setup_base!=0,"1904 Setup loaded by PI dispatch");
    need(!table->bs->create_event(0x200,8,after_provider,0,&after_update),"defer inspection until Provider returns");
    event("ISOLATED_SETUP_HII_INSTALLER",1);
    /* The original caller at +0x11fd supplies two null arguments. */
    ((void (EA *)(void *,void *))(setup_base+0xc34))(0,0);
    event("ISOLATED_SETUP_HII_RETURN",1);
    restore_q35_timer();
    EVENT timeout=0;
    UN index=0;
    need(!table->bs->create_event(0x80000000,0,0,0,&timeout) &&
         !table->bs->set_timer(timeout,2,40000000) && !table->bs->wait(1,&timeout,&index),"observation timeout");
    need(0,"no update before observation timeout");
#endif
    if (CALL_BDS) {
        uint32_t lo=0,hi=0;
        __asm__ volatile ("rdmsr":"=a"(lo),"=d"(hi):"c"(0x606));
        event("VM_RAPL_POWER_UNIT",((uint64_t)hi<<32)|lo);
        typedef struct Bds Bds;
        struct Bds { void (EA *entry)(Bds *); };
        Bds *b=resident_images();
        event("ORIGINAL_BDS_ARCH_PRESENT",b!=0);
        if (b) {
            if (RESTORE_TIMER) restore_q35_timer();
            event("ORIGINAL_BDS_ENTRY",1);b->entry(b);
            event("ORIGINAL_BDS_RETURN",1);observe();resident_images();
        }
    }
    event("COMPLETED",1); stop(0x10); return 0;
}

/* QEMU observer. Setup owns the handle and the resident Provider performs the update. */
static HANDLE initial_handle;
static uint8_t *initial_forms;
static UN initial_size;
static volatile unsigned add_events;
static EVENT after_update;
static uintptr_t observer_provider_base;

static void remember_forms(HANDLE handle,UN change,const uint8_t *forms,UN size,
                           unsigned security,unsigned actions) {
    need(handle && security==1,"native Security form notification");
    if (change==1) {
        need(!initial_handle && !actions && original_setup_owner && original_setup_config,
             "original ConfigAccess precedes the single initial native package");
        need(!table->bs->allocate_pool(4,size,(void **)&initial_forms),"snapshot original FORMS");
        for (UN i=0;i<size;++i) initial_forms[i]=forms[i];
        initial_size=size;
        initial_handle=handle;
    } else if (change==8) {
        need(handle==initial_handle,"ADD_PACK belongs to the first Setup HII handle");
        if (actions==3) {
            ++add_events;
            need(!table->bs->signal(after_update),"queue post-update observation");
        }
    }
}

static unsigned menu_u16(const uint8_t *p) { return p[0]|((unsigned)p[1]<<8); }
static UN menu_u24(const uint8_t *p) { return menu_u16(p)|((UN)p[2]<<16); }

static void check_titles(HANDLE handle,const uint16_t *ids) {
    GUID strings_guid={0x0fd96974,0x23aa,0x4cdc,{0xb9,0xcb,0x98,0xd1,0x77,0x50,0x32,0x2a}};
    STRINGS *strings=0;
    need(!table->bs->locate_protocol(&strings_guid,0,(void **)&strings) && strings,"HII strings");
#ifdef OPTIONAL_PASSWORD_MENU
    C16 *english[]={OPTIONAL_EXPECT_SET ? L"Ai Tweaker Password [Set]" : L"Ai Tweaker Password [Not Set]",
                    L"Clear Ai Tweaker Password"};
    C16 *simplified[]={OPTIONAL_EXPECT_SET ? L"Ai Tweaker 密码 [已设置]" : L"Ai Tweaker 密码 [未设置]",
                       L"清除 Ai Tweaker 密码"};
    C16 *traditional[]={OPTIONAL_EXPECT_SET ? L"Ai Tweaker 密碼 [已設定]" : L"Ai Tweaker 密碼 [未設定]",
                        L"清除 Ai Tweaker 密碼"};
    unsigned localized=0;
#else
    C16 *labels[]={L"Ai Tweaker Password",L"Clear Ai Tweaker Password"};
#endif
    char languages[512];
    UN size=0;
    need(strings->languages(strings,handle,0,&size)==ERR(5) && size && size<=sizeof(languages) &&
         !strings->languages(strings,handle,languages,&size) && size && size<=sizeof(languages) &&
         !languages[size-1],"languages of the original owner");
    unsigned count=0;
    for (UN i=0;i<size;) {
        UN end=i;
        while (end<size && languages[end] && languages[end]!=';') ++end;
        need(end>i && end<size,"language boundary");
        char delimiter=languages[end];
        languages[end]=0;
#ifdef OPTIONAL_PASSWORD_MENU
        C16 **labels=english;
        if (end-i==5 && same(languages+i,"en-US",5)) localized|=1;
        if (end-i==6 && same(languages+i,"zh-chs",6)) {labels=simplified; localized|=2;}
        if (end-i==6 && same(languages+i,"zh-cht",6)) {labels=traditional; localized|=4;}
#endif
        for (unsigned k=0;k<2;++k) {
            typedef ES (EA *GetString)(STRINGS *,char *,HANDLE,uint16_t,C16 *,UN *,void *);
            C16 value[64];
            UN bytes=sizeof(value),wanted=2;
            while (labels[k][wanted/2-1]) wanted+=2;
            need(!((GetString)strings->get_string)(strings,languages+i,handle,ids[k],value,&bytes,0) &&
                 bytes==wanted && same(value,labels[k],bytes),"menu title on the same package");
        }
        ++count;
        if (!delimiter) break;
        i=end+1;
    }
    need(count==10,"ten native language packages");
    event("LANGUAGES_WITH_BOTH_ACTION_TITLES",count);
#ifdef OPTIONAL_PASSWORD_MENU
    need(localized==7,"both action titles read from en-US, zh-chs and zh-cht");
    event("EN_US_ZH_CHS_ZH_CHT_TITLES",localized);
    event("DISPLAYED_PASSWORD_SET",OPTIONAL_EXPECT_SET);
#endif
}

static void check_published_forms(const uint8_t *forms,UN size,HANDLE handle) {
    need(size==initial_size+30,"FORMS grew by two ACTIONs");
    uint16_t ids[2]={0,0};
    UN inserted=0;
    unsigned form=0,actions=0,passwords=0;
#ifdef OPTIONAL_PASSWORD_MENU
    UN scopes[64],depth=0,admin_scope=0,admin_question=0,admin_end=0;
    unsigned admin_depth=0,user_outside_admin=0;
#endif
    for (UN pos=4;pos<size;) {
        const uint8_t *op=forms+pos;
        need(size-pos>=2,"IFR header");
        UN len=op[1]&127;
        need(len>=2 && len<=size-pos,"IFR bounds");
#ifdef OPTIONAL_PASSWORD_MENU
        if (op[0]==0x29) {
            need(depth>0,"balanced published IFR END");
            if (admin_scope && depth==admin_depth+1 && scopes[depth-1]==admin_question)
                admin_end=pos+len;
            --depth;
        }
#endif
        if (op[0]==1 && len>=6) form=menu_u16(op+2);
        if (form==0x271e && op[0]==8 && len>=13) {
            unsigned q=menu_u16(op+6);
            if (q==0x18 || q==0x19) passwords|=1u<<(q-0x18);
#ifdef OPTIONAL_PASSWORD_MENU
            if (q==0x18) {
                need(depth>0 && op[1]&128,"factory Administrator PASSWORD scope");
                admin_depth=(unsigned)depth;
                admin_scope=scopes[depth-1];
                need(admin_scope+8<=pos && forms[admin_scope]==0x19 && forms[admin_scope+1]==0x82 &&
                     forms[admin_scope+2]==0x12 && forms[admin_scope+3]==6 &&
                     menu_u16(forms+admin_scope+4)==0x06ab && menu_u16(forms+admin_scope+6)==1,
                     "factory Administrator GrayOutIf and access-level condition");
                admin_question=pos;
            }
            if (q==0x19 && admin_scope) {
                need(depth+1==admin_depth && depth && forms[scopes[depth-1]]==1,
                     "factory User PASSWORD still directly inside Security");
                user_outside_admin=1;
            }
#endif
        }
        if (op[0]==0x0c && len>=13 && (menu_u16(op+6)==0xffe0 || menu_u16(op+6)==0xffe1)) {
            need(form==0x271e && actions<2 && len==15 && menu_u16(op+6)==0xffe0+actions &&
                 menu_u16(op+8)==0 && op[12]==4,"ordered Security callback ACTIONs without varstore");
            if (!actions) inserted=pos;
            else need(pos==inserted+15,"adjacent ACTIONs");
#ifdef OPTIONAL_PASSWORD_MENU
            need(admin_scope && depth==admin_depth && scopes[depth-1]==admin_scope &&
                 admin_end==inserted,"same Administrator access scope for each ACTION");
#endif
            ids[actions++]=menu_u16(op+2);
        }
#ifdef OPTIONAL_PASSWORD_MENU
        if (op[1]&128) {
            need(depth<sizeof(scopes)/sizeof(*scopes),"IFR nesting depth");
            scopes[depth++]=pos;
        }
#endif
        pos+=len;
    }
    need(actions==2 && passwords==3,"both ACTIONs and the factory Administrator/User PASSWORDs");
    need(inserted>=4 && inserted+32<=size && forms[inserted+30]==0x29 &&
         same(initial_forms+4,forms+4,inserted-4) &&
         same(initial_forms+inserted,forms+inserted+30,initial_size-inserted),
         "all other IFR bytes unchanged");
    event("ORIGINAL_PASSWORD_QUESTIONS",2);
    event("ONLY_ADDED_IFR_BYTES",size-initial_size);
#ifdef OPTIONAL_PASSWORD_MENU
    need(!depth && user_outside_admin,"complete scopes and original User PASSWORD");
    event("BOTH_ACTIONS_IN_FACTORY_ADMIN_SCOPE",1);
    event("FACTORY_USER_PASSWORD_TOP_LEVEL",1);
#endif
    check_titles(handle,ids);
}

static void EA after_provider(EVENT signal,void *context) {
    (void)signal;
    (void)context;
    HII *db=0;
    HANDLE handle=*(HANDLE *)(setup_base+0x2bdf0),owner=0;
    CONFIG *cfg=0;
    need(initial_handle && initial_handle==handle,"Setup global and NEW_PACK identify the same handle");
    need(!table->bs->locate_protocol(&db_guid,0,(void **)&db) && db &&
         !db->get_driver(db,handle,&owner) && owner==original_setup_owner && owner==*(HANDLE *)(setup_base+0x2bde8) &&
         !table->bs->handle_protocol(owner,&config_guid,(void **)&cfg) && cfg==original_setup_config &&
         (uintptr_t)cfg->callback==setup_base+SETUP_CALLBACK_RVA && (uintptr_t)cfg->route==setup_base+SETUP_ROUTE_RVA,
         "original ConfigAccess owner and both bound methods");
    event("SAME_HANDLE_ADD_PACK",add_events);
    need(add_events==1,"resident Provider added both ACTIONs on the native handle");
    need(observer_provider_base && *(HANDLE *)(observer_provider_base+PROVIDER_HANDLE_RVA)==handle &&
         *(int *)(observer_provider_base+PROVIDER_STATE_RVA)==1,"Provider recorded exact-package success and the real Setup handle");
    event("PROVIDER_COMMITTED_SAME_HANDLE",1);
    event("SAME_CONFIG_ACCESS",1);
    UN bytes=0;
    uint8_t *list=0;
    need(db->export_list(db,handle,&bytes,0)==ERR(5) && bytes>=24 && bytes<4u*1024*1024 &&
         !table->bs->allocate_pool(4,bytes,(void **)&list) && !db->export_list(db,handle,&bytes,list) &&
         same(list,&module_ids[1],16),"export the updated Setup package");
    unsigned found=0;
    for (UN pos=20;pos<bytes;) {
        need(bytes-pos>=4,"package header");
        UN n=menu_u24(list+pos);
        need(n>=4 && n<=bytes-pos,"package size");
        if (list[pos+3]==2) { check_published_forms(list+pos,n,handle); ++found; }
        pos+=n;
    }
    need(found==1,"single FORMS package");
#if defined(OPTIONAL_PASSWORD_MENU) && OPTIONAL_EXPECT_SET
    uint8_t before[128];
    uint32_t before_attrs=0;
    UN before_size=sizeof(before);
    need(!table->rt->get_variable(L"AiTweakerPassword1904",&credential_guid,&before_attrs,&before_size,before) &&
         before_size==sizeof(before) && before_attrs==3,"existing NV and boot-service credential");
#endif
    for (unsigned q=0xffe0;q<=0xffe1;++q) {
        BROWSER_ACTION_REQUEST request=~(UN)0;
        need(cfg->callback(cfg,0,(uint16_t)q,0,0,&request)==ERR(15) && request==0,
             "native callback rejects an unowned CHANGING action");
    }
    uint8_t record[128];
    uint32_t attrs=0;
    UN n=sizeof(record);
#if defined(OPTIONAL_PASSWORD_MENU) && OPTIONAL_EXPECT_SET
    need(!table->rt->get_variable(L"AiTweakerPassword1904",&credential_guid,&attrs,&n,record) &&
         attrs==before_attrs && n==before_size && same(record,before,n),"existing credential preserved");
#else
    need(table->rt->get_variable(L"AiTweakerPassword1904",&credential_guid,&attrs,&n,record)==ERR(14),
         "no credential created by unowned callbacks");
#endif
    event("UNOWNED_ACTIONS_DENIED",2);
    table->bs->free_pool(list);
    table->bs->free_pool(initial_forms);
    event("NATIVE_MENU_VERIFIED",1);
    stop(0x10);
}

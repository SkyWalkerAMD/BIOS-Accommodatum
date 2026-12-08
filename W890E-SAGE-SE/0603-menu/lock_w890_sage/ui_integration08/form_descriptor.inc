/* Raw FORM_OPEN callbacks are parsed before the native control object need
 * exist. Describe the actual raw descriptor through the private effect ticket,
 * current raw page table and canonical registered forms, never a bool proof. */
int EA no_describe_form_callback(NO_TICKET*t,uintptr_t raw,uintptr_t control,WG_SNAPSHOT*out){
 if(!out||!t||t!=&s.effect||t->object!=raw||!no_scope_validate_cached(t)||!no_range((uintptr_t)out,sizeof(*out),NO_WRITE)||!no_range(raw,0x20,NO_READ)||!no_range(control,0x40,NO_READ))return 0;
 uintptr_t app,current;uint32_t index;if(!app_read(&app,&index,&current))return 0;
 uintptr_t pt=readg(0xbaaf0),blob=readg(0xbabc0),cb=readg(0xbab08),array=u64((void*)(app+0x30));uint32_t count=u32((void*)(app+0x2c));
 if(!no_range(pt,4+count*4u,NO_READ)||u32((void*)pt)!=count||!no_range(array,count*8u,NO_READ))return 0;
 unsigned matches=0;uintptr_t page=0;uint32_t pi=0;
 for(unsigned i=0;i<count;i++){uint32_t off=u32((void*)(pt+4+i*4u));if(off<=16u*1024u*1024u&&blob<=UINTPTR_MAX-off&&blob+off==raw){matches++;page=u64((void*)(array+i*8u));pi=i;}}
 if(matches!=1||!page_identity(page,pi)||u64((void*)raw)!=(uintptr_t)s.setup_hii||u64((void*)control)!=(uintptr_t)s.setup_hii)return 0;
 uint32_t nc=u32((void*)(raw+0x1c));if(nc>4096||!no_range(raw,0x20+nc*4u,NO_READ)||(u32((void*)(control+0x1c))&32)==0)return 0;
 matches=0;for(unsigned i=0;i<nc;i++){uint32_t off=u32((void*)(raw+0x20+i*4u));if(off<=16u*1024u*1024u&&cb<=UINTPTR_MAX-off&&cb+off==control)matches++;}if(matches!=1)return 0;
 uintptr_t op=u64((void*)(control+0x28));if(!no_range(op,2,NO_READ))return 0;unsigned n=((uint8_t*)op)[1]&127;
 uint16_t form=u16((void*)(page+0x2a));if(n<2||!no_range(op,n,NO_READ)||!form_opcode(form,(void*)op,n))return 0;
 WG_SNAPSHOT q;zero(&q,sizeof(q));q.session=s.native_visit;q.native_base=s.tse.base;q.application=app;q.page=page;q.hii=(uintptr_t)s.setup_hii;q.control=control;q.history=readg(0xafde8);
 q.page_index=pi;q.application_index=index;q.history_count=u32((void*)(s.tse.base+0xafe00));q.history_root=u32((void*)(s.tse.base+0xafddc));q.form=form;q.owner=WG_OWNER_SETUP;q.proof=63;q.ifr_size=n;cp(q.formset,&formset_guid,16);cp(q.ifr,(void*)op,n);
 q.catalog_generation=s.catalog_generation;q.classification=w890_classify_control(q.formset,q.form,q.ifr,q.ifr_size);
 if(!no_scope_validate_cached(t)||readg(0xbaaf0)!=pt||readg(0xbabc0)!=blob||readg(0xbab08)!=cb)return 0;cp(out,&q,sizeof(q));return 1;
}

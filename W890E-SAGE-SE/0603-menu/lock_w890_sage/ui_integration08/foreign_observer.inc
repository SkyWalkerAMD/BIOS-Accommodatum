/* Included in the private observer. Descriptions use services only at
 * TPL_APPLICATION; the ticket validator below uses cached reads only. */
static int ui08_page_view(uintptr_t page,uint32_t index,FP08_VIEW *view){
 zero(view,sizeof(*view));
 if(!no_range(page,0x68,NO_READ))return 0;
 if(u64((void *)(page+0x20))==(uintptr_t)s.setup_hii)return page_identity(page,index);
 if(!fp08_describe_page(page,index,view))return 0;
 return view->revision==FP08_REVISION&&view->size==sizeof(*view)&&view->owner==WG_OWNER_FOREIGN&&
  view->native_base==s.tse.base&&view->visit==s.native_visit&&view->epoch==s.epoch&&
  view->catalog_generation==s.catalog_generation&&view->page==page&&view->page_index==index&&view->application_index==index&&
  view->application==readg(0xafdd0)&&view->hii!=(uintptr_t)s.setup_hii;
}
static int ui08_ticket_page_cached(const NO_TICKET *ticket,uintptr_t page,uint32_t index){
 const FP08_VIEW *v=&ticket->foreign_view;
 if(!v->owner)return page_identity(page,index);
 if(v->owner!=WG_OWNER_FOREIGN||v->revision!=FP08_REVISION||v->size!=sizeof(*v)||
  v->native_base!=s.tse.base||v->visit!=s.native_visit||v->epoch!=s.epoch||
  v->catalog_generation!=s.catalog_generation||v->application!=ticket->app||
  v->page!=page||v->page_index!=index||v->hii==(uintptr_t)s.setup_hii||
  !no_range(page,0x68,NO_READ)||u64((void *)(page+0x20))!=v->hii||
  u16((void *)(page+0x2a))!=v->form||u16((void *)(page+0x30))!=index)return 0;
 uintptr_t table=readg(0xbaaf0),blob=readg(0xbabc0);
 if(!no_range(table,4,NO_READ))return 0;uint32_t count=u32((void *)table);
 if(!count||count>4096||index>=count||!no_range(table,4+4u*count,NO_READ))return 0;
 uint32_t off=u32((void *)(table+4+4u*index));
 if(off>16u*1024u*1024u||blob>UINTPTR_MAX-off||blob+off!=v->raw_page||
  !no_range(v->raw_page,0x20,NO_READ))return 0;
 return u64((void *)v->raw_page)==v->hii&&u16((void *)(v->raw_page+10))==v->form;
}
static int ui08_foreign_snapshot(uintptr_t app,uintptr_t page,uint32_t index,uintptr_t control,WG_SNAPSHOT *q){
 FP08_VIEW v;zero(&v,sizeof(v));
 if(control){if(!fp08_describe_control(page,control,&v))return 0;}
 else if(!fp08_describe_page(page,index,&v))return 0;
 if(v.owner!=WG_OWNER_FOREIGN||v.native_base!=s.tse.base||v.application!=app||v.page!=page||
  v.page_index!=index||v.control!=control||v.hii==(uintptr_t)s.setup_hii||v.visit!=s.native_visit||
  v.epoch!=s.epoch||v.catalog_generation!=s.catalog_generation||v.ifr_size>sizeof(q->ifr))return 0;
 q->hii=v.hii;q->form=v.form;q->owner=WG_OWNER_FOREIGN;q->classification=v.classification;
 q->catalog_generation=v.catalog_generation;cp(q->formset,v.formset,16);
 q->application_index=v.application_index;q->history=readg(0xafde8);
 q->history_count=u32((void *)(s.tse.base+0xafe00));q->history_root=u32((void *)(s.tse.base+0xafddc));
 q->control=control;q->ifr_size=v.ifr_size;cp(q->ifr,v.ifr,v.ifr_size);
 if(control)q->proof|=WG_CONTROL;
 /* Unknown is an observed identity, never ordinary execution permission.
  * A bounded Main fallback may still use this identity to cancel entry. */
 return frame_active()&&readg(0xafdd0)==app&&v.catalog_generation==s.catalog_generation;
}

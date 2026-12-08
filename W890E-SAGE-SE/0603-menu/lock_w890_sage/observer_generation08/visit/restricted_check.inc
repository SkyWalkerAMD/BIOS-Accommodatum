/* Included in observer TU: all facts originate in its private installed
 * overlay set and live module identity. No caller supplies an owner boolean. */
static int restricted_profile_live(void){
 const NR_CATALOG *c=&nr05_catalog;
 if(c->revision!=1||c->bytes!=sizeof(*c)||c->count!=NR_ROLE_END-1||c->reserved||!identity_live(1))return 0;
 uint32_t seen=0;
 for(unsigned i=0;i<c->count;i++){
  const NR_REQUIRED *r=&c->required[i];if(!r->role||r->role>=NR_ROLE_END||seen&(1u<<r->role)||r->module>1||!r->rva||!r->patch_bytes||r->patch_bytes>32||r->reserved||!r->guard||!r->guard_bytes||r->guard_bytes>65536)return 0;
  /* Fixed known bindings; unknown pending producer coverage is deliberately
   * not silently treated as an empty success. Its exact site is unresolved. */
  static const uint32_t locations[NR_ROLE_END]={0,0x19463,0x93d10,0x93da8,0x93df8,0x93e00,0x94408,0,0x93ec0,0x1c958,0x331a4,0x1fd58,0x851a4,0x2fd50,0};
  uint32_t module=r->role==NR_CONFIG_CALLBACK?1:0;
  if(!locations[r->role]||r->rva!=locations[r->role]||r->module!=module)return 0;
  if(!no_range(r->guard,r->guard_bytes,NO_READ|NO_EXEC)||!digest((void *)r->guard,r->guard_bytes,r->guard_sha256))return 0;
  unsigned matched=0;
  for(unsigned j=0;j<s.patch_count;j++){
   const NO_PATCH *p=&s.patches[j];if(p->module!=r->module||p->rva!=r->rva||p->length!=r->patch_bytes)continue;
   uintptr_t source=(p->module?s.setup.base:s.tse.base)+p->rva;
   if(!no_range(source,p->length,NO_READ)||!eq((void *)source,p->installed,p->length))return 0;
   uintptr_t target=0;
   if(p->length==8)target=u64((void *)source);
   else if(p->length>=14&&eq((void *)source,"\xff\x25\0\0\0\0",6))target=u64((void *)(source+6));
   else if(p->length>=5&&(*(uint8_t *)source==0xe9||*(uint8_t *)source==0xe8)){
    int32_t delta;cp(&delta,(void *)(source+1),4);target=source+5;
    if(delta<0){uint64_t back=(uint64_t)(-(int64_t)delta);if(target<back)return 0;target-=back;}
    else{if(target>UINTPTR_MAX-(uint32_t)delta)return 0;target+=(uint32_t)delta;}
    if(target!=r->guard){if(!no_range(target,14,NO_READ|NO_EXEC)||!eq((void *)target,"\xff\x25\0\0\0\0",6))return 0;target=u64((void *)(target+6));}
   }
   if(target!=r->guard)return 0;matched++;
  }
  if(matched!=1)return 0;seen|=1u<<r->role;
 }
 return seen==((1u<<NR_ROLE_END)-2u);
}

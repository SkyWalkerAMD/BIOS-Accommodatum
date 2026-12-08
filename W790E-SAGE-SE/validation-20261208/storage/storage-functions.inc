static AP_READ_RESULT read_record(void *v,uint8_t *out,size_t capacity,size_t *length){
 (void)v;if(boot_services_ended){*length=0;return AP_READ_ERROR;}
 UN n=capacity;uint32_t attributes=0;ES s=system_table->rt->get_variable(credential_name,&credential_guid,&attributes,&n,out);
 if(boot_services_ended){ap_secure_zero(out,capacity);*length=0;return AP_READ_ERROR;}*length=n;
 if(s==ERR(14)){*length=0;return AP_READ_NOT_FOUND;}
 if(FAILED(s)||attributes!=3)return AP_READ_ERROR;return AP_READ_OK;
}
static int persist_record(void *v,const uint8_t *record,size_t n){
 (void)v;if(n!=AP_RECORD_BYTES||!record||!ap_record_valid(record,n)||!platform_session_owned())return 1;
 uint8_t before[AP_RECORD_BYTES],after[AP_RECORD_BYTES];size_t bn=0,an=0;
 AP_READ_RESULT bs=read_record(0,before,sizeof(before),&bn);
 int expected=(password_core.mode==AP_MODE_UNCONFIGURED)?bs==AP_READ_NOT_FOUND&&bn==0:
  bs==AP_READ_OK&&bn==AP_RECORD_BYTES&&ap_constant_equal(before,password_core.record,AP_RECORD_BYTES);
 if(!expected||!platform_session_owned()){
  provider_fault();ap_secure_zero(before,sizeof(before));return 1;
 }
 ES s=persist_variable(credential_name,&credential_guid,3,n,(void *)record);
 if(boot_services_ended){provider_fault();ap_secure_zero(before,sizeof(before));ap_secure_zero(after,sizeof(after));return 1;}
 AP_READ_RESULT as=read_record(0,after,sizeof(after),&an);
 int success=!FAILED(s)&&as==AP_READ_OK&&an==n&&ap_constant_equal(after,record,n);
 if(!success){
  int unchanged=bs==as&&bn==an&&(bs==AP_READ_NOT_FOUND||(bs==AP_READ_OK&&bn<=sizeof(before)&&ap_constant_equal(before,after,bn)));
  if(!unchanged||!FAILED(s))provider_fault();
 }
 ap_secure_zero(before,sizeof(before));ap_secure_zero(after,sizeof(after));audit(20,s);return success?0:1;
}

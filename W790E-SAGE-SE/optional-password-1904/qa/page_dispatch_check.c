/* Source-linked host test of the driver's admission decisions at AMITSE call
 * boundaries. The native dispatcher and its final veto are represented by
 * fixtures; this DLL is never loaded by firmware. */
#ifdef BUILD_PROVIDER_FIXTURE
#include "provider.c"

extern int dispatch_password_dialog(void);
static int EA fixture_tpl(void){return 1;}
static int EA fixture_owner(uint64_t token,uint32_t level){return token==1&&level==1;}
static int EA fixture_prompt(int operation){
 if(operation!=-1)return 0;
 int ok=dispatch_password_dialog();
 password_core.unlocked=ok;
 return ok;
}
void reset_dispatch_provider(int configured){
 memset(&password_core,0,sizeof(password_core));
 password_core.mode=configured?AP_MODE_ENABLED:AP_MODE_UNCONFIGURED;
 owned_token=ap_session_begin(&password_core);
 initialized=ready=depth=1;
 call_busy=boot_services_ended=0;
 host.application_tpl=fixture_tpl;
 host.owner_active=fixture_owner;
 host.prompt=fixture_prompt;
#ifdef GATE_VISIT_PREPARE
 cancel_visit();
#endif
}
#else
#include "gate.h"

enum {MAIN_PAGE=1, AI_PAGE, AI_CHILD, PROFILE_PAGE, ORDINARY_PAGE, PAGE_COUNT};
static unsigned char image[0x83600], application[0x60], pages[PAGE_COUNT][0x40];
static const uint16_t index_values[]={0,0x2713,0x2714,0x2bc0,0x272c,0x271e};
static uint8_t history[PAGE_COUNT][32], expected_prefix[64], hii_identity;
static GATE_FRAME owner;
extern GATE_PROVIDER native_provider;
extern void reset_dispatch_provider(int configured);
static const GUID setup_formset={0};
const volatile GATE_BINDING gate_binding={.image_size=sizeof(image),.context_rva=64};
static int reply,prompts,accepted,redirects;
static unsigned poll_target;
struct outcome {int prompts,granted,index,accepted,redirects,history_count,intact_prefix;};

void *memcpy(void *to,const void *from,size_t n){
 unsigned char *d=to; const unsigned char *s=from;for(size_t i=0;i<n;++i)d[i]=s[i];return to;
}
void *memset(void *to,int x,size_t n){unsigned char *d=to;for(size_t i=0;i<n;++i)d[i]=(unsigned char)x;return to;}
int memcmp(const void *a,const void *b,size_t n){
 const unsigned char *x=a,*y=b;for(size_t i=0;i<n;++i)if(x[i]!=y[i])return x[i]-y[i];return 0;
}
uint8_t *gate_base(void){return image;}
int gate_memory(const void *p,UN size,int write){(void)size;(void)write;return p!=0;}
static uint32_t d(const void *p){uint32_t x;memcpy(&x,p,sizeof(x));return x;}
static uint64_t q(const void *p){uint64_t x;memcpy(&x,p,sizeof(x));return x;}
static void *ptr(const void *p){void *x;memcpy(&x,p,sizeof(x));return x;}
static uint8_t *app(void){return application;}
static uint16_t w(const void *p){uint16_t v;memcpy(&v,p,sizeof(v));return v;}
static uint8_t *page_at(uint8_t *a,uint32_t index){return a==application&&index&&index<PAGE_COUNT?pages[index]:0;}
static int page_form(uint8_t *p,uint16_t *f){
 if(!p)return 0;
 for(unsigned i=1;i<PAGE_COUNT;i++){
  if(p==pages[i]){*f=index_values[i];return 1;}
 }
 return 0;
}
static int form(uint16_t id){return id==0x2714||id==0x2bc0||id==0x272c;}
static int page_protected(uint8_t *p){uint16_t f=0;return page_form(p,&f)?form(f):-1;}
int dispatch_password_dialog(void){prompts++;return reply;}
static GATE_PROVIDER *provider(void){return &native_provider;}
#include "state-under-test.inc"
static void select_index(uint32_t i){memcpy(application+0x28,&i,4);}
int gate_redirect(void){redirects++;select_index(1);return 1;}
static ES EA native_nav(GUID *old,uint16_t *of,GUID *next,uint16_t *nf){
 (void)old;(void)of;(void)next;(void)nf;return 0;
}
static void EA native_poll(void){
 if(poll_target){select_index(poll_target);poll_target=0;}
}
#include "visit.inc"
#include "dispatch-under-test.inc"

static void reset(int enabled,unsigned ix){
 GATE_FRAME *fp=&owner;uint64_t phase=5;
 memset(&owner,0,sizeof(owner));memset(application,0,sizeof(application));
 memset(history,0,sizeof(history));memset(expected_prefix,0,sizeof(expected_prefix));
 uint32_t length=0,capacity=PAGE_COUNT;
 uint8_t *storage=&history[0][0];
 memcpy(image+0x835a0,&storage,sizeof(storage));
 memcpy(image+0x83598,&capacity,sizeof(capacity));
 memcpy(image+0x835b8,&length,sizeof(length));
 void *hii=&hii_identity;
 for(unsigned i=1;i<PAGE_COUNT;i++){
  memcpy(pages[i]+0x20,&hii,sizeof(hii));
  memcpy(pages[i]+0x2a,&index_values[i],sizeof(index_values[i]));
 }
 owner.magic=GATE_FRAME_MAGIC;owner.revision=native_provider.revision;owner.size=sizeof(owner);owner.flags=GATE_FRAME_OPEN;
 owner.depth=1;owner.provider=&native_provider;owner.token=1;
 memcpy(image+64,&fp,sizeof(fp));memcpy(image+0x83468,&phase,8);select_index(ix);
 reset_dispatch_provider(enabled);
 reply=1;prompts=0;accepted=0;redirects=0;poll_target=0;
}
static ES notification(unsigned old,unsigned next){
 GUID target=setup_formset,source=setup_formset;
 uint16_t s=(uint16_t)index_values[old],t=(uint16_t)index_values[next];
 return gate_navigation(&source,&s,&target,&t);
}
static void render_current(void){accepted=may_use_page(page_at(application,d(application+0x28)));}
static void accept_menu_target(unsigned old,unsigned target){
 select_index(target);
 if(notification(old,target)==ERR(15))select_index(old);
 gate_poll();
 render_current();
}
/* Populate the already-appended history table observed by BrowserLoop.
 * This fixture models an unvisited destination, where 0x10220 appends a
 * 32-byte record and copies its previous tail into the new parent fields. */
static void append_history_for_fixture(unsigned page){
 uint32_t index=d(image+0x835b8),key=index_values[page];
 memcpy(history[index],pages[page]+0x20,8);
 memcpy(history[index]+8,&key,4);
 if(index)memcpy(history[index]+16,history[index-1],12);
 index++;
 memcpy(image+0x835b8,&index,sizeof(index));
}
static void oem_veto_after_history_append(unsigned target){
 append_history_for_fixture(MAIN_PAGE);
 append_history_for_fixture(AI_PAGE);
 memcpy(expected_prefix,history,sizeof(expected_prefix));
 render_current();
 select_index(target);
 notification(AI_PAGE,target);
 append_history_for_fixture(target);
 gate_poll();
 select_index(AI_PAGE);
 render_current();
}

__declspec(dllexport) void run_case(unsigned which,struct outcome *out){
 reset(which!=0,which==3||which==4||which==6||which==8||which>=10?AI_PAGE:MAIN_PAGE);
 switch(which){
 case 0: /* Empty variable, normal entry, repeat render. */
 case 1: /* Configured variable, normal entry, repeat render. */
  render_current();accept_menu_target(MAIN_PAGE,AI_PAGE);render_current();break;
 case 2: /* Wrong password on a direct tab with an ordinary source page. */
  render_current();reply=0;select_index(AI_PAGE);gate_poll();render_current();break;
 case 3: /* The original browser vetoes a proposed exit and keeps Ai selected. */
  render_current();select_index(MAIN_PAGE);gate_poll();select_index(AI_PAGE);render_current();break;
 case 4: /* The browser ignores the initial notification status before poll. */
  reply=0;notification(MAIN_PAGE,AI_PAGE);gate_poll();render_current();break;
 case 5: /* Leaving is accepted, followed by a fresh, successful return. */
  render_current();accept_menu_target(MAIN_PAGE,AI_PAGE);
  accept_menu_target(AI_PAGE,MAIN_PAGE);accept_menu_target(MAIN_PAGE,AI_PAGE);break;
 case 6: /* OEM accepts switching to a protected subtree without a new visit. */
  render_current();accept_menu_target(AI_PAGE,AI_CHILD);render_current();break;
 case 7: /* A veto on entry discards the temporary target authorization. */
  render_current();select_index(AI_PAGE);notification(MAIN_PAGE,AI_PAGE);gate_poll();
  select_index(MAIN_PAGE);render_current();reply=0;accept_menu_target(MAIN_PAGE,AI_PAGE);break;
 case 8: /* A veto across protected domains retains the original authorization. */
  render_current();select_index(PROFILE_PAGE);notification(AI_PAGE,PROFILE_PAGE);gate_poll();
  select_index(AI_PAGE);render_current();reply=0;accept_menu_target(AI_PAGE,PROFILE_PAGE);break;
 case 9: /* The timer handler selects a tab inside the native poll. */
  render_current();reply=0;poll_target=AI_PAGE;gate_poll();render_current();break;
 case 10: /* A new ordinary page was appended before OEM vetoed exit. */
  oem_veto_after_history_append(ORDINARY_PAGE);break;
 case 11: /* An unvisited child has the same protected domain. */
  oem_veto_after_history_append(AI_CHILD);break;
 }
 out->prompts=prompts;out->granted=!!(state(provider())&PROVIDER_GRANTED);out->index=(int)d(application+0x28);
 out->accepted=accepted;out->redirects=redirects;
 out->history_count=(int)d(image+0x835b8);
 out->intact_prefix=memcmp(history,expected_prefix,sizeof(expected_prefix))==0;
}
#endif

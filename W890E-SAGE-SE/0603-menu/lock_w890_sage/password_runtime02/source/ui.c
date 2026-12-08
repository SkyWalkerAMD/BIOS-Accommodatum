#include "runtime.h"
static GUID gop_guid={0x9042a9de,0x23dc,0x4a38,{0x96,0xfb,0x7a,0xde,0xd0,0x80,0x51,0x6a}};
typedef ES (EA *LOCATE)(GUID *,void *,void **);
typedef ES (EA *BLT)(GOP *,PIXEL *,uint32_t,UN,UN,UN,UN,UN,UN,UN);
typedef struct {GOP *gop;GOPMODE *gop_state;GOPINFO *gop_info;PIXEL *pixels;TEXTOUT *out;OUTMODE *out_state;
 INPUT *input;OUTMODE mode;UN width,height;uint32_t gop_mode;int captured;
 ST *system;BS *bs;LOCATE locate;BLT blt;uint64_t token;
 ES (EA *attribute)(TEXTOUT *,UN);ES (EA *cursor)(TEXTOUT *,UN,UN);
 ES (EA *enable_cursor)(TEXTOUT *,uint8_t);} SCREEN;
static int ui_busy;
static SCREEN *current_screen;
static int method(const void *p){return p&&w890_memory_present(p,1,0);}
/* Every external call can change protocol state. Validate the object before
 * reading any nested field, pin nested identities, and revalidate after each
 * service before the next dereference. Page presence alone is not ownership. */
static int output_valid(const SCREEN *s,int restoring){
 int owned=w890_runtime_active()&&s->token==w890_password_core.session_token;
 if(!owned&&(!restoring||!w890_runtime_alive()||!w890_provider_restore_display(s->token)))return 0;
 if(w890_system_table!=s->system||!w890_memory_present(s->system,sizeof(ST),0)||
    s->system->bs!=s->bs||!w890_memory_present(s->bs,sizeof(*s->bs),0)||
    s->bs->locate_protocol!=s->locate||
    w890_system_table->out!=s->out||!w890_memory_present(s->out,sizeof(*s->out),0))return 0;
 if(s->out->mode!=s->out_state||!w890_memory_present(s->out_state,sizeof(*s->out_state),0))return 0;
 return s->out_state->mode==s->mode.mode;
}
static int display_state(const SCREEN *s,int restoring){
 if(!output_valid(s,restoring)||!w890_memory_present(s->gop,sizeof(*s->gop),0))return 0;
 if(s->gop->mode!=s->gop_state||!w890_memory_present(s->gop_state,sizeof(*s->gop_state),0))return 0;
 if(s->gop_state->info!=s->gop_info||!w890_memory_present(s->gop_info,sizeof(*s->gop_info),0))return 0;
 return s->gop_state->mode==s->gop_mode&&s->gop_info->width==s->width&&s->gop_info->height==s->height;
}
static int display_valid(const SCREEN *s){return display_state(s,0);}
/* Reacquire the live GOP before writing, even if a replaced instance still
 * occupies readable pages. Check the visit and pinned methods again after
 * LocateProtocol, which may deliver a notification synchronously. */
static int restore_valid(const SCREEN *s){
 GOP *live=0;
 if(!output_valid(s,1)||!method((void *)s->locate)||
    s->locate(&gop_guid,0,(void **)&live)!=0||live!=s->gop||!display_state(s,1))return 0;
 return s->gop->blt==s->blt&&s->out->attribute==s->attribute&&s->out->cursor==s->cursor&&
        s->out->enable_cursor==s->enable_cursor&&
        w890_memory_present(s->pixels,s->width*s->height*sizeof(PIXEL),0);
}
static int input_valid(const SCREEN *s){
 return display_valid(s)&&w890_system_table->in==s->input&&w890_memory_present(s->input,sizeof(*s->input),0)&&method((void *)s->input->read);
}
static int print(C16 *text){
 SCREEN *s=current_screen;if(!s||!display_valid(s)||!method((void *)s->out->out))return 0;
 ES status=s->out->out(s->out,text);return display_valid(s)&&!FAILED(status);
}
static int screen_open(SCREEN *s){
 memset(s,0,sizeof(*s));if(!w890_runtime_active())return 0;ST *st=w890_system_table;
 if(!w890_memory_present(st,sizeof(*st),0)||!w890_memory_present(st->bs,sizeof(*st->bs),0)||
    !method((void *)st->bs->locate_protocol)||
    !w890_memory_present(st->out,sizeof(*st->out),0)||!w890_memory_present(st->in,sizeof(*st->in),0)||
    !st->in->read||!st->out->out||!st->out->attribute||!st->out->clear||!st->out->cursor||
    !w890_memory_present(st->out->mode,sizeof(OUTMODE),0))return 0;
 s->system=st;s->bs=st->bs;s->locate=s->bs->locate_protocol;s->token=w890_password_core.session_token;
 s->out=st->out;s->out_state=st->out->mode;s->mode=*s->out_state;s->input=st->in;
 s->attribute=s->out->attribute;s->cursor=s->out->cursor;s->enable_cursor=s->out->enable_cursor;
 if(s->mode.column<0||s->mode.row<0||s->mode.attribute<0||s->mode.mode<0)return 0;
 ES status=s->locate(&gop_guid,0,(void **)&s->gop);
 if(!output_valid(s,0)||status!=0||!w890_memory_present(s->gop,sizeof(*s->gop),0)||!s->gop->blt||
    !w890_memory_present(s->gop->mode,sizeof(*s->gop->mode),0)||!w890_memory_present(s->gop->mode->info,sizeof(GOPINFO),0))return 0;
 s->blt=s->gop->blt;s->gop_state=s->gop->mode;s->gop_info=s->gop_state->info;
 s->width=s->gop_info->width;s->height=s->gop_info->height;s->gop_mode=s->gop_state->mode;
 if(!s->width||!s->height||s->width>4096||s->height>2160)return 0;
 s->pixels=w890_alloc(s->width*s->height*sizeof(PIXEL));if(!s->pixels)return 0;
 if(!display_valid(s)||s->gop->blt!=s->blt||!method((void *)s->blt)||
    !w890_memory_present(s->pixels,s->width*s->height*sizeof(PIXEL),1))return 0;
 status=s->gop->blt(s->gop,s->pixels,BLT_VIDEO_TO_BUFFER,0,0,0,0,s->width,s->height,0);
 if(!display_valid(s)||FAILED(status))return 0;
 s->captured=1;
 /* No visible change occurs before a complete, restorable screenshot exists. */
 if(!display_valid(s)||!method((void *)s->out->attribute))return 0;
 status=s->out->attribute(s->out,0x1f);if(!display_valid(s)||FAILED(status))return 0;
 if(!display_valid(s)||!method((void *)s->out->clear))return 0;
 status=s->out->clear(s->out);if(!display_valid(s)||FAILED(status))return 0;
 /* Do not change cursor visibility. Some valid console aggregates cannot
  * hide their cursor; forcing a toggle would make restoration depend on an
  * optional operation which password input does not need. */
 return display_valid(s);
}
static int screen_close(SCREEN *s){
 int ok=1;
 if(s->captured){
  if(!restore_valid(s))ok=0;
  int screen_valid=ok;
  if(screen_valid&&restore_valid(s)&&method((void *)s->attribute)){ES r=s->attribute(s->out,(UN)s->mode.attribute);if(!restore_valid(s)||FAILED(r))ok=0;}else ok=0;
  if(screen_valid&&restore_valid(s)&&method((void *)s->cursor)){ES r=s->cursor(s->out,(UN)s->mode.column,(UN)s->mode.row);if(!restore_valid(s)||FAILED(r))ok=0;}else ok=0;
  if(screen_valid&&restore_valid(s)&&s->out_state->cursor!=s->mode.cursor){
   if(!method((void *)s->out->enable_cursor))ok=0;
   else{
    ES r=s->out->enable_cursor(s->out,s->mode.cursor);
    /* Console aggregates may report UNSUPPORTED for a terminal child while
     * updating the shared logical visibility. Accept that optional capability
     * result only when the exact requested state is reported and the saved
     * GOP is still restored below. Other errors remain a failure. */
    if(!restore_valid(s)||s->out_state->cursor!=s->mode.cursor||(FAILED(r)&&r!=ERR(3)))ok=0;
   }
  }
  /* Restore pixels even if optional text metadata restoration failed. Do not
   * leave a password screen merely because a cursor operation is unsupported. */
  if(screen_valid&&restore_valid(s)&&method((void *)s->blt)){ES r=s->blt(s->gop,s->pixels,BLT_BUFFER_TO_VIDEO,0,0,0,0,s->width,s->height,0);if(!restore_valid(s)||FAILED(r))ok=0;}
  else ok=0;
 }
 if(s->pixels){
  if(w890_memory_present(s->pixels,s->width*s->height*sizeof(PIXEL),1))ap_secure_zero(s->pixels,s->width*s->height*sizeof(PIXEL));
  w890_release(s->pixels);s->pixels=0;
 }
 return ok;
}
static int key(KEY *k){
 SCREEN *screen=current_screen;if(!screen||!input_valid(screen))return 0;
 for(;;){
  if(!input_valid(screen))return 0;
  ES s=screen->input->read(screen->input,k);if(!input_valid(screen))return 0;
  if(!FAILED(s))return 1;if(s!=ERR(6))return 0;
  s=w890_system_table->bs->stall(1000);if(!input_valid(screen)||FAILED(s))return 0;
 }
}
static int password(C16 *prompt,uint8_t bytes[AP_PASSWORD_MAX],size_t *length){
 KEY k;size_t n=0;int invalid=0;memset(bytes,0,AP_PASSWORD_MAX);*length=0;
 if(!print(prompt))return 0;
 while(key(&k)){
  if(k.scan==0x17||k.ch==27)break;
  if(k.ch=='\r'){
   if(invalid){ap_secure_zero(bytes,AP_PASSWORD_MAX);return -1;}
   if(!print(U("\r\n")))break;*length=n;return 1;
  }
  if(k.ch=='\b'){if(n){bytes[--n]=0;if(!print(U("\b \b")))break;}continue;}
  if(k.ch>=32&&k.ch<=126){if(n>=AP_PASSWORD_MAX)invalid=1;else{bytes[n++]=(uint8_t)k.ch;if(!print(U("*")))break;}}
  else if(k.ch)invalid=1;
 }
 ap_secure_zero(bytes,AP_PASSWORD_MAX);return 0;
}
static void message(AP_STATUS status){
 if(status==AP_OK)print(U("\r\nDone.\r\n"));
 else if(status==AP_RATE_LIMITED)print(U("\r\nPlease wait at least 5 seconds before retrying.\r\n"));
 else if(status==AP_UNCONFIGURED)print(U("\r\nSet an independent password under Security first.\r\n"));
 else if(status==AP_BAD_ARGUMENT)print(U("\r\nUse matching passwords with 8-128 printable ASCII characters.\r\n"));
 else if(status==AP_STORAGE_FAILED||status==AP_CREDENTIAL_ERROR||status==AP_ENTROPY_FAILED||status==AP_CLOCK_FAILED)
  print(U("\r\nPassword storage or platform service failed. Access remains locked.\r\n"));
 else print(U("\r\nPassword was not accepted. No change was authorized.\r\n"));
}
static void acknowledge(void){KEY k;if(print(U("\r\nPress any key to return.\r\n")))key(&k);}
int EA w890_console_prompt(int operation){
 uint8_t current[AP_PASSWORD_MAX],next[AP_PASSWORD_MAX],confirm[AP_PASSWORD_MAX];size_t cn=0,nn=0,vn=0;SCREEN screen;KEY k;
 AP_STATUS status=AP_CANCELLED;int restore=0;
 memset(current,0,sizeof(current));memset(next,0,sizeof(next));memset(confirm,0,sizeof(confirm));memset(&screen,0,sizeof(screen));
 if(ui_busy||!w890_runtime_active()||w890_password_core.busy||operation< -1||operation>1)return 0;
 ui_busy=1;current_screen=&screen;uint64_t token=w890_password_core.session_token;
 if(!screen_open(&screen))goto done;
 if(!print(U("Ai Tweaker - independent password\r\n\r\nESC cancels. 8-128 printable ASCII characters.\r\n\r\n")))goto done;
 if(w890_password_core.mode==AP_MODE_FAULT){status=AP_CREDENTIAL_ERROR;goto show;}
 if(operation<0&&w890_password_core.mode==AP_MODE_UNCONFIGURED){status=AP_UNCONFIGURED;goto show;}
 {uint64_t remaining=ap_retry_remaining_ms(&w890_password_core);if(remaining){status=remaining==UINT64_MAX?AP_CLOCK_FAILED:AP_RATE_LIMITED;goto show;}}
 if(operation<0){
  int input=password(U("Password: "),current,&cn);if(input<0){status=AP_BAD_ARGUMENT;goto show;}if(!input)goto done;
  status=w890_runtime_active()?w890_management_action(&w890_password_core,token,W890_VERIFY_QID,current,cn,0,0,0,0):AP_OUTSIDE_SESSION;
  if(status!=AP_OK)goto show;goto done;
 }
 if(w890_password_core.mode==AP_MODE_ENABLED){
  int input=password(U("Current password: "),current,&cn);if(input<0){status=AP_BAD_ARGUMENT;goto show;}if(!input)goto done;
 }
 if(operation==1){
  if(!print(U("Disable Ai Tweaker password protection? Press Y to confirm.\r\n"))||!key(&k)||(k.ch!='Y'&&k.ch!='y'))goto done;
  status=w890_runtime_active()?w890_management_action(&w890_password_core,token,W890_CLEAR_QID,current,cn,0,0,0,0):AP_OUTSIDE_SESSION;
 }else{
  int input=password(U("New password: "),next,&nn);if(input<0){status=AP_BAD_ARGUMENT;goto show;}if(!input)goto done;
  input=password(U("Confirm password: "),confirm,&vn);if(input<0){status=AP_BAD_ARGUMENT;goto show;}if(!input)goto done;
  status=w890_runtime_active()?w890_management_action(&w890_password_core,token,W890_SET_QID,current,cn,next,nn,confirm,vn):AP_OUTSIDE_SESSION;
 }
show:
 ap_secure_zero(current,sizeof(current));ap_secure_zero(next,sizeof(next));ap_secure_zero(confirm,sizeof(confirm));message(status);acknowledge();
done:
 if(status==AP_CANCELLED)ap_cancel(&w890_password_core,token);
 ap_secure_zero(current,sizeof(current));ap_secure_zero(next,sizeof(next));ap_secure_zero(confirm,sizeof(confirm));
 restore=screen_close(&screen);current_screen=0;ui_busy=0;
 /* A close/refresh invalidates the old view. screen_close discards its saved
  * pixels and the browser redraws; an unrelated restoration failure is fatal. */
 if(!restore&&!w890_provider_visit_revoked(token))w890_provider_fault();
 return restore&&status==AP_OK&&w890_runtime_active()&&token==w890_password_core.session_token;
}

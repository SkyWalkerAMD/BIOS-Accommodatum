/* Test-only EFI application. Use a real, private OVMF variable store and
 * the same callback, navigation, UI and core objects that went into AMITSE. */
#include "../password_runtime02/source/runtime.h"
#include "guest_inputs.h"
extern int start_case(const uint8_t *,const uint8_t *,const uint8_t *,int);
extern void use_pflash(RT *), select_action(uint16_t), delay_elapsed(void);
extern uint64_t action(unsigned);
extern int test_keys(const C16 *,size_t), dispatch_navigation(int,uint16_t), storage_mode(void);
extern unsigned test_dialogs(void);
extern uint16_t selected_form(void);
extern int observe_result(uint8_t *,int *);
extern const C16 *label_now(unsigned);

static void trace(const char *s)
{
    while(*s) { __asm__ volatile("outb %0,%1"::"a"((uint8_t)*s++),"Nd"((uint16_t)0x402)); }
}
static void finish(unsigned code)
{
    __asm__ volatile("outl %0,%1"::"a"(code),"Nd"((uint16_t)0xf4));
    for(;;) __asm__ volatile("hlt");
}
static void check(int ok,const char *label)
{
    trace(ok ? "W890 PASS " : "W890 FAIL "); trace(label); trace("\n");
    if(!ok) finish(0x11);
}
static void keys(const C16 *s)
{
    size_t n=0; while(s[n]) ++n;
    if(!test_keys(s,n)) { trace("W890 FAIL test keys\n"); finish(0x11); }
}
static int same(const C16 *a,const C16 *b)
{ while(*a && *a==*b) { ++a; ++b; } return *a==*b; }
static int metrics(unsigned expected,int expect_done)
{
    uint8_t copy[128]; int m[5]={0};
    int done=observe_result(copy,m);
    return done==expect_done && (unsigned)m[1]==expected && !m[3] && !m[4] && (!expected || m[2]==128);
}
enum { RENDER, TAB, LINK, REFRESH, NEW_VISIT, PARSER, OBSERVE_SETUP };
enum { SETUP=0x2710, MAIN=0x2712, AI=0x2713, ADVANCED=0x2714, SECURITY=0x271d };

ES EA efi_main(HANDLE image, ST *st)
{
    (void)image;
    uint32_t a,b,c,d;
    __asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(0x40000000),"c"(0));
    if(a<0x40000000 || b!=0x54474354 || c!=0x43544743 || d!=0x47435447) return ERR(3);
    uint8_t record[128]; UN n=sizeof(record); uint32_t attrs=0;
    ES read=st->rt->get_variable(w890_credential_name,&w890_credential_guid,&attrs,&n,record);
    int empty=read==ERR(14);
    check(empty || (!read && n==128 && attrs==3 && ap_record_valid(record,n)), "valid initial credential state");
    unsigned stage=empty ? 0 : record[24]==2 ? 1 : record[24]==3 ? 2 : record[24]==1 ? 3 : 4;
    check(stage<4,"expected boot generation");
    use_pflash(st->rt);
    check(start_case(0,setup_sha,tse_sha,2),"start synthetic Administrator browser");
    keys(L"");
    if(stage==0){
        check(storage_mode()==AP_MODE_UNCONFIGURED && same(label_now(0),L"Ai Tweaker Password [Not set]"),"empty store reports Not set");
        check(dispatch_navigation(TAB,AI) && dispatch_navigation(RENDER,AI) && !test_dialogs() && metrics(0,0),
              "blank store enters Ai Tweaker without UI or writes");
        check(dispatch_navigation(TAB,MAIN) && dispatch_navigation(LINK,SECURITY),"Main opens Security using its stock REF");
        keys(PWA L"\r" PWA L"\r!");
        check(!action(0) && !action(1) && metrics(1,1) && same(label_now(0),L"Ai Tweaker Password [Set]"),
              "manual enrollment A once with full readback and Set status");
        check(dispatch_navigation(OBSERVE_SETUP,SETUP),"fixture observes the original Setup source form 0x2710");
        keys(PWX L"\r!");
        check(!dispatch_navigation(LINK,AI) && selected_form()==SETUP,"wrong credential on stock REF 0x0003 stays on Setup");
        delay_elapsed(); keys(PWA L"\r");
        check(dispatch_navigation(LINK,AI) && selected_form()==AI,"stock REF 0x0003 accepts A");
        unsigned before=test_dialogs(); keys(L"");
        check(dispatch_navigation(RENDER,AI) && test_dialogs()==before,"same-page redraw does not prompt");
        check(dispatch_navigation(TAB,MAIN),"leave Ai Tweaker");
        keys(PWX L"\r!");
        check(!dispatch_navigation(TAB,AI) && selected_form()==MAIN,"right tab from Main refuses wrong credential on source");
        delay_elapsed(); keys(PWA L"\r");
        check(dispatch_navigation(TAB,AI) && dispatch_navigation(TAB,ADVANCED),"right tab accepts A, then leaves for Advanced");
        keys(PWX L"\r!");
        check(!dispatch_navigation(TAB,AI) && selected_form()==ADVANCED,"left tab from Advanced refuses wrong credential on source");
        delay_elapsed(); keys(PWA L"\r");
        check(dispatch_navigation(TAB,AI) && dispatch_navigation(TAB,MAIN) && dispatch_navigation(LINK,SECURITY),
              "left tab accepts A and Main opens Security through its stock REF");
        keys(PWA L"\r" PWB L"\r" PWB L"\r!");
        check(!action(0) && !action(1) && metrics(2,1),"change A to B once, verify 128 bytes before Done");
    } else if(stage==1){
        check(storage_mode()==AP_MODE_ENABLED && same(label_now(0),L"Ai Tweaker Password [Set]"),"B persisted through OVMF restart");
        keys(PWA L"\r!");
        check(!dispatch_navigation(TAB,AI) && selected_form()==MAIN,"restart rejects A");
        delay_elapsed(); keys(PWB L"\r");
        check(dispatch_navigation(TAB,AI) && dispatch_navigation(RENDER,AI),"restart accepts B");
        keys(PWX L"\r!");
        check(!dispatch_navigation(REFRESH,AI),"new HII generation requires authentication again");
        delay_elapsed(); keys(PWB L"\r");
        check(dispatch_navigation(RENDER,AI),"B authenticates renewed page");
        keys(PWX L"\r!");
        check(!dispatch_navigation(PARSER,AI),"same FormId loses authorization at parser entry");
        delay_elapsed(); keys(PWB L"\r");
        check(dispatch_navigation(RENDER,AI) && dispatch_navigation(TAB,MAIN) && dispatch_navigation(LINK,SECURITY),
              "B authenticates reparsed page, then Main opens Security");
        select_action(0xffd1); keys(PWX L"\rY!");
        check(action(0)!=0 && metrics(0,0),"incorrect current password cannot clear");
        delay_elapsed(); keys(PWB L"\rY!");
        check(!action(0) && !action(1) && metrics(1,1) && same(label_now(0),L"Ai Tweaker Password [Not set]"),
              "authorized clear verifies storage and returns Not set");
    } else if(stage==2){
        check(storage_mode()==AP_MODE_DISABLED && dispatch_navigation(TAB,AI) && !test_dialogs() && metrics(0,0),
              "cleared record remains password-free after restart");
        check(!st->rt->set_variable(w890_credential_name,&w890_credential_guid,3,128,(void *)legacy_record),
              "test loads a V1 record minted by previous firmware objects");
    } else {
        check(!memcmp(legacy_record,record,128) && storage_mode()==AP_MODE_ENABLED,
              "upgrade imports exact legacy record without migration");
        check(dispatch_navigation(OBSERVE_SETUP,SETUP),"fixture selects the stock REF source after upgrade");
        keys(PWB L"\r!");
        check(!dispatch_navigation(LINK,AI) && selected_form()==SETUP,"upgrade rejects unrelated B at stock REF");
        delay_elapsed(); keys(PWA L"\r");
        check(dispatch_navigation(LINK,AI) && dispatch_navigation(RENDER,AI) && metrics(0,0),
              "upgrade accepts original A without rewriting its record");
    }
    static const char *const phases[]={"blank_enroll_change","restart_clear","cleared","legacy_upgrade"};
    trace("W890 COLD_BOOT "); trace(phases[stage]); trace("\n"); finish(0x10); return 0;
}

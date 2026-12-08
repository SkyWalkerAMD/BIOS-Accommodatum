/* QEMU/host only. The real n05_check object consumes these observed pages. */
#include "../navigation05/navigation.h"
#include "../password_runtime02/source/runtime.h"

static uint16_t current_form=0x2712, destination;
static NO_IDENTITY owner;
static uint64_t visit=1;
static const uint8_t formset[16]={0x4a,0x10,0x59,0x7b,0x0d,0xc0,0x58,0x41,0x87,0xff,0xf0,0x4d,0x63,0x96,0xa9,0x15};
enum { RENDER, TAB, LINK, REFRESH, NEW_VISIT, PARSER, OBSERVE_SETUP };
enum { SETUP=0x2710, MAIN=0x2712, AI=0x2713, ADVANCED=0x2714, SECURITY=0x271d };
/* Both controls are byte copies of the stock Forms package (0111abd4...).
 * The surrounding browser state and the selection event are supplied here. */
static const uint8_t setup_to_ai[] = {0x0f,0x0f,0x7e,0x06,0x02,0x00,0x03,0x00,0x00,0x00,0xff,0xff,0x00,0x13,0x27};
static const uint8_t main_to_security[] = {0x0f,0x0f,0x3b,0x00,0x3c,0x00,0x12,0x00,0x00,0x00,0xff,0xff,0x00,0x1d,0x27};
extern void EA n05_parser_enter(void);

int EA no_identity(NO_IDENTITY *out) { *out=owner; return 1; }
int EA no_observe(void *ctx,uint32_t point,uintptr_t obj,uintptr_t aux,WG_SNAPSHOT *out)
{
    (void)ctx; (void)obj; (void)aux;
    *out=(WG_SNAPSHOT){0};
    out->application=1; out->hii=2; out->session=visit;
    out->form=point==WG_MENU || point==WG_RENDER ? destination : current_form;
    /* Stable fixture indices. AMITSE owns its actual page table. */
    out->application_index=current_form-SETUP; out->page_index=out->form-SETUP;
    out->page=out->form; memcpy(out->formset,formset,16);
    if(point==WG_CONTROL_INPUT){
        if(current_form==SETUP && destination==AI){
            out->ifr_size=sizeof(setup_to_ai); memcpy(out->ifr,setup_to_ai,sizeof(setup_to_ai));
        } else if(current_form==MAIN && destination==SECURITY){
            out->ifr_size=sizeof(main_to_security); memcpy(out->ifr,main_to_security,sizeof(main_to_security));
        } else return 0;
    }
    return 1;
}
int test_navigation(int route,uint16_t form)
{
    if (!owner.loop_depth) {
        owner=(NO_IDENTITY){.st=w890_system_table,.tse_base=0x100000,.epoch=1};
        if(n05_bind()) return 0;
        owner.loop_depth=1;
    }
    destination=form;
    uint32_t point=WG_RENDER;
    switch(route){
    case TAB:
        /* The two stock neighbors of Ai Tweaker are Main and Advanced. */
        if (!((current_form==AI && (form==MAIN || form==ADVANCED)) ||
              (form==AI && (current_form==MAIN || current_form==ADVANCED)))) return 0;
        point=WG_MENU; break;
    case LINK: point=WG_CONTROL_INPUT; break;
    case OBSERVE_SETUP:
        if(form!=SETUP) return 0;
        break;
    case REFRESH: ++owner.epoch; break;
    case NEW_VISIT: ++visit; break;
    case PARSER: n05_parser_enter(); break;
    case RENDER: break;
    default: return 0;
    }
    if(n05_check(point,0,0)) return 0;
    if(route==TAB || route==LINK || route==OBSERVE_SETUP) current_form=form;
    return 1;
}
__declspec(dllexport) uint16_t selected_form(void) { return current_form; }
/* The fallback, history and native mutation paths are outside this fixture. */
int EA no_range(uintptr_t p,UN n,uint32_t mode) { (void)p; (void)n; (void)mode; return 0; }
int EA no_scope_enter(uint32_t a,uintptr_t b,NO_TICKET **c) { (void)a; (void)b; (void)c; return 0; }
int EA no_scope_validate_cached(NO_TICKET *t) { (void)t; return 0; }
void EA no_scope_leave(NO_TICKET *t) { (void)t; }
void EA n05_menu_free_stub(void) {}
void EA n05_loop_free_stub(void) {}
uint8_t n05_menu_forget_return[1], n05_loop_forget_return[1];

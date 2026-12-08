"""Use real OVMF HII services to exercise the linked 0603 publisher on the stock package."""
from pathlib import Path
import shutil
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/"history-0603")]
from verify_history import BASE, FACTORY_SHA, hash_file, require, stock
from build_support import environment

GUEST = r'''/* Offline EFI test only. HII Database/String and the original package are real.
 * The test owns the cold publication ticket. No native login is provided. */
#include "internal.h"
#include "password_status.h"
typedef ES (EA *NEW_LIST)(HII *,const void *,HANDLE,HANDLE *);
typedef ES (EA *GET_TEXT)(STRINGS *,const char *,HANDLE,uint16_t,C16 *,UN *,void **);
extern const uint8_t stock_package[],stock_package_end[];
static GUID db_guid={0xef9fc172,0xa1b2,0x4693,{0xb3,0x27,0x6d,0x32,0xfc,0x41,0x60,0x42}};
static GUID str_guid={0x0fd96974,0x23aa,0x4cdc,{0xb9,0xcb,0x98,0xd1,0x77,0x50,0x32,0x2a}};
static ST *st;
static HII *db;
static STRINGS *strings;
static HANDLE hii;
static unsigned reported,restored;
static MP_STATE publisher;
MP_STATE *mp_current=&publisher;
AP_CORE w890_password_core;
uint8_t mp_call_provider_return[1];
ES EA mp_call_provider(UN a,uint16_t b,uint8_t c,void *d,UN *e)
{ (void)a;(void)b;(void)c;(void)d;(void)e;return ERR(15); }
int EA i05_profile_gate(CONFIG *a,UN b,uint16_t c,uint8_t d,void *e,UN *f,void *g)
{ (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;return 0; }
int w890_memory_present(const void *p,UN n,int writable) { (void)writable;return p && n; }
void *memcpy(void *d,const void *s,size_t n)
{ uint8_t *dst=d;const uint8_t *src=s;while(n--) *dst++=*src++;return d; }
void *memset(void *d,int c,size_t n)
{ uint8_t *dst=d;while(n--) *dst++=(uint8_t)c;return d; }
int memcmp(const void *a,const void *b,size_t n)
{ const uint8_t *p=a,*q=b;while(n--){if(*p!=*q) return *p-*q; ++p;++q;}return 0; }
int mp_live(MP_STATE *s) { return s==&publisher&&!s->ended; }
int mp_identity(MP_STATE *s,int bridge) { return mp_live(s)&&bridge; }
int mp_window(MP_STATE *s,uint64_t ticket) { return mp_live(s)&&ticket==1; }
uint8_t *mp_alloc(MP_STATE *s,uint64_t ticket,UN n)
{
    void *p=0;
    return mp_window(s,ticket) && n && !st->bs->allocate_pool(4,n,&p) ? p : 0;
}
void mp_free(MP_STATE *s,void *p) { if (mp_live(s)&&p) st->bs->free_pool(p); }
uint8_t *mp_export(MP_STATE *s,uint64_t ticket,UN *n)
{
    *n=0;
    if(!mp_window(s,ticket) || db->export_list(db,hii,n,0)!=ERR(5) || *n>MP_MAX_PACKAGE) return 0;
    uint8_t *data=mp_alloc(s,ticket,*n);
    if(!data || db->export_list(db,hii,n,data)) { mp_free(s,data);return 0; }
    return data;
}
static void trace(const char *p) { while(*p) __asm__ volatile("outb %0,%1"::"a"((uint8_t)*p++),"Nd"((uint16_t)0x402)); }
static void finish(unsigned code)
{ __asm__ volatile("outl %0,%1"::"a"(code),"Nd"((uint16_t)0xf4));for(;;) __asm__ volatile("hlt"); }
static void check(int yes,const char *label)
{ trace(yes?"W890 PASS ":"W890 FAIL ");trace(label);trace("\n");if(!yes) finish(0x11); }
static int EA published(void *ctx,uint64_t ticket,const uint16_t ids[6],const uint8_t digest[32])
{
    (void)ctx;
    static const uint8_t expected[32]={0x72,0x26,0xb7,0x45,0x54,0xc7,0x83,0xdc,0x8e,0x63,0x15,0x48,0xe3,0x99,0x87,0x9c,
        0x0d,0xc4,0x01,0x71,0x49,0x93,0x97,0xac,0x41,0x6c,0xb0,0xd0,0x76,0xe8,0xbe,0xfd};
    if(ticket!=1 || memcmp(digest,expected,32)) return 0;
    for(unsigned i=0;i<6;++i) if(ids[i]!=0x140f+i) return 0;
    ++reported;return 1;
}
static int EA restore_ok(void *ctx,uint64_t ticket)
{ (void)ctx;if(ticket!=1)return 0;++restored;return 1; }
static int EA active(void *ctx,uint64_t ticket) { (void)ctx;return ticket==2; }
static int same_text(const C16 *a,const C16 *b)
{ while(*a && *a==*b){++a;++b;}return *a==*b; }
static int same_tag(const char *a,const char *b)
{ while(*a && *a==*b){++a;++b;}return *a==*b; }
static const uint8_t *keyword(const uint8_t *bytes,UN n)
{
    for(UN i=20;i+4<=n;){
        const uint8_t *p=bytes+i; UN size=mp_u32(p)&0xffffff;
        if(size<4 || size>n-i) return 0;
        if(p[3]==4 && size>=57 && !memcmp(p+46,"x-UEFI-AMI",11)) return p;
        i+=size;
    }
    return 0;
}
static void verify_keyword(const uint8_t *before,UN bn,const uint8_t *after,UN an,int submitted)
{
    const uint8_t *a=keyword(before,bn),*b=keyword(after,an);
    check(a && b,"keyword language present");
    UN as=mp_u32(a)&0xffffff,bs=mp_u32(b)&0xffffff;
    if (submitted) check(as==bs&&!memcmp(a,b,as),"submitted keyword package matches stock byte for byte");
    else {
        static const uint8_t tail[]={0x21,6,0,0};
        check((as==bs&&!memcmp(a,b,as)) || (bs==as+3 && a[as-1]==0 &&
              !memcmp(a+3,b+3,as-4) && !memcmp(b+as-1,tail,sizeof(tail))),
              "exported keyword payload preserved with at most six absent token slots");
        C16 text[80];
        for(unsigned i=0;i<6;++i) {
            UN n=sizeof(text); ES status=((GET_TEXT)strings->get_string)(strings,"x-UEFI-AMI",hii,0x140f+i,text,&n,0);
            if(status!=ERR(14) && status!=ERR(32)) { check(0,"private token reachable as keyword"); }
        }
        check(1,"no keyword text for any of six private IDs");
    }
}
static void read_labels(unsigned mode)
{
    C16 *expected[6]={0,U("Set or change the independent password."),U("Clear Ai Tweaker Password"),
        U("Current password is required to clear protection."),U("Verify Ai Tweaker Password"),U("Verify the independent password.")};
    const char *langs[9]={"en-US","fr-FR","zh-cht","zh-chs","ja-JP","de-DE","es-ES","ru-RU","ko-KR"};
    for(unsigned i=0;i<9;++i) {
        int zh=(i==2 || i==3);
        expected[0]=mode==AP_MODE_ENABLED ? (zh?U("Ai Tweaker \u5bc6\u7801 [\u5df2\u8bbe\u7f6e]"):U("Ai Tweaker Password [Set]")) :
                   (zh?U("Ai Tweaker \u5bc6\u7801 [\u672a\u8bbe\u7f6e]"):U("Ai Tweaker Password [Not set]"));
        for(unsigned j=0;j<6;++j) {
            C16 text[80];UN size=sizeof(text);
            if(((GET_TEXT)strings->get_string)(strings,langs[i],hii,publisher.tokens[j],text,&size,0) ||
                    size<2 || size>sizeof(text) || (size&1) || text[size/2-1] || !same_text(text,expected[j]))
                check(0,"invalid real HII control label");
        }
    }
    check(1,mode==AP_MODE_ENABLED?"read all 54 active HII strings after set":"read all 54 active HII strings when unset");
}
static ES EA unknown_language(STRINGS *self,HANDLE handle,char *out,UN *len)
{
    (void)self;(void)handle;
    const char invalid[]="en-US;x-UEFI-Test";
    if(*len<sizeof(invalid)) return ERR(5);
    memcpy(out,invalid,sizeof(invalid));*len=sizeof(invalid);return 0;
}
ES EA efi_main(HANDLE image,ST *table)
{
    uint32_t a,b,c,d;
    __asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(0x40000000),"c"(0));
    if(a<0x40000000 || b!=0x54474354 || c!=0x43544743 || d!=0x47435447) return ERR(3);
    st=table;
    check(!st->bs->locate_protocol(&db_guid,0,(void **)&db) && !st->bs->locate_protocol(&str_guid,0,(void **)&strings),
          "real OVMF HII protocols");
    check(!((NEW_LIST)db->new_list)(db,stock_package,image,&hii) && hii,"installed the complete factory Setup list");
    publisher.stage=MP_BOUND;publisher.binding.hii=hii;publisher.binding.database=db;
    publisher.authority.publication_finished=published;publisher.authority.restoration_finished=restore_ok;
    publisher.authority.management_valid=active;
    uint64_t sn=0,an=0;
    uint8_t *original=mp_export(&publisher,1,&sn);check(original!=0,"initial real HII export");
    STRINGS foreign=*strings; foreign.languages=unknown_language;
    publisher.binding.strings=&foreign;
    check(mp_publish(&publisher,1)!=MP_OK && !publisher.dirty && !reported,"unknown provider language denied before any publication");
    uint8_t *actual=mp_export(&publisher,1,&an);
    check(actual && sn==an&&!memcmp(original,actual,an),"unknown provider leaves original list untouched");mp_free(&publisher,actual);
    publisher.binding.strings=strings;
    check(mp_publish(&publisher,1)==MP_OK && reported==1 && publisher.language_count==9,"native publisher accepted board languages and one Security insertion");
    for(unsigned i=0;i<9;++i) if(same_tag(publisher.languages[i],"x-UEFI-AMI")) check(0,"keyword classified as UI");
    verify_keyword(original,sn,publisher.published_package,publisher.published_size,1);
    actual=mp_export(&publisher,1,&an);check(actual!=0,"published real HII export");
    verify_keyword(original,sn,actual,an,0);mp_free(&publisher,actual);read_labels(AP_MODE_UNCONFIGURED);
    publisher.management_ticket=2;publisher.management_busy=1;publisher.management_qid=W890_SET_QID;
    w890_password_core.mode=AP_MODE_ENABLED;
    check(w890_refresh_password_label(),"real HII SetString updates issued enrollment status");
    read_labels(AP_MODE_ENABLED);
    w890_password_core.mode=AP_MODE_DISABLED;publisher.management_qid=W890_CLEAR_QID;
    check(w890_refresh_password_label(),"real HII SetString updates issued clear status");read_labels(AP_MODE_DISABLED);
    w890_password_core.mode=AP_MODE_ENABLED;publisher.management_qid=W890_SET_QID;
    check(w890_refresh_password_label(),"restore Set status before rollback");
    publisher.management_busy=0;
    check(!strings->set_string(strings,hii,publisher.tokens[1],"en-US",U("foreign test text"),0),"test changes a different private token");
    check(mp_rollback(&publisher,1)==MP_DIRTY && !restored,"rollback refuses a foreign second-token change");
    check(!strings->set_string(strings,hii,publisher.tokens[1],"en-US",U("Set or change the independent password."),0),"restore test token");
    check(mp_rollback(&publisher,1)==MP_OK && restored==1,"rollback accepts only the known status change");
    actual=mp_export(&publisher,1,&an);
    check(actual && sn==an && !memcmp(original,actual,an),"rollback reads the exact original HII list");
    trace("W890 COLD_BOOT native_hii_languages\n");finish(0x10);return 0;
}
'''


def run(base, tree, env, zig, qemu, stock_path):
    """Boot a dedicated blank VARS image. The guest fixture supplies the publication ticket."""
    from test_flow import aggregate_object, compile_source, run as command
    sys.path.insert(0, str(BASE/"tests/ovmf"))
    import run_ovmf
    root = next(p for p in stock_path.parents if (p/"local/BIOS-build-inputs").is_dir())
    scratch = root/".tmp-codex/W890E-SAGE-SE/security-form"
    scratch.mkdir(parents=True, exist_ok=True)
    require(hash_file(stock_path)==FACTORY_SHA,"Wrong board source capsule for HII replay")
    package=stock.stock_packages(stock_path)
    require(stock.sha(package)==stock.PACKAGE_SHA,"Wrong board HII package")
    with tempfile.TemporaryDirectory(prefix="ovmf-", dir=scratch) as name:
        work = Path(name)
        env = environment(work)
        (work/"factory-hii.bin").write_bytes(package)
        (work/"stock.S").write_text('.section .rdata,"dr"\n.global stock_package\nstock_package:\n'
                                  '.incbin "factory-hii.bin"\n.global stock_package_end\nstock_package_end:\n',encoding="ascii")
        (work/"language_guest.c").write_text(GUEST, encoding="ascii")
        compile_source(zig, work/"language_guest.c", work/"guest.obj", [base/"integration05"], work, env)
        command([zig,"clang","-target","x86_64-unknown-windows-msvc","-c",work/"stock.S","-o",work/"stock.obj"],work,env)
        esp=work/"esp"
        loader=esp/"EFI/BOOT/BOOTX64.EFI"
        loader.parent.mkdir(parents=True)
        units=("publisher_static05","package_static05","bridge_static05","w890_policy","password_crypto")
        command([zig,"lld-link","/subsystem:efi_application","/entry:efi_main","/nodefaultlib","/machine:x64",
                 "/dynamicbase","/fixed:no","/timestamp:0","/opt:ref","/out:"+str(loader),
                 work/"guest.obj",work/"stock.obj",*[aggregate_object(base,n) for n in units]],work,env)
        qemu=Path(qemu).resolve(strict=True)
        code=qemu.parent/"share/edk2-x86_64-code.fd"
        template=qemu.parent/"share/edk2-i386-vars.fd"
        run_ovmf.checked_file(code,run_ovmf.CODE_HASH)
        run_ovmf.checked_file(template,run_ovmf.VARS_HASH)
        variables=work/"VARS.fd"
        shutil.copyfile(template,variables)
        outcome=run_ovmf.boot(qemu,code,variables,esp,work,env,0,200,("native_hii_languages",))
        run_ovmf.checked_file(template,run_ovmf.VARS_HASH)
        return {"scope":"Production HII publisher and status objects with real OVMF HII Database and String services. A fixture supplies the publication and status-change authority. ASUS Setup and console login do not run.",
                "production_objects_from_firmware_link":list(units),"input_hii_package_sha256":stock.sha(package),
                "ui_languages":9,"readable_labels_per_state":54,"keyword_language":"x-UEFI-AMI",
                "submitted_keyword_bytes_unchanged":True,"original_export_restored_after_status_change":True,
                "guest_exit":outcome["guest_exit"],"checks":outcome["checks"]}

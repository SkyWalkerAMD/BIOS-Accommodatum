/* OVMF-only acceptance front end. Runtime variable services are real; role and input are fixtures. */
#include "policy.h"
#include "vm.h"

static VM vm;
static uint8_t a[16], b[16];
static W890_GUID key_guid = W890_CREDENTIAL_GUID;
static uint16_t key_name[] = W890_CREDENTIAL_NAME;
static const W890_GUID stock = {0x7b59104a,0xc00d,0x4158,{0x87,0xff,0xf0,0x4d,0x63,0x96,0xa9,0x15}};
static W890_POLICY policy;
static char setup_handle, child_handle;
static unsigned sets, reads_after_set;
static int awaiting_read, reject, role=1, cancel=-1, revoke=-1;
static uint8_t expected_readback[AP_RECORD_BYTES];
static STATUS last_write_status;
static W890_PROMPT sequence[8];
static size_t prompts;
static const uint8_t *inputs[4];
#define CHECK(id, expression) do { if (!(expression)) { vm_status(&vm,"FAIL_" #id); return 0; } \
    vm_status(&vm,"OK_" #id); } while (0)

static STATUS W890_EFIAPI get(uint16_t *name,W890_GUID *guid,uint32_t *attrs,size_t *size,void *data)
{
    STATUS rc=vm.system->rt->get_variable(name,guid,attrs,size,data);
    if (awaiting_read) {
        if (!rc && attrs && *attrs==3 && size && *size==sizeof(expected_readback) &&
            data && ap_record_valid(data,*size) &&
            ap_constant_equal(name,key_name,sizeof(key_name)) &&
            ap_constant_equal(guid,&key_guid,sizeof(key_guid)) &&
            ap_constant_equal(data,expected_readback,*size)) ++reads_after_set;
        awaiting_read=0;
        ap_secure_zero(expected_readback,sizeof(expected_readback));
    }
    return rc;
}

static STATUS W890_EFIAPI set(uint16_t *name,W890_GUID *guid,uint32_t attrs,size_t size,void *data)
{
    if (attrs!=3 || size!=128 || !ap_record_valid(data,size) ||
        !ap_constant_equal(guid,&key_guid,sizeof(key_guid)) ||
        !ap_constant_equal(name,key_name,sizeof(key_name))) return EFI_ERROR(2);
    ++sets;
    /* OVMF rejects a runtime-access attribute lacking boot-service access. */
    last_write_status=vm.system->rt->set_variable(name,guid,reject ? 4u : attrs,size,data);
    if (!last_write_status) {
        for (size_t i=0;i<size;++i) expected_readback[i]=((const uint8_t *)data)[i];
        awaiting_read=1;
    }
    return last_write_status;
}

static int admin(void *ctx) { (void)ctx; return role; }

static AP_STATUS prompt(void *ctx,W890_PROMPT which,uint8_t *dst,size_t capacity,size_t *length)
{
    (void)ctx;
    if (prompts>=8 || capacity<16 || !inputs[which]) return AP_BAD_ARGUMENT;
    sequence[prompts++]=which;
    if ((int)which==cancel) return AP_CANCELLED;
    for (size_t i=0;i<16;++i) dst[i]=inputs[which][i];
    *length=16;
    if ((int)which==revoke) role=0;
    return AP_OK;
}

static int input(uint8_t *dst)
{
    KEY key;
    for (size_t i=0;i<16;++i) {
        if (!vm_key(&vm,&key) || key.ch<0x20 || key.ch>0x7e) return 0;
        dst[i]=(uint8_t)key.ch;
    }
    return vm_key(&vm,&key) && key.ch=='\r';
}

static W890_PAGE setup_page(uint16_t form)
{
    W890_PAGE p={&setup_handle,&stock,form};
    return p;
}

#ifdef W890_SUBPAGE_0603
static const W890_GUID child={0xa5710603,0x7be5,0x46e1,{0xb8,0xc7,0x24,0x1d,0x36,0x29,0xa2,0x02}};
static W890_PAGE manage_page(void) { W890_PAGE p={&child_handle,&child,0x7001}; return p; }
#define CHANGE 0x70f4
#else
static W890_PAGE manage_page(void) { return setup_page(SAGE_SECURITY); }
#define CHANGE W890_SET_PASSWORD
#endif

static AP_STATUS action(uint16_t q)
{
    AP_STATUS status=AP_DENIED;
    prompts=0;
    return w890_enter_page(&policy,manage_page())==AP_OK &&
           w890_security_action(&policy,manage_page(),0,q,&status) ? status : AP_DENIED;
}

static int snapshot(uint8_t *record)
{
    size_t size=128;
    uint32_t attrs=0;
    return !vm.system->rt->get_variable(key_name,&key_guid,&attrs,&size,record) &&
           attrs==3 && size==128 && ap_record_valid(record,size);
}

static AP_STATUS visit(const uint8_t *answer)
{
    prompts=0;
    inputs[W890_UNLOCK]=answer;
    vm.milliseconds+=AP_RETRY_DELAY_MS+1;
    if (w890_enter_page(&policy,setup_page(SAGE_ADVANCED))!=AP_OK) return AP_DENIED;
    return w890_enter_page(&policy,setup_page(SAGE_TWEAKER));
}

typedef enum {
    VALID_INPUTS, WRONG_CURRENT, DIFFERENT_CONFIRM, REFUSE_WRITE
} INPUT_FAULT;

typedef struct {
    const char *marker;
    int session_role, cancel_at, revoke_after;
    INPUT_FAULT fault;
    AP_STATUS expected;
    size_t prompt_count;
} FAILED_CHANGE;

static const FAILED_CHANGE failed_changes[]={
    {"OK_REJECT_USER",2,-1,-1,VALID_INPUTS,AP_DENIED,0},
    {"OK_REJECT_UNKNOWN",0,-1,-1,VALID_INPUTS,AP_DENIED,0},
    {"OK_REJECT_WRONG_CURRENT",1,-1,-1,WRONG_CURRENT,AP_DENIED,3},
    {"OK_REJECT_MISMATCH",1,-1,-1,DIFFERENT_CONFIRM,AP_BAD_ARGUMENT,3},
    {"OK_ESC_CURRENT",1,W890_CURRENT,-1,VALID_INPUTS,AP_CANCELLED,1},
    {"OK_ESC_NEW",1,W890_NEW,-1,VALID_INPUTS,AP_CANCELLED,2},
    {"OK_ESC_CONFIRM",1,W890_CONFIRM,-1,VALID_INPUTS,AP_CANCELLED,3},
    {"OK_ROLE_LOST_AFTER_CURRENT",1,-1,W890_CURRENT,VALID_INPUTS,AP_DENIED,1},
    {"OK_ROLE_LOST_AFTER_CONFIRM",1,-1,W890_CONFIRM,VALID_INPUTS,AP_DENIED,3},
    {"OK_OVMF_REJECTED_WRITE",1,-1,-1,REFUSE_WRITE,AP_STORAGE_FAILED,3},
};

static int run(void)
{
    W890_SERVICES services={0};
    services.context=&vm;
    services.setup_hii_handle=&setup_handle;
    services.is_administrator=admin;
    services.read_masked=prompt;
    services.get_variable=get;
    services.set_variable=set;
    services.random_bytes=vm_entropy;
    services.clock_ms=vm_now;
#ifdef W890_SUBPAGE_0603
    services.child_hii_handle=&child_handle;
#else
    (void)child_handle;
#endif
    AP_STATUS init=w890_init(&policy,&services);
    uint8_t record[128], live[128];
    inputs[W890_CURRENT]=a; inputs[W890_NEW]=a; inputs[W890_CONFIRM]=a;
    if (init==AP_UNCONFIGURED) {
#ifdef W890_SUBPAGE_0603
        W890_EDIT edit={0};
        uint8_t sample=1;
        CHECK(DEFAULT, visit(0)==AP_OK && !prompts && !sets &&
              w890_prepare_edit(&policy,setup_page(SAGE_TWEAKER),1,&sample,1,&edit)==AP_OK &&
              w890_can_submit(&policy,setup_page(SAGE_TWEAKER),1,&sample,1,&edit));
        inputs[W890_CONFIRM]=b;
        CHECK(ENROLL_MISMATCH,action(CHANGE)==AP_BAD_ARGUMENT && !sets && !snapshot(live) && visit(0)==AP_OK);
        inputs[W890_CONFIRM]=a; cancel=W890_NEW;
        CHECK(ENROLL_ESC_NEW,action(CHANGE)==AP_CANCELLED && prompts==1 && !sets &&
              !snapshot(live) && visit(0)==AP_OK);
        cancel=W890_CONFIRM;
        CHECK(ENROLL_ESC_CONFIRM,action(CHANGE)==AP_CANCELLED && prompts==2 && !sets &&
              !snapshot(live) && visit(0)==AP_OK);
        cancel=-1;
#endif
        CHECK(ENROLLED_A,action(CHANGE)==AP_OK && prompts==2 && sequence[0]==W890_NEW &&
              sequence[1]==W890_CONFIRM && sets==1 && reads_after_set==1 && snapshot(record));
        CHECK(REENTER_A,visit(a)==AP_OK && prompts==1 &&
              w890_enter_page(&policy,setup_page(SAGE_SAMPLE_CHILD))==AP_OK && prompts==1);
        return 1;
    }
    CHECK(RECORD,init==AP_OK && snapshot(record));
    if (policy.core.mode==AP_MODE_DISABLED) {
        CHECK(CLEARED_BOOT,visit(0)==AP_OK && !prompts && !sets);
        return 1;
    }
    if (record[24]==2) {
        CHECK(COLD_A_REFUSED,visit(a)==AP_DENIED && prompts==1);
        CHECK(COLD_B_ACCEPTED,visit(b)==AP_OK && prompts==1 && !sets);
        inputs[W890_CURRENT]=a;
        CHECK(CLEAR_WRONG,action(W890_CLEAR_PASSWORD)==AP_DENIED && !sets);
        vm.milliseconds+=AP_RETRY_DELAY_MS+1;inputs[W890_CURRENT]=b;
        CHECK(CLEAR,action(W890_CLEAR_PASSWORD)==AP_OK && prompts==1 && sets==1 && reads_after_set==1 &&
              visit(0)==AP_OK && !prompts);
        return 1;
    }
    CHECK(EXISTING_A,record[24]==1 && visit(a)==AP_OK && prompts==1 && !sets);
    inputs[W890_NEW]=b;inputs[W890_CONFIRM]=b;
    for (size_t i=0;i<sizeof(failed_changes)/sizeof(failed_changes[0]);++i) {
        const FAILED_CHANGE *test=&failed_changes[i];
        unsigned before=sets;
        role=test->session_role;
        inputs[W890_CURRENT]=test->fault==WRONG_CURRENT ? b : a;
        inputs[W890_CONFIRM]=test->fault==DIFFERENT_CONFIRM ? a : b;
        cancel=test->cancel_at;
        revoke=test->revoke_after;
        reject=test->fault==REFUSE_WRITE;
        vm.milliseconds+=AP_RETRY_DELAY_MS+1;
        AP_STATUS result=action(CHANGE);
        CHECK(FAILURE_PRESERVES_A,result==test->expected && prompts==test->prompt_count &&
              (!reject || last_write_status==EFI_ERROR(2)) &&
              sets==before+(unsigned)reject && snapshot(live) && ap_constant_equal(live,record,128));
        role=1;revoke=-1;cancel=-1;reject=0;
        CHECK(FAILURE_REENTRY,visit(b)==AP_DENIED && visit(a)==AP_OK);
        vm_status(&vm,test->marker);
    }
    inputs[W890_CURRENT]=a;inputs[W890_CONFIRM]=b;
    unsigned before=sets, before_reads=reads_after_set;
    CHECK(ROTATE,action(CHANGE)==AP_OK && prompts==3 && sequence[0]==W890_CURRENT &&
          sequence[1]==W890_NEW && sequence[2]==W890_CONFIRM && sets==before+1 && reads_after_set==before_reads+1 &&
          snapshot(live) && live[24]==2 && !ap_constant_equal(live,record,128));
    CHECK(RELOCK,visit(a)==AP_DENIED && visit(b)==AP_OK);
    w890_end_browser(&policy);
    CHECK(SESSION_RELOCK,visit(a)==AP_DENIED && prompts==1 && visit(b)==AP_OK && prompts==1);
    return 1;
}

STATUS efi_main(void *image,SYSTEM *system)
{
    (void)image;
    if (!vm_selected() || !vm_start(&vm,system)) return EFI_ERROR(3);
    vm_status(&vm,"QA_INPUT_OLD"); int ok=input(a);
    if (ok) { vm_status(&vm,"QA_INPUT_NEW"); ok=input(b) && run(); }
    ap_secure_zero(a,sizeof(a)); ap_secure_zero(b,sizeof(b));
    vm_status(&vm,ok ? "QA_LIB_OK" : "QA_LIB_FAILED");
    vm_stop(&vm);
    return ok ? 0 : EFI_ERROR(7);
}

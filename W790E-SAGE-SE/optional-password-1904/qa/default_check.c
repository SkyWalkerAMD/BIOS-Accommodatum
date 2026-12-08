/* Windows host fixture. The storage adapter is compiled here so its private
 * read/persist functions can be used as the test instance's AP_ENV hooks. */
#include "services.c"

enum scenario {
    BLANK_ENTRY, FIRST_MISMATCH, ESC_NEW, ESC_CONFIRM, VALID_CLEARED,
    BAD_CHECKSUM, TRUNCATED, ACCESS_DENIED, BAD_ATTRIBUTES, EMPTY_SUCCESS,
    BUFFER_TOO_SMALL
};
struct observation {
    unsigned checks, read_calls, write_calls, key_reads, output_calls;
    unsigned current_prompts, new_prompts, confirm_prompts, mismatch_messages;
    unsigned cold_flags;
};

static enum scenario scenario;
static struct observation *seen;
static uint8_t variable[AP_RECORD_BYTES];
static int variable_present, bad_io;
static uint64_t *session_out;
static const uint8_t *input;
static size_t input_count, input_pos;
static ST table;
static BS bs;
static RT rt;
static INPUT keyboard;
static TEXTOUT console;

static int text_equal(const C16 *a, const C16 *b) {
    size_t n = c16len(a);
    return n == c16len(b) && !memcmp(a,b,n * sizeof(C16));
}

static int credential_address(const C16 *name, const GUID *guid) {
    static const GUID expected = {0x750e9d9d,0xf2d8,0x4e14,{0x9b,0x53,0x89,0x23,0xa7,0x19,0x04,0x61}};
    return text_equal(name,U("AiTweakerPassword1904")) && !memcmp(guid,&expected,sizeof(expected));
}

static ES EA get_variable(C16 *name, GUID *guid, uint32_t *attrs, UN *size, void *data) {
    ++seen->read_calls;
    if (!credential_address(name,guid) || !attrs || !size || !data || *size!=AP_RECORD_BYTES) {
        bad_io=1;
        return ERR(2);
    }
    if (!variable_present) return ERR(14);
    if (scenario==ACCESS_DENIED) return ERR(15);
    if (scenario==BUFFER_TOO_SMALL) { *size=AP_RECORD_BYTES+1; return ERR(5); }
    *attrs=scenario==BAD_ATTRIBUTES ? 7 : 3;
    if (scenario==EMPTY_SUCCESS) *size=0;
    if (scenario==TRUNCATED) *size=AP_RECORD_BYTES-1;
    memcpy(data,variable,*size);
    return 0;
}

static ES EA set_variable(C16 *name, GUID *guid, uint32_t attrs, UN size, void *data) {
    ++seen->write_calls;
    if (!credential_address(name,guid) || attrs!=3 || size!=sizeof(variable) || !data) {
        bad_io=1;
        return ERR(2);
    }
    memcpy(variable,data,size);
    variable_present=1;
    return 0;
}

static ES EA read_key(INPUT *self, KEY *key) {
    (void)self;
    ++seen->key_reads;
    if (input_pos==input_count) { bad_io=1; return ERR(7); }
    uint8_t value=input[input_pos++];
    if (scenario==ESC_NEW && value==0x1b) {
        key->scan=0x17;
        key->ch=0;
    } else {
        key->scan=0;
        key->ch=value;
    }
    return 0;
}

static ES EA output(TEXTOUT *self, C16 *text) {
    (void)self;
    ++seen->output_calls;
    if (text_equal(text,U("Current password: "))) ++seen->current_prompts;
    if (text_equal(text,U("New password: "))) ++seen->new_prompts;
    if (text_equal(text,U("Confirm password: "))) ++seen->confirm_prompts;
    if (text_equal(text,U("\r\nThe new passwords must match and contain at least 8 characters.\r\n")))
        ++seen->mismatch_messages;
    return 0;
}

static ES EA attribute(TEXTOUT *self, UN value) { (void)self; (void)value; return 0; }
static ES EA clear(TEXTOUT *self) { (void)self; return 0; }
static ES EA cursor(TEXTOUT *self, UN x, UN y) { (void)self; (void)x; (void)y; return 0; }
static ES EA enable(TEXTOUT *self, uint8_t value) { (void)self; (void)value; return 0; }
static ES EA locate(GUID *id, void *registration, void **out) {
    (void)id; (void)registration; *out=0; return ERR(14);
}
static int now(void *opaque, uint64_t *n) { (void)opaque; *n=100; return 0; }
static int EA at_application(void) { return 1; }
static int EA writable_token(void *p, UN size) { return p==session_out && size==sizeof(*session_out); }

/* The test instance owns one synthetic application-level browser session.
 * These hooks are confined to this test DLL. */
int verify_owner_caller(void *pc, unsigned op, uint64_t *out, uint64_t token, uint32_t depth) {
    return pc && ((op==1 && depth==0 && !token && out==session_out) ||
                  (op==2 && depth==1 && !out && token==*session_out));
}
int verify_owner_active(uint64_t token, uint32_t depth) {
    return session_out && depth==1 && token && token==*session_out;
}
int refresh_management_status(void) { return 1; }
void retry_management_status(void) { }

#define CHECK(test) do { ++seen->checks; if (!(test)) return __LINE__; } while (0)

__declspec(dllexport) int default_case(unsigned which, const uint8_t *keys, size_t count,
                                      struct observation *observed) {
    if (!observed || which>BUFFER_TOO_SMALL || (count&&!keys)) return __LINE__;
    scenario=(enum scenario)which;
    seen=observed;
    input=keys;
    input_count=count;
    variable_present=which>=VALID_CLEARED;
    if (variable_present) {
        memcpy(variable,"AITWKP01",8);
        variable[8]=1; variable[10]=128; variable[24]=1;
        ap_sha256(variable,96,variable+96);
        CHECK(ap_record_valid(variable,sizeof(variable)));
        if (scenario==BAD_CHECKSUM) variable[127]^=1;
    }

    rt.get_variable=get_variable; rt.set_variable=set_variable;
    bs.locate_protocol=locate;
    console.out=output; console.attribute=attribute; console.clear=clear;
    console.cursor=cursor; console.enable_cursor=enable;
    keyboard.read=read_key;
    table.rt=&rt; table.bs=&bs; table.out=&console; table.in=&keyboard;
    system_table=&table;
    persist_variable=rt.set_variable;
    AP_ENV env={0,read_record,persist_record,entropy,now};
    PROVIDER_HOST hooks={at_application,verify_owner_caller,verify_owner_active,writable_token,prompt};
    AP_STATUS init=provider_initialize(&env,&hooks);
    GATE_PROVIDER *p=&native_provider;
    uint64_t token=0;
    session_out=&token;
    seen->cold_flags=p->query(p);
    CHECK(seen->read_calls==1 && !bad_io);

    if (which>VALID_CLEARED) {
        CHECK(init==AP_CREDENTIAL_ERROR && password_core.mode==AP_MODE_FAULT);
        CHECK(seen->cold_flags==(PROVIDER_READY|PROVIDER_FAULT));
        CHECK(p->begin(p,&token)==ERR(15) && !token);
        CHECK(p->request(p)==ERR(15) && p->manage(p,0)==ERR(15));
        CHECK(!platform_session_owned() && !platform_can_enter());
        CHECK(seen->output_calls==0 && seen->key_reads==0 && seen->write_calls==0);
        return 0;
    }

    CHECK(init==(which==VALID_CLEARED?AP_OK:AP_UNCONFIGURED));
    CHECK(seen->cold_flags==(PROVIDER_READY|PROVIDER_DISABLED));
    CHECK(p->begin(p,&token)==0 && token && platform_session_owned());
    CHECK(p->request(p)==0 && ensure_unlocked() && platform_can_enter() && !password_core.unlocked);
    CHECK(!seen->output_calls && !seen->key_reads && !seen->write_calls);
    if (which==FIRST_MISMATCH || which==ESC_NEW || which==ESC_CONFIRM) {
        CHECK(p->manage(p,0)==ERR(15));
        CHECK(input_pos==input_count && !bad_io);
        CHECK(seen->new_prompts==1 && !seen->current_prompts);
        CHECK(seen->confirm_prompts==(which==ESC_NEW?0u:1u));
        CHECK(seen->mismatch_messages==(which==FIRST_MISMATCH?1u:0u));
        CHECK(password_core.mode==AP_MODE_UNCONFIGURED && !variable_present);
        uint8_t readback[AP_RECORD_BYTES];
        size_t size=99;
        CHECK(read_record(0,readback,sizeof(readback),&size)==AP_READ_NOT_FOUND && !size);
    }
    unsigned before_outputs=seen->output_calls, before_keys=seen->key_reads;
    p->leave_page(p);
    CHECK(p->request(p)==0 && platform_can_enter() && !password_core.unlocked);
    CHECK(p->end(p,token)==0 && !platform_session_owned());
    CHECK(p->begin(p,&token)==0 && p->request(p)==0 && platform_can_enter());
    CHECK(seen->output_calls==before_outputs && seen->key_reads==before_keys);
    CHECK(seen->write_calls==0 && !bad_io);
    return 0;
}

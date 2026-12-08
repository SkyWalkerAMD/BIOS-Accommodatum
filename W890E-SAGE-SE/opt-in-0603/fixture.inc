/* Test owner, keyboard and HII string service. Only the guest build supplies
 * backing_rt; every credential operation in that case uses OVMF pflash. */
static C16 labels[2][64];
static STRINGS strings;

static int language_slot(const char *lang)
{
    if (!memcmp(lang,"en-US",6)) return 0;
    if (!memcmp(lang,"zh-CN",6)) return 1;
    return -1;
}
static ES EA test_set_label(STRINGS *self, HANDLE handle, uint16_t id, char *lang, C16 *text, void *font)
{
    int index=language_slot(lang);
    if(self!=&strings || handle!=&hii || id!=0x140f || index<0 || font) return ERR(2);
    for(unsigned i=0;i<64;++i) { labels[index][i]=text[i]; if(!text[i]) return 0; }
    return ERR(2);
}
static ES EA test_get_label(STRINGS *self, const char *lang, HANDLE handle, uint16_t id, C16 *out, UN *n, void **font)
{
    int index=language_slot(lang);
    if(self!=&strings || handle!=&hii || id!=0x140f || index<0 || font) return ERR(2);
    UN len=0; while(len<64 && labels[index][len]) ++len;
    if(len==64 || *n<(len+1)*2) return ERR(5);
    *n=(len+1)*2; memcpy(out,labels[index],*n); return 0;
}
extern C16 *w890_password_label(uint32_t mode, const char *language);
static void bind_strings(void)
{
    strings.get_string=(void *)test_get_label; strings.set_string=test_set_label;
    publisher.binding.strings=&strings; publisher.binding.hii=&hii;
    publisher.tokens[0]=0x140f; publisher.previous_max_token=0x140e;
    publisher.language_count=2;
    memcpy(publisher.languages[0],"en-US",6); memcpy(publisher.languages[1],"zh-CN",6);
    for(unsigned i=0;i<2;++i)
        test_set_label(&strings,&hii,0x140f,publisher.languages[i],
                       w890_password_label(w890_password_core.mode,publisher.languages[i]),0);
}
__declspec(dllexport) const C16 *label_now(unsigned language) { return language<2 ? labels[language] : 0; }
__declspec(dllexport) void select_action(uint16_t id) { question=id; }
__declspec(dllexport) void delay_elapsed(void) { clock_ms += AP_RETRY_DELAY_MS; }
__declspec(dllexport) int storage_mode(void) { return (int)w890_password_core.mode; }
__declspec(dllexport) void use_pflash(RT *rt) { backing_rt=rt; }
extern int test_navigation(int, uint16_t);
__declspec(dllexport) int dispatch_navigation(int route, uint16_t form)
{
    nav_active=1;
    int allowed=test_navigation(route,form);
    nav_active=0;
    return allowed;
}

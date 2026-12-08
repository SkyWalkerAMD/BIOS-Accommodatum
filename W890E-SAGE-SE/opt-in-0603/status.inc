/* Included by the board's ConfigAccess bridge. Use the prompt token allocated
 * by the real HII publisher; never modify a factory string or the Forms package. */
#include "password_status.h"
C16 *w890_password_label(uint32_t mode, const char *language)
{
    int chinese = language && language[0] == 'z' && language[1] == 'h'
        && (language[2] == 0 || language[2] == '-');
    if (mode == AP_MODE_ENABLED)
        return chinese ? U("Ai Tweaker \u5bc6\u7801 [\u5df2\u8bbe\u7f6e]") : U("Ai Tweaker Password [Set]");
    if (mode == AP_MODE_UNCONFIGURED || mode == AP_MODE_DISABLED)
        return chinese ? U("Ai Tweaker \u5bc6\u7801 [\u672a\u8bbe\u7f6e]") : U("Ai Tweaker Password [Not set]");
    return chinese ? U("Ai Tweaker \u5bc6\u7801 [\u72b6\u6001\u672a\u77e5]") : U("Ai Tweaker Password [Unknown]");
}

static int status_ticket(MP_STATE *s)
{
    return s && mp_live(s) && s->stage == MP_PUBLISHED && s->management_busy &&
           (s->management_qid == W890_SET_QID || s->management_qid == W890_CLEAR_QID) &&
           s->tokens[0] > s->previous_max_token &&
           s->authority.management_valid(s->authority.context, s->management_ticket) && mp_identity(s, 1);
}

int w890_refresh_password_label(void)
{
    typedef ES (EA *GET_TEXT)(STRINGS *, const char *, HANDLE, uint16_t, C16 *, UN *, void **);
    MP_STATE *s = mp_current;
    if (!status_ticket(s) || !s->language_count || s->language_count > MP_MAX_LANGUAGES) return 0;
    for (unsigned i = 0; i < s->language_count; ++i) {
        if (!status_ticket(s)) return 0;
        C16 *label = w890_password_label(w890_password_core.mode, s->languages[i]);
        C16 saved[64];
        UN size = sizeof(saved), length = 0;
        while (label[length]) ++length;
        STRINGS *strings = s->binding.strings;
        ES status = strings->set_string(strings, s->binding.hii, s->tokens[0], s->languages[i], label, 0);
        if (FAILED(status) || !status_ticket(s)) return 0;
        status = ((GET_TEXT)strings->get_string)(strings, s->languages[i], s->binding.hii,
                                               s->tokens[0], saved, &size, 0);
        if (FAILED(status) || !status_ticket(s) || size != (length + 1) * sizeof(C16) ||
            memcmp(label, saved, size)) return 0;
    }
    return 1;
}


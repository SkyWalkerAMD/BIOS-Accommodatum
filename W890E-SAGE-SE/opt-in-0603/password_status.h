#ifndef W890_PASSWORD_STATUS_H
#define W890_PASSWORD_STATUS_H
/* Call with the validated runtime mode or with a live management ticket. */
C16 *w890_password_label(uint32_t mode, const char *language);
int w890_refresh_password_label(void);
#endif


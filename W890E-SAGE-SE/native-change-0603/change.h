/* Source interface for the resident W890E-SAGE SE 0603 Setup owner. */
#ifndef W890_NATIVE_CHANGE_H
#define W890_NATIVE_CHANGE_H
#include "menu_flow/menu.h"

typedef struct {
    CONFIG *owner;
    UN action;
    uint16_t question;
    uint8_t type;
    void *value;
    UN *request;
    HANDLE hii;
} W890_SETUP_REQUEST;

typedef ES (EA *W890_SETUP_HANDLER)(const W890_SETUP_REQUEST *);
typedef ES (EA *W890_SETUP_REGISTER)(uint16_t, W890_SETUP_HANDLER);

/* Read live data from the owning browser and authenticated platform session.
 * login is nonzero only for a current authenticated administrator. Its ID
 * changes across logout/relogin, even if the user and selected form match.
 * page contains the actual selected control and HII publication generation.
 * An owner without these authorities must leave this feature unregistered.
 */
typedef int (EA *W890_SETUP_VISIT)(void *, W890_MENU_PAGE *, uint64_t *login);

typedef struct {
    HII *database;
    BS *services;
    HANDLE hii;
    CONFIG *config;
    W890_SETUP_REGISTER install;
    W890_SETUP_VISIT visit;
    void *context;
} W890_SETUP_OWNER;

/* Single Setup owner, serialized at TPL_APPLICATION. Register after obtaining
 * the HII handle and before allowing the browser to enter the published form.
 * Retain the pointed-to protocols and context until boot services end.
 * Bind Runtime02 to the menu_flow owner guards from menu.h as on 0603.
 */
ES w890_register_password_change(const W890_SETUP_OWNER *source);
#endif

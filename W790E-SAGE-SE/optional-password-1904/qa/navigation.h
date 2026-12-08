#ifndef SAGE_OPTIONAL_QA_NAVIGATION_H
#define SAGE_OPTIONAL_QA_NAVIGATION_H
#include <stdint.h>

enum QA_PAGE {
    QA_MAIN,
    QA_SECURITY,
    QA_TWEAKER,
    QA_CHILD,
    QA_ADVANCED,
    QA_FAVORITES,
    QA_PAGE_COUNT
};

enum QA_ROUTE {
    QA_MENU,
    QA_TAB
};

/* Begin with an ordinary page selected in the test application's browser. */
void qa_nav_reset(enum QA_PAGE start);
int qa_nav_to(enum QA_PAGE target, enum QA_ROUTE route);
int qa_nav_tab(int direction);
int qa_nav_current(void);
int qa_nav_history_current(void);
int qa_nav_history_parent(void);
unsigned qa_nav_prompts(void);
void qa_nav_note_prompt(int operation);
void qa_nav_veto_next(void);
unsigned qa_nav_vetoes(void);
uint64_t qa_security_action(unsigned int action, unsigned short id, unsigned int *request);

#endif

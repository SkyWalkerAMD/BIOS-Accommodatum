#include "owner_api/change.h"

/* The archived A5709 target has no authenticated-login provider. The offline
 * build takes no identity assertion from a variable, test program or protocol. */
const W890_SETUP_OWNER *w890_0603_platform_owner(void)
{
    return 0;
}

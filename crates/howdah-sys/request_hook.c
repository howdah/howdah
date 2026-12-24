/* A callback at the start of every request, before PHP builds the input arrays
 * or parses a multipart body (design:
 * docs/superpowers/specs/2026-12-23-howdah-1.10-engine-guards-design.md, §3.1).
 *
 * It chains sapi_module.input_filter_init, which sapi_activate() calls last. RINIT
 * would be too late: a nested request's body has been parsed by then.
 *
 * One thing does come earlier: sapi_activate() itself reads the body of a POST
 * that is not multipart. howdah_set_before_read() covers that. */
#include "main/php.h"
#include "SAPI.h"

#include "howdah_sink.h"

static unsigned int (*howdah_rq_prev)(void) = NULL;
static void (*howdah_rq_cb)(void) = NULL;
static int howdah_rq_installed = 0;
static unsigned long howdah_rq_starts = 0;

static unsigned int howdah_input_filter_init(void) {
    /* The previous one first: it resets the state its input filter uses. */
    unsigned int r = howdah_rq_prev ? howdah_rq_prev() : 0;

    howdah_rq_starts++;
    if (howdah_rq_cb) {
        howdah_rq_cb();
    }
    return r;
}

unsigned long howdah_request_starts(void) {
    return howdah_rq_starts;
}

/* Call once at MINIT. A second call only refreshes the callback. */
void howdah_install_request_hook(void (*cb)(void)) {
    howdah_rq_cb = cb;
    if (howdah_rq_installed) {
        return;
    }
    howdah_rq_prev = sapi_module.input_filter_init;
    sapi_module.input_filter_init = howdah_input_filter_init;
    howdah_rq_installed = 1;
}

/* Called from MSHUTDOWN. Restores only if ours is still the installed one. */
void howdah_uninstall_request_hook(void) {
    if (howdah_rq_installed && sapi_module.input_filter_init == howdah_input_filter_init) {
        sapi_module.input_filter_init = howdah_rq_prev;
    }
    howdah_rq_prev = NULL;
    howdah_rq_cb = NULL;
    howdah_rq_installed = 0;
}

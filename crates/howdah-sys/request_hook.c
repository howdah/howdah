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
#include "main/php_variables.h" /* PARSE_STRING */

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

/* See howdah_sink.h. */
void howdah_probe_input_filter(void) {
    char *val;

    if (!sapi_module.input_filter) {
        return;
    }
    val = estrdup("127.0.0.1");
    /* The very call sapi_getenv() makes, so every filter is used to it. */
    sapi_module.input_filter(PARSE_STRING, (char *) "REMOTE_ADDR", &val, strlen(val), NULL);
    if (val) {
        efree(val);
    }
}

/* The body gate (design §4.3). PHP keeps the reader and the parser of the request
 * body it chose in SG(request_info).post_entry. For a multipart body, point that
 * at a copy whose parser asks the gate first. PHP's own table is not touched, so
 * it does not matter that mbstring replaces its entries, and request_parse_body()
 * looks the entry up again there and gets the original. */
static sapi_post_entry howdah_gate_entry;
static int (*howdah_gate_refuse)(void) = NULL;
static void (*howdah_gate_parse)(char *content_type_dup, void *arg) = NULL;

static SAPI_POST_HANDLER_FUNC(howdah_gate_handler) {
    if (howdah_gate_refuse()) {
        return; /* PHP goes on as if the body held no fields */
    }
    howdah_gate_parse(content_type_dup, arg);
}

/* See howdah_sink.h. */
int howdah_gate_arm(int (*refuse)(void)) {
    const sapi_post_entry *pe = SG(request_info).post_entry;

    /* Only the multipart entry has no reader: its parser reads the body itself. */
    if (!pe || pe->post_reader || !pe->post_handler) {
        return 0;
    }
    howdah_gate_entry = *pe;
    howdah_gate_parse = pe->post_handler;
    howdah_gate_refuse = refuse;
    howdah_gate_entry.post_handler = howdah_gate_handler;
    SG(request_info).post_entry = &howdah_gate_entry;
    return 1;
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

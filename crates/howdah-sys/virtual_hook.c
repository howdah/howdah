/* The aborted-include guard's hook on virtual() (design:
 * docs/superpowers/specs/2026-12-23-howdah-1.10-engine-guards-design.md, §3.2).
 *
 * virtual() is one of the apache2handler SAPI's functions. When the script it
 * includes is aborted, PHP's bailout sets EG(current_execute_data) to NULL,
 * nothing restores it, and virtual() still returns to its caller: the outer
 * script would go on with a corrupted VM stack (CVE-2026-150630).
 *
 * A call that started a nested request (xbithack, §3.1) is skipped: the end of
 * that request leaves the same NULL, and nothing was aborted. The nested
 * request is nested_request's business, and an operator who turned it off has
 * chosen to let such pages run.
 *
 * PHP 8.0 and later only. Before that, exit() takes the same jump as a fatal
 * error, so an ordinary include could not be told from an aborted one. */
#include "main/php.h"

#include "howdah_sink.h"

#if PHP_VERSION_ID >= 80000
static zif_handler howdah_virtual_orig = NULL;
static void (*howdah_virtual_aborted)(void) = NULL;

/* Nothing PHP-owned may be touched between the original's return and the
 * check, or after it has failed. */
static ZEND_NAMED_FUNCTION(howdah_virtual) {
    /* On the stack, so that each of several nested virtual() calls compares
     * against its own start. */
    unsigned long starts = howdah_request_starts();

    howdah_virtual_orig(INTERNAL_FUNCTION_PARAM_PASSTHRU);
    if (EG(current_execute_data) == NULL && howdah_request_starts() == starts) {
        howdah_virtual_aborted();
    }
}
#endif

int howdah_install_virtual_hook(void (*aborted)(void)) {
#if PHP_VERSION_ID >= 80000
    zend_function *f = zend_hash_str_find_ptr(CG(function_table), "virtual", sizeof("virtual") - 1);

    if (!f || f->type != ZEND_INTERNAL_FUNCTION) {
        return -1;
    }
    howdah_virtual_aborted = aborted;
    if (f->internal_function.handler != howdah_virtual) {
        howdah_virtual_orig = f->internal_function.handler;
        f->internal_function.handler = howdah_virtual;
    }
    return 1;
#else
    (void)aborted;
    return 0;
#endif
}

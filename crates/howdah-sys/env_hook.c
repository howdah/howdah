/* Layer 4 `risky_env`: PHP code setting an environment variable that changes
 * what a child process loads (LD_PRELOAD, OUTPUT_CHARSET, ...).
 *
 * This file owns the decide callback and the function-table swap of putenv (same
 * mechanism as file_hook.c). The command functions are swapped by sink_hook.c,
 * which calls howdah_env_check for their command text and for proc_open's
 * environment array.
 *
 * The C does no matching: which names are listed, the modes, the exceptions and
 * the log line are howdah-core's (howdah_behavior_check_env_at). On BLOCK putenv
 * returns false and the variable is not set.
 *
 * NTS only, like the rest of Howdah. */
#include "main/php.h"
#include "Zend/zend_API.h"

#include <stddef.h>

#include "howdah_sink.h"
#include "howdah_arg.h"
#include "howdah_swap.h"

howdah_env_decide_t howdah_g_env_decide = NULL;

typedef void (*howdah_zif)(INTERNAL_FUNCTION_PARAMETERS);
static howdah_zif howdah_orig_putenv = NULL;

int howdah_env_check(int kind, const char *func, size_t func_len, const char *data, size_t data_len) {
    return howdah_g_env_decide
        && howdah_g_env_decide(kind, func, func_len, data, data_len) == HOWDAH_ACTION_BLOCK;
}

static void howdah_hook_putenv(INTERNAL_FUNCTION_PARAMETERS) {
    int co = HOWDAH_COERCE(1); /* HOWDAH_COERCE_STR for a string too */
    if (co == HOWDAH_COERCE_ABORT) {
        return; /* PHP's conversion failed: the call does not run */
    }
    if (co == HOWDAH_COERCE_STR) {
#if PHP_VERSION_ID >= 70000
        zval *a = ZEND_CALL_ARG(execute_data, 1);
#else
        zval **pa, *a = NULL;
        if (zend_get_parameters_ex(1, &pa) == SUCCESS) {
            a = *pa;
        }
#endif
        if (a && Z_TYPE_P(a) == IS_STRING
            && howdah_env_check(HOWDAH_ENV_PUTENV, "putenv", sizeof("putenv") - 1,
                                Z_STRVAL_P(a), Z_STRLEN_P(a))) {
            RETVAL_FALSE;
            return; /* neutralize: do not call the original */
        }
    }
    howdah_orig_putenv(INTERNAL_FUNCTION_PARAM_PASSTHRU);
}

/* Set the callback and swap putenv, unless it is missing or disabled. Call at first RINIT
 * when the guard is armed. Idempotent: a second call refreshes the callback. */
void howdah_install_env_hook(howdah_env_decide_t cb) {
    zend_function *f = NULL;
    howdah_g_env_decide = cb;
    if (howdah_orig_putenv) {
        return;
    }
    /* PHP 5 hash keys include the trailing NUL, PHP 7/8 keys do not. */
#if PHP_VERSION_ID >= 70000
    f = (zend_function *)zend_hash_str_find_ptr(CG(function_table), "putenv", sizeof("putenv") - 1);
#else
    {
        TSRMLS_FETCH();
        if (zend_hash_find(CG(function_table), "putenv", sizeof("putenv"), (void **)&f) != SUCCESS) {
            f = NULL;
        }
    }
#endif
    if (howdah_can_swap(f)) {
        howdah_orig_putenv = f->internal_function.handler;
        f->internal_function.handler = howdah_hook_putenv;
    }
}

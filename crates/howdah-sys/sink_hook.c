/* Layer 3 sink hooks (productized from the proven spike; see the Layer-3 design
 * §9/§10.4). Installs a function-table handler swap over the dangerous
 * command/code-exec functions and `unserialize`, extracts the call's first
 * string argument, and asks Rust (`howdah-core` via the glue callback) for a
 * decision. On BLOCK it neutralizes the call the `disable_functions` way — sets
 * the return value false and returns without invoking the original, so the
 * dangerous operation never runs and the script continues (no mid-VM bailout).
 *
 * ABI: the PHP 5 vs 7/8 internal-function ABIs differ (hash-find key length,
 * argument access, handler signature); both are handled here with the real PHP
 * macros, which is why this lives in C (like `shim.c`) rather than in bindgen.
 * NTS only, like the rest of Howdah.
 *
 * Three mechanisms:
 *  - a function-table handler swap over the command/code-exec functions and
 *    `unserialize` (all PHP versions, always installed);
 *  - for include/require/eval, ONE of two, chosen at MINIT and installed only
 *    when something is armed that needs it (otherwise nothing is installed and
 *    OPcache JIT stays on):
 *    * a ZEND_INCLUDE_OR_EVAL user opcode handler (PHP 7.0+, `[sinks] hook =
 *      "opcode"`, the default when armed): full coverage, including files
 *      served from a warm opcache. On BLOCK the opcode is skipped (result set
 *      NULL, opline advanced). PHP's zend_jit_check_support() refuses to run
 *      the JIT alongside any user opcode handler, so this turns JIT off.
 *    * the global zend_compile_file / zend_compile_string pointer swap (all
 *      versions; the only mechanism on PHP 5.x, whose VM keeps opcode operands
 *      behind a static-inline accessor; `[sinks] hook = "compile"` on 7.0+).
 *      Invisible to the JIT check. Scoped to real runtime include/eval; an
 *      include served from a warm opcache is not compiled again and so is not
 *      re-inspected (see the block below).
 */
#include "main/php.h"
#include "main/php_ini.h"
#include "main/SAPI.h"
#include "Zend/zend_API.h"
#include "Zend/zend_compile.h"
#include "Zend/zend_execute.h"
#include "Zend/zend_extensions.h"

#include <string.h>
#include <strings.h>
#include <stddef.h>
#include <stdlib.h>

#include "howdah_sink.h"
#include "howdah_arg.h"
/* Sink ids (HOWDAH_SINK_*) and the decide ACTION code (HOWDAH_ACTION_BLOCK, an
 * action, not a sink id) come from howdah_sink.h — the single source of truth
 * mirroring howdah-core's ffi.rs. */

/* The glue callback: decides for one intercepted call. Returns 0/1/2. */
typedef int (*howdah_sink_decide_t)(int sink, const char *name, size_t name_len,
                                    const char *arg, size_t arg_len);
static howdah_sink_decide_t howdah_g_decide = NULL;

/* Layer-4 behavior callbacks (declared extern in howdah_sink.h). Defined here,
 * once, so both sink_hook.c and ssrf_hook.c share one set of pointers. NULL ⇒
 * that facet is unguarded (fail-open). Set by howdah_install_behavior_hooks. */
howdah_behavior_armed_t     howdah_g_behavior_armed     = NULL;
howdah_behavior_exec_dir_t  howdah_g_behavior_exec_dir  = NULL;
howdah_behavior_binary_t    howdah_g_behavior_binary    = NULL;
howdah_behavior_egress_t    howdah_g_behavior_egress    = NULL;
howdah_behavior_php_write_t howdah_g_behavior_php_write = NULL;
/* argv[0] of a proc_open array command (see howdah_sink.h). */
static howdah_behavior_binary_t howdah_g_behavior_binary_argv0 = NULL;

void howdah_set_behavior_binary_argv0(howdah_behavior_binary_t cb) {
    howdah_g_behavior_binary_argv0 = cb;
}

/* The currently-executing PHP script path, for the Layer-4 origin (the "caller"
 * of a binary/egress/php-write). PHP 5.x threads TSRMLS and returns `char *`;
 * PHP 7/8 take no args and return `const char *`. Spike-proven on 5.4/5.6/7.4/
 * 8.1/8.4. Never returns NULL in practice (PHP yields "[no active file]" when
 * nothing is executing); callers still guard before strlen. */
static const char *howdah_current_script(void) {
#if PHP_VERSION_ID >= 70000
    return zend_get_executed_filename();
#else
    TSRMLS_FETCH();
    return zend_get_executed_filename(TSRMLS_C);
#endif
}

/* The same capture, exported for the Rust glue (sink_filter / ssrf_filter):
 * the [[exceptions]] `script` facet must match exactly the path a Layer-4
 * finding is attributed to, so there is one origin function, not two. */
const char *howdah_sys_current_script(void) {
    return howdah_current_script();
}

/* The line of the call being made in that script, for the T5 file guards' log
 * line (`file:line`). zend_get_executed_lineno() has the same walk-to-the-user-
 * frame semantics as zend_get_executed_filename(); 5.x threads TSRMLS. */
unsigned int howdah_sys_current_line(void) {
#if PHP_VERSION_ID >= 70000
    return (unsigned int)zend_get_executed_lineno();
#else
    TSRMLS_FETCH();
    return (unsigned int)zend_get_executed_lineno(TSRMLS_C);
#endif
}

typedef void (*howdah_zif)(INTERNAL_FUNCTION_PARAMETERS);

/* Read the call's first argument as a string into (p,len); ok=1 on success.
 * `execute_data` is in scope inside the handler on PHP 7/8; PHP 5 uses
 * zend_get_parameters_ex with the handler's threaded TSRMLS. A non-string
 * first arg leaves ok=0; the trampoline then lets PHP coerce it once
 * (howdah_arg.h) and reads again. */
#if PHP_VERSION_ID >= 70000
#define HOWDAH_ARG1_STR(p, len, ok)                                            \
    do {                                                                       \
        (ok) = 0;                                                              \
        if (ZEND_NUM_ARGS() >= 1) {                                            \
            zval *_a = ZEND_CALL_ARG(execute_data, 1);                         \
            if (_a && Z_TYPE_P(_a) == IS_STRING) {                             \
                (p) = Z_STRVAL_P(_a);                                          \
                (len) = Z_STRLEN_P(_a);                                        \
                (ok) = 1;                                                      \
            }                                                                  \
        }                                                                      \
    } while (0)
#else
#define HOWDAH_ARG1_STR(p, len, ok)                                            \
    do {                                                                       \
        zval **_a;                                                             \
        (ok) = 0;                                                              \
        if (ZEND_NUM_ARGS() >= 1 && zend_get_parameters_ex(1, &_a) == SUCCESS  \
            && Z_TYPE_PP(_a) == IS_STRING) {                                   \
            (p) = Z_STRVAL_PP(_a);                                             \
            (len) = Z_STRLEN_PP(_a);                                           \
            (ok) = 1;                                                          \
        }                                                                      \
    } while (0)
#endif

/* Define a saved-original slot and a trampoline for one hooked function.
 * `pre` runs first (proc_open's array form branches away there); `coerce` is
 * the expression that turns a non-string first argument into the string PHP
 * will use (HOWDAH_COERCE(1) wherever PHP's parameter parsing does it). What
 * the coercion leaves alone (NULL, an array, a strict_types caller, an object
 * PHP cannot convert) is chained as before: PHP reads it as "" or rejects it.
 * `env_refused` is 1 when the call's environment argument must be refused
 * (proc_open only; 0 for the others). */
#define HOWDAH_DEFINE_SINK(cname, phpname, sinkid)                             \
    HOWDAH_DEFINE_SINK_EX(cname, phpname, sinkid, (void)0, HOWDAH_COERCE(1), 0)
#define HOWDAH_DEFINE_SINK_EX(cname, phpname, sinkid, pre, coerce, env_refused) \
    static howdah_zif howdah_orig_##cname = NULL;                             \
    static void howdah_hook_##cname(INTERNAL_FUNCTION_PARAMETERS) {           \
        const char *arg = NULL;                                              \
        size_t arglen = 0;                                                   \
        int ok = 0;                                                          \
        pre;                                                                 \
        HOWDAH_ARG1_STR(arg, arglen, ok);                                   \
        if (!ok) {                                                           \
            int _co = (coerce);                                              \
            if (_co == HOWDAH_COERCE_ABORT) {                                \
                return; /* PHP's conversion failed: the call does not run */ \
            }                                                                \
            if (_co == HOWDAH_COERCE_STR) {                                  \
                HOWDAH_ARG1_STR(arg, arglen, ok);                           \
            }                                                                \
        }                                                                    \
        if (ok && howdah_g_decide) {                                         \
            int d = howdah_g_decide((sinkid), (phpname), sizeof(phpname) - 1, \
                                    arg, arglen);                            \
            if (d == HOWDAH_ACTION_BLOCK) {                                    \
                RETVAL_FALSE;                                                \
                return; /* neutralize: do not call the original */          \
            }                                                               \
        }                                                                   \
        /* Layer-4 (additive): on command-exec sinks only, after the Layer-3  \
         * decide, ask the behavior glue whether this caller spawning this     \
         * program is a post-breach binary. arg1 is the program/command — the  \
         * same string the sink decide inspected. Final action is max(sink,    \
         * behavior); a sink BLOCK already returned above, so here only a       \
         * behavior BLOCK can still neutralize. Not for unserialize. */         \
        if ((sinkid) == HOWDAH_SINK_COMMAND_EXEC && ok                       \
            && howdah_g_behavior_armed && howdah_g_behavior_binary           \
            && howdah_g_behavior_armed(NULL, HOWDAH_BEHAVIOR_BINARY)) {      \
            const char *_org = howdah_current_script();                      \
            int _bd = howdah_g_behavior_binary(NULL, _org,                   \
                          _org ? strlen(_org) : 0, arg, arglen);            \
            if (_bd == HOWDAH_ACTION_BLOCK) {                                 \
                RETVAL_FALSE;                                                \
                return;                                                     \
            }                                                               \
        }                                                                   \
        /* Layer-4 risky_env: the command text, then proc_open's array. */   \
        if (((sinkid) == HOWDAH_SINK_COMMAND_EXEC && ok                      \
             && howdah_env_check(HOWDAH_ENV_COMMAND, (phpname),              \
                                 sizeof(phpname) - 1, arg, arglen))          \
            || (env_refused)) {                                              \
            RETVAL_FALSE;                                                    \
            return;                                                         \
        }                                                                   \
        howdah_orig_##cname(INTERNAL_FUNCTION_PARAM_PASSTHRU);              \
    }

/* command/code execution sinks (first string arg is the command) + unserialize
 * (first string arg is the serialized payload). */
HOWDAH_DEFINE_SINK(system, "system", HOWDAH_SINK_COMMAND_EXEC)
HOWDAH_DEFINE_SINK(exec, "exec", HOWDAH_SINK_COMMAND_EXEC)
HOWDAH_DEFINE_SINK(shell_exec, "shell_exec", HOWDAH_SINK_COMMAND_EXEC)
HOWDAH_DEFINE_SINK(passthru, "passthru", HOWDAH_SINK_COMMAND_EXEC)
HOWDAH_DEFINE_SINK(popen, "popen", HOWDAH_SINK_COMMAND_EXEC)

/* ---- proc_open ------------------------------------------------------------
 * The string form is a sink like the others. Two things are its own:
 *
 *  - PHP 7.4 alone does not parse the command as a string parameter: it takes
 *    any zval and runs convert_to_string() on it (no strict_types check, and a
 *    resource becomes "Resource id #N"). The coercion below mirrors that.
 *  - PHP 7.4+ accepts an ARRAY: argv, run directly with no shell. PHP turns
 *    each element into a string (zval_get_string / zval_try_get_string) on a
 *    temporary, so the guard cannot wait for PHP's result. It converts the
 *    non-string elements itself, once, with the same routine, into the
 *    CALLEE's copy of the array (separated first, so the caller's array is
 *    never written); PHP then finds strings and converts nothing. The values
 *    it replaced are kept alive until the call returns, so a destructor runs
 *    no earlier than it would have.
 *
 * At most HOWDAH_ARGV_MAX_ELEMS elements and HOWDAH_ARGV_MAX_BYTES bytes are
 * looked at; an element is read up to its first NUL (PHP refuses a command
 * element that contains one). Past either bound the command is marked
 * truncated and the core fails closed on it (see sinks::argv_allowed). */
static howdah_zif howdah_orig_proc_open;

/* ---- proc_open's environment (argument 5) for risky_env --------------------
 * Read only: the caller's array is neither converted nor changed. */
#define HOWDAH_ENV_MAX_ENTRIES 1024
#define HOWDAH_ENV_NAME_MAX    64 /* longer than any listed name */

static int howdah_env_same(const char *own, const char *val, size_t val_len) {
    return own && strlen(own) == val_len && memcmp(own, val, val_len) == 0;
}

/* 1 iff variable `name` already has this value where PHP's getenv() looks: the
 * web server's variables for this request (FastCGI parameters, Apache's SetEnv),
 * then the process environment. sapi_getenv() is not used for the first: it
 * copies the value and runs it through input_filter, which Howdah hooks. */
static int howdah_env_unchanged(const char *name, size_t name_len, const char *val, size_t val_len) {
    if (sapi_module.getenv) {
#if PHP_VERSION_ID >= 70000
        const char *own = sapi_module.getenv((char *)name, name_len);
#else
        TSRMLS_FETCH();
        const char *own = sapi_module.getenv((char *)name, name_len TSRMLS_CC);
#endif
        if (howdah_env_same(own, val, val_len)) {
            return 1;
        }
    }
    return howdah_env_same(getenv(name), val, val_len);
}

/* One entry of the array as PHP passes it on: `key=val`, or `val` alone when
 * there is no key (an integer or empty one). `val` is "" for the values PHP turns
 * into "" (null, false) and NULL for any other non-string; both are
 * NUL-terminated. The variable's name ends at the first '=',
 * even inside the key. An entry that changes nothing is skipped:
 * libraries often pass the whole environment on. 1 iff the call must be refused. */
static int howdah_env_entry_refused(const char *key, size_t key_len,
                                    const char *val, size_t val_len) {
    char name[HOWDAH_ENV_NAME_MAX];
    size_t n;
    if (val && val_len == 0) {
        return 0; /* PHP leaves an empty entry out */
    }
    if (key && key_len > 0) {
        n = strcspn(key, "=");
        if (n >= sizeof(name)) {
            return 0;
        }
        memcpy(name, key, n);
        if (n != key_len) {
            val = NULL; /* the rest of the key is part of the value: changed */
        }
    } else {
        if (!val) {
            return 0; /* no name to be had without converting it */
        }
        n = strcspn(val, "=");
        if (n >= sizeof(name) || val[n] != '=') {
            return 0;
        }
        memcpy(name, val, n);
        val += n + 1;
        val_len -= n + 1;
    }
    name[n] = '\0';
    if (val && howdah_env_unchanged(name, n, val, val_len)) {
        return 0;
    }
    return howdah_env_check(HOWDAH_ENV_PROC, "proc_open", sizeof("proc_open") - 1, name, n);
}

/* 1 iff proc_open's environment argument must be refused. */
static int howdah_proc_open_env_refused(INTERNAL_FUNCTION_PARAMETERS) {
    int seen = 0;
    if (!howdah_g_env_decide || ZEND_NUM_ARGS() < 5) {
        return 0;
    }
#if PHP_VERSION_ID >= 70000
    {
        zval *env = ZEND_CALL_ARG(execute_data, 5);
        zval *v;
        zend_string *key;
        ZVAL_DEREF(env);
        if (Z_TYPE_P(env) != IS_ARRAY) {
            return 0;
        }
        ZEND_HASH_FOREACH_STR_KEY_VAL_IND(Z_ARRVAL_P(env), key, v) {
            const char *val = NULL;
            size_t val_len = 0;
            if (seen++ >= HOWDAH_ENV_MAX_ENTRIES) {
                break;
            }
            ZVAL_DEREF(v);
            if (Z_TYPE_P(v) == IS_STRING) {
                val = Z_STRVAL_P(v);
                val_len = Z_STRLEN_P(v);
            } else if (Z_TYPE_P(v) == IS_NULL || Z_TYPE_P(v) == IS_FALSE) {
                val = "";
            }
            if (howdah_env_entry_refused(key ? ZSTR_VAL(key) : NULL, key ? ZSTR_LEN(key) : 0,
                                         val, val_len)) {
                return 1;
            }
        } ZEND_HASH_FOREACH_END();
    }
#else
    {
        zval **args[5], **v;
        HashTable *ht;
        HashPosition pos;
        if (zend_get_parameters_array_ex(5, args) != SUCCESS || Z_TYPE_PP(args[4]) != IS_ARRAY) {
            return 0;
        }
        ht = Z_ARRVAL_PP(args[4]);
        for (zend_hash_internal_pointer_reset_ex(ht, &pos);
             seen++ < HOWDAH_ENV_MAX_ENTRIES
             && zend_hash_get_current_data_ex(ht, (void **)&v, &pos) == SUCCESS;
             zend_hash_move_forward_ex(ht, &pos)) {
            char *key = NULL;
            uint key_len = 0; /* counts the trailing NUL */
            ulong idx;
            const char *val = NULL;
            size_t val_len = 0;
            if (Z_TYPE_PP(v) == IS_STRING) {
                val = Z_STRVAL_PP(v);
                val_len = (size_t)Z_STRLEN_PP(v);
            } else if (Z_TYPE_PP(v) == IS_NULL || (Z_TYPE_PP(v) == IS_BOOL && !Z_BVAL_PP(v))) {
                val = "";
            }
            if (zend_hash_get_current_key_ex(ht, &key, &key_len, &idx, 0, &pos) != HASH_KEY_IS_STRING) {
                key = NULL;
                key_len = 1;
            }
            if (howdah_env_entry_refused(key, key_len - 1, val, val_len)) {
                return 1;
            }
        }
    }
#endif
    return 0;
}

#if PHP_VERSION_ID >= 70400 && PHP_VERSION_ID < 80000
static int howdah_proc_open_coerce74(zend_execute_data *execute_data) {
    zval *a;
    if (ZEND_NUM_ARGS() < 1) {
        return HOWDAH_COERCE_NONE;
    }
    a = ZEND_CALL_ARG(execute_data, 1);
    switch (Z_TYPE_P(a)) {
        case IS_STRING:
            return HOWDAH_COERCE_STR;
        case IS_FALSE:
        case IS_TRUE:
        case IS_LONG:
        case IS_DOUBLE:
        case IS_OBJECT:
        case IS_RESOURCE:
            return try_convert_to_string(a) ? HOWDAH_COERCE_STR : HOWDAH_COERCE_ABORT;
        default: /* undef, null (PHP runs a blank command), reference */
            return HOWDAH_COERCE_NONE;
    }
}
# define HOWDAH_PROC_OPEN_COERCE howdah_proc_open_coerce74(execute_data)
#else
# define HOWDAH_PROC_OPEN_COERCE HOWDAH_COERCE(1)
#endif

#if PHP_VERSION_ID >= 70400
static char howdah_g_argv_buf[HOWDAH_ARGV_MAX_BYTES];

static void howdah_hook_proc_open_argv(INTERNAL_FUNCTION_PARAMETERS) {
    zval *a = ZEND_CALL_ARG(execute_data, 1);
    zval held[HOWDAH_ARGV_MAX_ELEMS];
    zval *v;
    uint32_t nheld = 0, seen = 0, i;
    size_t len = 1, argv0_len = 0;
    int need = 0, odd = 0, failed = 0, truncated = 0, block = 0;

    if ((!howdah_g_decide && !howdah_g_behavior_armed && !howdah_g_env_decide)
        || zend_hash_num_elements(Z_ARRVAL_P(a)) == 0) {
        /* Disarmed, or an empty array (PHP refuses it): nothing to judge. */
        howdah_orig_proc_open(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }
    /* Pass 1, read only: is there anything to convert in the part we look at? */
    ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(a), v) {
        if (seen++ >= HOWDAH_ARGV_MAX_ELEMS) {
            break;
        }
        if (Z_TYPE_P(v) == IS_INDIRECT) {
            odd = 1; /* a symbol table, not a list: only the environment is judged */
            break;
        }
        ZVAL_DEREF(v);
        if (Z_TYPE_P(v) != IS_STRING) {
            need = 1;
        }
    } ZEND_HASH_FOREACH_END();
    if (odd) {
        if (howdah_proc_open_env_refused(INTERNAL_FUNCTION_PARAM_PASSTHRU)) {
            RETVAL_FALSE;
            return;
        }
        howdah_orig_proc_open(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }
    if (need) {
        /* Pass 2: PHP's conversion, once, into the callee's own array. */
        SEPARATE_ARRAY(a);
        seen = 0;
        ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(a), v) {
            zval *d = v;
            zend_string *s;
            if (seen++ >= HOWDAH_ARGV_MAX_ELEMS) {
                break;
            }
            ZVAL_DEREF(d);
            if (Z_TYPE_P(d) == IS_STRING) {
                continue;
            }
            s = zval_try_get_string(d);
            if (!s) {
                failed = 1; /* exception pending: PHP would not spawn either */
                break;
            }
            ZVAL_COPY_VALUE(&held[nheld], v);
            nheld++;
            ZVAL_STR(v, s);
        } ZEND_HASH_FOREACH_END();
    }
    if (!failed) {
        /* Pack: flag byte, then each element + NUL. Strings only from here. */
        seen = 0;
        ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(a), v) {
            size_t l, room;
            if (seen >= HOWDAH_ARGV_MAX_ELEMS) {
                truncated = 1;
                break;
            }
            ZVAL_DEREF(v);
            if (Z_TYPE_P(v) != IS_STRING) {
                truncated = 1; /* cannot happen after pass 2; never read it */
                break;
            }
            if (len + 1 >= HOWDAH_ARGV_MAX_BYTES) {
                /* The buffer is full (an earlier element fitted exactly):
                 * there is no room for even a terminator. Without this test
                 * `room` below would wrap around and the copy would run past
                 * the buffer. */
                truncated = 1;
                break;
            }
            l = strnlen(Z_STRVAL_P(v), Z_STRLEN_P(v));
            room = HOWDAH_ARGV_MAX_BYTES - len - 1;
            if (l > room) {
                /* Over the byte bound: keep the head of this element, so a
                 * `prefix *` allow pattern still sees where the command
                 * starts, and stop. */
                truncated = 1;
                l = room;
                if (l == 0 && seen > 0) {
                    break;
                }
            }
            memcpy(howdah_g_argv_buf + len, Z_STRVAL_P(v), l);
            len += l;
            howdah_g_argv_buf[len++] = '\0';
            if (seen == 0) {
                argv0_len = l;
            }
            seen++;
            if (truncated) {
                break;
            }
        } ZEND_HASH_FOREACH_END();
        howdah_g_argv_buf[0] = truncated ? HOWDAH_ARGV_FLAG_TRUNCATED : 0;
        if (seen > 0) {
            if (howdah_g_decide
                && howdah_g_decide(HOWDAH_SINK_COMMAND_ARGV, "proc_open", sizeof("proc_open") - 1,
                                   howdah_g_argv_buf, len) == HOWDAH_ACTION_BLOCK) {
                block = 1;
            }
            /* Layer-4 expected-binaries facet: the program is argv[0]. */
            if (!block && howdah_g_behavior_armed
                && (howdah_g_behavior_binary_argv0 || howdah_g_behavior_binary)
                && howdah_g_behavior_armed(NULL, HOWDAH_BEHAVIOR_BINARY)) {
                howdah_behavior_binary_t cb = howdah_g_behavior_binary_argv0
                    ? howdah_g_behavior_binary_argv0 : howdah_g_behavior_binary;
                const char *org = howdah_current_script();
                if (cb(NULL, org, org ? strlen(org) : 0, howdah_g_argv_buf + 1, argv0_len)
                    == HOWDAH_ACTION_BLOCK) {
                    block = 1;
                }
            }
            /* Layer-4 risky_env: the elements, without the flag byte. */
            if (!block && howdah_env_check(HOWDAH_ENV_COMMAND, "proc_open", sizeof("proc_open") - 1,
                                           howdah_g_argv_buf + 1, len - 1)) {
                block = 1;
            }
        }
        if (!block && howdah_proc_open_env_refused(INTERNAL_FUNCTION_PARAM_PASSTHRU)) {
            block = 1;
        }
        if (block) {
            RETVAL_FALSE; /* neutralize: do not call the original */
        } else {
            howdah_orig_proc_open(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        }
    }
    for (i = 0; i < nheld; i++) {
        zval_ptr_dtor(&held[i]);
    }
}
# define HOWDAH_PROC_OPEN_PRE                                                  \
    if (ZEND_NUM_ARGS() >= 1                                                   \
        && Z_TYPE_P(ZEND_CALL_ARG(execute_data, 1)) == IS_ARRAY) {             \
        howdah_hook_proc_open_argv(INTERNAL_FUNCTION_PARAM_PASSTHRU);          \
        return;                                                                \
    }
#else
# define HOWDAH_PROC_OPEN_PRE (void)0
#endif

HOWDAH_DEFINE_SINK_EX(proc_open, "proc_open", HOWDAH_SINK_COMMAND_EXEC,
                      HOWDAH_PROC_OPEN_PRE, HOWDAH_PROC_OPEN_COERCE,
                      howdah_proc_open_env_refused(INTERNAL_FUNCTION_PARAM_PASSTHRU))
HOWDAH_DEFINE_SINK(unserialize, "unserialize", HOWDAH_SINK_UNSERIALIZE)

/* Look up `phpname` in the function table and swap its handler, saving the
 * original. PHP 5 hash keys include the trailing NUL (sizeof); PHP 7/8 do not
 * (sizeof-1). A function that is absent or not internal is skipped. */
#if PHP_VERSION_ID >= 70000
#define HOWDAH_INSTALL_SINK(cname, phpname)                                    \
    do {                                                                       \
        zend_function *_f = (zend_function *)zend_hash_str_find_ptr(            \
            CG(function_table), (phpname), sizeof(phpname) - 1);               \
        if (_f && _f->type == ZEND_INTERNAL_FUNCTION) {                        \
            howdah_orig_##cname = _f->internal_function.handler;               \
            _f->internal_function.handler = howdah_hook_##cname;               \
        }                                                                      \
    } while (0)
#else
#define HOWDAH_INSTALL_SINK(cname, phpname)                                    \
    do {                                                                       \
        zend_function *_f = NULL;                                              \
        if (zend_hash_find(CG(function_table), (phpname), sizeof(phpname),     \
                           (void **)&_f) == SUCCESS                            \
            && _f && _f->type == ZEND_INTERNAL_FUNCTION) {                     \
            howdah_orig_##cname = _f->internal_function.handler;               \
            _f->internal_function.handler = howdah_hook_##cname;               \
        }                                                                      \
    } while (0)
#endif

#if PHP_VERSION_ID >= 70000
/* ---- include/require/eval: ZEND_INCLUDE_OR_EVAL user opcode handler (7.0+) ----
 * op1 is the filename (include/require) or the code (eval). Read it as a string,
 * classify via extended_value, and ask the glue. On BLOCK, skip the opcode: set
 * its result NULL (if used) and advance the instruction pointer, so the
 * include/eval never runs and the VM continues.
 *
 * A NON-STRING operand (`include $obj`, `eval($n)`) is not judged here. The VM
 * converts it on a temporary inside its own handler, so reading it here would
 * mean converting it a second time (__toString twice), and there is no slot to
 * write a coerced copy into: a CV operand is the script's own variable. The
 * handler instead marks the opcode as PENDING and dispatches; the VM converts
 * the operand once and hands the resulting string to zend_compile_string /
 * zend_compile_file, where the compile hooks below (installed beside this
 * handler for exactly this) judge it. See howdah_ie_compile_judges. A
 * REFERENCE to a string (`global $p; include $p;`) is a string: it is read
 * through and judged here. */
static const zend_execute_data *howdah_g_ie_pending_ex = NULL;
static const zend_op *howdah_g_ie_pending_op = NULL;
/* What howdah_install_include_eval_hook installed: 0 none, 1 this opcode
 * handler (compile hooks act on pending operands only), 2 the compile hooks. */
static int howdah_g_ie_mech = 0;

static zval *howdah_op1_zval(zend_execute_data *execute_data) {
    const zend_op *opline = EX(opline);
    switch (opline->op1_type) {
        case IS_CONST:
#if PHP_VERSION_ID >= 70300
            return RT_CONSTANT(opline, opline->op1);
#else
            return EX_CONSTANT(opline->op1);
#endif
        case IS_CV:
        case IS_VAR:
        case IS_TMP_VAR:
            return EX_VAR(opline->op1.var);
        default:
            return NULL;
    }
}

static int howdah_include_or_eval(zend_execute_data *execute_data) {
    const zend_op *opline = EX(opline);
    int is_eval = (opline->extended_value == ZEND_EVAL);
    zval *v;
    int block = 0;
    /* Fully disarmed (no Layer-3 decide and no Layer-4 behavior): fast-path out
     * before touching the operand. */
    if (!howdah_g_decide && !howdah_g_behavior_armed) {
        return ZEND_USER_OPCODE_DISPATCH;
    }
    /* This frame is starting a new include/eval: an older mark on it is stale
     * (its include never reached the compiler: a missing file, an _once repeat,
     * a warm-opcache hit). */
    if (howdah_g_ie_pending_ex == execute_data) {
        howdah_g_ie_pending_ex = NULL;
    }
    v = howdah_op1_zval(execute_data);
    if (!v) {
        return ZEND_USER_OPCODE_DISPATCH;
    }
    ZVAL_DEREF(v);
    if (Z_TYPE_P(v) != IS_STRING) {
        /* Judged at compile time, on the string the VM produces. */
        howdah_g_ie_pending_ex = execute_data;
        howdah_g_ie_pending_op = opline;
        return ZEND_USER_OPCODE_DISPATCH;
    }
    if (howdah_g_decide) {
        int sink = is_eval ? HOWDAH_SINK_EVAL : HOWDAH_SINK_INCLUDE;
        const char *name = is_eval ? "eval" : "include";
        if (howdah_g_decide(sink, name, strlen(name), Z_STRVAL_P(v), Z_STRLEN_P(v))
            == HOWDAH_ACTION_BLOCK) {
            block = 1;
        }
    }
    /* Layer-4 exec-dir (Ruling 3, 7.0+ included-file case): best-effort check of
     * the include operand path against the deny_exec_dirs policy, alongside the
     * Layer-3 include decide. String operand only — a variable/computed path is
     * not resolved here (documented limitation); the RINIT main-script check is
     * the primary control. Not applicable to eval (no file path). */
    if (!block && !is_eval && howdah_g_behavior_exec_dir && howdah_g_behavior_armed
        && howdah_g_behavior_armed(NULL, HOWDAH_BEHAVIOR_EXEC_DIR)
        && howdah_g_behavior_exec_dir(NULL, Z_STRVAL_P(v), Z_STRLEN_P(v))
           == HOWDAH_ACTION_BLOCK) {
        block = 1;
    }
    if (block) {
        /* Free a computed op1 (IS_TMP_VAR/IS_VAR, e.g. `include $a.$b`) that
         * the skipped opcode would otherwise have freed — avoids a bounded
         * per-blocked-call leak. CV/CONST operands own nothing to free. */
        if (opline->op1_type & (IS_TMP_VAR | IS_VAR)) {
            zval_ptr_dtor_nogc(EX_VAR(opline->op1.var));
        }
        if (opline->result_type != IS_UNUSED) {
            ZVAL_NULL(EX_VAR(opline->result.var));
        }
        EX(opline) = opline + 1; /* skip the include/eval */
        return ZEND_USER_OPCODE_CONTINUE;
    }
    return ZEND_USER_OPCODE_DISPATCH;
}
#endif

/* ---- include/require/eval: compile-pointer swap (all versions) ----
 * Spike-proven on 5.6 (the only mechanism on 5.x) and, since the JIT fix, the
 * `[sinks] hook = "compile"` choice on 7.0+. We swap the global
 * zend_compile_file/zend_compile_string pointers. BLOCK = return NULL (no
 * compile): include -> false, require does NOT fatal (the require fatal lives
 * in the opcode's open step, not the compile step), eval -> false. On 7/8 the
 * ZEND_INCLUDE_OR_EVAL handler turns a NULL op_array (with no exception) into a
 * false result and continues, the same as 5.x.
 *
 * WHY IT IS JIT-COMPATIBLE: opcache's zend_jit_check_support() refuses to run
 * the JIT when any user opcode handler is set (or zend_execute_ex is replaced).
 * It does not look at the compile pointers, so this mechanism leaves JIT on.
 *
 * SCOPING (critical): these pointers are ALSO used for the main script,
 * auto_prepend/append_file, create_function, assert("..."), preg /e and CLI -r.
 * Verified on 5.6.40 and re-verified on 7.4/8.1/8.3 by lab/integration/jit.sh:
 *  - the main script is compiled via zend_compile_file(h, ZEND_INCLUDE) too, so
 *    `type` alone cannot tell it apart; but at that point nothing is executing:
 *    EG(current_execute_data) == NULL. A runtime include/require(_once) is always
 *    called from inside the VM, so current_execute_data != NULL.
 *  - eval passes the description "<file>(<line>) : eval()'d code" (built by
 *    zend_make_compiled_string_description), NOT the bare literal; so we match
 *    the " : eval()'d code" SUFFIX. create_function, assert, preg /e and -r use
 *    different descriptions.
 *
 * OPCACHE CAVEAT: with opcache, an already-cached file is served without calling
 * zend_compile_file, so include guarding only sees the FIRST compile of a file
 * (cache misses). eval is never cached and is always seen. (opcache swaps
 * zend_compile_file at zend-extension startup, AFTER module MINIT, so it saves
 * our hook as its "original" and calls it on every miss.) */
#if PHP_VERSION_ID >= 80100
# define HOWDAH_FH_NAME(fh) ((fh)->filename ? ZSTR_VAL((fh)->filename) : NULL)
# define HOWDAH_FH_LEN(fh)  ((fh)->filename ? ZSTR_LEN((fh)->filename) : 0)
#else
# define HOWDAH_FH_NAME(fh) ((fh)->filename)
# define HOWDAH_FH_LEN(fh)  ((fh)->filename ? strlen((fh)->filename) : 0)
#endif

#if PHP_VERSION_ID >= 70000
# define HOWDAH_TSRMLS_DC
# define HOWDAH_TSRMLS_CC
#else
# define HOWDAH_TSRMLS_DC TSRMLS_DC
# define HOWDAH_TSRMLS_CC TSRMLS_CC
#endif

typedef zend_op_array *(*howdah_compile_file_t)(zend_file_handle *fh, int type HOWDAH_TSRMLS_DC);
#if PHP_VERSION_ID >= 80200
typedef zend_op_array *(*howdah_compile_string_t)(zend_string *src, const char *filename,
                                                  zend_compile_position position);
#elif PHP_VERSION_ID >= 80000
typedef zend_op_array *(*howdah_compile_string_t)(zend_string *src, const char *filename);
#else
typedef zend_op_array *(*howdah_compile_string_t)(zval *src, char *filename HOWDAH_TSRMLS_DC);
#endif

static howdah_compile_file_t howdah_orig_compile_file = NULL;
static howdah_compile_string_t howdah_orig_compile_string = NULL;

/* 1 iff the compile hooks must judge the include/eval being compiled now.
 * With the compile mechanism (and always on 5.x) that is every one. Beside the
 * opcode handler it is only the opcode the handler marked pending because its
 * operand was not a string yet: the same frame, still on the same opline. The
 * mark is consumed. A nested include/eval run from __toString executes in
 * another frame and neither matches nor clears it. */
#if PHP_VERSION_ID >= 70000
static int howdah_ie_compile_judges(void) {
    const zend_execute_data *ex;
    if (howdah_g_ie_mech != 1) {
        return 1;
    }
    ex = EG(current_execute_data);
    if (ex && ex == howdah_g_ie_pending_ex && ex->opline == howdah_g_ie_pending_op) {
        howdah_g_ie_pending_ex = NULL;
        return 1;
    }
    return 0;
}
#else
# define howdah_ie_compile_judges() 1
#endif

#define HOWDAH_EVAL_DESC_SUFFIX " : eval()'d code"

static zend_op_array *howdah_compile_file(zend_file_handle *fh, int type HOWDAH_TSRMLS_DC) {
    const char *name = fh ? HOWDAH_FH_NAME(fh) : NULL;
#if PHP_VERSION_ID >= 70400
    /* opcache.preload (7.4+): the preload script runs at server startup, so
     * the files it require()s arrive here with EG(current_execute_data) set,
     * looking like runtime includes, but there is no request to attribute
     * them to and nothing to refuse. Chain unguarded. (opcache calls the
     * compile function it saved at its startup, i.e. this hook, for every
     * preload compile.) */
    if (CG(compiler_options) & ZEND_COMPILE_PRELOAD) {
        return howdah_orig_compile_file(fh, type HOWDAH_TSRMLS_CC);
    }
#endif
    if (EG(current_execute_data) != NULL
        && (type == ZEND_INCLUDE || type == ZEND_REQUIRE
            || type == ZEND_INCLUDE_ONCE || type == ZEND_REQUIRE_ONCE)
        && name && howdah_ie_compile_judges()) {
        size_t len = HOWDAH_FH_LEN(fh);
        if (howdah_g_decide) {
            int d = howdah_g_decide(HOWDAH_SINK_INCLUDE, "include", 7, name, len);
            if (d == HOWDAH_ACTION_BLOCK) {
                return NULL;
            }
        }
        /* Layer-4 exec-dir (Ruling 3, included-file case): the file being
         * compiled for a runtime include/require is checked against the
         * deny_exec_dirs policy. BLOCK reuses the include-neutralize path
         * (return NULL = no op_array), the same bail include guarding uses. */
        if (howdah_g_behavior_exec_dir && howdah_g_behavior_armed
            && howdah_g_behavior_armed(NULL, HOWDAH_BEHAVIOR_EXEC_DIR)
            && howdah_g_behavior_exec_dir(NULL, name, len) == HOWDAH_ACTION_BLOCK) {
            return NULL;
        }
    }
    return howdah_orig_compile_file(fh, type HOWDAH_TSRMLS_CC);
}

/* 1 iff `filename` is an eval()'d-code description. */
static int howdah_is_eval_desc(const char *filename) {
    size_t fl, sl = sizeof(HOWDAH_EVAL_DESC_SUFFIX) - 1;
    if (!filename) return 0;
    fl = strlen(filename);
    return fl >= sl && memcmp(filename + fl - sl, HOWDAH_EVAL_DESC_SUFFIX, sl) == 0;
}

#if PHP_VERSION_ID >= 80200
static zend_op_array *howdah_compile_string(zend_string *src, const char *filename,
                                            zend_compile_position position) {
    if (howdah_g_decide && src && howdah_is_eval_desc(filename) && howdah_ie_compile_judges()
        && howdah_g_decide(HOWDAH_SINK_EVAL, "eval", 4, ZSTR_VAL(src), ZSTR_LEN(src))
           == HOWDAH_ACTION_BLOCK) {
        return NULL;
    }
    return howdah_orig_compile_string(src, filename, position);
}
#elif PHP_VERSION_ID >= 80000
static zend_op_array *howdah_compile_string(zend_string *src, const char *filename) {
    if (howdah_g_decide && src && howdah_is_eval_desc(filename) && howdah_ie_compile_judges()
        && howdah_g_decide(HOWDAH_SINK_EVAL, "eval", 4, ZSTR_VAL(src), ZSTR_LEN(src))
           == HOWDAH_ACTION_BLOCK) {
        return NULL;
    }
    return howdah_orig_compile_string(src, filename);
}
#else
static zend_op_array *howdah_compile_string(zval *src, char *filename HOWDAH_TSRMLS_DC) {
    /* The engine converted the eval operand before calling here, so a
     * non-string `src` does not occur; the type test only guards the read. */
    if (howdah_g_decide && src && Z_TYPE_P(src) == IS_STRING && howdah_is_eval_desc(filename)
        && howdah_ie_compile_judges()
        && howdah_g_decide(HOWDAH_SINK_EVAL, "eval", 4, Z_STRVAL_P(src), Z_STRLEN_P(src))
           == HOWDAH_ACTION_BLOCK) {
        return NULL;
    }
    return howdah_orig_compile_string(src, filename HOWDAH_TSRMLS_CC);
}
#endif

/* Install the Layer-3 function-table hooks. Call once at MINIT, after the
 * builtin modules have registered their functions. `cb` is the glue decision
 * callback; a NULL cb leaves the trampolines chaining unguarded. PHP applies
 * disable_functions after MINIT, so it takes a hook off a disabled function. The
 * include/eval hook is NOT installed here: see howdah_install_include_eval_hook. */
void howdah_install_sink_hooks(howdah_sink_decide_t cb) {
    howdah_g_decide = cb;
    HOWDAH_INSTALL_SINK(system, "system");
    HOWDAH_INSTALL_SINK(exec, "exec");
    HOWDAH_INSTALL_SINK(shell_exec, "shell_exec");
    HOWDAH_INSTALL_SINK(passthru, "passthru");
    HOWDAH_INSTALL_SINK(popen, "popen");
    HOWDAH_INSTALL_SINK(proc_open, "proc_open");
    HOWDAH_INSTALL_SINK(unserialize, "unserialize");
}

/* Install the include/require/eval hook. Call once at MINIT, after
 * howdah_install_sink_hooks (which sets the decide callback), and ONLY when
 * something is armed that needs it (the glue asks the core): with no hook
 * installed PHP never learns Howdah is there, and OPcache JIT stays on.
 *
 * `mechanism`: 0 = install nothing; 1 = the ZEND_INCLUDE_OR_EVAL user opcode
 * handler (PHP 7.0+; full coverage, JIT off); 2 = the compile-pointer swap
 * (JIT-compatible; warm-opcache includes not re-inspected). PHP 5.x has no
 * usable opcode-operand access, so 1 is mapped to 2 there. Returns what was
 * actually installed (0/1/2), for the phpinfo row. Idempotent. */
int howdah_install_include_eval_hook(int mechanism) {
    static int installed = 0;
    if (installed || mechanism == 0) {
        return installed;
    }
#if PHP_VERSION_ID >= 70000
    if (mechanism == 1) {
        zend_set_user_opcode_handler(ZEND_INCLUDE_OR_EVAL, howdah_include_or_eval);
        /* The compile hooks ride along, inert except for an operand the
         * handler could not read as a string (howdah_ie_compile_judges). PHP
         * has already turned the JIT off for the opcode handler, so they cost
         * nothing there. */
        if (!howdah_orig_compile_file) {
            howdah_orig_compile_file = zend_compile_file;
            zend_compile_file = howdah_compile_file;
        }
        if (!howdah_orig_compile_string) {
            howdah_orig_compile_string = zend_compile_string;
            zend_compile_string = howdah_compile_string;
        }
        howdah_g_ie_mech = 1;
        installed = 1;
        return installed;
    }
    howdah_g_ie_mech = 2;
#endif
    /* Guard against double-install so we never chain to ourselves. */
    if (!howdah_orig_compile_file) {
        howdah_orig_compile_file = zend_compile_file;
        zend_compile_file = howdah_compile_file;
    }
    if (!howdah_orig_compile_string) {
        howdah_orig_compile_string = zend_compile_string;
        zend_compile_string = howdah_compile_string;
    }
    installed = 2;
    return installed;
}

/* ---- OPcache JIT ini probe (PHP 8.0+) -------------------------------------
 * 1 iff OPcache is loaded and its php.ini says the JIT is on (opcache.jit not a
 * disabling word, opcache.jit_buffer_size > 0, opcache.enable on, and under the
 * CLI opcache.enable_cli on). Read with cfg_get_string from the parsed ini,
 * NOT zend_ini_*: opcache is a zend_extension whose ini entries are registered
 * in its own startup, which runs AFTER module MINIT (verified on 8.1/8.3 by
 * lab/integration/jit.sh), so at MINIT they are not registered yet, but the raw
 * values from php.ini and -d are already in the configuration hash. Absent keys
 * take PHP's per-version defaults (8.4 changed both). Advisory only: it drives
 * one startup log line. Always 0 before PHP 8.0 (no JIT). */
static int howdah_ini_falsey(const char *s) {
    return !s || !*s || !strcasecmp(s, "0") || !strcasecmp(s, "off") || !strcasecmp(s, "no")
           || !strcasecmp(s, "false") || !strcasecmp(s, "disable") || !strcasecmp(s, "disabled")
           || !strcasecmp(s, "none");
}

/* Parse "64M" / "0" / "128k" the way PHP's quantity parser does (K/M/G). */
static long howdah_ini_bytes(const char *s) {
    long v = 0;
    if (!s) return 0;
    while (*s == ' ' || *s == '\t') s++;
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    switch (*s) {
        case 'g': case 'G': v *= 1024; /* fallthrough */
        case 'm': case 'M': v *= 1024; /* fallthrough */
        case 'k': case 'K': v *= 1024; break;
        default: break;
    }
    return v;
}

int howdah_jit_enabled_in_ini(void) {
#if PHP_VERSION_ID >= 80000
    char *s = NULL;
    const char *jit, *buf, *en, *cli;
# if PHP_VERSION_ID >= 80400
    const char *jit_default = "disable", *buf_default = "64M";
# else
    const char *jit_default = "tracing", *buf_default = "0";
# endif
    if (!zend_get_extension("Zend OPcache")) return 0;
    jit = (cfg_get_string("opcache.jit", &s) == SUCCESS && s) ? s : jit_default;
    if (howdah_ini_falsey(jit)) return 0;
    s = NULL;
    buf = (cfg_get_string("opcache.jit_buffer_size", &s) == SUCCESS && s) ? s : buf_default;
    if (howdah_ini_bytes(buf) <= 0) return 0;
    s = NULL;
    en = (cfg_get_string("opcache.enable", &s) == SUCCESS && s) ? s : "1";
    if (howdah_ini_falsey(en)) return 0;
    if (sapi_module.name && !strcmp(sapi_module.name, "cli")) {
        s = NULL;
        cli = (cfg_get_string("opcache.enable_cli", &s) == SUCCESS && s) ? s : "0";
        if (howdah_ini_falsey(cli)) return 0;
    }
    return 1;
#else
    return 0;
#endif
}

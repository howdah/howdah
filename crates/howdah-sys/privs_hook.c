/* The kernel's no_new_privs flag (design:
 * docs/superpowers/specs/2026-12-30-howdah-1.11-privileges-design.md, §3).
 *
 * Once a process has it, execve() ignores setuid and setgid bits and file
 * capabilities, for that process and for everything it starts. It is inherited
 * and cannot be cleared.
 *
 * Also the guard on mail(), mb_send_mail() and error_log(), which refuses a mail
 * program that cannot work without such rights (§3.3). Which program that is,
 * howdah-ext decides.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/prctl.h>

#include "main/php.h"

#include "howdah_sink.h"
#include "howdah_arg.h"
#include "howdah_swap.h"

/* Linux 3.5; missing from older headers. */
#ifndef PR_SET_NO_NEW_PRIVS
#define PR_SET_NO_NEW_PRIVS 38
#endif
#ifndef PR_GET_NO_NEW_PRIVS
#define PR_GET_NO_NEW_PRIVS 39
#endif

/* The kernel refuses both calls unless the unused arguments are zero. */
int howdah_nnp_get(void) {
    return prctl(PR_GET_NO_NEW_PRIVS, 0UL, 0UL, 0UL, 0UL);
}

int howdah_nnp_set(void) {
    return prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) == 0 ? 0 : errno;
}

/* A graceful restart unloads and reloads PHP and Howdah inside the same Apache
 * process, so a static cannot remember that the flag is Howdah's own. Apache keeps
 * "retained data" for this: it lives as long as the process (httpd 2.4). Looked up
 * at run time, because the same howdah.so also runs without Apache. */
#define HOWDAH_NNP_KEY "howdah_no_new_privs"
typedef void *(*howdah_retained_create_t)(const char *key, size_t size);
typedef void *(*howdah_retained_get_t)(const char *key);

void howdah_nnp_apache_note(void) {
    howdah_retained_create_t create =
        (howdah_retained_create_t)(uintptr_t)dlsym(RTLD_DEFAULT, "ap_retained_data_create");

    if (create != NULL) {
        create(HOWDAH_NNP_KEY, 1);
    }
}

int howdah_nnp_apache_noted(void) {
    howdah_retained_get_t get =
        (howdah_retained_get_t)(uintptr_t)dlsym(RTLD_DEFAULT, "ap_retained_data_get");

    return get == NULL || get(HOWDAH_NNP_KEY) != NULL;
}

/* ---- mail(), mb_send_mail() and error_log() ------------------------------- */
const char *howdah_g_mail_program = NULL;
static int (*howdah_g_mail_refuse)(void) = NULL;

typedef void (*howdah_zif)(INTERNAL_FUNCTION_PARAMETERS);

/* Whether PHP will read error_log()'s second argument as 1, "send by mail". The
 * same conversions as its "l" parameter makes (Zend/zend_API.c), but silent and on
 * the side: the argument stays as it is, and PHP reports what it has to report.
 * PHP narrows the result to an int, so this does too. */
static int howdah_is_mail_type(const zval *z) {
    double d = 0;
    switch (Z_TYPE_P(z)) {
        case IS_LONG:
            return (int)Z_LVAL_P(z) == 1;
#if PHP_VERSION_ID >= 70000
        case IS_TRUE:
            return 1;
        case IS_STRING: {
            zend_long l = 0;
            /* "1abc" is 1 with a notice on PHP 7, and an error on PHP 8. */
            int trailing = PHP_VERSION_ID < 80000;
#else
        case IS_BOOL:
            return Z_BVAL_P(z) != 0;
        case IS_STRING: {
            long l = 0;
            int trailing = 1;
#endif
            switch (is_numeric_string(Z_STRVAL_P(z), Z_STRLEN_P(z), &l, &d, trailing)) {
                case IS_LONG:
                    return (int)l == 1;
                case IS_DOUBLE:
                    return (int)howdah_dval_to_lval(d) == 1;
                default:
                    return 0;
            }
        }
        case IS_DOUBLE:
            return (int)howdah_dval_to_lval(Z_DVAL_P(z)) == 1;
        default: /* null is 0; PHP refuses the rest */
            return 0;
    }
}

static int howdah_error_log_mails(INTERNAL_FUNCTION_PARAMETERS) {
#if PHP_VERSION_ID >= 70000
    zval *type;
    if (ZEND_NUM_ARGS() < 2 || ZEND_NUM_ARGS() > 4) {
        return 0;
    }
    type = ZEND_CALL_ARG(execute_data, 2);
    ZVAL_DEREF(type);
    if (ZEND_ARG_USES_STRICT_TYPES() && Z_TYPE_P(type) != IS_LONG) {
        return 0; /* PHP throws a TypeError */
    }
#if PHP_VERSION_ID >= 80600
    { /* 8.6 sends nothing without a recipient, and just returns false. */
        zval *to = ZEND_NUM_ARGS() >= 3 ? ZEND_CALL_ARG(execute_data, 3) : NULL;
        if (to) {
            ZVAL_DEREF(to);
        }
        if (!to || Z_TYPE_P(to) <= IS_NULL) {
            return 0;
        }
    }
#endif
    return howdah_is_mail_type(type);
#else
    zval **message, **type;
    return ZEND_NUM_ARGS() >= 2 && ZEND_NUM_ARGS() <= 4
        && zend_get_parameters_ex(2, &message, &type) == SUCCESS && howdah_is_mail_type(*type);
#endif
}

/* The warning is raised here and not in the Rust callback: a user error handler
 * may call exit(), which can longjmp, and that must not cross Rust frames. */
#define HOWDAH_MAIL_GUARD(name, sends_mail)                                       \
    static howdah_zif howdah_orig_##name = NULL;                                  \
    static void howdah_hook_##name(INTERNAL_FUNCTION_PARAMETERS) {                \
        if (howdah_g_mail_refuse && (sends_mail) && howdah_g_mail_refuse()) {     \
            RETVAL_FALSE;                                                         \
            php_error_docref(NULL TSRMLS_CC, E_WARNING,                           \
                "not sent: %s needs extra rights, which no_new_privs blocks. "    \
                "Use SMTP or another mail program", howdah_g_mail_program);       \
            return; /* the mail program is not started */                         \
        }                                                                         \
        howdah_orig_##name(INTERNAL_FUNCTION_PARAM_PASSTHRU);                     \
    }
#if PHP_VERSION_ID >= 80000
# undef TSRMLS_CC
# define TSRMLS_CC /* gone in PHP 8 */
#endif
HOWDAH_MAIL_GUARD(mail, 1)
HOWDAH_MAIL_GUARD(mb_send_mail, 1)
HOWDAH_MAIL_GUARD(error_log, howdah_error_log_mails(INTERNAL_FUNCTION_PARAM_PASSTHRU))

static void howdah_swap_mail(const char *name, size_t len, howdah_zif hook, howdah_zif *orig) {
    zend_function *f = NULL;
    if (*orig) {
        return;
    }
    /* PHP 5 hash keys include the trailing NUL, PHP 7/8 keys do not. */
#if PHP_VERSION_ID >= 70000
    f = (zend_function *)zend_hash_str_find_ptr(CG(function_table), name, len);
#else
    {
        TSRMLS_FETCH();
        if (zend_hash_find(CG(function_table), name, (uint)len + 1, (void **)&f) != SUCCESS) {
            f = NULL;
        }
    }
#endif
    if (howdah_can_swap(f)) {
        *orig = f->internal_function.handler;
        f->internal_function.handler = hook;
    }
}

void howdah_install_mail_guard(int (*refuse)(void)) {
    howdah_g_mail_refuse = refuse;
    howdah_swap_mail("mail", sizeof("mail") - 1, howdah_hook_mail, &howdah_orig_mail);
    howdah_swap_mail("mb_send_mail", sizeof("mb_send_mail") - 1, howdah_hook_mb_send_mail, &howdah_orig_mb_send_mail);
    howdah_swap_mail("error_log", sizeof("error_log") - 1, howdah_hook_error_log, &howdah_orig_error_log);
}

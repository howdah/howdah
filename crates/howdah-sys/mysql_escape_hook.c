/* Layer 3 gb18030 escaping fix (CVE-2026-151070).
 *
 * mysqlnd's length function for gb18030 does not recognise a lead byte
 * (0x81..0xFE) that is not followed by a valid trail byte, so the byte is
 * copied unescaped. The server then pairs it with the backslash PHP writes
 * next, and the quote behind that backslash ends the string literal. The
 * upstream fix treats a lone lead byte as the start of a longer character,
 * which makes the escaper write a backslash in front of it.
 *
 * We do the same through mysqlnd's plugin API: replace `escape_string` in the
 * connection method table and, for a gb18030 connection and an input that holds
 * such a byte, call the original with a corrected COPY of the charset. That one
 * method serves mysqli, mysql (5.x), PDO::quote and emulated prepares. All other
 * charsets, and all well-formed gb18030 text, go straight to the original.
 *
 * Installed only when a probe shows this engine has the bug, so patched PHP is
 * left alone. Symbols are looked up with dlsym: mysqlnd may be absent or a
 * shared extension (first RINIT is after every MINIT).
 *
 * ABI: compiled per PHP minor against its own mysqlnd headers. PHP < 5.6 does
 * not know gb18030. From 8.4 the charset holds a dispatch id instead of a
 * function pointer; gbk has the same lead byte range, so its id is borrowed.
 */
#ifndef _GNU_SOURCE
# define _GNU_SOURCE
#endif
#include "main/php.h"

#include <stddef.h>
#include <string.h>

#include "howdah_sink.h"

typedef int (*howdah_sink_decide_t)(int sink, const char *name, size_t name_len,
                                    const char *arg, size_t arg_len);
typedef int (*howdah_stray_t)(const char *s, size_t len);

/* Result codes; mirrored as HOWDAH_MYSQL_ESCAPE_* in howdah-sys/src/lib.rs. */
#define HOWDAH_ME_INSTALLED   1
#define HOWDAH_ME_NO_MYSQLND  0
#define HOWDAH_ME_NOT_NEEDED  2
#define HOWDAH_ME_UNAVAILABLE 3

#if PHP_VERSION_ID < 50600

int howdah_install_mysql_escape_hook(howdah_sink_decide_t cb, howdah_stray_t stray, int mode) {
    (void)cb; (void)stray; (void)mode;
    return HOWDAH_ME_NOT_NEEDED;
}
void howdah_mysql_escape_reset(void) {}

#else

#include <dlfcn.h>
#include "ext/mysqlnd/mysqlnd.h"
#include "ext/mysqlnd/mysqlnd_ext_plugin.h"

typedef struct st_mysqlnd_conn_data_methods howdah_me_methods;
#if PHP_VERSION_ID >= 70000
typedef zend_ulong howdah_me_ret;
# define ME_TSD
# define ME_TSC
#else
typedef ulong howdah_me_ret;
# define ME_TSD TSRMLS_DC
# define ME_TSC TSRMLS_CC
#endif
typedef howdah_me_ret (*howdah_me_escape_t)(MYSQLND_CONN_DATA * const, char *, const char *,
                                            size_t ME_TSD);
typedef howdah_me_ret (*howdah_me_slashes_t)(const MYSQLND_CHARSET * const, char *, const char *,
                                             const size_t ME_TSD);
typedef const MYSQLND_CHARSET *(*howdah_me_find_t)(const char * const);

static howdah_me_methods me_methods;
static howdah_me_escape_t me_prev = NULL;
static howdah_sink_decide_t me_decide = NULL;
static howdah_stray_t me_stray = NULL;
static int me_mode = 0;     /* 1 detect (log only), 2 fix */
static int me_reported = 0; /* one event per request */

#if PHP_VERSION_ID >= 80400
static short me_gbk_charlen;
#else
static unsigned int howdah_me_charlen(const unsigned int c) {
    const unsigned char b = (unsigned char)c;
    return (b >= 0x81 && b <= 0xFE) ? 2 : 1;
}
#endif

static void howdah_me_correct(MYSQLND_CHARSET *out, const MYSQLND_CHARSET *in) {
    memcpy(out, in, sizeof(*out));
#if PHP_VERSION_ID >= 80400
    out->mb_charlen = me_gbk_charlen;
#else
    out->mb_charlen = howdah_me_charlen;
#endif
}

/* Static, not on the stack: on PHP 5.6 and 7.0 the max_execution_time signal can
 * longjmp out of the byte loop below, before conn->charset is restored. The
 * connection then keeps pointing at a valid, correctly escaping charset. NTS
 * only, so one copy per process is enough. */
static MYSQLND_CHARSET me_fixed;

static howdah_me_ret howdah_me_fixed(MYSQLND_CONN_DATA * const conn, char *out, const char *in,
                                     size_t len ME_TSD) {
    const MYSQLND_CHARSET *saved = conn->charset;
    howdah_me_ret r;
    if (saved != &me_fixed) {
        howdah_me_correct(&me_fixed, saved);
    }
    conn->charset = &me_fixed;
    r = me_prev(conn, out, in, len ME_TSC);
    conn->charset = saved;
    return r;
}

static howdah_me_ret howdah_me_escape(MYSQLND_CONN_DATA * const conn, char *out, const char *in,
                                      size_t len ME_TSD) {
    const MYSQLND_CHARSET *cs = conn ? conn->charset : NULL;
    howdah_me_ret plain, fixed;
    if (!cs || !cs->name || strcmp(cs->name, "gb18030") != 0 || !in || !me_stray(in, len)) {
        return me_prev(conn, out, in, len ME_TSC);
    }
    /* Both versions go through the caller's buffer (2 * len + 1 bytes, enough for
     * either); the one PHP is to use is written last. They differ in length
     * whenever they differ: under NO_BACKSLASH_ESCAPES mysqlnd doubles quotes,
     * never consults the length function, and there is nothing to report. */
    if (me_mode == 2) {
        plain = me_prev(conn, out, in, len ME_TSC);
        fixed = howdah_me_fixed(conn, out, in, len ME_TSC);
    } else {
        fixed = howdah_me_fixed(conn, out, in, len ME_TSC);
        plain = me_prev(conn, out, in, len ME_TSC);
    }
    if (plain != fixed && !me_reported) {
        me_reported = 1;
        me_decide(HOWDAH_SINK_MYSQL_ESCAPE, "escape_string", sizeof("escape_string") - 1, "", 0);
    }
    return me_mode == 2 ? fixed : plain;
}

/* Call at every RINIT. */
void howdah_mysql_escape_reset(void) { me_reported = 0; }

/* Install once at first RINIT. `mode`: 1 detect, 2 fix. Returns HOWDAH_ME_*. */
int howdah_install_mysql_escape_hook(howdah_sink_decide_t cb, howdah_stray_t stray, int mode) {
    howdah_me_methods *cur;
    howdah_me_slashes_t slashes = (howdah_me_slashes_t)dlsym(RTLD_DEFAULT, "mysqlnd_cset_escape_slashes");
    howdah_me_find_t find = (howdah_me_find_t)dlsym(RTLD_DEFAULT, "mysqlnd_find_charset_name");
#if PHP_VERSION_ID >= 70100 /* 7.0 still has the 5.x get/set functions */
    struct st_mysqlnd_plugin_methods_xetters *x =
        (struct st_mysqlnd_plugin_methods_xetters *)dlsym(RTLD_DEFAULT, "mysqlnd_plugin_methods_xetters");
#else
    howdah_me_methods *(*get)(void) = (howdah_me_methods *(*)(void))dlsym(RTLD_DEFAULT, "mysqlnd_conn_data_get_methods");
    void (*set)(howdah_me_methods *) = (void (*)(howdah_me_methods *))dlsym(RTLD_DEFAULT, "mysqlnd_conn_data_set_methods");
    TSRMLS_FETCH();
#endif
    const MYSQLND_CHARSET *gb;
    char probe[4];

    if (!cb || !stray || (mode != 1 && mode != 2) || me_prev) {
        return HOWDAH_ME_UNAVAILABLE;
    }
    if (!slashes && !find) {
        return HOWDAH_ME_NO_MYSQLND;
    }
#if PHP_VERSION_ID >= 70100
    if (!slashes || !find || !x || !x->connection_data.get || !x->connection_data.set) {
        return HOWDAH_ME_UNAVAILABLE;
    }
#else
    if (!slashes || !find || !get || !set) {
        return HOWDAH_ME_UNAVAILABLE;
    }
#endif
    gb = find("gb18030");
    if (!gb) {
        return HOWDAH_ME_NOT_NEEDED;
    }
    /* A lone lead byte comes back as one byte on an engine with the bug, and
     * with a backslash in front of it on a fixed one. */
    if (slashes(gb, probe, "\x81", 1 ME_TSC) != 1) {
        return HOWDAH_ME_NOT_NEEDED;
    }
#if PHP_VERSION_ID >= 80400
    {
        const MYSQLND_CHARSET *gbk = find("gbk");
        if (!gbk) {
            return HOWDAH_ME_UNAVAILABLE;
        }
        me_gbk_charlen = gbk->mb_charlen;
    }
#endif
    /* The correction must work on this engine before it is relied on. */
    {
        MYSQLND_CHARSET fixed;
        howdah_me_correct(&fixed, gb);
        if (slashes(&fixed, probe, "\x81", 1 ME_TSC) != 2 || probe[0] != '\\') {
            return HOWDAH_ME_UNAVAILABLE;
        }
    }
#if PHP_VERSION_ID >= 70100
    cur = x->connection_data.get();
#else
    cur = get();
#endif
    if (!cur || !cur->escape_string) {
        return HOWDAH_ME_UNAVAILABLE;
    }
    me_decide = cb;
    me_stray = stray;
    me_mode = mode;
    me_prev = cur->escape_string;
    memcpy(&me_methods, cur, sizeof(me_methods));
    me_methods.escape_string = howdah_me_escape;
#if PHP_VERSION_ID >= 70100
    x->connection_data.set(&me_methods);
#else
    set(&me_methods);
#endif
    return HOWDAH_ME_INSTALLED;
}

#endif /* PHP_VERSION_ID >= 50600 */

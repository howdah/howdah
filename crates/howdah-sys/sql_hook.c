/* Layer 3 `sql_injection_at_query`: the query text as the application hands it
 * to the database.
 *
 * Function-table handler swaps (the mechanism of sink_hook.c / legacy_hook.c)
 * and class-method swaps (the pattern of phar_hook.c / soap_hook.c) over:
 *
 *   mysqli   mysqli_query, mysqli_real_query, mysqli_multi_query,
 *            mysqli_prepare, mysqli_stmt_prepare, mysqli_execute_query (8.2+)
 *            and the methods mysqli::query / real_query / multi_query /
 *            prepare / execute_query, mysqli_stmt::prepare
 *   PDO      PDO::query, PDO::exec, PDO::prepare (and the copies of them the
 *            internal driver subclasses Pdo\Mysql, Pdo\Sqlite, ... hold)
 *   mysql    mysql_query, mysql_unbuffered_query, mysql_db_query (PHP < 7.0)
 *   SQLite3  SQLite3::query, exec, prepare, querySingle
 *   pgsql    pg_query, pg_query_params, pg_prepare
 *
 * Per call the trampoline reads the ONE argument that is SQL text (its position
 * differs between the procedural and the method form, and for pgsql with the
 * argument count), asks the glue whether a remembered request value is in it
 * at all (a probe that allocates nothing), and only then asks for the verdict.
 * For PDO the dialect is read from the object (PDO::ATTR_DRIVER_NAME) between
 * the two, so an ordinary query never pays for that call.
 *
 * Bound parameters are never read: they are not query text.
 *
 * On BLOCK the original handler is NOT called (nothing reaches the database)
 * and the call returns its failure value, `false`. PDO additionally honours
 * the object's error mode: ERRMODE_EXCEPTION throws a PDOException,
 * ERRMODE_WARNING raises a warning. No driver error code is invented.
 * Otherwise the original runs with the call frame untouched.
 *
 * No policy lives here; the query bytes go to the core and are never logged.
 * Installed at first RINIT (the database extensions are usually shared objects
 * loaded after howdah), only when the rule is armed, and only for what this
 * PHP has loaded: an absent extension is skipped, not an error. NTS only, like
 * the rest of Howdah. */
#include "main/php.h"
#include "Zend/zend_API.h"
#include "Zend/zend_execute.h"
#include "Zend/zend_exceptions.h"

#include <string.h>
#include <stddef.h>
#include <stdint.h>

#include "howdah_sink.h"
#include "howdah_arg.h"

/* 1 iff a remembered request value is somewhere in the query. */
typedef int (*howdah_sql_probe_t)(const char *query, size_t query_len);
/* The verdict: 0 ALLOW / 1 LOG / 2 BLOCK. `dialect` is HOWDAH_SQL_DIALECT_*. */
typedef int (*howdah_sql_decide_t)(const char *name, size_t name_len,
                                   const char *query, size_t query_len, int dialect);

static howdah_sql_probe_t g_sql_probe = NULL;
static howdah_sql_decide_t g_sql_decide = NULL;

typedef void (*howdah_zif)(INTERNAL_FUNCTION_PARAMETERS);

#define HOWDAH_SQL_REFUSED "Howdah: query refused (sql_injection_at_query)"

/* PDO::ATTR_ERRMODE / PDO::ATTR_DRIVER_NAME and PDO::ERRMODE_* (stable since
 * PDO exists: enum pdo_attribute_type / enum pdo_error_mode). */
#define HOWDAH_PDO_ATTR_ERRMODE     3
#define HOWDAH_PDO_ATTR_DRIVER_NAME 16
#define HOWDAH_PDO_ERRMODE_WARNING   1
#define HOWDAH_PDO_ERRMODE_EXCEPTION 2

/* ARG(n, var): the n-th call argument (dereferenced), or NULL if absent.
 * (Same accessor as legacy_hook.c / ssrf_hook.c.) */
#if PHP_VERSION_ID >= 70000
#define HOWDAH_ARG(n, var)                                                     \
    do {                                                                       \
        (var) = NULL;                                                          \
        if (ZEND_NUM_ARGS() >= (uint32_t)(n)) {                                \
            (var) = ZEND_CALL_ARG(execute_data, (n));                          \
            if (var) ZVAL_DEREF(var);                                          \
        }                                                                      \
    } while (0)
#else
#define HOWDAH_ARG(n, var)                                                     \
    do {                                                                       \
        zval **_all[8];                                                        \
        (var) = NULL;                                                          \
        if (ZEND_NUM_ARGS() >= (n) && ZEND_NUM_ARGS() <= 8                     \
            && zend_get_parameters_array_ex(ZEND_NUM_ARGS(), _all) == SUCCESS) \
            (var) = *_all[(n) - 1];                                            \
    } while (0)
#endif

#define HOWDAH_IS_STR(z) ((z) && Z_TYPE_P(z) == IS_STRING)

/* ---- PDO: read an attribute through the INTERNAL getAttribute ------------- */
/* Calls PDO::getAttribute(attr) on `self` and stores the result in *ret (the
 * caller destroys it). Only when the object's getAttribute is PHP's own: a
 * user subclass that overrides it is not run from inside a guard. Errors are
 * suppressed and an exception the call raised is cleared. Returns 1 on
 * success. */
#if PHP_VERSION_ID >= 70000
static int howdah_pdo_attr(zval *self, zend_long attr, zval *ret) {
    zend_function *f;
    zval fname, arg;
    int ok, saved;
    ZVAL_UNDEF(ret);
    if (!self || Z_TYPE_P(self) != IS_OBJECT || EG(exception)) return 0;
    f = (zend_function *)zend_hash_str_find_ptr(&Z_OBJCE_P(self)->function_table, "getattribute", 12);
    if (!f || f->type != ZEND_INTERNAL_FUNCTION) return 0;
    ZVAL_STRINGL(&fname, "getAttribute", 12);
    ZVAL_LONG(&arg, attr);
    saved = EG(error_reporting);
    EG(error_reporting) = 0;
    ok = call_user_function(CG(function_table), self, &fname, ret, 1, &arg) == SUCCESS;
    EG(error_reporting) = saved;
    zval_ptr_dtor(&fname);
    if (EG(exception)) {
        zend_clear_exception();
        ok = 0;
    }
    if (!ok) {
        zval_ptr_dtor(ret);
        ZVAL_UNDEF(ret);
    }
    return ok;
}
#define HOWDAH_RET_DTOR(r) zval_ptr_dtor(&(r))
#else
static int howdah_pdo_attr(zval *self, long attr, zval *ret TSRMLS_DC) {
    zend_function *f = NULL;
    zval *fname, *arg;
    zval *params[1];
    int ok, saved;
    INIT_ZVAL(*ret);
    if (!self || Z_TYPE_P(self) != IS_OBJECT || !Z_OBJ_HT_P(self)->get_class_entry || EG(exception)) return 0;
    if (zend_hash_find(&Z_OBJCE_P(self)->function_table, "getattribute", sizeof("getattribute"), (void **)&f) != SUCCESS
        || !f || f->type != ZEND_INTERNAL_FUNCTION) return 0;
    MAKE_STD_ZVAL(fname);
    ZVAL_STRINGL(fname, "getAttribute", 12, 1);
    MAKE_STD_ZVAL(arg);
    ZVAL_LONG(arg, attr);
    params[0] = arg;
    saved = EG(error_reporting);
    EG(error_reporting) = 0;
    ok = call_user_function(CG(function_table), &self, fname, ret, 1, params TSRMLS_CC) == SUCCESS;
    EG(error_reporting) = saved;
    zval_ptr_dtor(&arg);
    zval_ptr_dtor(&fname);
    if (EG(exception)) {
        zend_clear_exception(TSRMLS_C);
        ok = 0;
    }
    if (!ok) {
        zval_dtor(ret);
        INIT_ZVAL(*ret);
    }
    return ok;
}
#define HOWDAH_RET_DTOR(r) zval_dtor(&(r))
#endif

#if PHP_VERSION_ID >= 70000
#define HOWDAH_PDO_ATTR(self, attr, ret) howdah_pdo_attr((self), (attr), (ret))
#else
#define HOWDAH_PDO_ATTR(self, attr, ret) howdah_pdo_attr((self), (attr), (ret) TSRMLS_CC)
#endif

/* ---- the guard every trampoline runs -------------------------------------- */
/* `argn` is the 1-based position of the SQL text. A call that does not carry a
 * string there (too few arguments, NULL, an array, a strict_types caller with
 * a non-string) goes to the original untouched: PHP reports it. */
static void howdah_sql_guard(INTERNAL_FUNCTION_PARAMETERS, howdah_zif orig,
                             const char *name, size_t name_len, int argn, int family) {
    zval *q = NULL;
    int dialect;
    if (!orig) {
        return; /* never installed without an original */
    }
    if (!g_sql_probe || !g_sql_decide || argn < 1) {
        orig(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }
    HOWDAH_ARG(argn, q);
    if (q && Z_TYPE_P(q) != IS_STRING) {
        /* PHP parses this argument as a string: let it convert the value
         * once, in the call frame (howdah_arg.h), and read the result. */
        int co = HOWDAH_COERCE(argn);
        if (co == HOWDAH_COERCE_ABORT) {
            return; /* __toString failed: PHP would not run the query either */
        }
        if (co == HOWDAH_COERCE_STR) {
            HOWDAH_ARG(argn, q);
        }
    }
    if (!HOWDAH_IS_STR(q) || Z_STRLEN_P(q) < 4
        || !g_sql_probe(Z_STRVAL_P(q), (size_t)Z_STRLEN_P(q))) {
        orig(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }
    /* A request value is in the query. Which SQL is it? */
    if (family == HOWDAH_SQL_FAM_PDO) {
        zval r;
        dialect = HOWDAH_SQL_DIALECT_UNKNOWN;
        if (HOWDAH_PDO_ATTR(getThis(), HOWDAH_PDO_ATTR_DRIVER_NAME, &r)) {
            if (Z_TYPE(r) == IS_STRING) {
                dialect = (Z_STRLEN(r) == 5 && memcmp(Z_STRVAL(r), "mysql", 5) == 0)
                              ? HOWDAH_SQL_DIALECT_MYSQL
                              : HOWDAH_SQL_DIALECT_ANSI;
            }
            HOWDAH_RET_DTOR(r);
        }
        /* The driver-name call can run nothing of the script's, but re-read
         * the argument rather than trust a pointer across a call. */
        HOWDAH_ARG(argn, q);
        if (!HOWDAH_IS_STR(q)) {
            orig(INTERNAL_FUNCTION_PARAM_PASSTHRU);
            return;
        }
    } else if (family == HOWDAH_SQL_FAM_MYSQLI || family == HOWDAH_SQL_FAM_MYSQL) {
        dialect = HOWDAH_SQL_DIALECT_MYSQL;
    } else {
        dialect = HOWDAH_SQL_DIALECT_ANSI;
    }
    if (g_sql_decide(name, name_len, Z_STRVAL_P(q), (size_t)Z_STRLEN_P(q), dialect) != HOWDAH_ACTION_BLOCK) {
        orig(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }
    /* Refused: the original is not called, nothing reaches the database. */
    if (family == HOWDAH_SQL_FAM_PDO) {
        zval r;
        long mode = 0;
        if (HOWDAH_PDO_ATTR(getThis(), HOWDAH_PDO_ATTR_ERRMODE, &r)) {
            if (Z_TYPE(r) == IS_LONG) {
                mode = (long)Z_LVAL(r);
            }
            HOWDAH_RET_DTOR(r);
        }
        if (mode == HOWDAH_PDO_ERRMODE_EXCEPTION) {
#if PHP_VERSION_ID >= 70000
            zend_class_entry *ce = (zend_class_entry *)zend_hash_str_find_ptr(CG(class_table), "pdoexception", 12);
            if (ce) {
                zend_throw_exception(ce, HOWDAH_SQL_REFUSED, 0);
                return;
            }
#else
            zend_class_entry **pce = NULL;
            if (zend_hash_find(CG(class_table), "pdoexception", sizeof("pdoexception"), (void **)&pce) == SUCCESS
                && pce && *pce) {
                zend_throw_exception(*pce, HOWDAH_SQL_REFUSED, 0 TSRMLS_CC);
                return;
            }
#endif
        } else if (mode == HOWDAH_PDO_ERRMODE_WARNING) {
#if PHP_VERSION_ID >= 70000
            php_error_docref(NULL, E_WARNING, "%s", HOWDAH_SQL_REFUSED);
#else
            php_error_docref(NULL TSRMLS_CC, E_WARNING, "%s", HOWDAH_SQL_REFUSED);
#endif
        }
    }
    RETVAL_FALSE;
}

/* One trampoline: the saved original, and the call into the guard with the
 * function's label (what the event line names), the position of the SQL text
 * (an expression: pgsql's depends on the argument count) and the family. */
#define HOWDAH_DEFINE_SQL_HOOK(cname, label, argn_expr, family)                  \
    static howdah_zif howdah_orig_##cname = NULL;                                \
    static void howdah_hook_##cname(INTERNAL_FUNCTION_PARAMETERS) {              \
        howdah_sql_guard(INTERNAL_FUNCTION_PARAM_PASSTHRU, howdah_orig_##cname,  \
                         (label), sizeof(label) - 1, (int)(argn_expr), (family)); \
    }

/* ---- mysqli: procedural (link first) and methods ------------------------- */
HOWDAH_DEFINE_SQL_HOOK(mysqli_query, "mysqli_query", 2, HOWDAH_SQL_FAM_MYSQLI)
HOWDAH_DEFINE_SQL_HOOK(mysqli_real_query, "mysqli_real_query", 2, HOWDAH_SQL_FAM_MYSQLI)
HOWDAH_DEFINE_SQL_HOOK(mysqli_multi_query, "mysqli_multi_query", 2, HOWDAH_SQL_FAM_MYSQLI)
HOWDAH_DEFINE_SQL_HOOK(mysqli_prepare, "mysqli_prepare", 2, HOWDAH_SQL_FAM_MYSQLI)
HOWDAH_DEFINE_SQL_HOOK(mysqli_stmt_prepare, "mysqli_stmt_prepare", 2, HOWDAH_SQL_FAM_MYSQLI)
HOWDAH_DEFINE_SQL_HOOK(mysqli_execute_query, "mysqli_execute_query", 2, HOWDAH_SQL_FAM_MYSQLI)
HOWDAH_DEFINE_SQL_HOOK(mysqli_m_query, "mysqli::query", 1, HOWDAH_SQL_FAM_MYSQLI)
HOWDAH_DEFINE_SQL_HOOK(mysqli_m_real_query, "mysqli::real_query", 1, HOWDAH_SQL_FAM_MYSQLI)
HOWDAH_DEFINE_SQL_HOOK(mysqli_m_multi_query, "mysqli::multi_query", 1, HOWDAH_SQL_FAM_MYSQLI)
HOWDAH_DEFINE_SQL_HOOK(mysqli_m_prepare, "mysqli::prepare", 1, HOWDAH_SQL_FAM_MYSQLI)
HOWDAH_DEFINE_SQL_HOOK(mysqli_m_execute_query, "mysqli::execute_query", 1, HOWDAH_SQL_FAM_MYSQLI)
HOWDAH_DEFINE_SQL_HOOK(mysqli_stmt_m_prepare, "mysqli_stmt::prepare", 1, HOWDAH_SQL_FAM_MYSQLI)

/* ---- PDO ------------------------------------------------------------------ */
HOWDAH_DEFINE_SQL_HOOK(pdo_query, "PDO::query", 1, HOWDAH_SQL_FAM_PDO)
HOWDAH_DEFINE_SQL_HOOK(pdo_exec, "PDO::exec", 1, HOWDAH_SQL_FAM_PDO)
HOWDAH_DEFINE_SQL_HOOK(pdo_prepare, "PDO::prepare", 1, HOWDAH_SQL_FAM_PDO)

/* ---- mysql (removed in PHP 7.0) ------------------------------------------- */
#if PHP_VERSION_ID < 70000
HOWDAH_DEFINE_SQL_HOOK(mysql_query, "mysql_query", 1, HOWDAH_SQL_FAM_MYSQL)
HOWDAH_DEFINE_SQL_HOOK(mysql_unbuffered_query, "mysql_unbuffered_query", 1, HOWDAH_SQL_FAM_MYSQL)
HOWDAH_DEFINE_SQL_HOOK(mysql_db_query, "mysql_db_query", 2, HOWDAH_SQL_FAM_MYSQL)
#endif

/* ---- SQLite3 -------------------------------------------------------------- */
HOWDAH_DEFINE_SQL_HOOK(sqlite3_query, "SQLite3::query", 1, HOWDAH_SQL_FAM_SQLITE3)
HOWDAH_DEFINE_SQL_HOOK(sqlite3_exec, "SQLite3::exec", 1, HOWDAH_SQL_FAM_SQLITE3)
HOWDAH_DEFINE_SQL_HOOK(sqlite3_prepare, "SQLite3::prepare", 1, HOWDAH_SQL_FAM_SQLITE3)
HOWDAH_DEFINE_SQL_HOOK(sqlite3_querysingle, "SQLite3::querySingle", 1, HOWDAH_SQL_FAM_SQLITE3)

/* ---- pgsql: the connection argument is optional --------------------------- */
/* pg_query([conn,] query); pg_query_params([conn,] query, params);
 * pg_prepare([conn,] name, query). */
HOWDAH_DEFINE_SQL_HOOK(pg_query, "pg_query", ZEND_NUM_ARGS() >= 2 ? 2 : 1, HOWDAH_SQL_FAM_PGSQL)
HOWDAH_DEFINE_SQL_HOOK(pg_query_params, "pg_query_params", ZEND_NUM_ARGS() >= 3 ? 2 : 1, HOWDAH_SQL_FAM_PGSQL)
HOWDAH_DEFINE_SQL_HOOK(pg_prepare, "pg_prepare", ZEND_NUM_ARGS() >= 3 ? 3 : 2, HOWDAH_SQL_FAM_PGSQL)

/* ---- install -------------------------------------------------------------- */
/* Swap one function / one method; 1 if it was found and swapped. */
#if PHP_VERSION_ID >= 70000
static int howdah_sql_swap(const char *name, size_t len, howdah_zif hook, howdah_zif *orig) {
    zend_function *f = (zend_function *)zend_hash_str_find_ptr(CG(function_table), name, len);
    if (!f || f->type != ZEND_INTERNAL_FUNCTION || *orig) return *orig != NULL;
    if (f->internal_function.handler == hook) return 0;
    *orig = f->internal_function.handler;
    f->internal_function.handler = hook;
    return 1;
}
/* `cls` and `m` are lowercase. Internal classes that extend `cls` were linked
 * at module startup and hold their own copy of the method with the original
 * handler (Pdo\Sqlite, Pdo\Mysql, ... on 8.4+): swap those copies too. User
 * classes are linked later, from the already-swapped entry. */
static int howdah_sql_swap_method(const char *cls, size_t clen, const char *m, size_t mlen,
                                  howdah_zif hook, howdah_zif *orig) {
    zend_class_entry *base = (zend_class_entry *)zend_hash_str_find_ptr(CG(class_table), cls, clen);
    zend_class_entry *ce;
    zend_function *f;
    if (!base) return 0;
    f = (zend_function *)zend_hash_str_find_ptr(&base->function_table, m, mlen);
    if (!f || f->type != ZEND_INTERNAL_FUNCTION || *orig) return *orig != NULL;
    if (f->internal_function.handler == hook) return 0;
    *orig = f->internal_function.handler;
    f->internal_function.handler = hook;
    ZEND_HASH_FOREACH_PTR(CG(class_table), ce) {
        zend_function *c;
        if (!ce || ce == base || ce->type != ZEND_INTERNAL_CLASS) continue;
        c = (zend_function *)zend_hash_str_find_ptr(&ce->function_table, m, mlen);
        if (c && c != f && c->type == ZEND_INTERNAL_FUNCTION && c->internal_function.handler == *orig) {
            c->internal_function.handler = hook;
        }
    } ZEND_HASH_FOREACH_END();
    return 1;
}
#else
static int howdah_sql_swap(const char *name, size_t len, howdah_zif hook, howdah_zif *orig) {
    zend_function *f = NULL;
    if (zend_hash_find(CG(function_table), name, (uint)len + 1, (void **)&f) != SUCCESS
        || !f || f->type != ZEND_INTERNAL_FUNCTION || *orig) return *orig != NULL;
    if (f->internal_function.handler == hook) return 0;
    *orig = f->internal_function.handler;
    f->internal_function.handler = hook;
    return 1;
}
/* PHP 5.x has no internal subclass of PDO, mysqli or SQLite3. */
static int howdah_sql_swap_method(const char *cls, size_t clen, const char *m, size_t mlen,
                                  howdah_zif hook, howdah_zif *orig) {
    zend_class_entry **pce = NULL;
    zend_function *f = NULL;
    if (zend_hash_find(CG(class_table), cls, (uint)clen + 1, (void **)&pce) != SUCCESS || !pce || !*pce)
        return 0;
    if (zend_hash_find(&(*pce)->function_table, m, (uint)mlen + 1, (void **)&f) != SUCCESS
        || !f || f->type != ZEND_INTERNAL_FUNCTION || *orig) return *orig != NULL;
    if (f->internal_function.handler == hook) return 0;
    *orig = f->internal_function.handler;
    f->internal_function.handler = hook;
    return 1;
}
#endif
#define HOWDAH_SQL_SWAP(cname, phpname) \
    howdah_sql_swap((phpname), sizeof(phpname) - 1, howdah_hook_##cname, &howdah_orig_##cname)
#define HOWDAH_SQL_SWAP_M(cname, cls, m) \
    howdah_sql_swap_method((cls), sizeof(cls) - 1, (m), sizeof(m) - 1, howdah_hook_##cname, &howdah_orig_##cname)

/* Install the query hooks. Call once at first RINIT when the rule is armed.
 * Returns the HOWDAH_SQL_FAM_* mask of the families of which at least one
 * function or method was swapped (0: no database extension is loaded). NULL
 * callbacks leave every trampoline a plain pass-through. */
int howdah_install_sql_hooks(howdah_sql_probe_t probe, howdah_sql_decide_t decide) {
    int done = 0, n;
    g_sql_probe = probe;
    g_sql_decide = decide;

    n = HOWDAH_SQL_SWAP(mysqli_query, "mysqli_query");
    n += HOWDAH_SQL_SWAP(mysqli_real_query, "mysqli_real_query");
    n += HOWDAH_SQL_SWAP(mysqli_multi_query, "mysqli_multi_query");
    n += HOWDAH_SQL_SWAP(mysqli_prepare, "mysqli_prepare");
    n += HOWDAH_SQL_SWAP(mysqli_stmt_prepare, "mysqli_stmt_prepare");
    n += HOWDAH_SQL_SWAP(mysqli_execute_query, "mysqli_execute_query");
    n += HOWDAH_SQL_SWAP_M(mysqli_m_query, "mysqli", "query");
    n += HOWDAH_SQL_SWAP_M(mysqli_m_real_query, "mysqli", "real_query");
    n += HOWDAH_SQL_SWAP_M(mysqli_m_multi_query, "mysqli", "multi_query");
    n += HOWDAH_SQL_SWAP_M(mysqli_m_prepare, "mysqli", "prepare");
    n += HOWDAH_SQL_SWAP_M(mysqli_m_execute_query, "mysqli", "execute_query");
    n += HOWDAH_SQL_SWAP_M(mysqli_stmt_m_prepare, "mysqli_stmt", "prepare");
    if (n) done |= HOWDAH_SQL_FAM_MYSQLI;

    n = HOWDAH_SQL_SWAP_M(pdo_query, "pdo", "query");
    n += HOWDAH_SQL_SWAP_M(pdo_exec, "pdo", "exec");
    n += HOWDAH_SQL_SWAP_M(pdo_prepare, "pdo", "prepare");
    if (n) done |= HOWDAH_SQL_FAM_PDO;

#if PHP_VERSION_ID < 70000
    n = HOWDAH_SQL_SWAP(mysql_query, "mysql_query");
    n += HOWDAH_SQL_SWAP(mysql_unbuffered_query, "mysql_unbuffered_query");
    n += HOWDAH_SQL_SWAP(mysql_db_query, "mysql_db_query");
    if (n) done |= HOWDAH_SQL_FAM_MYSQL;
#endif

    n = HOWDAH_SQL_SWAP_M(sqlite3_query, "sqlite3", "query");
    n += HOWDAH_SQL_SWAP_M(sqlite3_exec, "sqlite3", "exec");
    n += HOWDAH_SQL_SWAP_M(sqlite3_prepare, "sqlite3", "prepare");
    n += HOWDAH_SQL_SWAP_M(sqlite3_querysingle, "sqlite3", "querysingle");
    if (n) done |= HOWDAH_SQL_FAM_SQLITE3;

    n = HOWDAH_SQL_SWAP(pg_query, "pg_query");
    n += HOWDAH_SQL_SWAP(pg_query_params, "pg_query_params");
    n += HOWDAH_SQL_SWAP(pg_prepare, "pg_prepare");
    if (n) done |= HOWDAH_SQL_FAM_PGSQL;

    return done;
}

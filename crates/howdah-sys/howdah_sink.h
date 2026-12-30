/* Shared sink ids / action codes for the PHP-extension C shims.
 * Hand-written. Values MUST mirror howdah-core/src/ffi.rs. */
#ifndef HOWDAH_SINK_H
#define HOWDAH_SINK_H

#define HOWDAH_SINK_COMMAND_EXEC 0
#define HOWDAH_SINK_INCLUDE      1
#define HOWDAH_SINK_EVAL         2
#define HOWDAH_SINK_UNSERIALIZE  3
#define HOWDAH_SINK_PHAR         4
#define HOWDAH_SINK_SSRF         5
/* Legacy-era sinks (1.5; see legacy_hook.c). */
#define HOWDAH_SINK_MAIL            6
#define HOWDAH_SINK_PREG_EVAL       7
#define HOWDAH_SINK_CREATE_FUNCTION 8
#define HOWDAH_SINK_ASSERT          9
#define HOWDAH_SINK_CALLBACK        10
#define HOWDAH_SINK_XML             11
#define HOWDAH_SINK_TLS             12
#define HOWDAH_SINK_SCHEME_CASE     13
#define HOWDAH_SINK_PHAR_SIG        14
/* A proc_open array command (PHP 7.4+): judged as command_exec, but `arg` is
 * the packed array, not a command line: one flag byte (bit 0 = truncated),
 * then each element followed by a NUL. See sinks::parse_argv in howdah-core. */
#define HOWDAH_SINK_COMMAND_ARGV    15
/* gb18030 escaping corrected or reported (mysql_escape_hook.c); `arg` is empty. */
#define HOWDAH_SINK_MYSQL_ESCAPE    16
/* Bounds on what is packed (mirror ARGV_MAX_* in howdah-core/src/sinks.rs). */
#define HOWDAH_ARGV_MAX_ELEMS       64
#define HOWDAH_ARGV_MAX_BYTES       8192
#define HOWDAH_ARGV_FLAG_TRUNCATED  1

/* sql_injection_at_query (sql_hook.c). Dialect codes MUST mirror
 * HOWDAH_SQL_DIALECT_* in howdah-core/src/ffi.rs; the family bits are the
 * install mask howdah_install_sql_hooks returns (mirrored as HOWDAH_SQL_FAM_*
 * in howdah-sys/src/lib.rs). */
#define HOWDAH_SQL_DIALECT_UNKNOWN 0
#define HOWDAH_SQL_DIALECT_MYSQL   1
#define HOWDAH_SQL_DIALECT_ANSI    2
#define HOWDAH_SQL_FAM_MYSQLI   1
#define HOWDAH_SQL_FAM_PDO      2
#define HOWDAH_SQL_FAM_MYSQL    4
#define HOWDAH_SQL_FAM_SQLITE3  8
#define HOWDAH_SQL_FAM_PGSQL    16

#define HOWDAH_ACTION_BLOCK      2
/* howdah_sink_check_xml only: neutralize by rewriting the options argument
 * (clear HOWDAH_XML_DANGEROUS_FLAGS) and running the original call. Mirrors
 * HOWDAH_STRIP in howdah-core/src/ffi.rs. */
#define HOWDAH_ACTION_STRIP      3

/* howdah_sink_check_xml capability bits and the LIBXML_* flags it strips (see
 * HOWDAH_XML_* in howdah-core/src/ffi.rs): NOENT 2 | DTDLOAD 4 | DTDATTR 8 |
 * DTDVALID 16. */
#define HOWDAH_XML_CAN_STRIP            1
#define HOWDAH_XML_ENGINE_IGNORES_FLAGS 2
#define HOWDAH_XML_DANGEROUS_FLAGS      30

/* Legacy sink install mask bits (howdah_install_legacy_hooks; mirrored as
 * HOWDAH_LEGACY_* in howdah-sys/src/lib.rs). */
#define HOWDAH_LEGACY_MAIL            1
#define HOWDAH_LEGACY_PREG_EVAL       2
#define HOWDAH_LEGACY_CREATE_FUNCTION 4
#define HOWDAH_LEGACY_ASSERT          8
#define HOWDAH_LEGACY_CALLBACK        16
#define HOWDAH_LEGACY_XML             32
#define HOWDAH_LEGACY_TLS             64

/* File-op classes for the file-op hub (howdah_sink_check_open_at): the T4 file-open
 * firewall plus the T5 delete / secret-read guards. Values MUST mirror
 * HOWDAH_FILE_OP_* in howdah-core/src/ffi.rs.
 *   READ     fopen (read mode) / file_get_contents / readfile / file
 *   WRITE    fopen (write mode)
 *   DELETE   unlink / rmdir                      (T5 delete guard)
 *   MOVE_SRC the SOURCE operand of rename        (T5 delete guard) */
#define HOWDAH_FILE_OP_READ     0
#define HOWDAH_FILE_OP_WRITE    1
#define HOWDAH_FILE_OP_DELETE   2
#define HOWDAH_FILE_OP_MOVE_SRC 3

/* `is_write_mode` codes for the Layer-4 php-write callback (howdah_behavior_php_
 * write_t). Mirror HOWDAH_WRITE_* in howdah-core/src/ffi.rs. UPLOAD is
 * move_uploaded_file (the always-on upload tier); PLAIN is every other write
 * sink (file_put_contents, write-mode fopen, rename, copy). */
#define HOWDAH_WRITE_READ   0
#define HOWDAH_WRITE_PLAIN  1
#define HOWDAH_WRITE_UPLOAD 2

/* howdah_install_file_hooks `ops` mask: which file-op sinks BESIDES the always-
 * swapped read sinks (readfile, file) to swap. Mirrored in howdah-sys/src/lib.rs. */
#define HOWDAH_FILE_HOOK_DELETE 1 /* unlink, rmdir (the delete guard is armed) */

/* ---- T4 file-open firewall glue (file_hook.c) ---------------------------
 * The decision callback the file-op trampolines invoke per intercepted call:
 * `name` is the guarded function, `target` its path/URL argument (scanned,
 * never logged), `op` a HOWDAH_FILE_OP_* code. Returns the action (0 ALLOW /
 * 1 LOG / 2 BLOCK). Mirrors the `howdah_sink_check_open_at` FFI. */
typedef int (*howdah_file_decide_t)(const char *name, size_t name_len,
                                    const char *target, size_t target_len, int op);

/* Install the file-op hub: set the shared decide callback and swap the sinks
 * file_hook.c owns: the read sinks (readfile, file) always, and per `ops`
 * (HOWDAH_FILE_HOOK_*) the delete sinks unlink / rmdir. The fopen /
 * file_get_contents trampolines live in ssrf_hook.c (already swapped there) and
 * call howdah_file_firewall_check directly; so does rename's SOURCE check. Call
 * once at first RINIT when the hub is armed. A NULL callback leaves the hub
 * disarmed (fail-open). */
void howdah_install_file_hooks(howdah_file_decide_t decide, int ops);

/* Shared file-open firewall check, exported for ssrf_hook.c's fopen /
 * file_get_contents trampolines (which are swapped there for SSRF/php-write).
 * Returns 1 iff the call must be neutralized (BLOCK). Fail-open (0) when the
 * firewall is disarmed (callback NULL) or `target` is NULL. Defined in
 * file_hook.c. */
int howdah_file_firewall_check(const char *name, size_t name_len,
                               const char *target, size_t target_len, int op);

/* Layer-4 behavior facets. Values MUST mirror HOWDAH_BEHAVIOR_* in
 * howdah-core/src/ffi.rs (and howdah_core.h). */
#define HOWDAH_BEHAVIOR_EXEC_DIR  0
#define HOWDAH_BEHAVIOR_BINARY    1
#define HOWDAH_BEHAVIOR_EGRESS    2
#define HOWDAH_BEHAVIOR_PHP_WRITE 3
#define HOWDAH_BEHAVIOR_UPLOAD_WRITE 4
#define HOWDAH_BEHAVIOR_DELETE       5
#define HOWDAH_BEHAVIOR_SECRET_READ  6
#define HOWDAH_BEHAVIOR_RISKY_ENV    7

/* ---- Layer-4 behavior glue callbacks ------------------------------------
 * Set by howdah_install_behavior_hooks(); reachable from both sink_hook.c and
 * ssrf_hook.c. Defined once in sink_hook.c, extern-declared here. Each mirrors
 * the matching howdah_behavior_check_* FFI (see howdah_core.h) and returns the
 * action code (0 ALLOW / 1 LOG / 2 BLOCK). `ctx` is always NULL (the ext glue
 * uses its own thread-local CTX and also writes the log line). A NULL callback
 * leaves the chain unguarded (fail-open). */
typedef int (*howdah_behavior_armed_t)(void *ctx, int facet);
typedef int (*howdah_behavior_exec_dir_t)(void *ctx, const char *path, size_t path_len);
typedef int (*howdah_behavior_binary_t)(void *ctx, const char *caller, size_t caller_len,
                                        const char *prog, size_t prog_len);
typedef int (*howdah_behavior_egress_t)(void *ctx, const char *caller, size_t caller_len,
                                        const char *host, size_t host_len);
typedef int (*howdah_behavior_php_write_t)(void *ctx, const char *caller, size_t caller_len,
                                           const char *target, size_t target_len,
                                           int is_write_mode);

extern howdah_behavior_armed_t     howdah_g_behavior_armed;
extern howdah_behavior_exec_dir_t  howdah_g_behavior_exec_dir;
extern howdah_behavior_binary_t    howdah_g_behavior_binary;
extern howdah_behavior_egress_t    howdah_g_behavior_egress;
extern howdah_behavior_php_write_t howdah_g_behavior_php_write;

/* The Layer-4 binary callback for a proc_open array command: same shape as
 * howdah_behavior_binary_t, but `prog` is argv[0] taken whole (the core does
 * not split it on whitespace). Optional: while it is NULL the array form falls
 * back to the plain binary callback. Defined in sink_hook.c. */
void howdah_set_behavior_binary_argv0(howdah_behavior_binary_t cb);

/* howdah_install_behavior_hooks `swap` mask: which write/rename sinks to swap.
 * Mirrored in howdah-sys/src/lib.rs. Purely a perf gate (the Rust side
 * re-checks the config on every call): a sink no armed facet needs is left
 * alone, so a default install pays nothing on file_put_contents / copy.
 *   GENERIC  the scoped deny_php_writes tier is armed: file_put_contents, copy,
 *            rename's target, fopen's write branch and move_uploaded_file all
 *            consult the php-write callback (PLAIN / UPLOAD).
 *   UPLOAD   the upload-write guard is armed: move_uploaded_file only.
 *   RENAME_SRC the delete guard is armed: rename's SOURCE goes to the file-op
 *            hub (needs howdah_install_file_hooks for the callback). */
#define HOWDAH_BHV_SWAP_GENERIC    1
#define HOWDAH_BHV_SWAP_UPLOAD     2
#define HOWDAH_BHV_SWAP_RENAME_SRC 4

/* Set the five behavior callbacks AND swap the write/rename sinks selected by
 * `swap` (HOWDAH_BHV_SWAP_*) onto their php-write trampolines: file_put_contents
 * / copy (GENERIC), move_uploaded_file (GENERIC or UPLOAD), rename (GENERIC or
 * RENAME_SRC). fopen is already swapped by the SSRF install, so its php-write
 * branch goes live as soon as the callbacks are set and GENERIC is requested.
 * Call once at first RINIT, after howdah_install_ssrf_hooks (same first-RINIT
 * install as the phar/ssrf hooks, for shared-extension load order). Implemented
 * in ssrf_hook.c. A NULL callback leaves that facet unguarded (fail-open). */
void howdah_install_behavior_hooks(howdah_behavior_armed_t armed,
                                   howdah_behavior_exec_dir_t exec_dir,
                                   howdah_behavior_binary_t binary,
                                   howdah_behavior_egress_t egress,
                                   howdah_behavior_php_write_t php_write,
                                   int swap);

/* ---- Layer-4 risky_env (env_hook.c, sink_hook.c) --------------------------
 * What `data` holds. Values MUST mirror HOWDAH_ENV_* in howdah-core/src/ffi.rs. */
#define HOWDAH_ENV_PUTENV  0 /* putenv's argument */
#define HOWDAH_ENV_PROC    1 /* a variable name from proc_open's environment */
#define HOWDAH_ENV_COMMAND 2 /* a command text, or argv elements each ended by a NUL */

/* The glue callback: returns the action (0 ALLOW / 1 LOG / 2 BLOCK). NULL while
 * the guard is off. */
typedef int (*howdah_env_decide_t)(int kind, const char *func, size_t func_len,
                                   const char *data, size_t data_len);
extern howdah_env_decide_t howdah_g_env_decide;

/* Set the callback and swap putenv. Call at first RINIT when the guard is armed. */
void howdah_install_env_hook(howdah_env_decide_t cb);

/* 1 iff the call must be refused; 0 while no callback is set. */
int howdah_env_check(int kind, const char *func, size_t func_len, const char *data, size_t data_len);

/* The worker exit and the upload temp files it removes first (worker_exit.c).
 *   howdah_temp_note        record an uploaded file's path, device and inode.
 *   howdah_temp_clear       forget the recorded files and the done mark.
 *   howdah_temp_request_done  mark that PHP will clean up this request's
 *                           uploads itself; keeps the files recorded.
 *   howdah_temp_shutdown    for MSHUTDOWN: unlink_all unless marked, then clear.
 *   howdah_temp_unlink_all  unlink those still the same file, then forget all.
 *   howdah_end_worker       unlink_all, then _exit(0): the only way Howdah ends
 *                           a worker. */
void howdah_temp_note(const char *path);
void howdah_temp_clear(void);
void howdah_temp_unlink_all(void);
void howdah_temp_request_done(void);
void howdah_temp_shutdown(void);
__attribute__((noreturn)) void howdah_end_worker(void);

/* A callback at the start of every request (request_hook.c): chain it onto
 * sapi_module.input_filter_init at MINIT, take it off at MSHUTDOWN. */
void howdah_install_request_hook(void (*cb)(void));
void howdah_uninstall_request_hook(void);
/* How many requests this process has started. It moves between two points only
 * if a request started between them. */
unsigned long howdah_request_starts(void);
/* Pass one made-up variable to the installed sapi_module.input_filter, to learn
 * whether ours is still reached. Call during a request. */
void howdah_probe_input_filter(void);

/* Ask `refuse` before PHP parses this request's multipart body (request_hook.c).
 * 1 from it: the body is not parsed. Call from the request-start callback. Returns
 * 1 if the body is multipart and is now gated, else 0. Lasts for this request. */
int howdah_gate_arm(int (*refuse)(void));

/* Swap the apache2handler function virtual() (virtual_hook.c) so that `aborted`
 * is called when it returns from an include that was aborted. Call at first
 * RINIT. 1 installed, 0 not (below PHP 8.0), -1 not (no internal `virtual`). */
int howdah_install_virtual_hook(void (*aborted)(void));

/* 1 while the SAPI is reading request body bytes for PHP (read_post_hook.c). A
 * read cut short by a bailout leaves it set, so clear it when a request ends. */
int howdah_in_read_post(void);
void howdah_in_read_post_clear(void);

/* Call `cb` before every body read (read_post_hook.c). */
void howdah_set_before_read(void (*cb)(void));

/* The kernel's no_new_privs flag (privs_hook.c).
 *   howdah_nnp_get   0 or 1, or -1 when the kernel does not know the call.
 *   howdah_nnp_set   0 on success, else errno.
 *   howdah_nnp_apache_note    remember, for the life of this Apache process, that
 *                    Howdah set the flag.
 *   howdah_nnp_apache_noted   1 if that was noted, or if this Apache cannot say
 *                    (older than 2.4); else 0. */
int howdah_nnp_get(void);
int howdah_nnp_set(void);
void howdah_nnp_apache_note(void);
int howdah_nnp_apache_noted(void);

/* Swap mail, mb_send_mail and error_log where they exist (privs_hook.c; error_log
 * only asks for type 1, which sends mail). When `refuse` returns 1 the call
 * returns false with a PHP warning that names howdah_g_mail_program, which
 * `refuse` must have set. Call at first RINIT; chains with the mail hook of
 * legacy_hook.c in either order. */
extern const char *howdah_g_mail_program;
void howdah_install_mail_guard(int (*refuse)(void));

#endif

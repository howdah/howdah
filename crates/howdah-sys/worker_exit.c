/* Howdah's one worker exit (design:
 * docs/superpowers/specs/2026-12-23-howdah-1.10-engine-guards-design.md, §3.4).
 *
 * _exit() skips PHP's upload cleanup, so a worker ended during a request would
 * leave that request's uploads on disk. The rfc1867 hook notes each temp file
 * here and howdah_end_worker() removes them first.
 *
 * Howdah keeps its own fixed table instead of walking PHP's upload hash: after
 * an out-of-memory error that hash is part of the state the exit exists to
 * avoid. The removal and exit path only calls lstat, unlink and _exit and
 * allocates nothing, so it is safe from the signal handler that raises
 * max_execution_time fatals.
 *
 * Not covered: the file being written when the error struck, entries past
 * HOWDAH_TEMP_MAX, and paths of HOWDAH_TEMP_PATH bytes or more. One file can be
 * removed that the application meant to keep: an upload "moved" onto its own
 * temp path, if Howdah then ends the worker during that same request.
 */
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "howdah_sink.h"

#define HOWDAH_TEMP_MAX 64
#define HOWDAH_TEMP_PATH 256

/* Exit 0 is the safe code: php-fpm's emergency_restart_threshold counts only
 * SIGSEGV/SIGBUS (no exit code affects it), and Apache prefork treats child
 * exit codes 3/7/15 specially (15 shuts the whole server down) — 0 avoids all
 * of that and logs a clean child exit. */
#define HOWDAH_EXIT_CODE 0

struct howdah_temp {
    char path[HOWDAH_TEMP_PATH];
    dev_t dev;
    ino_t ino;
};

static struct howdah_temp howdah_temps[HOWDAH_TEMP_MAX];
static int howdah_temp_count = 0;
/* 1 once the request that filled the table has reached post_deactivate. */
static int howdah_temp_done = 0;

void howdah_temp_note(const char *path) {
    struct stat st;
    size_t len = strlen(path);

    if (howdah_temp_count >= HOWDAH_TEMP_MAX || len >= HOWDAH_TEMP_PATH || lstat(path, &st) != 0) {
        return;
    }
    memcpy(howdah_temps[howdah_temp_count].path, path, len + 1);
    howdah_temps[howdah_temp_count].dev = st.st_dev;
    howdah_temps[howdah_temp_count].ino = st.st_ino;
    /* An entry is only counted once it is whole: the barrier stops the compiler
     * storing the count first, where a signal could find a half-written one. */
    __asm__ __volatile__("" ::: "memory");
    howdah_temp_count++;
}

void howdah_temp_clear(void) {
    howdah_temp_count = 0;
    howdah_temp_done = 0;
}

/* Leaves the table alone: PHP deletes the uploads after this, and a worker
 * ended during its late body drain must still find them. */
void howdah_temp_request_done(void) {
    howdah_temp_done = 1;
}

void howdah_temp_unlink_all(void) {
    struct stat st;
    int i;

    for (i = 0; i < howdah_temp_count; i++) {
        /* Same file still at that path? One the script moved away with
         * move_uploaded_file() is no longer ours to remove. */
        if (lstat(howdah_temps[i].path, &st) == 0 && st.st_dev == howdah_temps[i].dev &&
            st.st_ino == howdah_temps[i].ino) {
            unlink(howdah_temps[i].path);
        }
    }
    howdah_temp_clear();
}

/* At MSHUTDOWN. A request startup that failed never reached post_deactivate, so
 * PHP will not delete its uploads. After post_deactivate PHP does its own
 * cleanup, and a file still in place is one the application kept, for example
 * with move_uploaded_file($tmp, $tmp). PHP's upload hash cannot tell the two
 * apart: before 8.x it is freed but not set to NULL. */
void howdah_temp_shutdown(void) {
    if (!howdah_temp_done) {
        howdah_temp_unlink_all();
    }
    howdah_temp_clear();
}

void howdah_end_worker(void) {
    howdah_temp_unlink_all();
    _exit(HOWDAH_EXIT_CODE);
}

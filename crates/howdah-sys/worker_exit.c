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
 * HOWDAH_TEMP_MAX, and paths of HOWDAH_TEMP_PATH bytes or more.
 */
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "howdah_sink.h"

#define HOWDAH_TEMP_MAX 64
#define HOWDAH_TEMP_PATH 256

/* Exit status 0 on purpose: an FPM worker that exits non-zero can be mistaken
 * for a SIGSEGV/SIGBUS crash by monitoring, and Apache prefork treats child
 * exit codes 3/7/15 specially (15 shuts the whole server down). The master
 * forks a replacement worker either way. */
#define HOWDAH_EXIT_CODE 0

struct howdah_temp {
    char path[HOWDAH_TEMP_PATH];
    dev_t dev;
    ino_t ino;
};

static struct howdah_temp howdah_temps[HOWDAH_TEMP_MAX];
static int howdah_temp_count = 0;

void howdah_temp_note(const char *path) {
    struct stat st;
    size_t len = strlen(path);

    if (howdah_temp_count >= HOWDAH_TEMP_MAX || len >= HOWDAH_TEMP_PATH || lstat(path, &st) != 0) {
        return;
    }
    memcpy(howdah_temps[howdah_temp_count].path, path, len + 1);
    howdah_temps[howdah_temp_count].dev = st.st_dev;
    howdah_temps[howdah_temp_count].ino = st.st_ino;
    howdah_temp_count++; /* last: an entry is only counted once it is whole */
}

void howdah_temp_clear(void) {
    howdah_temp_count = 0;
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

void howdah_end_worker(void) {
    howdah_temp_unlink_all();
    _exit(HOWDAH_EXIT_CODE);
}

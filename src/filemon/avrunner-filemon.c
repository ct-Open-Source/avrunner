/*
 * avrunner-filemon – fanotify-based file-open counter
 *
 * Monitors a mount point for FAN_OPEN events from a specific PID and
 * periodically writes the running count to stdout.
 *
 * Usage:
 *   avrunner-filemon --mount /mnt/a [--mount /mnt/b ...] --pid 12345 [--interval 1000] [--log-files]
 *
 * Output protocol (one line per update, text):
 *   COUNT <n>\n        – periodic counter update
 *   DONE <n>\n         – final count (scanner PID has exited)
 *   FILE <path>\n      – individual file path (only with --log-files)
 *   ERROR <message>\n  – fatal error, helper exits with code 1
 *
 * Requirements:
 *   CAP_SYS_ADMIN (set via: sudo setcap cap_sys_admin+ep avrunner-filemon)
 *
 * Signals:
 *   SIGTERM / SIGINT → clean shutdown, prints DONE line
 *
 * SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

/* ── globals ─────────────────────────────────────────────────────────────── */

static volatile sig_atomic_t g_quit = 0;
static uint64_t              g_count = 0;
static uint64_t              g_last_reported = 0;
static uint64_t              g_overflow = 0;

/* ── deferred fd close ───────────────────────────────────────────────────
 * Closing fanotify event fds on a FUSE mount is expensive (userspace
 * round-trip).  To avoid blocking the read loop, we hand fds to a
 * background thread that closes them asynchronously.                   */

#include <pthread.h>

#define FD_RING_SIZE 65536
static int  g_fd_ring[FD_RING_SIZE];
static volatile int g_fd_ring_head = 0;
static volatile int g_fd_ring_tail = 0;
static volatile int g_closer_quit = 0;
static pthread_t    g_closer_thread;

static inline void defer_close(int fd)
{
    int next_tail = (g_fd_ring_tail + 1) % FD_RING_SIZE;
    if (next_tail == g_fd_ring_head) {
        /* Ring full — close synchronously as fallback. */
        close(fd);
        return;
    }
    g_fd_ring[g_fd_ring_tail] = fd;
    __atomic_store_n(&g_fd_ring_tail, next_tail, __ATOMIC_RELEASE);
}

static void *closer_thread_func(void *arg)
{
    (void)arg;
    while (!g_closer_quit || g_fd_ring_head != g_fd_ring_tail) {
        int head = __atomic_load_n(&g_fd_ring_head, __ATOMIC_ACQUIRE);
        int tail = __atomic_load_n(&g_fd_ring_tail, __ATOMIC_ACQUIRE);
        if (head == tail) {
            /* Queue empty — sleep briefly. */
            usleep(100);
            continue;
        }
        close(g_fd_ring[head]);
        __atomic_store_n(&g_fd_ring_head, (head + 1) % FD_RING_SIZE, __ATOMIC_RELEASE);
    }
    return NULL;
}

static void on_signal(int sig)
{
    (void)sig;
    g_quit = 1;
}

/* ── helpers ─────────────────────────────────────────────────────────────── */

/** Check whether a PID is still alive. */
static bool pid_alive(pid_t pid)
{
    return kill(pid, 0) == 0 || errno == EPERM;
}

/** Monotonic time in milliseconds. */
static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static void emit_count(const char *tag, uint64_t count)
{
    /* Intentionally unbuffered (write, not printf) to avoid partial lines. */
    char buf[64];
    int len = snprintf(buf, sizeof(buf), "%s %llu\n", tag,
                       (unsigned long long)count);
    if (len > 0) {
        ssize_t wr = write(STDOUT_FILENO, buf, (size_t)len);
        (void)wr;  /* best-effort emit; nothing sensible to do on error */
    }
}

static void emit_error(const char *msg)
{
    char buf[256];
    int len = snprintf(buf, sizeof(buf), "ERROR %s\n", msg);
    if (len > 0) {
        ssize_t wr = write(STDOUT_FILENO, buf, (size_t)len);
        (void)wr;  /* best-effort emit; nothing sensible to do on error */
    }
}

/* ── argument parsing ────────────────────────────────────────────────────── */

static void usage(const char *argv0)
{
    fprintf(stderr,
            "Usage: %s --mount <path> [--mount <path> ...] --pid <scanner_pid> [options]\n"
            "\n"
            "  --mount <path>      Mount point or directory to monitor.  Repeatable:\n"
            "                      pass one per scan target so every FUSE proxy mount\n"
            "                      of a multi-target scan is covered.\n"
            "  --pid <pid>         PID of the scanner process to track (0 = all PIDs)\n"
            "  --exclude-pid <pid> Exclude this PID and its descendants (repeatable,\n"
            "                      up to 32 roots).  Useful when --pid 0 is used on\n"
            "                      a shared mount and other scanners must be filtered\n"
            "                      out of the count.\n"
            "  --interval <ms>     Reporting interval in milliseconds (default: 1000)\n"
            "  --log-files         Also emit 'FILE <path>' for each accessed file\n"
            "  --pid-tree          Track the given PID and all its descendants\n",
            argv0);
}

/* ── process tree check ──────────────────────────────────────────────────── */

/**
 * Get the parent PID of a process by reading /proc/<pid>/stat.
 */
static pid_t get_ppid(pid_t pid)
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;

    char buf[512];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n == 0) return 0;
    buf[n] = '\0';

    /* Format: pid (comm) state ppid ...
     * comm may contain spaces and parens, so find the last ')'. */
    char *p = strrchr(buf, ')');
    if (!p) return 0;

    pid_t ppid = 0;
    if (sscanf(p + 1, " %*c %d", &ppid) != 1)
        return 0;
    return ppid;
}

/**
 * Cache of PIDs known to be descendants of the scanner.
 * Avoids repeated /proc walks for the same process.
 */
#define PID_CACHE_SIZE 256
static pid_t g_known_pids[PID_CACHE_SIZE];
static int   g_known_count = 0;

static bool pid_cache_contains(pid_t pid)
{
    for (int i = 0; i < g_known_count; i++)
        if (g_known_pids[i] == pid) return true;
    return false;
}

static void pid_cache_add(pid_t pid)
{
    if (g_known_count < PID_CACHE_SIZE)
        g_known_pids[g_known_count++] = pid;
}

/* ── exclude-PIDs (cross-scanner filter) ─────────────────────────────────
 * When multiple scanners run in parallel on a shared mount (FUSE proxy
 * with all scanners pointing at it), the "all PIDs" mode (--pid 0)
 * would otherwise inflate the count with events from the other
 * scanners.  --exclude-pid lets us list those, and we transitively
 * exclude their descendants too.                                       */

#define EXCLUDE_ROOTS_MAX 32
static pid_t g_exclude_roots[EXCLUDE_ROOTS_MAX];
static int   g_exclude_root_count = 0;

/* --mount is repeatable: a multi-target scan presents one FUSE proxy
 * mount per target, and every one needs its own fanotify mark or the
 * scanner's opens under it go uncounted.  32 is far more targets than
 * any realistic run. */
#define MOUNTS_MAX 32

#define EXCLUDE_CACHE_SIZE 256
static pid_t g_excluded_pids[EXCLUDE_CACHE_SIZE];
static int   g_excluded_count = 0;

static bool excluded_cache_contains(pid_t pid)
{
    for (int i = 0; i < g_excluded_count; i++)
        if (g_excluded_pids[i] == pid) return true;
    return false;
}

static void excluded_cache_add(pid_t pid)
{
    if (g_excluded_count < EXCLUDE_CACHE_SIZE)
        g_excluded_pids[g_excluded_count++] = pid;
}

/**
 * Check whether event_pid belongs to any excluded process tree.
 * Same walk-up-/proc-stat logic as pid_matches, but with the
 * exclude-root set instead of the single scanner_pid.
 */
static bool pid_excluded(pid_t event_pid)
{
    if (g_exclude_root_count == 0) return false;

    /* Direct root match. */
    for (int i = 0; i < g_exclude_root_count; i++)
        if (event_pid == g_exclude_roots[i]) return true;

    /* Cached descendant. */
    if (excluded_cache_contains(event_pid)) return true;

    /* Walk up /proc looking for any exclude root. */
    pid_t cur = event_pid;
    for (int depth = 0; depth < 32; depth++) {
        pid_t ppid = get_ppid(cur);
        if (ppid <= 1) return false;
        for (int i = 0; i < g_exclude_root_count; i++) {
            if (ppid == g_exclude_roots[i]
                || excluded_cache_contains(ppid)) {
                excluded_cache_add(event_pid);
                return true;
            }
        }
        cur = ppid;
    }
    return false;
}

/**
 * Check if event_pid is the scanner_pid or a descendant of it.
 * Walks up /proc/<pid>/stat up to 32 levels.
 *
 * Excludes events from any --exclude-pid root (or descendant)
 * regardless of scanner_pid, so the "all PIDs" mode can still
 * be used on a shared mount as long as the other scanners are
 * listed as exclude roots.
 */
static bool pid_matches(pid_t event_pid, pid_t scanner_pid, bool tree_mode)
{
    if (pid_excluded(event_pid)) return false;
    if (scanner_pid == 0) return true;  /* no PID filter — count all events */
    if (event_pid == scanner_pid) return true;
    if (!tree_mode) return false;
    if (pid_cache_contains(event_pid)) return true;

    pid_t cur = event_pid;
    for (int depth = 0; depth < 32; depth++) {
        pid_t ppid = get_ppid(cur);
        if (ppid <= 1) return false;
        if (ppid == scanner_pid || pid_cache_contains(ppid)) {
            pid_cache_add(event_pid);
            return true;
        }
        cur = ppid;
    }
    return false;
}

/* ── file path resolution ────────────────────────────────────────────────── */

/**
 * Resolve an fanotify event fd to its file path via /proc/self/fd/<fd>.
 * Returns the length written to buf, or 0 on failure.
 */
static size_t resolve_fd_path(int fd, char *buf, size_t bufsz)
{
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(link, buf, bufsz - 1);
    if (n <= 0)
        return 0;
    buf[n] = '\0';
    return (size_t)n;
}

static void emit_file(const char *path)
{
    /* "FILE <path>\n" — unbuffered. */
    struct iovec iov[3];
    iov[0].iov_base = (void *)"FILE ";
    iov[0].iov_len  = 5;
    iov[1].iov_base = (void *)path;
    iov[1].iov_len  = strlen(path);
    iov[2].iov_base = (void *)"\n";
    iov[2].iov_len  = 1;
    ssize_t wr = writev(STDOUT_FILENO, iov, 3);
    (void)wr;  /* best-effort emit */
}

/* ── fanotify group setup ────────────────────────────────────────────────── */

/*
 * Open a fresh fanotify group and add a FAN_OPEN mark for every mount
 * path.  want_fid selects FAN_REPORT_FID (events carry a file-id rather
 * than an open fd — no expensive close() per event on FUSE mounts);
 * mark_type is FAN_MARK_FILESYSTEM (FID groups) or FAN_MARK_MOUNT.
 *
 * Returns the group fd on success, or -1 with the group closed (and
 * errno preserved from the failing call) if init or any mark fails.
 * Each call starts from a fresh group, so a failure partway through the
 * mount list never leaves a half-marked group behind for the caller's
 * fallback to trip over.
 */
static int setup_group(bool want_fid, unsigned mark_type,
                       const char *const *paths, int n)
{
    unsigned init_flags = FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK
                        | FAN_UNLIMITED_QUEUE;
    if (want_fid)
        init_flags |= FAN_REPORT_FID;

    int fd = fanotify_init(init_flags, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;

    for (int i = 0; i < n; i++) {
        if (fanotify_mark(fd, FAN_MARK_ADD | mark_type,
                          FAN_OPEN, AT_FDCWD, paths[i]) < 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return -1;
        }
    }
    return fd;
}

/* ── main ────────────────────────────────────────────────────────────────── */

int main(int argc, char *argv[])
{
    const char *mount_paths[MOUNTS_MAX];
    int         mount_count = 0;
    pid_t       scanner_pid = 0;
    int         interval_ms = 1000;
    bool        log_files   = false;
    bool        pid_tree    = false;

    /* Parse arguments. */
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--mount") == 0 && i + 1 < argc) {
            if (mount_count < MOUNTS_MAX)
                mount_paths[mount_count++] = argv[++i];
            else
                ++i; /* over the limit — consume the value, drop the mount */
        } else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            scanner_pid = (pid_t)atoi(argv[++i]);
        } else if (strcmp(argv[i], "--exclude-pid") == 0 && i + 1 < argc) {
            pid_t ex = (pid_t)atoi(argv[++i]);
            if (ex > 0 && g_exclude_root_count < EXCLUDE_ROOTS_MAX)
                g_exclude_roots[g_exclude_root_count++] = ex;
        } else if (strcmp(argv[i], "--interval") == 0 && i + 1 < argc) {
            interval_ms = atoi(argv[++i]);
            if (interval_ms < 100) interval_ms = 100;
        } else if (strcmp(argv[i], "--log-files") == 0) {
            log_files = true;
        } else if (strcmp(argv[i], "--pid-tree") == 0) {
            pid_tree = true;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        }
    }

    if (mount_count == 0 || scanner_pid < 0) {
        usage(argv[0]);
        return 1;
    }

    /* Verify every mount path exists. */
    for (int i = 0; i < mount_count; i++) {
        struct stat st;
        if (stat(mount_paths[i], &st) != 0) {
            emit_error("mount path does not exist");
            return 1;
        }
    }

    /* Install signal handlers for clean shutdown. */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT,  &sa, NULL);

    /* ── fanotify setup ──────────────────────────────────────────────────── */

    /* Try FAN_REPORT_FID first — events carry a file-id instead of an
     * open fd, eliminating the expensive close() on FUSE mounts.  Fall
     * back to the traditional fd-based mode if FAN_REPORT_FID is not
     * available (kernel < 5.1) or if a mark cannot be added.
     *
     * The fallback at mark time matters: FAN_REPORT_FID groups can fail
     * fanotify_mark with EXDEV or EOPNOTSUPP on filesystems where the
     * kernel cannot encode file handles or where the path sits under a
     * subvolume with a different fsid than its root superblock (see
     * fanotify_mark(2) ERRORS).  EXDEV is a FID-only return code, so it
     * cannot occur in legacy mode at all — dropping FID is enough to
     * recover.  A FID group that failed a mark cannot be reused, so each
     * setup_group() attempt opens a fresh group.
     *
     * Every --mount gets its own mark (one FUSE proxy mount per scan
     * target), so a multi-target scan is fully covered, not just its
     * first mount.  setup_group() marks all-or-nothing, so the chosen
     * mode is the same for every mount.                                */
    bool use_fid = true;
    int fan_fd = setup_group(true, FAN_MARK_FILESYSTEM,
                             mount_paths, mount_count);
    if (fan_fd < 0) {
        /* FID group with FAN_MARK_FILESYSTEM unavailable for at least
         * one mount.  Retry as a FID group using FAN_MARK_MOUNT —
         * covers older kernels with FAN_REPORT_FID but no
         * FAN_MARK_FILESYSTEM support. */
        fan_fd = setup_group(true, FAN_MARK_MOUNT, mount_paths, mount_count);
    }
    if (fan_fd < 0) {
        /* No usable FID mode — fall back to legacy fd-based mode. */
        use_fid = false;
        fan_fd = setup_group(false, FAN_MARK_MOUNT, mount_paths, mount_count);
    }
    if (fan_fd < 0) {
        if (errno == EPERM)
            emit_error("fanotify setup: permission denied (need CAP_SYS_ADMIN)");
        else
            emit_error("fanotify setup failed (is each --mount a mount point?)");
        return 1;
    }

    /* ── event loop ──────────────────────────────────────────────────────── */

    /* Start background thread for closing event fds (legacy mode only). */
    if (!use_fid)
        pthread_create(&g_closer_thread, NULL, closer_thread_func, NULL);

    /*
     * We poll the fanotify fd with a timeout so we can:
     *   1. Check if the scanner PID is still alive
     *   2. Emit periodic COUNT updates
     *   3. React to signals (g_quit)
     */
    struct pollfd pfd = { .fd = fan_fd, .events = POLLIN };
    uint64_t next_report = now_ms() + (uint64_t)interval_ms;
    uint64_t next_pid_check = now_ms() + 2000; /* check PID every 2s */

    /* Aligned buffer for fanotify events (256 KiB to reduce syscall
     * overhead when the scanner generates bursts of open() calls). */
    char buf[256 * 1024] __attribute__((aligned(__alignof__(struct fanotify_event_metadata))));

    while (!g_quit) {
        uint64_t now = now_ms();
        int timeout = 200; /* max 200ms sleep to stay responsive */

        int ret = poll(&pfd, 1, timeout);
        if (ret < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        if (ret > 0 && (pfd.revents & POLLIN)) {
            /* Read in a tight loop until the queue is drained (EAGAIN)
             * before returning to poll().  This avoids one poll() syscall
             * per event and allows the kernel to batch events into
             * larger read() results. */
            for (;;) {
                ssize_t len = read(fan_fd, buf, sizeof(buf));
                if (len <= 0)
                    break; /* EAGAIN or error — back to poll() */

                struct fanotify_event_metadata *meta =
                    (struct fanotify_event_metadata *)buf;

                while (FAN_EVENT_OK(meta, len)) {
                    /* Detect queue overflow. In FID mode, all events have
                     * fd == FAN_NOFD, so check the mask explicitly. */
                    if (meta->vers == FANOTIFY_METADATA_VERSION
                        && (meta->mask & FAN_Q_OVERFLOW)) {
                        g_overflow++;
                        meta = FAN_EVENT_NEXT(meta, len);
                        continue;
                    }

                    if (meta->vers == FANOTIFY_METADATA_VERSION
                        && pid_matches(meta->pid, scanner_pid, pid_tree)) {
                        g_count++;

                        /* Resolve and emit file path if --log-files is active. */
                        if (log_files && meta->fd >= 0) {
                            char pathbuf[PATH_MAX];
                            if (resolve_fd_path(meta->fd, pathbuf, sizeof(pathbuf)) > 0)
                                emit_file(pathbuf);
                        }
                    }
                    /* Close the event fd (legacy mode only; FID mode has FAN_NOFD). */
                    if (meta->fd >= 0)
                        defer_close(meta->fd);

                    meta = FAN_EVENT_NEXT(meta, len);
                }
            }
        }

        /* fds are closed asynchronously by the closer thread. */

        /* Periodic reporting. */
        now = now_ms();
        if (now >= next_report) {
            if (g_count != g_last_reported) {
                emit_count("COUNT", g_count);
                g_last_reported = g_count;
            }
            next_report = now + (uint64_t)interval_ms;
        }

        /* Check if scanner PID is still alive (skip in all-PIDs mode). */
        if (scanner_pid > 0 && now >= next_pid_check) {
            if (!pid_alive(scanner_pid)) {
                /* Scanner has exited — fall through to drain loop. */
                break;
            }
            next_pid_check = now + 2000;
        }
    }

    /* ── Drain: read remaining events from the fanotify queue ──────────── */
    /* After the scanner exits or SIGTERM arrives, events may still be
     * queued in the kernel.  Read until the queue is empty (EAGAIN)
     * or a generous timeout expires, so we don't lose late events. */
    {
        uint64_t drain_deadline = now_ms() + 30000; /* max 30 seconds */
        while (now_ms() < drain_deadline) {
            int ret = poll(&pfd, 1, 100);
            if (ret < 0) {
                if (errno == EINTR)
                    continue; /* signal interrupted poll — retry */
                break;
            }
            if (ret == 0)
                break; /* timeout — queue is empty, we're done */
            if (!(pfd.revents & POLLIN))
                break;

            for (;;) {
                ssize_t len = read(fan_fd, buf, sizeof(buf));
                if (len <= 0)
                    break;

                struct fanotify_event_metadata *meta =
                    (struct fanotify_event_metadata *)buf;
                while (FAN_EVENT_OK(meta, len)) {
                    if (meta->vers == FANOTIFY_METADATA_VERSION
                        && (meta->mask & FAN_Q_OVERFLOW)) {
                        g_overflow++;
                        meta = FAN_EVENT_NEXT(meta, len);
                        continue;
                    }
                    if (meta->vers == FANOTIFY_METADATA_VERSION
                        && pid_matches(meta->pid, scanner_pid, pid_tree)) {
                        g_count++;
                        if (log_files && meta->fd >= 0) {
                            char pathbuf[PATH_MAX];
                            if (resolve_fd_path(meta->fd, pathbuf, sizeof(pathbuf)) > 0)
                                emit_file(pathbuf);
                        }
                    }
                    if (meta->fd >= 0)
                        defer_close(meta->fd);
                    meta = FAN_EVENT_NEXT(meta, len);
                }
            }
        }
    }

    /* Close any remaining deferred fds via the closer thread (legacy mode). */
    if (!use_fid) {
        g_closer_quit = 1;
        pthread_join(g_closer_thread, NULL);
    }

    /* Final report. */
    emit_count("DONE", g_count);
    emit_count("OVERFLOW", g_overflow);

    /* Cleanup.  close() drops every mark on its own; remove them
     * explicitly first (best-effort, errors ignored) to mirror the
     * original teardown.  The mark type here may not match the one that
     * was added in FID mode, in which case the remove is a harmless
     * no-op and close() does the real work. */
    for (int i = 0; i < mount_count; i++)
        fanotify_mark(fan_fd, FAN_MARK_REMOVE | FAN_MARK_MOUNT,
                      FAN_OPEN, AT_FDCWD, mount_paths[i]);
    close(fan_fd);

    return 0;
}

// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "resourcemonitor.h"

#include <QFile>
#include <QStorageInfo>

#include <algorithm>
#include <sys/sysinfo.h>   // sysinfo(2)
#include <sys/vfs.h>       // statfs(2), TMPFS_MAGIC
#include <linux/magic.h>   // TMPFS_MAGIC constant

namespace AVRunner {

static constexpr int kPollIntervalMs = 5000;   // 5 s

ResourceMonitor::ResourceMonitor(QObject *parent)
    : ResourceMonitor(parent, Thresholds{})
{}

ResourceMonitor::ResourceMonitor(QObject *parent, const Thresholds &thresholds)
    : QObject(parent)
    , m_thresholds(thresholds)
{
    m_timer.setInterval(kPollIntervalMs);
    m_timer.setSingleShot(false);
    connect(&m_timer, &QTimer::timeout, this, &ResourceMonitor::onTimer);
}

void ResourceMonitor::start()
{
    // Reset warning state so a new scan starts with a clean slate.
    m_ramWarnIssued      = false;
    m_ramCriticalIssued  = false;
    m_diskWarnIssued     = false;
    m_diskCriticalIssued = false;
    m_tmpfsWarnIssued    = false;
    m_tmpfsCritIssued    = false;

    m_timer.start();
    // Run once immediately so we don't miss a pre-existing low condition.
    onTimer();
}

void ResourceMonitor::stop()
{
    m_timer.stop();
}

// ── Polling ───────────────────────────────────────────────────────────────────

void ResourceMonitor::onTimer()
{
    // ── RAM ──────────────────────────────────────────────────────────────────
    const qint64 freeRam = freeRamBytes();
    if (freeRam >= 0) {
        if (freeRam < m_thresholds.ramCriticalBytes) {
            if (!m_ramCriticalIssued) {
                m_ramCriticalIssued = true;
                m_ramWarnIssued     = true;   // suppress the lower-priority one
                Q_EMIT resourceCritical(Resource::Ram,
                                        freeRam,
                                        m_thresholds.ramCriticalBytes);
            }
        } else if (freeRam < m_thresholds.ramWarnBytes) {
            if (!m_ramWarnIssued) {
                m_ramWarnIssued = true;
                Q_EMIT resourceLow(Resource::Ram,
                                   freeRam,
                                   m_thresholds.ramWarnBytes);
            }
            // Allow critical to fire later if it deteriorates further.
            m_ramCriticalIssued = false;
        } else {
            // Condition cleared – allow warnings to re-fire if it dips again.
            m_ramWarnIssued     = false;
            m_ramCriticalIssued = false;
        }
    }

    // ── Disk ─────────────────────────────────────────────────────────────────
    const qint64 freeDisk = freeDiskBytes();
    if (freeDisk >= 0) {
        if (freeDisk < m_thresholds.diskCriticalBytes) {
            if (!m_diskCriticalIssued) {
                m_diskCriticalIssued = true;
                m_diskWarnIssued     = true;
                Q_EMIT resourceCritical(Resource::Disk,
                                        freeDisk,
                                        m_thresholds.diskCriticalBytes);
            }
        } else if (freeDisk < m_thresholds.diskWarnBytes) {
            if (!m_diskWarnIssued) {
                m_diskWarnIssued = true;
                Q_EMIT resourceLow(Resource::Disk,
                                   freeDisk,
                                   m_thresholds.diskWarnBytes);
            }
            m_diskCriticalIssued = false;
        } else {
            m_diskWarnIssued     = false;
            m_diskCriticalIssued = false;
        }
    }

    // ── Tmpfs ────────────────────────────────────────────────────────────────
    // Compare /tmp's own free-bytes count against its cap.  Both numbers
    // come from a single statvfs(2) on /tmp, so they cannot disagree.
    //
    // Earlier code took /tmp's cap from QStorageInfo and the "used"
    // value from /proc/meminfo's Shmem field, which is system-wide
    // (every tmpfs mount plus shared memory contributes).  On a system
    // with several tmpfs mounts (Desinfect has /tmp, /run, /dev/shm)
    // that mixed two unrelated quantities and could even report
    // "used > cap", which we then had to clamp.  The pair (cap, avail)
    // from one source removes that whole class of confusion.
    const qint64 cap   = tmpfsCapBytes();
    const qint64 avail = tmpfsAvailableBytes();
    if (cap > 0 && avail >= 0) {
        const qint64 warnThresh = cap *
            (100 - m_thresholds.tmpfsWarnPercent) / 100;
        const qint64 critThresh = cap *
            (100 - m_thresholds.tmpfsCriticalPercent) / 100;

        if (avail < critThresh) {
            if (!m_tmpfsCritIssued) {
                m_tmpfsCritIssued = true;
                m_tmpfsWarnIssued = true;
                Q_EMIT resourceCritical(Resource::Tmpfs, avail, critThresh);
            }
        } else if (avail < warnThresh) {
            if (!m_tmpfsWarnIssued) {
                m_tmpfsWarnIssued = true;
                Q_EMIT resourceLow(Resource::Tmpfs, avail, warnThresh);
            }
            m_tmpfsCritIssued = false;
        } else {
            m_tmpfsWarnIssued = false;
            m_tmpfsCritIssued = false;
        }
    }
}

// ── System queries ────────────────────────────────────────────────────────────

qint64 ResourceMonitor::freeRamBytes()
{
    // Prefer MemAvailable from /proc/meminfo when present.  This is
    // the kernel's own estimate of how much RAM is available to
    // user programs without paging — it accounts for reclaimable
    // page cache, slab, and other caches that the kernel can release
    // under memory pressure without harming workloads.
    //
    // The previous approach (sysinfo.freeram + sysinfo.bufferram)
    // was a heavy under-estimate: it counted only the 'Buffers'
    // portion of buff/cache (typically a few hundred MiB) and
    // missed the much larger 'Cached' and 'SReclaimable' portions
    // that the kernel can also reclaim.  On a 16 GiB box with
    // 12 GiB of buff/cache, the old code saw ~500 MiB and would
    // trigger the 256 MiB warning even though MemAvailable
    // reported a comfortable 12 GiB.
    //
    // MemAvailable has been in mainline kernels since 3.14 (2014)
    // and is present in /proc/meminfo on every Linux avrunner
    // realistically runs on.  Falls back to the sysinfo proxy if
    // the line is missing for any reason.
    // NB: do not gate the loop on QFile::atEnd().  /proc/meminfo
    // reports st_size == 0 (it's a virtual file synthesised by the
    // kernel on each read), and QFileDevice::atEnd() answers
    // "pos >= size", so it returns true *before* the first read.
    // The MemAvailable line is never reached, the function silently
    // falls through to the sysinfo proxy, and the warning
    // (228 MiB free) is raised on systems with several GiB of
    // reclaimable cache — exactly the regression the MemAvailable
    // switch was meant to fix.  Drive the loop off readLine()'s
    // own EOF signal (empty buffer) instead.
    QFile f(QStringLiteral("/proc/meminfo"));
    if (f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        for (;;) {
            const QByteArray line = f.readLine();
            if (line.isEmpty())
                break;
            if (!line.startsWith("MemAvailable:"))
                continue;
            // Format: "MemAvailable:   12345678 kB"
            const QList<QByteArray> parts = line.simplified().split(' ');
            if (parts.size() < 2)
                break;
            bool ok = false;
            const qint64 kib = parts[1].toLongLong(&ok);
            if (ok)
                return kib * 1024;
            break;
        }
    }

    // Fallback: conservative sysinfo proxy.  Underestimates available
    // RAM, but at least won't read uninitialised memory.
    struct sysinfo si {};
    if (::sysinfo(&si) != 0)
        return -1;
    return static_cast<qint64>(si.freeram + si.bufferram)
           * static_cast<qint64>(si.mem_unit);
}

qint64 ResourceMonitor::freeDiskBytes()
{
    // QStorageInfo for "/" gives us available bytes (honoring reserved blocks).
    const QStorageInfo info(QStringLiteral("/"));
    if (!info.isValid() || !info.isReady())
        return -1;
    return info.bytesFree();
}

qint64 ResourceMonitor::shmemBytes()
{
    QFile f(QStringLiteral("/proc/meminfo"));
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text))
        return -1;
    // See freeRamBytes() for why we must not gate on QFile::atEnd()
    // here: /proc/meminfo reports st_size == 0, so atEnd() is true
    // before any read and the loop body would never execute.
    for (;;) {
        const QByteArray line = f.readLine();
        if (line.isEmpty())
            break;
        if (!line.startsWith("Shmem:"))
            continue;
        // Format: "Shmem:    123456 kB"
        const QList<QByteArray> parts = line.simplified().split(' ');
        if (parts.size() < 2)
            return -1;
        bool ok = false;
        const qint64 kib = parts[1].toLongLong(&ok);
        return ok ? kib * 1024 : -1;
    }
    return -1;
}

qint64 ResourceMonitor::tmpfsCapBytes()
{
    // Only honour /tmp's cap if /tmp is actually a tmpfs.  On systems where
    // /tmp is on the root filesystem, statvfs would report the whole root
    // partition, which is not a meaningful cap for tmpfs.
    struct statfs sf {};
    if (::statfs("/tmp", &sf) != 0)
        return -1;
    if (sf.f_type != TMPFS_MAGIC)
        return -1;

    // QStorageInfo for /tmp: bytesTotal() = f_blocks * f_frsize = the
    // tmpfs size= mount option (default 50% of RAM, or whatever the
    // system was configured with).
    const QStorageInfo info(QStringLiteral("/tmp"));
    if (!info.isValid() || !info.isReady())
        return -1;
    return info.bytesTotal();
}

qint64 ResourceMonitor::tmpfsAvailableBytes()
{
    // Mirror of tmpfsCapBytes() — same source, same /tmp-is-tmpfs
    // guard, just asking the kernel for "how many bytes can still
    // be written to this mount" instead of "what is its cap".
    // Using one source for both numbers guarantees they cannot
    // contradict each other.
    struct statfs sf {};
    if (::statfs("/tmp", &sf) != 0)
        return -1;
    if (sf.f_type != TMPFS_MAGIC)
        return -1;

    const QStorageInfo info(QStringLiteral("/tmp"));
    if (!info.isValid() || !info.isReady())
        return -1;
    return info.bytesAvailable();
}

} // namespace AVRunner

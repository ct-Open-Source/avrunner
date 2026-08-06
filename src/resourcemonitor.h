// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QObject>
#include <QTimer>

namespace AVRunner {

/**
 * @brief Monitors RAM, swap, memory pressure, root-disk and tmpfs usage
 *        while a scan is running
 *        and emits a warning signal when any of them gets tight.
 *
 * Each watched resource has a "warn" level (emit resourceLow once) and a
 * "critical" level (emit resourceCritical, should abort the scan).
 *
 * Default thresholds (RAM and disk in bytes, tmpfs in percent of its cap):
 *
 *   RAM warn:      256 MiB free        -> yellow warning
 *   RAM critical:   64 MiB free        -> red warning + abort offered
 *   Disk warn:     512 MiB free        -> yellow warning
 *   Disk critical: 128 MiB free        -> red warning + abort offered
 *   Tmpfs warn:     80% of /tmp's cap  -> yellow warning
 *   Tmpfs critical: 95% of /tmp's cap  -> red warning + abort offered
 *
 * Tmpfs note: this checks /proc/meminfo's Shmem field — the system-wide
 * tmpfs usage, not per-mount.  /tmp's statvfs is consulted only to learn
 * the cap (size= mount option), which is shared across all tmpfs mounts
 * on systems with the usual default-mount setup.  If /tmp is not a tmpfs
 * (e.g. development setups), tmpfs monitoring is silently disabled.
 *
 * The monitor polls every 5 seconds while active.  Once a warning has
 * been emitted for a given resource it is not re-emitted until the
 * condition clears and re-triggers, avoiding notification spam.
 *
 * Usage:
 *   ResourceMonitor mon;
 *   connect(&mon, &ResourceMonitor::resourceLow, ...);
 *   connect(&mon, &ResourceMonitor::resourceCritical, ...);
 *   mon.start();   // call when scan begins
 *   mon.stop();    // call when scan ends
 */
class ResourceMonitor : public QObject
{
    Q_OBJECT

public:
    enum class Resource { Ram, Disk, Tmpfs, Swap, Pressure };
    Q_ENUM(Resource)

    enum class Level { Low, Critical };
    Q_ENUM(Level)

    struct Thresholds {
        qint64 ramWarnBytes      = 256LL * 1024 * 1024;   //  256 MiB
        qint64 ramCriticalBytes  =  64LL * 1024 * 1024;   //   64 MiB
        qint64 diskWarnBytes     = 512LL * 1024 * 1024;   //  512 MiB
        qint64 diskCriticalBytes = 128LL * 1024 * 1024;   //  128 MiB
        // Tmpfs thresholds are percentages of the /tmp cap, used by
        // every tmpfs on the system in the default setup.
        int    tmpfsWarnPercent     = 80;
        int    tmpfsCriticalPercent = 95;
        // Swap thresholds are percentages of SwapTotal (used%).
        int    swapWarnPercent      = 80;
        int    swapCriticalPercent  = 95;
        // Memory-pressure thresholds are PSI "full avg10" percentages —
        // the share of the last 10 s all tasks were stalled on memory.
        // This is the earliest "running out of memory" signal; kept
        // conservative so a brief allocation spike (a scanner loading its
        // signature DB) doesn't false-alarm.  Tune in the field.
        int    pressureWarnPercent     = 20;
        int    pressureCriticalPercent = 50;
    };

    /// Construct with default thresholds.
    explicit ResourceMonitor(QObject *parent = nullptr);
    /// Construct with custom thresholds.
    ResourceMonitor(QObject *parent, const Thresholds &thresholds);

    void start();
    void stop();
    [[nodiscard]] bool isActive() const { return m_timer.isActive(); }

Q_SIGNALS:
    /**
     * Emitted when @p resource drops below the warn threshold.
     * For RAM and Disk: @p available is free bytes, @p threshold is
     * the warn threshold in bytes.  For Tmpfs: @p available is
     * (cap - shmem) in bytes, @p threshold is the slack at which the
     * warning fires (cap × (100 - warnPercent) / 100).
     */
    void resourceLow(AVRunner::ResourceMonitor::Resource resource,
                     qint64 available, qint64 threshold);

    /**
     * Emitted when @p resource drops below the critical threshold.
     * Callers should offer to abort the running scan immediately.
     */
    void resourceCritical(AVRunner::ResourceMonitor::Resource resource,
                          qint64 available, qint64 threshold);

private Q_SLOTS:
    void onTimer();

public:
    static qint64 freeRamBytes();
    static qint64 freeDiskBytes();   ///< free bytes on the filesystem of "/"

    /// System-wide tmpfs usage from /proc/meminfo's Shmem field.
    /// Returns -1 if /proc/meminfo is unreadable.
    ///
    /// NB: counts *all* tmpfs mounts on the system (and shared memory)
    /// — it is not specific to /tmp.  Kept around because it's still
    /// a useful proxy for RAM-resident temp pressure overall.  For
    /// the /tmp-specific check used by the resource-warning path,
    /// prefer tmpfsAvailableBytes() instead.
    static qint64 shmemBytes();

    /// Cap (size= mount option) of /tmp if it is a tmpfs, else -1.
    /// Used as the reference for tmpfs percent-fill calculations.
    static qint64 tmpfsCapBytes();

    /// Free bytes specifically on /tmp.  Same source as
    /// tmpfsCapBytes(): one statvfs(2) call on /tmp.  Returns -1
    /// if /tmp is not a tmpfs or the call fails.
    ///
    /// Used by the resource-warning path so that cap and free
    /// reflect the same mount and cannot disagree with each other
    /// (the previous shmem-based approach mixed the cap of /tmp
    /// with system-wide tmpfs usage, which could exceed the cap
    /// when other tmpfs mounts were busy).
    static qint64 tmpfsAvailableBytes();

    /// SwapFree / SwapTotal from /proc/meminfo, in bytes.  swapTotalBytes()
    /// returns 0 when the system has no swap (SwapTotal: 0) so callers can
    /// disable swap monitoring; both return -1 if /proc/meminfo is unreadable.
    static qint64 freeSwapBytes();
    static qint64 swapTotalBytes();

    /// Memory-pressure "full avg10" from /proc/pressure/memory (PSI), in
    /// centipercent (23.45 % -> 2345).  Returns -1 when PSI is unavailable
    /// (kernel < 4.20 / CONFIG_PSI off).  Unlike the others, higher is worse.
    static qint64 memoryPressureCentipercent();

private:
    /// Read a named /proc/meminfo field (e.g. "SwapFree:") in bytes, -1 if absent.
    static qint64 meminfoFieldBytes(const char *field);

    Thresholds m_thresholds;
    QTimer     m_timer;

    // Track which warnings have already been issued so we don't spam.
    bool m_ramWarnIssued      { false };
    bool m_ramCriticalIssued  { false };
    bool m_diskWarnIssued     { false };
    bool m_diskCriticalIssued { false };
    bool m_tmpfsWarnIssued    { false };
    bool m_tmpfsCritIssued    { false };
    bool m_swapWarnIssued     { false };
    bool m_swapCritIssued     { false };
    bool m_pressureWarnIssued { false };
    bool m_pressureCritIssued { false };
};

} // namespace AVRunner

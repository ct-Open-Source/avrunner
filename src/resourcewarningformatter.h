// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "resourcemonitor.h"

#include <KLocalizedString>

#include <QString>

namespace AVRunner {

/**
 * @brief Localised wording for resource-monitor warnings.
 *
 * Centralises the user-visible text for low-RAM / low-disk /
 * low-tmpfs conditions so the overview checklist, per-scanner
 * activity log, banner and critical dialog all say compatible
 * things.  Each entry point is a `static` helper; no state.
 *
 * Resource-specific notes:
 *
 *  * Tmpfs is the trickiest case for wording.  On Desinfect tmpfs
 *    backs /tmp, /run and the per-mount tmpfs each scanner can
 *    request — i.e. it is RAM, just exposed as a filesystem.  The
 *    user's first instinct on "low storage" is to look at the disk,
 *    which is the wrong place here.  The texts deliberately use
 *    "temporary storage" (not "disk space") and add a short
 *    explanation so the user knows what filled up and why.
 *
 *  * For the actionable hint (`tipText`), the recommendation is to
 *    nudge the user toward scan options that reduce on-disk temp
 *    pressure: smaller MaxFileSize cuts off the largest archives
 *    before scanners try to extract them; disabling archive scans
 *    avoids extraction entirely.  Both are reachable from the same
 *    Scan Options dialog the user can open from the menu.
 */
class ResourceWarningFormatter
{
public:
    /// Pretty-print a byte count as "X MiB" or "X.Y GiB".
    [[nodiscard]] static QString formatBytes(qint64 bytes)
    {
        if (bytes >= 1024LL * 1024 * 1024)
            return QStringLiteral("%1 GiB")
                .arg(bytes / (1024.0 * 1024 * 1024), 0, 'f', 1);
        return QStringLiteral("%1 MiB")
            .arg(bytes / (1024.0 * 1024), 0, 'f', 0);
    }

    /// Short headline suitable for the overview-checklist warnings
    /// strip (one line, no leading ⚠ — the caller adds that).
    /// @p available  Free bytes (or, for tmpfs, slack to the cap).
    [[nodiscard]] static QString headline(ResourceMonitor::Resource res,
                                          qint64 available)
    {
        switch (res) {
        case ResourceMonitor::Resource::Ram:
            return i18n("Low memory: %1 free",
                        formatBytes(available));
        case ResourceMonitor::Resource::Disk:
            return i18n("Low disk space: %1 free",
                        formatBytes(available));
        case ResourceMonitor::Resource::Tmpfs: {
            const qint64 cap = ResourceMonitor::tmpfsCapBytes();
            const int percentUsed = (cap > 0)
                ? static_cast<int>(100 - (available * 100 / cap))
                : 0;
            return i18n("Low temporary storage: %1% used, %2 free "
                        "(RAM-backed area scanners use for archives, "
                        "caches and logs)",
                        percentUsed,
                        formatBytes(available));
        }
        case ResourceMonitor::Resource::Swap: {
            const qint64 total = ResourceMonitor::swapTotalBytes();
            const int percentUsed = (total > 0)
                ? static_cast<int>(100 - (available * 100 / total))
                : 0;
            return i18n("Low swap space: %1% used, %2 free",
                        percentUsed, formatBytes(available));
        }
        case ResourceMonitor::Resource::Pressure:
            // available is the PSI full-avg10 in centipercent.
            return i18n("Memory under pressure: stalled %1% of the time "
                        "(the system is starting to run out of memory)",
                        static_cast<int>(available / 100));
        }
        return {};  // unreachable; silences the compiler
    }

    /// Short actionable hint matching the headline.  May be empty
    /// when no obvious user action helps (low RAM is rarely fixable
    /// from inside the running app).
    [[nodiscard]] static QString tipText(ResourceMonitor::Resource res)
    {
        switch (res) {
        case ResourceMonitor::Resource::Ram:
            // No good single knob the user can turn from inside
            // the app — closing other apps is what helps, but
            // we don't want to tell the user how to use their
            // desktop.  Keep the hint empty.
            return {};
        case ResourceMonitor::Resource::Disk:
            // /-disk pressure on Desinfect is unusual (the system
            // runs from a live USB with overlayfs).  When it does
            // happen, it's typically the report directory or the
            // log files.  No simple in-app knob.
            return {};
        case ResourceMonitor::Resource::Tmpfs:
            return i18n("Tip: reduce 'Maximum file size' in Scan "
                        "Options, or disable archive scanning, to "
                        "lower the load on temporary storage.");
        case ResourceMonitor::Resource::Swap:
        case ResourceMonitor::Resource::Pressure:
            return i18n("Tip: reduce 'Maximum file size' in Scan Options, "
                        "or disable archive scanning, to lower memory use.");
        }
        return {};
    }

    /// "X% used" share if known, otherwise empty.
    [[nodiscard]] static QString tmpfsPercentUsed(qint64 available)
    {
        const qint64 cap = ResourceMonitor::tmpfsCapBytes();
        if (cap <= 0) return {};
        const int percentUsed =
            static_cast<int>(100 - (available * 100 / cap));
        return QString::number(percentUsed);
    }
};

} // namespace AVRunner

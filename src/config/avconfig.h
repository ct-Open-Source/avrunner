// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "scanoptions.h"
#include "scannerprofile.h"
#include <KSharedConfig>
#include <QList>
#include <QString>

namespace AVRunner {

/**
 * @brief Central configuration accessor.
 *
 * User settings: ~/.config/<APP_ID>rc (KDE KSharedConfig)
 *
 * Scanner definitions: loaded from .conf files in XDG data dirs:
 *   /usr/share/avrunner/scanners/   (system, shipped with the package)
 *   ~/.local/share/avrunner/scanners/   (user overrides)
 *
 * Each .conf file has [Scanner] and [OutputParser] groups.
 * Scanner ID = filename without .conf extension (e.g. ClamAV.conf → "ClamAV").
 */
class AVConfig
{
public:
    explicit AVConfig();

    /// Reload from disk (call after external edits).
    void reload();

    /// Returns all configured scanner profiles.
    [[nodiscard]] QList<ScannerProfile> scannerProfiles() const;

    /// Returns the parser profile for the given id.
    [[nodiscard]] ParserProfile parserProfile(const QString &id) const;

    /// Milliseconds to wait after SIGTERM before sending SIGKILL.
    [[nodiscard]] int terminateTimeoutMs() const;

    [[nodiscard]] bool elevatedScanEnabled() const;
    void setElevatedScanEnabled(bool enabled);

    [[nodiscard]] bool verboseLogEnabled() const;
    void setVerboseLogEnabled(bool enabled);

    [[nodiscard]] int maxFileSizeMiB() const;
    void setMaxFileSizeMiB(int mib);

    /// Size cap (MiB) for the report export's on-demand hashing of not-scanned
    /// files ([General] SkippedHashSizeCapMiB, default 256).
    [[nodiscard]] int skippedHashSizeCapMiB() const;

    [[nodiscard]] bool scanArchivesEnabled() const;
    void setScanArchivesEnabled(bool enabled);

    [[nodiscard]] bool detectPuaEnabled() const;
    void setDetectPuaEnabled(bool enabled);

    [[nodiscard]] bool parallelScanEnabled() const;
    void setParallelScanEnabled(bool enabled);

    /// Whether to prevent screen blanking during scans.  Default: false.
    [[nodiscard]] bool inhibitScreenEnabled() const;
    void setInhibitScreenEnabled(bool enabled);

    /// Whether to show all partitions in the mount dialog, including
    /// EFI, boot, and live-system partitions.  Default: false.
    [[nodiscard]] bool showAllPartitionsEnabled() const;
    void setShowAllPartitionsEnabled(bool enabled);

    [[nodiscard]] QStringList scannerOrder() const;
    void setScannerOrder(const QStringList &order);

    // ── FUSE proxy filter options ─────────────────────────────────────
    [[nodiscard]] QString nsrlDatPath() const;
    void setNsrlDatPath(const QString &path);

    [[nodiscard]] bool exposeAdsEnabled() const;
    void setExposeAdsEnabled(bool enabled);

    [[nodiscard]] QString filterExpression() const;
    void setFilterExpression(const QString &expr);
    [[nodiscard]] QString adsFilterExpression() const;
    void setAdsFilterExpression(const QString &expr);
    [[nodiscard]] bool skipFuseProxy() const;
    void setSkipFuseProxy(bool skip);
    [[nodiscard]] bool dedupHardlinks() const;
    void setDedupHardlinks(bool dedup);

    [[nodiscard]] bool scannerEnabled(const QString &scannerId) const;
    void setScannerEnabled(const QString &scannerId, bool enabled);

    /// NTFS driver preference: "ntfs-3g" (default), "ntfs3", or "auto".
    [[nodiscard]] QString ntfsDriver() const;

    [[nodiscard]] ScanOptions currentScanOptions() const;

    /// Write default user settings if not yet present.
    void ensureDefaults();

private:
    [[nodiscard]] QStringList scannerConfFiles() const;
    [[nodiscard]] QString findScannerConfFile(const QString &id) const;
    [[nodiscard]] static ScannerProfile loadScannerFromFile(const QString &path);
    [[nodiscard]] static ParserProfile loadParserFromFile(const QString &path);
    static RunAs parseRunAs(const QString &value);

    KSharedConfigPtr m_config;
};

} // namespace AVRunner

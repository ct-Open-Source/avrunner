// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QString>
#include <QList>

namespace AVRunner {

/**
 * @brief Parsed metadata from an NSRL .dat file header.
 *
 * Populated by calling `avrunner-fuse-proxy --nsrl-info <path>`.
 */
struct NsrlDatabaseInfo {
    QString filePath;
    QString format;          ///< e.g. "AVNSRL"
    qint64  numHashes { 0 };
    QString nsrlVersion;     ///< e.g. "RDS_2026.03.1_modern_minimal"
    QString label;           ///< e.g. "production Q2/2026"
    int     excludeCount { 0 };
    bool    valid { false }; ///< True if --nsrl-info succeeded

    /// Human-readable display text for UI.
    [[nodiscard]] QString displayText() const {
        if (!valid) return {};
        if (!label.isEmpty())
            return QStringLiteral("%1 (%2 hashes)")
                .arg(label).arg(numHashes);
        if (!nsrlVersion.isEmpty())
            return QStringLiteral("%1 (%2 hashes)")
                .arg(nsrlVersion).arg(numHashes);
        return filePath;
    }
};

/**
 * @brief Query NSRL database info and scan directories for .dat files.
 */
class NsrlDatabase
{
public:
    /// Query metadata for a single .dat file.
    /// Calls `avrunner-fuse-proxy --nsrl-info <path>`.
    [[nodiscard]] static NsrlDatabaseInfo queryInfo(const QString &datPath);

    /// Scan standard directories for nsrl*.dat files and query their info.
    /// Searches: ~/.local/share/avrunner/nsrl/ and /usr/share/avrunner/nsrl/
    [[nodiscard]] static QList<NsrlDatabaseInfo> discoverDatabases();

    /// The user-writable NSRL directory.
    [[nodiscard]] static QString userNsrlDir();

    /// The system-wide NSRL directory.
    [[nodiscard]] static QString systemNsrlDir();
};

} // namespace AVRunner

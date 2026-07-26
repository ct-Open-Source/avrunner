// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QLocale>
#include <QString>
#include <QLatin1String>
#include <QHash>

namespace AVRunner {

/**
 * @brief Format a byte count as a human-readable size string.
 *
 * Returns e.g. "1,2 MiB", "345 KiB", "12 B".
 * Uses the current locale for number formatting.
 * Returns an empty string for negative values.
 */
inline QString formatFileSize(qint64 bytes)
{
    if (bytes < 0)
        return {};
    if (bytes < 1024)
        return QStringLiteral("%1 B").arg(bytes);
    if (bytes < 1024 * 1024)
        return QStringLiteral("%1 KiB")
            .arg(QLocale().toString(bytes / 1024.0, 'f', 1));
    if (bytes < 1024LL * 1024 * 1024)
        return QStringLiteral("%1 MiB")
            .arg(QLocale().toString(bytes / (1024.0 * 1024), 'f', 1));
    return QStringLiteral("%1 GiB")
        .arg(QLocale().toString(bytes / (1024.0 * 1024 * 1024), 'f', 1));
}

/**
 * @brief Normalise a volume UUID for display.
 *
 * A bare 32-hex-digit UUID with no separators is rewritten to the
 * canonical 8-4-4-4-12 dashed form.  Everything else is returned
 * unchanged: NTFS/exFAT volume serials (16/8 hex) have no canonical
 * dashed form, and already-dashed UUIDs are fine as-is.
 */
inline QString canonicalUuid(const QString &uuid)
{
    if (uuid.size() != 32)
        return uuid;
    for (const QChar ch : uuid) {
        const bool hex = (ch >= QLatin1Char('0') && ch <= QLatin1Char('9'))
                      || (ch >= QLatin1Char('a') && ch <= QLatin1Char('f'))
                      || (ch >= QLatin1Char('A') && ch <= QLatin1Char('F'));
        if (!hex)
            return uuid;
    }
    return uuid.left(8)      + QLatin1Char('-') + uuid.mid(8, 4)
         + QLatin1Char('-')  + uuid.mid(12, 4)  + QLatin1Char('-')
         + uuid.mid(16, 4)   + QLatin1Char('-') + uuid.mid(20);
}

/**
 * @brief Split an avrunner partition mount-dir name into label and device.
 *
 * The MountManager names NTFS partition mounts "avrunner-<LABEL>-<dev>"
 * (e.g. "avrunner-PRO25H2SAC_C__25_01_2026-sdb3").  This extracts the label
 * ("PRO25H2SAC_C__25_01_2026") and the backing device name ("sdb3", without
 * the "/dev/" prefix).  For a dir name that does not follow the convention
 * the whole name is returned as the label and @p device stays empty.
 */
inline void splitPartitionDirName(const QString &dirName,
                                  QString &label, QString &device)
{
    if (!dirName.startsWith(QLatin1String("avrunner-"))) {
        label = dirName;
        return;
    }
    QString rest = dirName.mid(9);              // "<LABEL>-<dev>"
    const int lastDash = rest.lastIndexOf(QLatin1Char('-'));
    if (lastDash > 0) {
        label  = rest.left(lastDash);
        device = rest.mid(lastDash + 1);
    } else {
        label = rest;
    }
}

/**
 * @brief Display-only registry: device basename (e.g. "sdb3") → human label.
 *
 * prettifyPath() consults this when it must derive a label from a synthetic
 * mount-dir name, so volumes whose label contains spaces/colons/dots (such as
 * BitLocker BDE labels "X280 C: 17.11.2024") show their real label instead of
 * the sanitised directory form ("X280_C__17_11_2024").  Populated on the GUI
 * thread at scan start; read during model rendering.  Empty/missing entries
 * fall back to the per-path extracted (sanitised) label.
 */
inline QHash<QString, QString> &volumeLabelRegistry()
{
    static QHash<QString, QString> registry;
    return registry;
}

inline void registerVolumeLabel(const QString &device, const QString &label)
{
    if (device.isEmpty() || label.isEmpty())
        return;
    volumeLabelRegistry().insert(device.section(QLatin1Char('/'), -1), label);
}

inline void clearVolumeLabelRegistry()
{
    volumeLabelRegistry().clear();
}

/**
 * @brief Convert an internal scan path to a user-friendly display path.
 *
 * Strips the mount-point prefix up to and including "/ntfs/" and prepends
 * the volume label in brackets.  Slashes are converted to backslashes for
 * Windows familiarity.
 *
 * @code
 *   prettifyPath("/tmp/avrunner-12345/avrunner-VOL_C__25_01-sdb3/ntfs/Users/test/evil.exe",
 *                "VOL_C")
 *   → "[VOL_C] \\Users\\test\\evil.exe"
 * @endcode
 *
 * If the path does not contain "/ntfs/", it is returned unchanged (non-NTFS
 * target or a path from a scanner that does not go through our mount logic).
 *
 * If @p volumeLabel is empty, a label is extracted from the directory name
 * preceding "/ntfs/" (the partitionDirName created by MountManager).
 */
inline QString prettifyPath(const QString &fullPath,
                            const QString &volumeLabel = {})
{
    const int ntfsIdx = fullPath.indexOf(QLatin1String("/ntfs/"));
    if (ntfsIdx < 0)
        return fullPath;

    // Content starts after "/ntfs/"
    QString content = fullPath.mid(ntfsIdx + 6);
    content.replace(QLatin1Char('/'), QLatin1Char('\\'));

    // Determine label
    QString label = volumeLabel;
    if (label.isEmpty()) {
        // Extract from path: .../avrunner-LABEL_DATE-devN/ntfs/...
        const QString prefix = fullPath.left(ntfsIdx);
        const int lastSlash = prefix.lastIndexOf(QLatin1Char('/'));
        if (lastSlash >= 0) {
            QString dev;
            splitPartitionDirName(prefix.mid(lastSlash + 1), label, dev);
            // Prefer the registered human label for this device over the
            // sanitised form baked into the directory name.
            const QString pretty = volumeLabelRegistry().value(dev);
            if (!pretty.isEmpty())
                label = pretty;
        }
    }

    if (label.isEmpty())
        return QLatin1Char('\\') + content;

    return QStringLiteral("[%1] \\%2").arg(label, content);
}

} // namespace AVRunner

// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "hashutils.h"

#include "adsutils.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QMutex>
#include <QMutexLocker>
#include <QtEnvironmentVariables>

#include <atomic>

namespace AVRunner {

// Set from the [Debug] DisableHashing config option via
// setHashingDisabledByConfig() at scan start.  Kept separate from the env-var
// check so hashutils needs no KConfig dependency.
static std::atomic<bool> s_hashDisabledByConfig { false };

void setHashingDisabledByConfig(bool disabled)
{
    const bool was = s_hashDisabledByConfig.exchange(disabled,
                                                     std::memory_order_relaxed);
    if (disabled && !was)
        qInfo("[Debug] DisableHashing is set — file hashing disabled");
}

bool hashingDisabled()
{
    // AVRUNNER_DISABLE_HASHING is a per-process switch, evaluated (and logged)
    // once.  Its stem matches the [Debug] DisableHashing config key.
    static const bool envDisabled = [] {
        const bool d = qEnvironmentVariableIsSet("AVRUNNER_DISABLE_HASHING");
        if (d)
            qInfo("AVRUNNER_DISABLE_HASHING is set — file hashing disabled for this run");
        return d;
    }();
    return envDisabled
        || s_hashDisabledByConfig.load(std::memory_order_relaxed);
}

/// Hash a QIODevice that is already open for reading.
/// @p cancel is polled between chunks so a large file aborts promptly; on
/// cancellation the returned sha256 is left empty (the caller discards it).
static HashResult hashOpenDevice(QIODevice &dev, const std::atomic<bool> *cancel)
{
    HashResult r;
    r.fileSize = dev.size();
    QCryptographicHash hasher(QCryptographicHash::Sha256);
    static constexpr qint64 kChunk = 256 * 1024;
    while (!dev.atEnd()) {
        if (cancel && cancel->load(std::memory_order_relaxed))
            return r;   // cancelled mid-file: sha256 stays empty, caller discards
        hasher.addData(dev.read(kChunk));
    }
    r.sha256 = QString::fromLatin1(hasher.result().toHex());
    return r;
}

// ── Fuzzy path matching ──────────────────────────────────────────────────
// Some scanners (e.g. IKARUS) strip non-ASCII characters from file paths.
// When QFile::open() fails, we scan the directory and try to find a file
// whose name matches after stripping non-ASCII chars.
//
// Results are cached per directory to avoid repeated directory scans.

/// Strip all non-ASCII characters from a string.
static QString stripNonAscii(const QString &s)
{
    QString result;
    result.reserve(s.size());
    for (const QChar c : s) {
        if (c.unicode() < 128)
            result.append(c);
    }
    return result;
}

/// Try to find the real filesystem path for a garbled scanner path.
/// Resolves each path segment individually so that garbled directory
/// names (e.g. "dir mit umlten" → "dir mit umläüten") are handled.
/// Returns the corrected path, or an empty string if no match is found.
static QString fuzzyResolvePath(const QString &brokenPath)
{
    // Cache: directory → { stripped_name → real_name }
    // Covers both files and subdirectories.
    static QHash<QString, QHash<QString, QString>> s_cache;
    static QMutex s_mutex;

    // Split into segments.  The first segment is the root prefix that
    // we assume is correct (e.g. "/tmp/avrunner-.../ntfs").
    // We walk from the root toward the leaf, resolving each segment.
    const QStringList segments = brokenPath.split(QLatin1Char('/'),
                                                   Qt::SkipEmptyParts);
    if (segments.isEmpty()) return {};

    QString resolvedDir = QStringLiteral("/");

    QMutexLocker lock(&s_mutex);

    for (int i = 0; i < segments.size(); ++i) {
        const QString &seg = segments[i];
        const bool isLast = (i == segments.size() - 1);

        // Try the segment as-is first.
        const QString candidate = resolvedDir + seg;
        if (QFileInfo::exists(candidate)) {
            resolvedDir = candidate;
            if (!isLast)
                resolvedDir += QLatin1Char('/');
            continue;
        }

        // Segment doesn't exist — try fuzzy matching in resolvedDir.
        // The broken segment may be pure ASCII (scanner already stripped
        // the non-ASCII chars), so we cannot check the segment itself.
        // Instead we always consult the directory cache.
        const QString strippedSeg = stripNonAscii(seg);

        // Populate cache for this directory if not yet done.
        if (!s_cache.contains(resolvedDir)) {
            QHash<QString, QString> dirMap;
            QDir dir(resolvedDir);
            if (dir.exists()) {
                const QStringList entries = dir.entryList(
                    QDir::Files | QDir::Dirs | QDir::Hidden
                        | QDir::NoDotAndDotDot);
                for (const QString &entry : entries) {
                    const QString stripped = stripNonAscii(entry);
                    if (stripped != entry && !dirMap.contains(stripped))
                        dirMap.insert(stripped, entry);
                }
            }
            s_cache.insert(resolvedDir, dirMap);
        }

        const auto &dirMap = s_cache[resolvedDir];
        auto it = dirMap.find(strippedSeg);
        if (it == dirMap.end())
            return {};  // No match for this segment.

        resolvedDir += it.value();
        if (!isLast)
            resolvedDir += QLatin1Char('/');
    }

    // Only return if the resolved path differs from the input
    // (otherwise there was nothing to fix).
    if (resolvedDir == brokenPath)
        return {};

    return resolvedDir;
}

HashResult computeFileHash(const QString &filePath, const std::atomic<bool> *cancel)
{
    // ── Check for NTFS ADS / archive member notation ─────────────────
    // Paths like:  /path/to/file.exe:Zone.Identifier     (ADS)
    //              /path/to/archive.apk:classes.dex       (archive member)
    QString basePath, streamName;
    if (splitStreamPath(filePath, &basePath, &streamName)) {
        // Step 1: real ADS via xattr (ntfs-3g, streams_interface=xattr;
        // ntfs3 has no ADS xattr mapping and returns nullopt here).
        if (const auto data = readAdsStream(basePath, streamName)) {
            HashResult r;
            r.fileSize = data->size();
            QCryptographicHash hasher(QCryptographicHash::Sha256);
            hasher.addData(*data);
            r.sha256 = QString::fromLatin1(hasher.result().toHex());
            return r;
        }

        // Step 2: try the full path as a regular file (the colon might be
        // part of the filename, e.g. in the Linux trash).
        QFile fallback(filePath);
        if (fallback.open(QIODevice::ReadOnly))
            return hashOpenDevice(fallback, cancel);

        // Archive member or inaccessible ADS — not individually hashable.
        // Do NOT fall back to the container file (base path) because that
        // would show a misleading hash for the member.
        HashResult r;
        r.sha256  = QStringLiteral("\u2014");
        r.isError = false;
        return r;
    }

    // ── Regular file ─────────────────────────────────────────────────
    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly)) {
        // Fuzzy-match: scanner may have garbled non-ASCII characters.
        const QString resolved = fuzzyResolvePath(filePath);
        if (!resolved.isEmpty()) {
            QFile resolvedFile(resolved);
            if (resolvedFile.open(QIODevice::ReadOnly)) {
                HashResult r = hashOpenDevice(resolvedFile, cancel);
                r.resolvedPath = resolved;
                return r;
            }
        }

        HashResult r;
        r.sha256  = QStringLiteral("n/a");
        r.isError = true;
        return r;
    }
    return hashOpenDevice(file, cancel);
}

} // namespace AVRunner

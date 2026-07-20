// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "nsrldatabase.h"

#include <QDir>
#include <QFile>
#include <QLoggingCategory>
#include <QStandardPaths>
#include <QtEndian>

namespace AVRunner {

Q_LOGGING_CATEGORY(lcNsrl, "avrunner.nsrl")

// ── AVNSRL .dat header layout ────────────────────────────────────────────────
//
//  Offset  Size  Field
//  0       8     Magic: "AVNSRL\x01\n"
//  8       2     Header length (uint16 LE)  — 240
//  10      2     Hash size in bytes (uint16 LE) — 32 for SHA-256
//  12      8     Number of hashes (uint64 LE)
//  20      8     Creation timestamp (Unix epoch, uint64 LE)
//  28      64    NSRL version (UTF-8, null-padded)
//  92      64    Exclude source (UTF-8, null-padded)
//  156     8     Exclude count (uint64 LE)
//  164     8     Min file size filter (uint64 LE, 0 = none)
//  172     32    Label (UTF-8, null-padded)
//  204     32    SHA-256 checksum of hash data region
//  236     4     Reserved (zero)
//  240           Start of sorted hash data

static constexpr int kHeaderSize = 240;
static constexpr char kMagic[8] = { 'A','V','N','S','R','L','\x01','\n' };

static QString readFixedString(const char *data, int maxLen)
{
    // Find null terminator or use maxLen.
    int len = 0;
    while (len < maxLen && data[len] != '\0') ++len;
    return QString::fromUtf8(data, len);
}

// ── Info query (direct header read) ──────────────────────────────────────────

NsrlDatabaseInfo NsrlDatabase::queryInfo(const QString &datPath)
{
    NsrlDatabaseInfo info;
    info.filePath = datPath;

    QFile file(datPath);
    if (!file.open(QIODevice::ReadOnly)) {
        qCWarning(lcNsrl) << "Cannot open NSRL file:" << datPath;
        return info;
    }

    // Read header.
    QByteArray header = file.read(kHeaderSize);
    if (header.size() < kHeaderSize) {
        qCWarning(lcNsrl) << "NSRL file too small:" << datPath;
        return info;
    }

    // Verify magic.
    if (memcmp(header.constData(), kMagic, 8) != 0) {
        qCWarning(lcNsrl) << "Not an AVNSRL file (bad magic):" << datPath;
        return info;
    }

    const char *d = header.constData();

    // Parse header fields (all little-endian).
    auto readU16 = [&](int offset) -> quint16 {
        quint16 v;
        memcpy(&v, d + offset, 2);
        return qFromLittleEndian(v);
    };
    auto readU64 = [&](int offset) -> quint64 {
        quint64 v;
        memcpy(&v, d + offset, 8);
        return qFromLittleEndian(v);
    };

    const quint16 headerLen = readU16(8);
    const quint16 hashSize  = readU16(10);
    info.numHashes   = static_cast<qint64>(readU64(12));
    info.nsrlVersion = readFixedString(d + 28, 64);
    info.excludeCount = static_cast<int>(readU64(156));
    info.label        = readFixedString(d + 172, 32);
    info.format       = QStringLiteral("AVNSRL");

    // Quick size check: expected file size = headerLen + numHashes * hashSize
    const qint64 expectedSize = headerLen
        + static_cast<qint64>(info.numHashes) * hashSize;
    const qint64 actualSize = file.size();
    if (actualSize != expectedSize) {
        qCWarning(lcNsrl) << "NSRL file size mismatch:" << datPath
                           << "expected:" << expectedSize
                           << "actual:" << actualSize;
        // Still mark as valid — the header was readable.
        // The data may be truncated but the metadata is useful.
    }

    info.valid = true;
    qCInfo(lcNsrl) << "NSRL:" << datPath
                    << "label:" << info.label
                    << "version:" << info.nsrlVersion
                    << "hashes:" << info.numHashes;
    return info;
}

// ── Directory scanning ───────────────────────────────────────────────────────

QList<NsrlDatabaseInfo> NsrlDatabase::discoverDatabases()
{
    QList<NsrlDatabaseInfo> results;
    QStringList seen;

    auto scanDir = [&](const QString &dirPath) {
        const QDir dir(dirPath);
        if (!dir.exists()) return;

        const QStringList entries = dir.entryList(
            { QStringLiteral("*.dat") },
            QDir::Files | QDir::Readable,
            QDir::Name);

        for (const QString &entry : entries) {
            const QString absPath = dir.absoluteFilePath(entry);
            if (seen.contains(absPath)) continue;
            seen.append(absPath);

            NsrlDatabaseInfo info = queryInfo(absPath);
            if (info.valid)
                results.append(info);
        }
    };

    // User directory first (higher priority).
    scanDir(userNsrlDir());
    // System directory.
    scanDir(systemNsrlDir());

    return results;
}

QString NsrlDatabase::userNsrlDir()
{
    return QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation)
         + QStringLiteral("/avrunner/nsrl");
}

QString NsrlDatabase::systemNsrlDir()
{
    return QStringLiteral("/usr/share/avrunner/nsrl");
}

} // namespace AVRunner

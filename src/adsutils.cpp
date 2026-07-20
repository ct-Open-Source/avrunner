// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "adsutils.h"

#include <sys/xattr.h>

namespace AVRunner {

bool splitStreamPath(const QString &path, QString *basePath, QString *streamName)
{
    // The colon must come after the last path separator and not be the
    // very first character of the file name (so the carrier part is
    // non-empty).  This matches the convention used throughout avrunner
    // for both ADS and archive-member notation.
    const int lastSlash = path.lastIndexOf(QLatin1Char('/'));
    const int colonPos  = path.indexOf(QLatin1Char(':'), lastSlash + 1);
    if (colonPos <= lastSlash + 1)
        return false;

    if (basePath)
        *basePath = path.left(colonPos);
    if (streamName)
        *streamName = path.mid(colonPos + 1);
    return true;
}

qint64 adsStreamSize(const QString &basePath, const QString &streamName)
{
    const QByteArray xattrName =
        QStringLiteral("user.%1").arg(streamName).toLocal8Bit();
    const QByteArray pathBytes = basePath.toLocal8Bit();
    // Size query only — getxattr returns the value size (>= 0) when the
    // attribute exists, or -1 (ENODATA/ENOTSUP) when it does not.
    const ssize_t sz = ::getxattr(pathBytes.constData(),
                                  xattrName.constData(), nullptr, 0);
    return sz < 0 ? -1 : static_cast<qint64>(sz);
}

bool adsStreamExists(const QString &basePath, const QString &streamName)
{
    return adsStreamSize(basePath, streamName) >= 0;
}

std::optional<QByteArray> readAdsStream(const QString &basePath,
                                        const QString &streamName,
                                        qint64 maxBytes)
{
    const QByteArray xattrName =
        QStringLiteral("user.%1").arg(streamName).toLocal8Bit();
    const QByteArray pathBytes = basePath.toLocal8Bit();

    ssize_t sz = ::getxattr(pathBytes.constData(), xattrName.constData(),
                            nullptr, 0);
    if (sz < 0)
        return std::nullopt;                 // not an xattr-backed ADS
    if (maxBytes >= 0 && static_cast<qint64>(sz) > maxBytes)
        return std::nullopt;                 // too large to materialise

    QByteArray data(sz, Qt::Uninitialized);
    sz = ::getxattr(pathBytes.constData(), xattrName.constData(),
                    data.data(), data.size());
    if (sz < 0)
        return std::nullopt;                 // raced with unmount/removal
    data.resize(sz);
    return data;
}

} // namespace AVRunner

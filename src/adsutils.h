// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QByteArray>
#include <QString>

#include <optional>

namespace AVRunner {

/**
 * Helpers for NTFS Alternate Data Streams (ADS) and the colon notation
 * avrunner uses for both ADS and archive members.
 *
 * A finding path may carry a stream/member suffix after a colon that
 * follows the last path separator, e.g.
 *     /mnt/win/host.exe:Zone.Identifier   (ADS — xattr-backed on ntfs-3g)
 *     /mnt/win/archive.apk:classes.dex     (archive member — not on disk)
 *
 * The bytes of a real ADS live as the `user.<streamName>` extended
 * attribute on the carrier file (ntfs-3g, default streams_interface=xattr;
 * ntfs3 has no such mapping).  Archive members are not reachable this way.
 */

/// Split @p path into carrier + stream/member at the colon following the
/// last path separator.  Returns false (leaving outputs untouched) if
/// there is no such colon, i.e. @p path is a plain file.
bool splitStreamPath(const QString &path, QString *basePath, QString *streamName);

/// Size in bytes of an xattr-backed ADS (`user.<streamName>` on
/// @p basePath), or -1 when there is no such attribute (archive member,
/// inaccessible stream, non-ntfs-3g mount).  Cheap: a size-only probe.
[[nodiscard]] qint64 adsStreamSize(const QString &basePath,
                                   const QString &streamName);

/// Cheap existence probe for an xattr-backed ADS: true iff
/// `user.<streamName>` exists on @p basePath.  Does not read the data, so
/// it is suitable for menu-build-time discrimination of ADS (true) from
/// archive members / inaccessible streams (false).
[[nodiscard]] bool adsStreamExists(const QString &basePath,
                                   const QString &streamName);

/// Read the bytes of an xattr-backed ADS (`user.<streamName>` on
/// @p basePath).  Returns std::nullopt when the stream is not an
/// xattr-backed ADS — an archive member, an inaccessible stream, or a
/// non-ntfs-3g mount.  When @p maxBytes >= 0 and the stream is larger,
/// returns std::nullopt rather than reading it into memory; pass -1 (the
/// default) for no limit.
[[nodiscard]] std::optional<QByteArray> readAdsStream(const QString &basePath,
                                                      const QString &streamName,
                                                      qint64 maxBytes = -1);

} // namespace AVRunner

// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QMetaObject>
#include <QObject>
#include <QRunnable>
#include <QString>
#include <QThreadPool>
#include <Qt>

namespace AVRunner {

/// Result of a file hash computation.
struct HashResult {
    QString sha256;       ///< Hex string, "n/a" (error), or "\u2014" (archive member)
    QString resolvedPath; ///< Corrected path if fuzzy-matched, empty otherwise
    qint64  fileSize { -1 };
    bool    isError  { false }; ///< true if hash failed due to a real error (n/a)
};

/// Compute the SHA-256 hash of a file.
///
/// Handles three cases:
///   1. Regular files — hash the file contents.
///   2. NTFS ADS via xattrs — read via getxattr("user.<stream>").
///      Today this works only under ntfs-3g (with default
///      streams_interface=xattr).  ntfs3 has no ADS mapping layer
///      and would return nothing here — one of the main reasons
///      avrunner defaults to ntfs-3g.  The colon-notation path is
///      split into base path and stream name; xattrs are read from
///      the base path.
///   3. Archive members (scanner colon notation) — fallback chain:
///      a) getxattr for real ADS
///      b) full path as regular file (colon may be part of filename)
///      c) base path without stream (hash the container)
///      d) em-dash if all fail (not counted as error)
///
/// @param filePath  Decoded file path (no file:// or URL encoding).
/// @return HashResult with sha256, fileSize, and error flag.
[[nodiscard]] HashResult computeFileHash(const QString &filePath);

/// Hash @p filePath on @p pool and deliver the HashResult to @p onDone on the
/// thread that owns @p context (a queued, cross-thread post-back).
///
/// This factors out the QRunnable + computeFileHash() + invokeMethod skeleton
/// that the per-scanner, overall-results and overview widgets all share; each
/// caller keeps its own model update and progress bookkeeping inside @p onDone.
/// Because the post-back is delivered through @p context, it is silently
/// dropped if @p context is destroyed first — but the caller must still drain
/// its pool (clear() + waitForDone(), see the widgets' cancelHashing()) before
/// destruction so no worker dereferences a dangling context.
template <typename OnDone>
void scheduleFileHash(QThreadPool *pool, QObject *context,
                      const QString &filePath, OnDone onDone)
{
    auto *job = QRunnable::create([context, filePath, onDone]() {
        const HashResult hr = computeFileHash(filePath);
        QMetaObject::invokeMethod(context, [onDone, hr]() {
            onDone(hr);
        }, Qt::QueuedConnection);
    });
    pool->start(job);
}

} // namespace AVRunner

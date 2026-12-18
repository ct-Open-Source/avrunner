// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QFileInfo>
#include <QMetaObject>
#include <QObject>
#include <QRunnable>
#include <QString>
#include <QThreadPool>
#include <Qt>

#include <atomic>
#include <memory>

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
/// @param cancel    Optional cancellation flag, polled between read chunks so
///                  a large in-flight hash aborts promptly on shutdown/rescan.
///                  When set, hashing stops early and the returned sha256 is
///                  empty (the caller discards cancelled results).
/// @return HashResult with sha256, fileSize, and error flag.
[[nodiscard]] HashResult computeFileHash(const QString &filePath,
                                         const std::atomic<bool> *cancel = nullptr);

/// True if file hashing has been disabled for this run, via either:
///   * the environment variable AVRUNNER_DISABLE_HASHING (evaluated once), or
///   * the config option [Debug] DisableHashing, pushed in at scan start via
///     setHashingDisabledByConfig().
/// A debug switch: skips all SHA-256 computation so scans of huge/slow volumes
/// don't spend CPU and I/O on hashing.  Both names share the DisableHashing
/// stem (env var / config key).
[[nodiscard]] bool hashingDisabled();

/// Apply the [Debug] DisableHashing config value (read by AVConfig) to the
/// hashing gate.  Called at scan start so hashutils stays free of any config
/// dependency; combined with the AVRUNNER_DISABLE_HASHING env var by hashingDisabled().
void setHashingDisabledByConfig(bool disabled);

/// Hash @p filePath on @p pool and deliver the HashResult to @p onDone on the
/// thread that owns @p context (a queued, cross-thread post-back).
///
/// This factors out the QRunnable + computeFileHash() + invokeMethod skeleton
/// that the per-scanner, overall-results and overview widgets all share; each
/// caller keeps its own model update and progress bookkeeping inside @p onDone.
/// Because the post-back is delivered through @p context, it is silently
/// dropped if @p context is destroyed first.
///
/// @p cancel is a shared cancellation flag: setting it makes an in-flight hash
/// abort within one read chunk, and its result is then discarded (no post-back).
/// The job captures a copy of the shared_ptr, so the flag outlives the job even
/// if @p context is destroyed while the job still runs — no dangling read.  The
/// caller still drains its pool (clear() + waitForDone()) before destruction so
/// no worker dereferences a dangling @p context.
template <typename OnDone>
void scheduleFileHash(QThreadPool *pool, QObject *context,
                      const QString &filePath,
                      std::shared_ptr<std::atomic<bool>> cancel,
                      OnDone onDone)
{
    auto *job = QRunnable::create(
        [context, filePath, cancel = std::move(cancel), onDone]() {
        const HashResult hr = computeFileHash(filePath, cancel.get());
        if (cancel && cancel->load(std::memory_order_relaxed))
            return;   // cancelled — discard the partial result, no post-back
        QMetaObject::invokeMethod(context, [onDone, hr]() {
            onDone(hr);
        }, Qt::QueuedConnection);
    });
    pool->start(job);
}

/// Schedule a cheap size (stat) lookup for @p filePath on @p pool and deliver
/// the byte size to @p onDone on the thread that owns @p context.
///
/// Unlike scheduleFileHash this does NOT read the file (no SHA-256) — a stat is
/// metadata only, so this is the cheap way to show a file's size without paying
/// for a hash.  It is used for not-scanned (skipped) findings, whose size would
/// otherwise never appear (it used to arrive as a by-product of the now-removed
/// eager hashing).  @p onDone receives -1 when the path cannot be stat'd.
///
/// Like scheduleFileHash, the post-back is dropped if @p context is destroyed;
/// the caller still drains @p pool (clear() + waitForDone()) before destruction.
/// A stat opens no handle and returns at once, so it never keeps a mount busy.
template <typename OnDone>
void scheduleFileSize(QThreadPool *pool, QObject *context,
                      const QString &filePath, OnDone onDone)
{
    auto *job = QRunnable::create([context, filePath, onDone]() {
        const QFileInfo fi(filePath);
        const qint64 size = fi.exists() ? fi.size() : qint64(-1);
        QMetaObject::invokeMethod(context, [onDone, size]() {
            onDone(size);
        }, Qt::QueuedConnection);
    });
    pool->start(job);
}

} // namespace AVRunner

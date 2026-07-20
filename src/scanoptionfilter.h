// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "config/scanoptions.h"

#include <QString>
#include <QStringList>

namespace AVRunner {

/**
 * @brief Build a FUSE-proxy filter predicate from the GUI scan-options.
 *
 * History: the Scan-tab restrictions (Maximum file size, Scan inside
 * archives) were once mirrored into the proxy's `find` filter so the
 * scanner never saw the excluded files and the pre-count matched what
 * was scanned — quieting the coverage check (etappe A in
 * `doc/design/scan-options-vs-proxy-filters.md`).  Both mirrors have
 * since been removed:
 *
 *   - **MaxFileSize**: pre-filtering the files swallowed the scanners'
 *     own "skipped: file too large" reports and hid an unscanned
 *     blind spot.  Now scanner-only (`maxFileSizeArg`).
 *
 *   - **Scan inside archives**: the proxy predicate dropped the archive
 *     *file* entirely by extension, so not even the container was
 *     scanned.  The scanner-side `-noarchive` flag (`noArchiveArgs`),
 *     by contrast, still scans the container and merely declines to
 *     expand it — strictly better coverage, and because the scanner
 *     still *accesses* the container there is no monitor/coverage gap.
 *     Now scanner-only too.
 *
 * `detectPua` was never expressible as a file-list filter either (it is
 * engine-internal recognition depth, not a file selector).  So **no GUI
 * scan-option currently contributes a proxy predicate** — all of them
 * are applied scanner-side.  This function and its single call site are
 * kept as the documented seam (the result is appended to any user
 * `[FuseProxy] FilterExpression` and the implicit symlink filter), but
 * it currently returns empty and the append is skipped.  The seam will
 * be superseded by the proxy-native filter-reporting rebuild, where the
 * proxy reports its own per-file exclusions instead of us mirroring a
 * find predicate.
 *
 * @returns Currently always an empty string.
 */
[[nodiscard]] inline QString buildOptionFilterPredicate([[maybe_unused]] const ScanOptions &opts)
{
    return {};
}

} // namespace AVRunner

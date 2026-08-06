// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QString>

namespace AVRunner {

/**
 * @brief Runtime scan options, independent of the scanner profile.
 *
 * Populated from AVConfig (GUI mode) via AVConfig::currentScanOptions(),
 * or from command-line arguments (headless mode), or a combination of both
 * (CLI overrides rc-file defaults).
 *
 * This struct is intentionally a plain aggregate so it can be copied freely
 * and passed by value.
 */
struct ScanOptions {
    bool elevated       { false };  ///< Run scans with elevated privileges (pkexec)
    bool verboseLog     { false };  ///< Append VerboseScanArgs to ScanArgs
    int  maxFileSizeMiB { 0 };      ///< 0 = scanner default / unlimited
    bool scanArchives   { true };   ///< Scan inside archives (ZIP, RAR, etc.)
    bool detectPua      { false };  ///< Detect PUA / adware
    bool inhibitScreen  { false };  ///< Prevent screen blanking during scan

    // ── FUSE filter proxy options ──────────────────────────────────────
    QString nsrlDatPath;            ///< Path to nsrl.dat; empty = no NSRL filter
    bool    exposeAds    { false }; ///< Expose NTFS Alternate Data Streams
    QString adsFilterExpr;          ///< find-style filter for ADS streams
    QString filterExpr;             ///< find-style filter predicate expression
    bool    skipFuseProxy  { false }; ///< Disable FUSE proxy for NTFS scans
    bool    dedupHardlinks { true };  ///< Pass --dedup-hardlinks to avrunner-fuse-proxy

    /// True if any FUSE filter is active.
    [[nodiscard]] bool fuseFilterActive() const {
        if (skipFuseProxy) return false;
        return !nsrlDatPath.isEmpty() || exposeAds || !filterExpr.isEmpty();
    }

    // ── Debug / QA options ─────────────────────────────────────────────
    bool logFileList { false };     ///< Log all enumerated and accessed files for diff
    bool disableHashing { false };  ///< Skip all SHA-256 hashing ([Debug] DisableHashing)
};

} // namespace AVRunner

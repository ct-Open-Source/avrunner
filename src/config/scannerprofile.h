// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QString>
#include <QStringList>

namespace AVRunner {

/**
 * @brief Controls how scanner subprocesses are launched.
 *
 * None   - direct exec, same user as avrunner (default)
 * Sudo   - prepend "sudo" to the command line; requires a NOPASSWD entry
 *          in /etc/sudoers for the scanner binary.
 * Pkexec - prepend "pkexec"; shows a graphical Polkit authentication
 *          dialog on first use.  Requires the avrunner Polkit action
 *          (de.ct.avrunner.scan) to be installed.
 */
enum class RunAs { None, Sudo, Pkexec };

/**
 * @brief Holds the complete configuration for one scanner entry.
 *
 * Instances are loaded from KSharedConfig by AVConfig.
 * The struct is intentionally a plain aggregate so it can be copied freely.
 */
struct ScannerProfile {
    // ── Identity ──────────────────────────────────────────────────────────
    QString id;            ///< Config group key, e.g. "ClamAV"
    QString displayName;   ///< Shown in the tab header
    /// Tab-ordering hint (SortOrder= in the .conf, default 0).  Used only as
    /// a late tiebreaker — after the user's explicit drag order and the
    /// enabled-first rule — so optional/fallback scanners (higher value) can
    /// be made to sort after the primary ones without freezing the whole bar.
    int     sortOrder { 0 };

    // ── Privilege escalation ──────────────────────────────────────────────
    RunAs   runAs { RunAs::None };  ///< How to elevate privileges for scans
    RunAs   updateRunAs { RunAs::None }; ///< How to elevate privileges for updates

    // ── Update subprocess ─────────────────────────────────────────────────
    QString updateBinary;       ///< Executable for signature update, e.g. "freshclam"
    QStringList updateArgs;     ///< Arguments passed to updateBinary
    /// Paths whose existence indicates a running update daemon that would
    /// block a manual update (e.g. /run/clamav/freshclam.pid).
    /// Configured via UpdateLockFiles= (comma-separated) in avrunnerrc.
    QStringList updateLockFiles;

    /// True for scanners whose update tool only *triggers* a background
    /// download in a daemon and returns immediately (ESET upd, WithSecure
    /// atlantctl) — these need the post-update confirmation poll.  False
    /// (default) for synchronous scanners with no daemon (ClamAV freshclam,
    /// IKARUS, THOR Lite, YARA): when their update tool returns, the
    /// signatures are either already written or there was nothing to do, so
    /// the outcome is settled in one shot with no poll/timer.
    /// Configured via UpdateAsync= in avrunnerrc.
    bool updateAsync { false };

    /// How many seconds to wait after the update process has finished
    /// for the signature date to change.  Default 15s suits scanners
    /// where the update tool blocks until the daemon has finished
    /// downloading (atlantctl, freshclam).  Set higher (e.g. 120) for
    /// scanners where the update tool only triggers a background
    /// download in a daemon and returns immediately (ESET upd).
    /// Configured via UpdatePollTimeoutSeconds= in avrunnerrc.
    int updatePollTimeoutSeconds { 15 };

    /// Hard watchdog on the update *process* itself: if the update tool does
    /// not return within this many seconds, AVRunner aborts it (kills the
    /// process and reports a failed update) instead of waiting forever.
    /// Without this an update tool that hangs — e.g. atlantctl blocking on an
    /// unresponsive Atlant daemon — leaves the run stuck with no timeout and
    /// no working Stop.  The default is deliberately generous so a legitimate
    /// slow download (freshclam on a slow mirror, ESET upd) is never killed
    /// prematurely; lower it per scanner via UpdateProcessTimeoutSeconds= in
    /// avrunnerrc.  0 disables the watchdog (previous behaviour).
    int updateProcessTimeoutSeconds { 300 };

    /// Regex pattern that, if matched in the update tool's stdout/stderr,
    /// authoritatively tells AVRunner "the database was already current".
    /// When this fires, the post-update poll cycle is short-circuited
    /// to AlreadyCurrent — no need to wait for a date change that
    /// will never come.  Examples: "already up-to-date" (atlantctl
    /// update), "is up to date" (freshclam).  Configured via
    /// UpdateAlreadyCurrentPattern= in avrunnerrc.  Leave empty to
    /// fall back to the date-based poll heuristic.
    QString updateAlreadyCurrentPattern;

    /// Regex pattern that, if matched in the update tool's stdout/stderr,
    /// authoritatively tells AVRunner "an update just succeeded / new
    /// signatures were installed" — as opposed to updateAlreadyCurrentPattern
    /// ("nothing to do").  Example: atlantctl prints "product is now
    /// up-to-date".  The post-update poll still runs to pick up the fresh
    /// date, but if the date read lags behind the daemon and the poll would
    /// otherwise time out as Unconfirmed, this promotes the outcome to Updated
    /// (the tool already confirmed success).  Configured via
    /// UpdateSucceededPattern= in avrunnerrc.  Leave empty to rely solely on
    /// the date-based heuristic.
    QString updateSucceededPattern;
    /// Signature database files whose mtime is used to determine how old
    /// the virus definitions are.  The newest mtime among all listed files
    /// is shown in the tab.  Configured via SignatureFiles= (comma-separated).
    QStringList signatureFiles;

    /// Command to query signature date (alternative to SignatureFiles).
    /// Output is parsed with SigDateJsonPath or SigDateFormat.
    /// Used for scanners whose signatures are managed by a service
    /// (e.g. WithSecure ATLANT).
    QString sigDateBinary;
    QStringList sigDateArgs;
    RunAs sigDateRunAs { RunAs::None };
    /// JSONPath-like key to extract the date string from JSON output
    /// (e.g. "latest_definition_update.time").  Dot-separated for nesting.
    QString sigDateJsonPath;
    /// Expected date format (Qt format string).  If empty, ISO 8601 is assumed.
    QString sigDateFormat;

    /// Optional command that prints a "signature fingerprint" used to confirm
    /// an *asynchronous* update.  Its output (reduced via
    /// SigFingerprintPattern) is snapshotted before the update and re-read
    /// during the poll — a change means new signatures were installed.  Used
    /// when neither the file mtime nor an absolute date is a reliable
    /// confirmation signal (ESET module versions via `upd -l`).  When empty,
    /// confirmation falls back to the SigDateBinary value, then SignatureFiles.
    /// This is independent of the signature-age label, which keeps using the
    /// date sources above.
    QString sigFingerprintBinary;
    QStringList sigFingerprintArgs;
    RunAs sigFingerprintRunAs { RunAs::None };
    /// Regex (multiline) applied to the probe output; capture group 1 of every
    /// match — or the whole match when there is no group — is joined with ';'
    /// to form the fingerprint.  Empty = use the whole trimmed output.
    QString sigFingerprintPattern;

    /// Optional command that prints the scanner's own program version, for
    /// scanners that don't emit one in their scan output (ESET, YARA).  It is
    /// run once per scan; the output is reduced via VersionQueryPattern (named
    /// group "version", or the whole trimmed output when the pattern is
    /// empty).  This only fills the report's program-version field when the
    /// scan output itself carried no version (VersionPattern), so scanners
    /// that already report one are unaffected.
    QString versionBinary;
    QStringList versionArgs;
    RunAs versionRunAs { RunAs::None };
    QString versionQueryPattern;

    // ── Scan subprocess ───────────────────────────────────────────────────
    QString scanBinary;    ///< Executable for filesystem scan, e.g. "clamscan"
    QStringList scanArgs;  ///< Arguments passed to scanBinary (target path appended at runtime)

    /// Additional arguments appended to scanArgs when VerboseLog is enabled
    /// globally.  Empty for scanners that don't support verbose output.
    /// Example: "--verbose" for ClamAV, "-v" for IKARUS.
    QStringList verboseScanArgs;

    // ── Optional scan arguments (toggled via Scan Options dialog) ──────
    // Each field holds the scanner-specific argument(s) for one option.
    // Empty means the scanner does not support this option.

    /// Args for limiting maximum file size (e.g. "--max-filesize={value}M").
    /// {value} is replaced at runtime with the user-chosen limit in MiB.
    QString maxFileSizeArg;

    /// Args to disable archive scanning (appended when option is off).
    QStringList noArchiveArgs;

    /// Args to enable PUA/adware detection (appended when option is on).
    QStringList detectPuaArgs;

    /// Args to disable PUA detection (appended when option is off).
    /// Used for scanners where PUA detection is on by default (e.g. IKARUS).
    /// If both detectPuaArgs and noPuaArgs are empty, the option has no effect.
    QStringList noPuaArgs;

    // ── Pre-scan configuration step (optional) ─────────────────────────────
    /// If set, this binary is run synchronously before the scan to configure
    /// scanner options that cannot be set via command-line arguments.
    /// Used for ESET where options must be written to a scanner profile,
    /// or for WithSecure where reputation checks need to be disabled.
    /// Multiple invocations can be chained via preScanArgs2/preScanArgs3.
    /// Placeholders in preScanArgs:
    ///   {archives}          → "1" or "0" based on ScanArchives option
    ///   {pua}               → "1" or "0" based on DetectPUA option
    ///   {maxfilesize}       → max file size in MiB ("0" = no limit)
    ///   {maxfilesize_bytes} → max file size in bytes ("0" = no limit)
    QString preScanBinary;
    QStringList preScanArgs;
    QStringList preScanArgs2;   ///< Second invocation (same binary)
    QStringList preScanArgs3;   ///< Third invocation (same binary)
    RunAs preScanRunAs { RunAs::None }; ///< Privilege escalation for pre-scan

    // ── Scan-info / session extraction ────────────────────────────────────
    /// If set, the first line of scan stdout is parsed with this regex to
    /// extract a named capture "session_id".  Used by scanners (e.g. ESET)
    /// that print session info before producing output.
    QString scanInfoPattern;

    /// If true, count files in scan targets before starting the scan using
    /// `find <path> -type f`.  The count is shown in the log and used to
    /// display a progress ratio in monitor output (ProgressCount / fileCount).
    bool countFilesBefore { false };
    /// If set, this binary is run once after the scan completes to fetch
    /// results (e.g. lslog --scans --ods-detections=<log_name>).
    /// {log_name} and {session_id} in postScanArgs are replaced at runtime.
    /// Multiple invocations can be chained via postScanArgs2.
    QString postScanBinary;
    QStringList postScanArgs;
    QStringList postScanArgs2;  ///< Second invocation (e.g. --ods-notscanned)
    QStringList postScanArgs3;  ///< Third invocation (e.g. --scans summary)
    RunAs postScanRunAs { RunAs::None }; ///< Privilege escalation for post-scan
    /// If set, this binary is run repeatedly while the scan is in progress
    /// to produce live progress lines (e.g. "odscan --list").
    /// {session_id} in monitorArgs is replaced with the extracted session id.
    QString monitorBinary;
    QStringList monitorArgs;
    int monitorIntervalMs { 2000 };  ///< Poll interval in milliseconds

    /// Process name of the daemon that performs the actual file I/O.
    /// If set, fanotify tracks this daemon's PID (found via pgrep) instead
    /// of the scan client process.  Used for client-server scanners like ESET
    /// where odscan is the client but odfeeder does the file access.
    QString scanDaemonProcess;

    /// Process name of the long-lived root daemon that spawns the scan
    /// workers.  If set, the file monitor uses --pid-tree on this process
    /// to track all descendants (including scanDaemonProcess).
    /// This avoids timing issues because the root daemon is already
    /// running before the scan starts.  Example: ESET's "startd".
    QString scanDaemonRoot;

    /// If true, the file monitor counts all FAN_OPEN events on the scan
    /// target mount, regardless of PID.  Useful when the scan mount is
    /// exclusive to the scanner (e.g. FUSE proxy mount) and the daemon
    /// PID cannot be known early enough to avoid missing events.
    bool monitorAllPids { false };

    /// If true, force the file monitor into pid-tree mode for a direct
    /// scanner, so it follows the launched process's descendants.  Needed
    /// when ScanBinary is a wrapper/shim that spawns the real file-opening
    /// worker as a child (e.g. the YARA shim execs `yara`): without this the
    /// monitor only matches the wrapper PID and counts zero scanned files.
    /// (Elevated scanners, runAs != None, already get tree mode implicitly.)
    bool monitorPidTree { false };

    // ── Exit code semantics ────────────────────────────────────────────────
    /// Exit code that means "infected files found" (default 1 for ClamAV,
    /// 50 for ESET).  Exit code 0 always means clean.
    int exitCodeInfected { 1 };

    /// Exit codes that mean "the scan completed, but some files could not be
    /// scanned" — e.g. ESET odscan 10 (locked / corrupt / password-protected
    /// files, which are unavoidable on a live Windows volume).  These are NOT
    /// failures: verdict() maps them to a coverage Warning instead of Failed.
    QList<int> partialExitCodes;

    // ── Health check (run once at startup) ────────────────────────────────
    /// Binary + args for a licence/service vitality check.
    /// Stdout+stderr is matched against healthCheckSuccessPattern.
    /// If empty, the health check is skipped (binary-exists check still runs).
    QString healthCheckBinary;
    QStringList healthCheckArgs;
    RunAs healthCheckRunAs { RunAs::None };
    /// Regex applied to the combined stdout+stderr output.
    /// If it matches, the check is considered successful.
    QString healthCheckSuccessPattern;
    /// Whether the scanner detects the EICAR test file.
    /// If true, a quick EICAR probe is run after the licence check.
    bool eicarDetects { true };

    // ── Output parsing ────────────────────────────────────────────────────
    QString parserProfile; ///< Key into [OutputParser/<key>] config section

    // ── Coverage note ──────────────────────────────────────────────────
    /// Explanatory text shown when the scanner's coverage is below
    /// coverageThreshold percent.  Supports KConfig localisation
    /// (CoverageNote[de]=...).  If empty, the standard coverage
    /// warning is used.
    QString coverageNote;
    /// Minimum coverage (in percent) below which coverageNote is shown.
    /// Default 0 = use the global threshold (90%).
    int coverageThreshold { 0 };
    /// When true, coverage is computed from the scanner's own reported
    /// "files scanned" count instead of avrunner's fanotify file-access
    /// count.  Opt-in only for scanners whose self-report is 1:1 with the
    /// pre-count (currently WithSecure, whose fanotify count is timing-
    /// fragile).  Default false preserves the fanotify-based measure for
    /// scanners with divergent self-report semantics (e.g. IKARUS).
    bool coverageFromScannerCount { false };

    // ── Helpers ───────────────────────────────────────────────────────────
    [[nodiscard]] bool isValid() const {
        return !id.isEmpty() && !scanBinary.isEmpty();
    }
};

/**
 * @brief Regex patterns used by OutputParser to extract structured data.
 */
struct ParserProfile {
    QString id;

    /// Pattern with named captures; recognized names: file, signature, status
    QString infectedPattern;
    /// Pattern to detect end-of-scan summary line
    QString summaryPattern;
    /// Pattern for error lines
    QString errorPattern;
    /// Pattern for progress lines (optional)
    QString progressPattern;
    /// If false, stderr lines that don't match errorPattern are suppressed.
    /// Useful for scanners (e.g. ClamAV) that write per-file progress to
    /// stderr, causing every filename to appear twice in the log.
    /// Default: true (log everything).
    bool logStderr { true };

    /// Optional regex matched against the "file" capture of infected/error
    /// lines.  When a file path matches this pattern, the finding is NOT
    /// added to the results table (it still appears in the activity log).
    /// Used to suppress sub-object entries (e.g. IKARUS ":base64:unnamed")
    /// that duplicate the container file's finding.
    QString subObjectPattern;

    /// If true, lines that match none of the four patterns (infected,
    /// summary, error, progress) are suppressed from the activity log.
    /// Useful for scanners like IKARUS t3scan that use bare CR (\r) for
    /// a progress animation: the last CR-frame before a \n survives
    /// CR-resolution and would appear as an unformatted line in the log.
    bool suppressUnmatched { false };

    /// Regex to extract version info from progress "message" captures.
    /// Recognized named groups: "version", "engine", "vdb".
    /// Multiple alternatives are OR-joined; first non-null capture wins.
    QString versionPattern;

    /// How the scanner encodes file paths in its output.
    enum class PathEncoding {
        Plain,  ///< Raw filesystem paths, no encoding (ClamAV, IKARUS)
        Uri,    ///< file:// URIs (ESET)
        Url,    ///< URL-encoded: + → space, %XX → decoded byte (WithSecure)
    };
    PathEncoding pathEncoding { PathEncoding::Plain };

    /// Signature names that should be reclassified from Infected to Skipped.
    /// Used for pseudo-detections like "Encrypted_archive" (WithSecure)
    /// that indicate a scan limitation, not actual malware.
    QStringList skipSignatures;

    /// ── Multi-line record parsing (e.g. THOR Lite) ──────────────────────
    /// Some scanners emit a finding as a *block* of lines rather than one
    /// line.  When recordStartPattern is non-empty the parser switches to a
    /// stateful mode: a record begins on a line matching recordStartPattern
    /// and absorbs the following lines until either the next
    /// recordStartPattern match or a recordBoundaryPattern match (a new
    /// top-level log entry).  recordFilePattern / recordSignaturePattern are
    /// then matched against the whole joined block to extract the "file" and
    /// "signature" captures of a synthesized "infected" event; named
    /// captures of recordStartPattern (e.g. "status", "score") are carried
    /// over.  Empty recordStartPattern → classic single-line behaviour.
    QString recordStartPattern;
    QString recordBoundaryPattern;
    QString recordFilePattern;
    QString recordSignaturePattern;
};

} // namespace AVRunner

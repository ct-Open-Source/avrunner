// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "headlessrunner.h"
#include "healthchecker.h"
#include "htmlreportgenerator.h"
#include "scanorchestrator.h"
#include "scanreportformatter.h"

#include <QCoreApplication>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QLocale>
#include <QTextStream>

#include <cstdio>

namespace AVRunner {

// ── Static helpers ────────────────────────────────────────────────────────────

static QTextStream &out()
{
    static QTextStream s(stdout);
    s.setAutoDetectUnicode(false);
    return s;
}

static QTextStream &err()
{
    static QTextStream s(stderr);
    s.setAutoDetectUnicode(false);
    return s;
}

/// Ensure C stdio and QTextStream both use line buffering.
static void setupStreamBuffering()
{
    std::setvbuf(stdout, nullptr, _IOLBF, 0);
    std::setvbuf(stderr, nullptr, _IOLBF, 0);
}

bool HeadlessRunner::isHeadlessRequested(int argc, char *argv[])
{
    for (int i = 1; i < argc; ++i) {
        if (qstrcmp(argv[i], "--headless") == 0)
            return true;
    }
    return false;
}

bool HeadlessRunner::isDebugRequested(int argc, char *argv[])
{
    for (int i = 1; i < argc; ++i) {
        if (qstrcmp(argv[i], "--debug") == 0)
            return true;
    }
    return false;
}

void HeadlessRunner::printUsage()
{
    out() << "Usage: " << QCoreApplication::applicationName()
          << " --headless --scanner <id> --target <path> [options]\n"
          << "\n"
          << "Required:\n"
          << "  --scanner <ids>      Scanner profile ID(s), comma-separated, case-insensitive (e.g. ClamAV,ESET)\n"
          << "  --all-scanners       Run all configured scanners (sequential by default)\n"
          << "  --target <path>      Directory to scan (can be repeated)\n"
          << "\n"
          << "Options:\n"
          << "  --json <path>        Write the report as JSON to <path>\n"
          << "  --html <path>        Write the report as HTML to <path>\n"
          << "  --quiet              Suppress the text report and status output\n"
          << "  --config-from-rc     Inherit scan options from the GUI config (default: clean)\n"
          << "  --progress           Show the live file-progress counter on stderr\n"
          << "  --update-first       Run signature update before scanning\n"
          << "  --sequential         Run scanners one after another (default with --all-scanners)\n"
          << "  --parallel           Run all scanners simultaneously\n"
          << "  --elevated           Run scan with elevated privileges (pkexec)\n"
          << "  --no-elevated        Disable elevated privileges (override config)\n"
          << "  --verbose            Enable verbose scanner output\n"
          << "  --no-verbose         Disable verbose scanner output\n"
          << "  --max-filesize <MiB> Maximum file size to scan (0 = unlimited)\n"
          << "  --no-archives        Do not scan inside archives\n"
          << "  --detect-pua         Enable PUA / adware detection\n"
          << "  --no-pua             Disable PUA / adware detection\n"
          << "\n"
          << "FUSE filter proxy (auto-enabled for NTFS; any filter below enables it):\n"
          << "  --nsrl <path>        NSRL hash database for known-good filtering\n"
          << "  --filter <expr>      find-style filter, e.g. \"-size +1M -name '*.exe'\"\n"
          << "  --expose-ads         Expose NTFS Alternate Data Streams (NTFS only)\n"
          << "  --no-expose-ads      Do not expose ADS (override config)\n"
          << "  --ads-filter <expr>  find-style filter applied to exposed ADS entries\n"
          << "  --dedup-hardlinks    Hide duplicate hardlinks (default on)\n"
          << "  --no-dedup-hardlinks Scan every hardlink path (diagnostics)\n"
          << "  --no-fuse-proxy      Disable the FUSE proxy entirely\n"
          << "\n"
          << "  --log-file-list      Log enumerated vs accessed files (QA/debug)\n"
          << "  --debug              Show internal avrunner.* diagnostic logging on stderr\n"
          << "  --help               Show this help\n"
          << "\n"
          << "Exit codes:\n"
          << "  0  Clean (no threats found)\n"
          << "  1  Threats found\n"
          << "  2  Scanner error (crash, unexpected exit code, or no files scanned)\n"
          << "  3  Configuration error\n"
          << "\n"
          << "Scan options default to the values in " << APP_ID << "rc.\n"
          << "CLI flags override individual settings.\n"
          << Qt::flush;
}

// ── Constructor ───────────────────────────────────────────────────────────────

HeadlessRunner::HeadlessRunner(QObject *parent)
    : QObject(parent)
{
}

// ── Argument parsing + run ────────────────────────────────────────────────────

void HeadlessRunner::run()
{
    setupStreamBuffering();

    const QStringList args = QCoreApplication::arguments();

    for (int i = 1; i < args.size(); ++i) {
        const QString &a = args[i];

        if (a == QLatin1String("--headless")) {
            continue;
        } else if (a == QLatin1String("--debug")) {
            // Effect (enabling avrunner.* logging on stderr) is applied in
            // main() before the event loop; accepted here so it is not
            // rejected as an unknown option.
            continue;
        } else if (a == QLatin1String("--help") || a == QLatin1String("-h")) {
            printUsage();
            QCoreApplication::exit(0);
            return;
        } else if (a == QLatin1String("--scanner") && i + 1 < args.size()) {
            // Comma-separated list; trims blanks and accumulates across
            // repeated --scanner flags.  Case is normalised at lookup time.
            const QString value = args[++i];
            for (const QString &part : value.split(QLatin1Char(','))) {
                const QString id = part.trimmed();
                if (!id.isEmpty())
                    m_scannerIds << id;
            }
        } else if (a == QLatin1String("--target") && i + 1 < args.size()) {
            m_targets << args[++i];
        } else if (a == QLatin1String("--json")) {
            if (i + 1 >= args.size() || args[i + 1].startsWith(QLatin1String("--"))) {
                err() << "Error: --json requires a file path.\n" << Qt::flush;
                finish(ConfigError);
                return;
            }
            m_jsonOutputPath = args[++i];
        } else if (a == QLatin1String("--html")) {
            if (i + 1 >= args.size() || args[i + 1].startsWith(QLatin1String("--"))) {
                err() << "Error: --html requires a file path.\n" << Qt::flush;
                finish(ConfigError);
                return;
            }
            m_htmlOutputPath = args[++i];
        } else if (a == QLatin1String("--quiet")) {
            m_quiet = true;
        } else if (a == QLatin1String("--config-from-rc")) {
            m_configFromRc = true;
        } else if (a == QLatin1String("--progress")) {
            m_showProgress = true;
        } else if (a == QLatin1String("--update-first")) {
            m_updateFirst = true;
        } else if (a == QLatin1String("--all-scanners")) {
            m_allScanners = true;
        } else if (a == QLatin1String("--sequential")) {
            m_sequential = true;
        } else if (a == QLatin1String("--parallel")) {
            m_sequential = false;
        } else if (a == QLatin1String("--elevated")) {
            m_optionOverrides.elevated = true;
            m_elevatedSet = true;
        } else if (a == QLatin1String("--no-elevated")) {
            m_optionOverrides.elevated = false;
            m_elevatedSet = true;
        } else if (a == QLatin1String("--verbose")) {
            m_optionOverrides.verboseLog = true;
            m_verboseSet = true;
            m_verbose = true;
        } else if (a == QLatin1String("--no-verbose")) {
            m_optionOverrides.verboseLog = false;
            m_verboseSet = true;
        } else if (a == QLatin1String("--max-filesize") && i + 1 < args.size()) {
            m_optionOverrides.maxFileSizeMiB = args[++i].toInt();
            m_maxFileSizeSet = true;
        } else if (a == QLatin1String("--no-archives")) {
            m_optionOverrides.scanArchives = false;
            m_archivesSet = true;
        } else if (a == QLatin1String("--detect-pua")) {
            m_optionOverrides.detectPua = true;
            m_puaSet = true;
        } else if (a == QLatin1String("--no-pua")) {
            m_optionOverrides.detectPua = false;
            m_puaSet = true;
        } else if (a == QLatin1String("--nsrl") && i + 1 < args.size()) {
            m_optionOverrides.nsrlDatPath = args[++i];
        } else if (a == QLatin1String("--filter") && i + 1 < args.size()) {
            m_optionOverrides.filterExpr = args[++i];
        } else if (a == QLatin1String("--ads-filter") && i + 1 < args.size()) {
            m_optionOverrides.adsFilterExpr = args[++i];
        } else if (a == QLatin1String("--expose-ads")) {
            m_optionOverrides.exposeAds = true;
            m_exposeAdsSet = true;
        } else if (a == QLatin1String("--no-expose-ads")) {
            m_optionOverrides.exposeAds = false;
            m_exposeAdsSet = true;
        } else if (a == QLatin1String("--dedup-hardlinks")) {
            m_optionOverrides.dedupHardlinks = true;
            m_dedupSet = true;
        } else if (a == QLatin1String("--no-dedup-hardlinks")) {
            m_optionOverrides.dedupHardlinks = false;
            m_dedupSet = true;
        } else if (a == QLatin1String("--no-fuse-proxy")) {
            m_optionOverrides.skipFuseProxy = true;
            m_skipFuseSet = true;
        } else if (a == QLatin1String("--log-file-list")) {
            m_optionOverrides.logFileList = true;
        } else {
            err() << "Unknown option: " << a << "\n" << Qt::flush;
            printUsage();
            finish(ConfigError);
            return;
        }
    }

    // ── Validate ──────────────────────────────────────────────────────────
    if (m_scannerIds.isEmpty() && !m_allScanners) {
        err() << "Error: --scanner or --all-scanners is required.\n" << Qt::flush;
        printUsage();
        finish(ConfigError);
        return;
    }
    if (!m_scannerIds.isEmpty() && m_allScanners) {
        err() << "Error: --scanner and --all-scanners are mutually exclusive.\n" << Qt::flush;
        finish(ConfigError);
        return;
    }
    if (m_targets.isEmpty()) {
        err() << "Error: --target is required.\n" << Qt::flush;
        printUsage();
        finish(ConfigError);
        return;
    }
    if (!m_optionOverrides.nsrlDatPath.isEmpty()
            && !QFileInfo::exists(m_optionOverrides.nsrlDatPath)) {
        err() << "Error: NSRL database not found: "
              << m_optionOverrides.nsrlDatPath << "\n" << Qt::flush;
        finish(ConfigError);
        return;
    }

    // ── Set up orchestrator and start ──────────────────────────────────
    setupOrchestrator();
}

// ── Orchestrator setup (unified for single + multi scanner) ──────────────────

ScanOptions HeadlessRunner::buildOptions() const
{
    // Default: a clean run described entirely by the command line (built-in
    // ScanOptions defaults).  --config-from-rc opts into inheriting the
    // GUI/rc scan options as the base.  CLI flags override either base.
    // Note: scanner/parser profiles and the terminate timeout are structural
    // and always come from the config regardless of this flag; only the scan
    // *options* (filters, behaviour toggles) are affected.  The NTFS implicit
    // symlink filter is added later by the orchestrator, not inherited here,
    // so it is in effect even on a clean run.
    ScanOptions opts = m_configFromRc ? m_config.currentScanOptions()
                                      : ScanOptions{};
    if (m_elevatedSet)    opts.elevated       = m_optionOverrides.elevated;
    if (m_verboseSet)     opts.verboseLog     = m_optionOverrides.verboseLog;
    if (m_maxFileSizeSet) opts.maxFileSizeMiB = m_optionOverrides.maxFileSizeMiB;
    if (m_archivesSet)    opts.scanArchives   = m_optionOverrides.scanArchives;
    if (m_puaSet)         opts.detectPua      = m_optionOverrides.detectPua;
    if (!m_optionOverrides.nsrlDatPath.isEmpty())
        opts.nsrlDatPath = m_optionOverrides.nsrlDatPath;
    if (!m_optionOverrides.filterExpr.isEmpty())
        opts.filterExpr = m_optionOverrides.filterExpr;
    if (!m_optionOverrides.adsFilterExpr.isEmpty())
        opts.adsFilterExpr = m_optionOverrides.adsFilterExpr;
    if (m_exposeAdsSet)   opts.exposeAds      = m_optionOverrides.exposeAds;
    if (m_dedupSet)       opts.dedupHardlinks = m_optionOverrides.dedupHardlinks;
    if (m_skipFuseSet)    opts.skipFuseProxy  = m_optionOverrides.skipFuseProxy;
    if (m_optionOverrides.logFileList) opts.logFileList = true;
    return opts;
}

void HeadlessRunner::setupOrchestrator()
{
    m_orchestrator = new ScanOrchestrator(this);

    if (m_allScanners) {
        const QList<ScannerProfile> profiles = m_config.scannerProfiles();
        if (profiles.isEmpty()) {
            err() << "Error: no scanner profiles configured.\n" << Qt::flush;
            finish(ConfigError);
            return;
        }
        for (const ScannerProfile &p : profiles) {
            QFileInfo fi(p.scanBinary);
            if (!fi.exists() || !fi.isExecutable()) {
                err() << "Warning: " << p.displayName
                      << " binary not found: " << p.scanBinary
                      << " — skipping\n" << Qt::flush;
                continue;
            }
            const ParserProfile pp = m_config.parserProfile(p.parserProfile);
            ScanSession *s = m_orchestrator->addScanner(p, pp);
            if (m_verbose)
                connect(s, &ScanSession::lineParsed,
                        this, &HeadlessRunner::onLineParsed);
        }
    } else {
        const auto profiles = m_config.scannerProfiles();
        QStringList resolved;   // canonical ids already added (dedupe)
        for (const QString &wanted : m_scannerIds) {
            // Case-insensitive match against the configured profile ids.
            const ScannerProfile *found = nullptr;
            for (const ScannerProfile &p : profiles) {
                if (p.id.compare(wanted, Qt::CaseInsensitive) == 0) {
                    found = &p;
                    break;
                }
            }
            if (!found) {
                err() << "Error: unknown scanner: " << wanted << "\n"
                      << "Available scanners:";
                for (const ScannerProfile &p : profiles)
                    err() << " " << p.id;
                err() << "\n" << Qt::flush;
                finish(ConfigError);
                return;
            }
            // Skip if this scanner was already named (e.g. ClamAV,clamav).
            if (resolved.contains(found->id, Qt::CaseInsensitive))
                continue;

            QFileInfo fi(found->scanBinary);
            if (!fi.exists() || !fi.isExecutable()) {
                err() << "Error: scanner binary not found or not executable: "
                      << found->scanBinary << "\n" << Qt::flush;
                finish(ConfigError);
                return;
            }
            const ParserProfile pp = m_config.parserProfile(found->parserProfile);
            ScanSession *s = m_orchestrator->addScanner(*found, pp);
            if (m_verbose)
                connect(s, &ScanSession::lineParsed,
                        this, &HeadlessRunner::onLineParsed);
            resolved << found->id;
        }
    }

    if (m_orchestrator->sessions().isEmpty()) {
        err() << "Error: no usable scanners found.\n" << Qt::flush;
        finish(ConfigError);
        return;
    }

    m_orchestrator->setTargets(m_targets);
    m_orchestrator->setTerminateTimeoutMs(m_config.terminateTimeoutMs());

    const int total = m_orchestrator->totalCount();
    if (!m_quiet) {
        err() << "avrunner headless: " << total << " scanner(s), "
              << (m_sequential ? "sequential" : "parallel") << " mode\n"
              << "targets=" << m_targets.join(QLatin1String(", ")) << "\n"
              << Qt::flush;
    }

    // Per-session completion → report output.
    connect(m_orchestrator, &ScanOrchestrator::sessionFinished,
            this, [this](int index, const ScanReport &report) {
                if (!m_quiet && m_orchestrator->totalCount() > 1) {
                    err() << "\n" << Qt::flush;
                    err() << "[" << (index + 1) << "/"
                          << m_orchestrator->totalCount() << "] "
                          << report.scannerName << " finished\n" << Qt::flush;
                }
                // The human-readable text report goes to stdout unless --quiet.
                // Machine-readable output is written to files in finish()
                // (--json / --html), independent of this.
                if (!m_quiet)
                    printReportText(report, m_orchestrator->sessions()[index]->result());
            });

    // Progress per session.  Off by default (the filemon-derived counter is
    // noisy for scripted runs); enable with --progress.
    connect(m_orchestrator, &ScanOrchestrator::progress,
            this, [this](int index, qint64 scanned, qint64 total) {
                if (!m_showProgress) return;
                const auto &sessions = m_orchestrator->sessions();
                if (index < 0 || index >= sessions.size()) return;
                const QString name = sessions[index]->profile().displayName;
                const QString prefix = (sessions.size() > 1)
                    ? (name + QStringLiteral(": ")) : QString();
                if (total > 0)
                    err() << "\r\033[K" << prefix << scanned
                          << " / " << total << Qt::flush;
                else if (scanned > 0)
                    err() << "\r\033[K" << prefix << scanned
                          << " files" << Qt::flush;
            });

    // Stall warnings.
    for (auto *s : m_orchestrator->sessions()) {
        connect(s, &ScanSession::stallDetected,
                this, [this](const QString &message) {
                    // A possible hang is a real problem — show it even when
                    // --quiet silences the informational status output.
                    err() << "\nWARNING: " << message << "\n" << Qt::flush;
                });
    }

    // All scans done → exit.
    connect(m_orchestrator, &ScanOrchestrator::allFinished,
            this, [this]() {
                int code = Clean;
                for (const auto *s : m_orchestrator->sessions()) {
                    const ScanReport &rpt = s->lastReport();
                    // Failed verdict (crash, unexpected exit code,
                    // zero files scanned) → ScanError, takes precedence
                    // over the threats-found dimension.  Without this
                    // check, a scanner that exits 100 before scanning
                    // anything would report 'Clean' both in the UI
                    // and in the headless exit code.
                    if (rpt.verdict() == ScanReport::Verdict::Failed) {
                        code = ScanError;
                        break;
                    }
                    if (rpt.threatsFound())
                        code = Infected;
                }
                if (!m_quiet) {
                    err() << "\n";
                    if (m_orchestrator->totalCount() > 1)
                        err() << "All " << m_orchestrator->totalCount()
                              << " scanners finished.\n";
                    err() << Qt::flush;
                }
                finish(code);
            });

    // Start updates or scans.
    if (m_updateFirst)
        startUpdates();
    else
        startScans();
}

void HeadlessRunner::startUpdates()
{
    if (!ScanOrchestrator::isNetworkAvailable()) {
        if (!m_quiet)
            err() << "No internet connection – skipping signature update.\n"
                  << Qt::flush;
        startScans();
        return;
    }

    if (!m_quiet)
        err() << "Updating signatures...\n" << Qt::flush;

    // Per-scanner status line (informational only).
    connect(m_orchestrator, &ScanOrchestrator::updateFinished,
            this, [this](int index, bool success) {
                if (m_quiet)
                    return;
                const auto &sessions = m_orchestrator->sessions();
                if (index >= 0 && index < sessions.size())
                    err() << "  " << sessions[index]->profile().displayName
                          << ": " << (success ? "OK" : "FAILED") << "\n"
                          << Qt::flush;
            });

    // updateRunFinished is the authoritative "update run done" signal: it
    // fires exactly once for normal completion, offline-skip, and abort
    // alike.  The update run does NOT go through the pipeline and therefore
    // never emits allFinished() — waiting on that signal (as this code used
    // to) hangs the process after the updates settle.  Once the run is done,
    // drop the update-phase connections and start scanning.  The scan
    // completion handler wired in setupOrchestrator() stays connected the
    // whole time and remains the single place that computes the exit code.
    connect(m_orchestrator, &ScanOrchestrator::updateRunFinished,
            this, [this](const QList<ScannerUpdateResult> &) {
                disconnect(m_orchestrator, &ScanOrchestrator::updateRunFinished,
                           this, nullptr);
                disconnect(m_orchestrator, &ScanOrchestrator::updateFinished,
                           this, nullptr);

                if (!m_quiet)
                    err() << "Signature updates completed.\n\n" << Qt::flush;

                startScans();
            });

    m_orchestrator->startAllUpdates();
}

void HeadlessRunner::startScans()
{
    const auto mode = m_sequential ? ScanOrchestrator::Sequential
                                   : ScanOrchestrator::Parallel;
    m_orchestrator->startAllScans(mode, buildOptions());
}

// ── Slots ─────────────────────────────────────────────────────────────────────

void HeadlessRunner::onLineParsed(const QString &rawLine, const QJsonObject &parsed)
{
    Q_UNUSED(parsed)
    // Only connected when --verbose; --quiet still wins and silences it.
    if (!m_quiet)
        out() << rawLine << "\n" << Qt::flush;
}

// ── Output ────────────────────────────────────────────────────────────────────

void HeadlessRunner::printReportText(const ScanReport &rpt, const ScanResult &r)
{
    // Terminate the in-place progress line, if one was being drawn.
    if (m_showProgress)
        err() << "\n" << Qt::flush;

    out() << "\n=== AVRunner Scan Report ===\n";
    for (const QString &line : ScanReportFormatter::toTextLines(rpt))
        out() << line << "\n";

    // Outcome line.  Mirrors the htmlreportgenerator and scannertab
    // logic: state covers crash/abort, verdict layers ok/warning/failed
    // on Finished, and the THREATS-vs-Clean dimension is orthogonal.
    //
    // Deliberately *not* routed through ScanReportFormatter::outcomeText()
    // — the headless text path emits ASCII tokens ("FAILED", "Clean")
    // intended for log parsing and shell scripting, not localised user
    // text.  The JSON path below carries the structured verdict for
    // programmatic consumers anyway.
    QString outcome;
    switch (rpt.state) {
    case ScanResult::State::Aborted:  outcome = QLatin1String("Aborted"); break;
    case ScanResult::State::Crashed:  outcome = QLatin1String("Crashed"); break;
    case ScanResult::State::Finished:
        switch (rpt.verdict()) {
        case ScanReport::Verdict::Failed:
            outcome = (rpt.bestScannedCount() == 0)
                ? QLatin1String("FAILED (no files scanned)")
                : QLatin1String("FAILED");
            break;
        case ScanReport::Verdict::Warning:
            outcome = rpt.threatsFound()
                ? QLatin1String("THREATS FOUND (with warnings)")
                : QLatin1String("Clean (with warnings)");
            break;
        case ScanReport::Verdict::Ok:
            outcome = rpt.threatsFound()
                ? QLatin1String("THREATS FOUND") : QLatin1String("Clean");
            break;
        }
        break;
    default: outcome = QLatin1String("Unknown"); break;
    }
    out() << QStringLiteral("Result:     ") << outcome << "\n";

    // List infected findings.
    const auto infected = [&]() {
        QList<const ScanFinding *> list;
        for (const ScanFinding &f : r.findings)
            if (f.type == ScanFinding::Type::Infected) list.append(&f);
        return list;
    }();
    if (!infected.isEmpty()) {
        out() << "\nFindings:\n";
        for (const ScanFinding *f : infected) {
            out() << "  INFECTED: " << f->file;
            if (!f->signature.isEmpty())
                out() << "  [" << f->signature << "]";
            out() << "\n";
        }
    }

    // List skipped files.
    const auto skipped = [&]() {
        QList<const ScanFinding *> list;
        for (const ScanFinding &f : r.findings)
            if (f.type == ScanFinding::Type::Skipped) list.append(&f);
        return list;
    }();
    if (!skipped.isEmpty()) {
        out() << "\nSkipped (" << skipped.size() << " files):\n";
        for (const ScanFinding *f : skipped) {
            out() << "  " << f->file;
            if (!f->skipReason.isEmpty())
                out() << "  [" << f->skipReason << "]";
            out() << "\n";
        }
    }

    out() << "============================\n" << Qt::flush;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

void HeadlessRunner::finish(int exitCode)
{
    // ── Consolidated report export (HTML file and/or JSON to stdout) ───────
    //
    // Reports and results are both taken from the sessions in session order,
    // so per-scanner metadata and the matching findings always line up, and
    // the loop can never run out of bounds.  (The previous code collected
    // reports in completion order and zipped them against sessions[i]; in
    // parallel mode the two orders diverge, mis-attributing findings to the
    // wrong scanner, and a session that never emitted its report would index
    // past the end of the collected list.)
    const bool wantHtml = !m_htmlOutputPath.isEmpty();
    const bool wantJson = !m_jsonOutputPath.isEmpty();

    QList<ScanReport> reports;
    QList<QPair<QString, ScanResult>> results;
    if (m_orchestrator) {
        const auto &sess = m_orchestrator->sessions();
        for (int i = 0; i < sess.size(); ++i) {
            ScanReport rpt = sess.at(i)->lastReport();
            rpt.runNumber = i + 1;   // headless collects in session order
            reports.append(rpt);
            results.append({rpt.scannerName, sess.at(i)->result()});
        }
    }

    if ((wantHtml || wantJson) && !reports.isEmpty()) {
        // collectFindings()/collectSkipped() compute a full SHA-256 over every
        // finding and skipped file.  On a real disk the skipped list is often
        // dominated by huge "file too big" entries (tens of GB total), so this
        // can take a while with no scanner output — announce it so the pause
        // isn't mysterious.  (See doc/TODO.md for the planned optimisation.)
        if (!m_quiet)
            err() << "Scan complete. Generating report "
                     "(computing SHA-256 hashes)...\n" << Qt::flush;

        int hashErrors = 0;
        const QList<ReportFinding> findings =
            collectFindings(results, hashErrors);
        const QList<ReportSkipped> skipped =
            collectSkipped(results);
        const QString volumeLabel = reports.first().volumeLabel;

        // JSON report file: one consolidated document, structurally identical
        // to the HTML report (per-scanner metadata + merged findings + skipped
        // list).
        if (wantJson) {
            const QString json = generateJsonReport(
                reports, findings, skipped, volumeLabel, hashErrors);

            QFile file(m_jsonOutputPath);
            if (file.open(QIODevice::WriteOnly | QIODevice::Text)) {
                file.write(json.toUtf8());
                file.close();
                if (!m_quiet)
                    err() << "JSON report written to " << m_jsonOutputPath << "\n"
                          << Qt::flush;
            } else {
                err() << "Error: could not write JSON report to "
                      << m_jsonOutputPath << ": " << file.errorString() << "\n"
                      << Qt::flush;
            }
        }

        if (wantHtml) {
            const QString html = generateHtmlReport(
                reports, findings, skipped, volumeLabel, hashErrors);

            QFile file(m_htmlOutputPath);
            if (file.open(QIODevice::WriteOnly | QIODevice::Text)) {
                file.write(html.toUtf8());
                file.close();
                if (!m_quiet)
                    err() << "HTML report written to " << m_htmlOutputPath << "\n"
                          << Qt::flush;
            } else {
                err() << "Error: could not write HTML report to "
                      << m_htmlOutputPath << ": " << file.errorString() << "\n"
                      << Qt::flush;
            }
        }
    }

    // Defer the exit so that the current signal delivery chain can
    // complete before Qt tears down the application.  Calling exit()
    // directly from inside a QProcess::finished handler destroys
    // objects that still have slots on the call stack.
    QTimer::singleShot(0, this, [exitCode]() {
        QCoreApplication::exit(exitCode);
    });
}

} // namespace AVRunner

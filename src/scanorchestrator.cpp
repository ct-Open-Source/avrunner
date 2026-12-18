// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "scanorchestrator.h"
#include "mountmanager.h"
#include "filecountjob.h"
#include "fuseproxyjob.h"
#include "hashutils.h"
#include "prepareresultsjob.h"
#include "scanjob.h"
#include "scanoptionfilter.h"
#include "teardownjob.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QLoggingCategory>

#include <algorithm>
#include <QNetworkInformation>
#include <QtEnvironmentVariables>
#include <QTextStream>

namespace AVRunner {

Q_LOGGING_CATEGORY(lcOrch, "avrunner.orchestrator")
Q_LOGGING_CATEGORY(lcTeardown, "avrunner.teardownjob")

ScanOrchestrator::ScanOrchestrator(QObject *parent)
    : QObject(parent)
{
}

ScanOrchestrator::~ScanOrchestrator()
{
    // Disconnect from borrowed sessions before deleting.
    disconnectSessions();

    // Only delete sessions we own.
    for (int i = 0; i < m_sessions.size(); ++i) {
        if (m_owned[i])
            delete m_sessions[i];
    }
}

// -- Session management --------------------------------------------------------

ScanSession *ScanOrchestrator::addScanner(const ScannerProfile &profile,
                                          const ParserProfile &parserProfile)
{
    auto *session = new ScanSession(profile, parserProfile, this);
    m_sessions.append(session);
    m_owned.append(true);
    return session;
}

void ScanOrchestrator::addSession(ScanSession *session)
{
    m_sessions.append(session);
    m_owned.append(false);
}

// -- Configuration -------------------------------------------------------------

void ScanOrchestrator::setTargets(const QStringList &targets)
{
    m_targets = targets;
    // Always update all sessions — even non-owned ones may have stale
    // proxy-mount paths from a previous scan run.
    for (int i = 0; i < m_sessions.size(); ++i)
        m_sessions[i]->setTargets(targets);
}

void ScanOrchestrator::setVolumeInfo(const QString &label, const QString &uuid,
                                     const QString &device)
{
    m_volumeLabel  = label;
    m_volumeUuid   = uuid;
    m_volumeDevice = device;
    for (int i = 0; i < m_sessions.size(); ++i) {
        if (m_owned[i])
            m_sessions[i]->setVolumeInfo(label, uuid, device);
    }
}

void ScanOrchestrator::setVolumeInfos(const QList<VolumeInfo> &volumes)
{
    m_volumeInfos = volumes;
    for (int i = 0; i < m_sessions.size(); ++i) {
        if (m_owned[i])
            m_sessions[i]->setVolumeInfos(volumes);
    }
}

void ScanOrchestrator::setTerminateTimeoutMs(int ms)
{
    m_terminateTimeoutMs = ms;
    for (auto *s : m_sessions)
        s->setTerminateTimeoutMs(ms);
}

// -- Scan orchestration (pipeline-based) ---------------------------------------

void ScanOrchestrator::startAllScans(Mode mode, const ScanOptions &options,
                                     bool skipFileCount)
{
    m_completed  = 0;
    m_isUpdating = false;
    m_stopped    = false;

    // Push the [Debug] DisableHashing option into the hashing gate.  Both the
    // GUI (currentScanOptions) and headless (buildOptions) paths funnel through
    // here, so this is the single point that keeps the config switch in sync
    // (the AVRUNNER_DISABLE_HASHING env var is handled independently in hashutils).
    setHashingDisabledByConfig(options.disableHashing);

    // Apply targets/volume to owned sessions.
    for (int i = 0; i < m_sessions.size(); ++i) {
        if (m_owned[i]) {
            m_sessions[i]->setTargets(m_targets);
            m_sessions[i]->setVolumeInfo(m_volumeLabel, m_volumeUuid, m_volumeDevice);
            m_sessions[i]->setVolumeInfos(m_volumeInfos);
            m_sessions[i]->setTerminateTimeoutMs(m_terminateTimeoutMs);
        }
    }

    if (m_sessions.isEmpty()) {
        Q_EMIT allFinished();
        return;
    }

    m_active = true;

    // Inhibit suspend/screensaver for the entire orchestrated scan.
    m_inhibitor.setInhibitScreen(options.inhibitScreen);
    m_inhibitor.inhibit(QStringLiteral("Antivirus scan running (%1 scanners)")
                            .arg(m_sessions.size()));

    // Tell sessions not to manage their own inhibitor.
    for (auto *s : m_sessions)
        s->setOrchestratedInhibit(true);

    // ── Build the pipeline ──────────────────────────────────────────────
    delete m_pipeline;
    m_pipeline = new PipelineRunner(this);

    // Populate shared context.
    m_pipelineContext = PipelineContext{};
    m_pipelineContext.options      = options;
    m_pipelineContext.parallelScan = (mode == Parallel);

    // AVRUNNER_LOG_FILE_LIST forces the file-list QA log on regardless of the
    // [Debug] LogFileList config key / CLI flag (env var mirrors the config
    // key's stem).  Applied here, the single point all scan paths funnel
    // through, so the whole pipeline sees it via m_pipelineContext.options.
    if (qEnvironmentVariableIsSet("AVRUNNER_LOG_FILE_LIST"))
        m_pipelineContext.options.logFileList = true;

    // Remove stale file-list-diff logs so a previous run's output
    // cannot be mistaken for current results.
    if (m_pipelineContext.options.logFileList) {
        const QStringList staleFiles = {
            QStringLiteral("/var/log/avrunner/avrunner-file-diff.txt"),
            QStringLiteral("/var/log/avrunner/avrunner-file-diff-proxy.txt"),
            QStringLiteral("/var/log/avrunner/avrunner-file-diff-scanner.txt"),
        };
        for (const QString &f : staleFiles)
            QFile::remove(f);
    }
    m_pipelineContext.volumeLabel  = m_volumeLabel;
    m_pipelineContext.volumeUuid   = m_volumeUuid;
    m_pipelineContext.volumeDevice = m_volumeDevice;

    // Determine scan targets — for borrowed sessions, use the first
    // session's targets (they're all the same in GUI mode).
    if (!m_targets.isEmpty()) {
        m_pipelineContext.scanTargets = m_targets;
    } else if (!m_sessions.isEmpty()) {
        m_pipelineContext.scanTargets = m_sessions.first()->targets();
    }

    m_pipeline->setContext(&m_pipelineContext);

    // Pre-scan phase (always sequential):
    //   1. One FuseProxyJob per scan target (if NTFS or filters active)
    //   2. A small job to rewrite scanTargets (after all proxies are ready)
    //   3. File count (on the filtered mounts if proxy active)

    // Detect NTFS targets.  Primary check: path contains "/ntfs" under
    // avrunner's runtime prefix (avrunner only creates /ntfs subdirs for
    // NTFS mounts).  Secondary: MountManager partition data (may have
    // stale mountPoint data for avrunner-owned mounts).
    const bool hasNtfsTargets = m_hasNtfsTargets
        || std::any_of(
            m_pipelineContext.scanTargets.cbegin(),
            m_pipelineContext.scanTargets.cend(),
            [](const QString &t) {
                return t.startsWith(MountManager::runtimePrefix())
                    && t.contains(QLatin1String("/ntfs"));
            });

    // Activate the FUSE proxy for NTFS targets (even without user-configured
    // filters) to filter out broken symlinks (WOF reparse points) that no
    // scanner can read and that crash IKARUS.
    // Can be disabled by the user in scan options (e.g. for ESET which
    // has trouble scanning through multiple FUSE layers).
    const bool useFuseProxy = !skipFileCount
        && !options.skipFuseProxy
        && (options.fuseFilterActive() || hasNtfsTargets)
        && !m_pipelineContext.scanTargets.isEmpty();

    // When activating the proxy for NTFS, always add the implicit
    // symlink filter — even if user filters are already active.
    if (useFuseProxy && hasNtfsTargets) {
        const QString symlinkFilter = QStringLiteral("-not -type l");
        if (!m_pipelineContext.options.filterExpr.contains(symlinkFilter)) {
            if (m_pipelineContext.options.filterExpr.isEmpty())
                m_pipelineContext.options.filterExpr = symlinkFilter;
            else
                m_pipelineContext.options.filterExpr +=
                    QStringLiteral(" ") + symlinkFilter;
            m_pipelineContext.implicitSymlinkFilter = true;
            qCInfo(lcOrch) << "NTFS target detected, adding implicit"
                              " symlink filter (-not -type l)";
        }
    }

    // GUI scan-options (Maximum file size, Scan inside archives,
    // Detect PUA) are applied scanner-side only and are no longer
    // mirrored into the proxy filterExpr — see the rationale in
    // src/scanoptionfilter.h.  buildOptionFilterPredicate() therefore
    // currently returns empty and the append below is skipped; the
    // seam is kept for the planned proxy-native filter reporting.
    // Only runs when the proxy is actually active; with no proxy the
    // scanner-side flags do all the work anyway.
    if (useFuseProxy) {
        const QString optPredicate =
            buildOptionFilterPredicate(m_pipelineContext.options);
        if (!optPredicate.isEmpty()) {
            // Concatenate with whatever filterExpr already holds
            // (user-defined from avrunnerrc, implicit symlink filter
            // for NTFS, or both).  find's default operator between
            // predicates is AND, which is what we want: every
            // restriction must agree before a file passes.
            //
            // Known caveat: if the user-defined filterExpr from
            // avrunnerrc contains an `-or` operator, our appended
            // predicates bind to its right-hand operand rather
            // than to the disjunction as a whole.  Parenthesising
            // would fix this, but the proxy's documented filter
            // syntax has no parentheses — `-not` and `-or` are
            // the only operators (see
            // doc/docbook/fuse-proxy-filters-en.docbook).  Same
            // boundary as the implicit symlink filter above, which
            // does the same simple concatenation and has not
            // caused problems in practice.  Documented in
            // doc/design/scan-options-vs-proxy-filters.md as a
            // known caveat.
            if (m_pipelineContext.options.filterExpr.isEmpty())
                m_pipelineContext.options.filterExpr = optPredicate;
            else
                m_pipelineContext.options.filterExpr +=
                    QLatin1Char(' ') + optPredicate;
            qCInfo(lcOrch) << "Appending scan-option predicates to"
                              " proxy filter:" << optPredicate;
        }
    }

    if (useFuseProxy) {
        // Save original targets before any rewriting.
        m_pipelineContext.originalTargets = m_pipelineContext.scanTargets;

        // One proxy per scan target.
        for (const QString &target : m_pipelineContext.scanTargets) {
            m_pipeline->addPreScanJob(
                new FuseProxyJob(target, &m_pipelineContext));
        }

        // After all pre-scan jobs complete, rewrite scanTargets to
        // point to the filtered mounts.  This runs as a callback
        // between pre-scan and scan phase — invisible to the user.
        m_pipeline->setPreToScanCallback([this]() {
            QStringList filtered;
            for (const QString &orig : m_pipelineContext.originalTargets) {
                bool found = false;
                for (auto it = m_pipelineContext.proxyMounts.constBegin();
                     it != m_pipelineContext.proxyMounts.constEnd(); ++it) {
                    if (it.value() == orig) {
                        filtered << it.key();
                        found = true;
                        break;
                    }
                }
                if (!found)
                    filtered << orig;  // Proxy failed — keep original.
            }
            m_pipelineContext.scanTargets = filtered;

            // fileCount is set by FileCountJob (which runs as the
            // next pre-scan job).  We deliberately do NOT seed it
            // from proxyRemaining here: that value comes from the
            // proxy's NSRL prescan, which walks the source filesystem
            // *before* hardlink dedup — so on NTFS volumes with WOF
            // it overcounts by the number of dedup-hidden paths.
            // FileCountJob runs find through the proxy mount, which
            // gives the actual scanner-visible count.
        });
    }

    if (!skipFileCount && !m_pipelineContext.scanTargets.isEmpty()) {
        // With the FUSE proxy in the pipeline, the user-facing pre-scan
        // gets split into two steps so the dedup/filter savings are
        // visible as a number drop: "Scan scope" (original source FS)
        // → "Filtered scan scope" (mount view after dedup + filter).
        // The Source step short-circuits to no-op when prescanTotalFiles
        // is already populated by mount_ready (Stufe 6), so it doesn't
        // re-walk the same tree the proxy just did.
        //
        // Without the proxy we add a single standalone count step.
        if (useFuseProxy) {
            m_pipeline->addPreScanJob(
                new FileCountJob(&m_pipelineContext,
                                 FileCountJob::Phase::Source));
            m_pipeline->addPreScanJob(
                new FileCountJob(&m_pipelineContext,
                                 FileCountJob::Phase::Mount));
        } else {
            m_pipeline->addPreScanJob(
                new FileCountJob(&m_pipelineContext,
                                 FileCountJob::Phase::Standalone));
        }
    }

    // Scan phase: one ScanJob per session.
    for (int i = 0; i < m_sessions.size(); ++i) {
        auto *scanJob = new ScanJob(m_sessions[i], &m_pipelineContext);

        // Forward progress from ScanJob to the orchestrator's progress signal.
        connect(m_sessions[i], &ScanSession::scanProgress,
                this, [this, i](qint64 scanned, qint64 total) {
                    Q_EMIT progress(i, scanned, total);
                });

        m_pipeline->addScanJob(scanJob);
    }

    // Post-scan phase (always sequential):
    //   1. FUSE proxy teardown (only if proxy was started)
    //   2. Prepare results
    if (useFuseProxy)
        m_pipeline->addPostScanJob(new TeardownJob(&m_pipelineContext));
    m_pipeline->addPostScanJob(new PrepareResultsJob());

    // Wire pipeline job completion → orchestrator sessionFinished signal.
    connect(m_pipeline, &PipelineRunner::jobFinished,
            this, [this](int jobIndex, bool success) {
                Q_UNUSED(success)
                // Map pipeline job index to session index.
                const auto jobs = m_pipeline->allJobs();
                if (jobIndex < 0 || jobIndex >= jobs.size()) return;
                auto *scanJob = qobject_cast<ScanJob *>(jobs[jobIndex]);
                if (!scanJob) return;  // Not a scan job (file count, etc.)

                const int sessionIdx = m_sessions.indexOf(scanJob->session());
                if (sessionIdx < 0) return;

                ++m_completed;
                Q_EMIT sessionFinished(sessionIdx, scanJob->session()->lastReport());
            });

    // Wire pipeline finished → orchestrator allFinished.
    connect(m_pipeline, &PipelineRunner::finished,
            this, [this]() {
                m_active = false;
                m_stopped = m_pipeline->wasStopped();
                m_inhibitor.uninhibit();
                for (auto *s : m_sessions)
                    s->setOrchestratedInhibit(false);

                // File list diff (QA/debug mode).
                if (m_pipelineContext.options.logFileList)
                    logFileListDiff();

                // Restore original targets — the ScanJob may have
                // rewritten them to proxy-mount paths.  Without this,
                // the next scan attempt would check readability of
                // the (now unmounted) proxy paths.
                if (!m_targets.isEmpty()) {
                    for (auto *s : m_sessions)
                        s->setTargets(m_targets);
                }

                Q_EMIT allFinished();
            });

    // Start the pipeline.
    const auto pipelineMode = (mode == Parallel)
        ? PipelineRunner::Parallel : PipelineRunner::Sequential;

    qCInfo(lcOrch) << "Starting pipeline:" << m_sessions.size() << "scanners,"
                   << (mode == Parallel ? "parallel" : "sequential");
    m_pipeline->run(pipelineMode);
}

// -- Update orchestration ------------------------------------------------------

bool ScanOrchestrator::isNetworkAvailable()
{
    // Query the (startup-warmed) backend only — never load it here.
    // QNetworkInformation::loadDefaultBackend() can block for a long time on
    // D-Bus / NetworkManager, and this runs on the GUI thread at the start of
    // every update run; doing the load here froze the UI ("not responding")
    // on the first signature update.  The backend is warmed once at startup
    // (see main.cpp).  If it is still unavailable, assume online.
    auto *ni = QNetworkInformation::instance();
    if (!ni)
        return true;   // Backend unavailable — assume online

    const auto reach = ni->reachability();
    return reach != QNetworkInformation::Reachability::Disconnected
        && reach != QNetworkInformation::Reachability::Local;
}

void ScanOrchestrator::startAllUpdates()
{
    m_completed       = 0;
    m_isUpdating      = true;
    m_updateRunActive = true;
    m_stopped         = false;
    m_updateOutcomes.clear();

    if (m_sessions.isEmpty()) {
        finishUpdateRun();
        return;
    }

    m_active = true;

    // ── Network connectivity check ───────────────────────────────────────
    // Offline is no longer a special batch abort: every scanner gets a
    // first-class SkippedOffline outcome and the run finishes through the
    // normal updateRunFinished() path, so the GUI always tears down cleanly.
    if (!isNetworkAvailable()) {
        qCWarning(lcOrch) << "No internet connectivity – skipping signature updates.";
        for (auto *s : m_sessions)
            m_updateOutcomes.insert(s, UpdateOutcome::SkippedOffline);
        finishUpdateRun();
        return;
    }

    // Connect processFinished for the per-scanner status-bar signal only,
    // and updateOutcome for run completion (the session reports its settled
    // outcome once the post-update poll resolves).
    for (int i = 0; i < m_sessions.size(); ++i) {
        connect(m_sessions[i], &ScanSession::processFinished,
                this, &ScanOrchestrator::onUpdateProcessFinished);
        connect(m_sessions[i], &ScanSession::updateOutcome,
                this, &ScanOrchestrator::onSessionUpdateOutcome);
    }

    // Always parallel -- each scanner has its own signature database.
    qCInfo(lcOrch) << "Starting signature updates:" << m_sessions.size() << "scanners";
    for (auto *s : m_sessions)
        s->startUpdate();
}

void ScanOrchestrator::notifyUpdateOutcome(ScanSession *session, UpdateOutcome outcome)
{
    if (!m_updateRunActive || !session)
        return;
    if (m_updateOutcomes.contains(session))
        return;  // already settled — idempotent, ignores late polls

    m_updateOutcomes.insert(session, outcome);
    qCInfo(lcOrch) << "Update outcome settled:"
                   << session->profile().displayName
                   << "(" << m_updateOutcomes.size() << "of"
                   << m_sessions.size() << ")";

    if (m_updateOutcomes.size() >= m_sessions.size())
        finishUpdateRun();
}

void ScanOrchestrator::abortUpdates()
{
    if (!m_updateRunActive)
        return;

    qCInfo(lcOrch) << "Aborting signature update run";
    m_stopped = true;

    for (auto *s : m_sessions) {
        if (m_updateOutcomes.contains(s))
            continue;  // already settled
        s->cancelUpdatePolling();   // stop the post-update poll (now in the session)
        if (s->isRunning())
            s->stop();              // kill an in-flight update process
        m_updateOutcomes.insert(s, UpdateOutcome::Aborted);
    }

    finishUpdateRun();
}

void ScanOrchestrator::finishUpdateRun()
{
    if (!m_updateRunActive)
        return;
    m_updateRunActive = false;

    // Disconnect the per-process status hookup and the outcome hookup
    // (no-op on the offline path, which never connected them).
    for (auto *s : m_sessions) {
        disconnect(s, &ScanSession::processFinished,
                   this, &ScanOrchestrator::onUpdateProcessFinished);
        disconnect(s, &ScanSession::updateOutcome,
                   this, &ScanOrchestrator::onSessionUpdateOutcome);
    }

    QList<ScannerUpdateResult> results;
    results.reserve(m_sessions.size());
    for (auto *s : m_sessions) {
        ScannerUpdateResult r;
        r.scannerId   = s->profile().id;
        r.displayName = s->profile().displayName;
        r.outcome     = m_updateOutcomes.value(s, UpdateOutcome::Skipped);
        results.append(r);
    }

    m_isUpdating = false;
    m_active     = false;
    m_updateOutcomes.clear();

    qCInfo(lcOrch) << "Update run finished:" << results.size() << "scanners";
    Q_EMIT updateRunFinished(results);
}

// -- Stop all ------------------------------------------------------------------

void ScanOrchestrator::stopAll()
{
    qCInfo(lcOrch) << "Stopping all sessions";
    m_stopped = true;

    if (m_pipeline && m_pipeline->isRunning()) {
        m_pipeline->stop();
    } else {
        // Update mode — stop sessions directly.
        for (auto *s : m_sessions) {
            if (s->isRunning())
                s->stop();
        }
    }
}

void ScanOrchestrator::disconnectSessions()
{
    // One-shot.  Borrowed sessions (GUI mode) are owned by their ScannerTabs,
    // which a deferred scanner-config rebuild (buildTabs(), triggered via
    // m_pendingScannerRebuild in MainWindow's allFinished handler) may delete
    // *after* the handler has already called disconnectSessions() and
    // deleteLater()'d us.  Our own deferred ~ScanOrchestrator then runs later
    // and would call disconnectSessions() a second time — now iterating
    // dangling session pointers and crashing in QObject::disconnect().  Guard
    // against the re-entry: once disconnected, never dereference the (possibly
    // freed) borrowed sessions again.
    if (m_sessionsDisconnected)
        return;
    m_sessionsDisconnected = true;

    for (auto *s : m_sessions) {
        disconnect(s, nullptr, this, nullptr);
    }
    // Also disconnect pipeline jobs from sessions.
    if (m_pipeline) {
        const auto jobs = m_pipeline->allJobs();
        for (auto *job : jobs) {
            for (auto *s : m_sessions)
                disconnect(s, nullptr, job, nullptr);
        }
    }
}

bool ScanOrchestrator::isRunning() const
{
    if (m_active) return true;
    for (const auto *s : m_sessions) {
        if (s->isRunning())
            return true;
    }
    return false;
}

// -- Private slots (updates only) ----------------------------------------------

void ScanOrchestrator::onUpdateProcessFinished(int exitCode, QProcess::ExitStatus status)
{
    Q_UNUSED(exitCode)
    if (!m_isUpdating) return;

    auto *session = qobject_cast<ScanSession *>(sender());
    if (!session) return;

    const int idx = m_sessions.indexOf(session);
    // Exit codes are NOT a reliable success signal for update tools: ESET's
    // `upd --update` exits non-zero even on a successful run, which used to
    // surface as a bogus "update finished with error" in the status bar.
    // Only a real crash counts as failure here; the authoritative verdict
    // comes later from the confirmation outcome, not from the exit code.
    const bool success = (status == QProcess::NormalExit);

    // Status-bar hint only.  Run completion is owned by notifyUpdateOutcome()
    // / finishUpdateRun(): an update *process* finishing is not the same as
    // the signature update being confirmed (daemon-async tools like ESET upd
    // return long before the download is done).
    Q_EMIT updateFinished(idx, success);
}

void ScanOrchestrator::onSessionUpdateOutcome(UpdateOutcome outcome)
{
    notifyUpdateOutcome(qobject_cast<ScanSession *>(sender()), outcome);
}

void ScanOrchestrator::logFileListDiff()
{
    const auto &enumerated = m_pipelineContext.enumeratedFiles;
    const auto &proxy      = m_pipelineContext.proxyFiles;

    // accessedFiles is already in the original namespace: ScanJob remaps each
    // path as it arrives, while the scan is running and proxyMounts is still
    // populated.  We must not remap here — by the time this runs the
    // TeardownJob has cleared proxyMounts, so a remap at this point would be a
    // silent no-op and leave proxy-namespace paths that match nothing.
    const QSet<QString> &accessed = m_pipelineContext.accessedFiles;

    if (enumerated.isEmpty()) {
        qCInfo(lcOrch) << "File list logging: no enumerated files (FileCountJob"
                          " did not run or proxy provided count).";
        return;
    }

    // When the proxy is active, we have three sets:
    //   enumerated (original) ⊇ proxy (filtered view) ⊇ accessed (scanner)
    // When no proxy: enumerated == scan set, proxy is empty.
    const bool hasProxy = !proxy.isEmpty();

    const QSet<QString> filteredByProxy = hasProxy
        ? (enumerated - proxy) : QSet<QString>();
    const QSet<QString> &scanSet = hasProxy ? proxy : enumerated;
    const QSet<QString> skippedByScanner = scanSet - accessed;
    const QSet<QString> extraAccessed = accessed - scanSet;

    // Sanity check: if the scanner clearly ran (accessed is non-empty) but
    // nothing it touched is in the scan set, the two sides are in different
    // path namespaces and every "skipped"/"extra" number below is garbage —
    // skippedByScanner collapses to the whole scan set.  The usual cause is
    // an unresolved symlink in the mount-point path (walk paths vs the
    // monitor's readlink-canonicalised paths).  Warn loudly rather than
    // writing a misleading -scanner.txt that lists every examined file.
    if (hasProxy && !accessed.isEmpty()
        && (scanSet & accessed).isEmpty()) {
        qCWarning(lcOrch)
            << "File list diff: the accessed set (" << accessed.size()
            << "files) has ZERO overlap with the scan set (" << scanSet.size()
            << "files).  The coverage numbers are meaningless — accessed and"
               " scanned paths are in different namespaces (likely an"
               " unresolved symlink in the FUSE mount point).  -scanner.txt"
               " will wrongly list every examined file.";
    }

    qCInfo(lcOrch) << "=== File list diff ===";
    qCInfo(lcOrch) << "Original:" << enumerated.size();
    if (hasProxy)
        qCInfo(lcOrch) << "After proxy filter:" << proxy.size()
                       << " Filtered by proxy:" << filteredByProxy.size();
    qCInfo(lcOrch) << "Accessed:" << accessed.size()
                   << " Skipped by scanner:" << skippedByScanner.size()
                   << " Extra accessed:" << extraAccessed.size();
    for (const auto *session : m_sessions) {
        const auto &result = session->result();
        const auto &summary = result.summary;
        if (summary.scannedCount >= 0 || summary.errorCount >= 0) {
            // These are the scanner's *own* summary figures.  A -1 means the
            // scanner reported no such number (e.g. ESET and WithSecure give
            // no not-scanned count in their summary output) — say "not
            // reported" rather than a bare "-1", and always append avrunner's
            // own derived not-scanned count (the Skipped findings), so the
            // line isn't a dead end when the scanner is silent.  avrunner's
            // derived scanned-side figure is the "Accessed:" line above.
            const auto fmt = [](int n) {
                return n >= 0 ? QString::number(n)
                              : QStringLiteral("not reported");
            };
            qCInfo(lcOrch).noquote()
                << "Scanner" << QStringLiteral("\"%1\"").arg(result.scannerName)
                << "reports: scanned" << fmt(summary.scannedCount)
                << " not-scanned" << fmt(summary.errorCount)
                << QStringLiteral("(avrunner counted %1 not-scanned)")
                       .arg(result.skippedCount());
        }
    }

    // Write diff files — prefer /var/log/avrunner/, fall back to /tmp/.
    QString logDir = QStringLiteral("/var/log/avrunner");
    if (!QDir().mkpath(logDir) || !QFileInfo(logDir).isWritable())
        logDir = QStringLiteral("/tmp");
    const QString basePath = logDir + QStringLiteral("/avrunner-file-diff");

    // Summary file (always written).
    {
        QFile f(basePath + QStringLiteral(".txt"));
        if (f.open(QIODevice::WriteOnly | QIODevice::Text)) {
            QTextStream out(&f);
            out << "# avrunner file list diff\n";
            out << "# Original files:      " << enumerated.size() << "\n";
            if (hasProxy) {
                out << "# After proxy filter:  " << proxy.size() << "\n";
                out << "# Filtered by proxy:   " << filteredByProxy.size() << "\n";
            }
            out << "# Accessed by scanner: " << accessed.size() << "\n";
            out << "# Skipped by scanner:  " << skippedByScanner.size() << "\n";
            out << "# Extra accessed:      " << extraAccessed.size() << "\n";

            // Scanner-reported counts (from the scanner's own summary line).
            for (const auto *session : m_sessions) {
                const auto &result = session->result();
                const auto &summary = result.summary;
                out << "#\n";
                out << "# Scanner: " << result.scannerName << "\n";
                if (summary.scannedCount >= 0)
                    out << "#   Scanned (scanner):     "
                        << summary.scannedCount << "\n";
                if (summary.errorCount >= 0)
                    out << "#   Not scanned (scanner):  "
                        << summary.errorCount << "\n";
            }
        }
    }

    // Proxy-filtered files (only when proxy is active).
    if (!filteredByProxy.isEmpty()) {
        const QString path = basePath + QStringLiteral("-proxy.txt");
        QFile f(path);
        if (f.open(QIODevice::WriteOnly | QIODevice::Text)) {
            QTextStream out(&f);
            QStringList sorted(filteredByProxy.begin(), filteredByProxy.end());
            sorted.sort();
            for (const QString &p : sorted)
                out << p << "\n";
            qCInfo(lcOrch) << "Proxy-filtered files written to" << path;
        }
    }

    // Scanner-skipped files.
    if (!skippedByScanner.isEmpty()) {
        const QString path = basePath + QStringLiteral("-scanner.txt");
        QFile f(path);
        if (f.open(QIODevice::WriteOnly | QIODevice::Text)) {
            QTextStream out(&f);
            QStringList sorted(skippedByScanner.begin(), skippedByScanner.end());
            sorted.sort();
            for (const QString &p : sorted)
                out << p << "\n";
            qCInfo(lcOrch) << "Scanner-skipped files written to" << path;
        }
    }

    qCInfo(lcOrch) << "File list diff written to" << basePath << "*.txt";
}

} // namespace AVRunner

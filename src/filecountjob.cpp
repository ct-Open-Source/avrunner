// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "filecountjob.h"

#include <KLocalizedString>
#include <QLocale>
#include <QLoggingCategory>
#include <QProcessEnvironment>
#include <QStorageInfo>
#include <QTimer>

namespace AVRunner {

Q_LOGGING_CATEGORY(lcFileCount, "avrunner.filecountjob")

namespace {
/// Live-progress ticks: a quarter of a second is fast enough that the
/// counter visibly moves on a busy volume, but slow enough that the
/// status-bar text doesn't flicker into illegibility.
constexpr int kProgressIntervalMs = 250;
}  // namespace

FileCountJob::FileCountJob(PipelineContext *ctx, Phase phase, QObject *parent)
    : OrchestratorJob(parent)
    , m_context(ctx)
    , m_phase(phase)
    , m_progressTimer(new QTimer(this))
{
    connect(&m_findProcess,
            qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, &FileCountJob::onFindFinished);
    connect(&m_findProcess, &QProcess::readyReadStandardOutput,
            this, &FileCountJob::onFindStdoutReadable);

    m_progressTimer->setInterval(kProgressIntervalMs);
    connect(m_progressTimer, &QTimer::timeout,
            this, &FileCountJob::onProgressTick);
}

QString FileCountJob::name() const
{
    switch (m_phase) {
    case Phase::Source:     return i18n("Scan scope");
    case Phase::Mount:      return i18n("Filtered scan scope");
    case Phase::Standalone: return i18n("File count");
    }
    return {};
}

QString FileCountJob::detail() const
{
    return m_detail;
}

void FileCountJob::start()
{
    setState(State::Running);

    // ── Source-phase short-circuit ────────────────────────────────────
    //
    // When the proxy has already populated prescanTotalFiles via the
    // mount_ready event (Stufe 6: --dedup-hardlinks active, AVRunner's
    // default), there's no walk to do — the value is in the context,
    // we just display it.  No activity-log note here: the
    // FuseProxyJob's mount_ready balance-sheet has already emitted
    // the headline number ("N files on scan target" line), and
    // duplicating it in the activity log would just lengthen the
    // story without adding information.  The checklist row's detail
    // column still updates via progressChanged.
    //
    // Exception: logFileList QA mode needs enumeratedFiles for the
    // coverage diff against accessedFiles, so we always walk in that
    // case regardless of what the proxy supplied.
    if (m_phase == Phase::Source
        && m_context->prescanTotalFiles > 0
        && !m_context->options.logFileList) {
        m_detail = i18n("%1 files",
                        QLocale().toString(m_context->prescanTotalFiles));
        Q_EMIT progressChanged(m_detail);
        qCInfo(lcFileCount) << "Source phase short-circuit:"
                            << m_context->prescanTotalFiles
                            << "files from proxy (no walk needed)";
        setState(State::Done);
        Q_EMIT finished(true);
        return;
    }

    // ── Mount-phase short-circuit ─────────────────────────────────────
    //
    // Same idea as the Source-phase short-circuit above, but on the
    // mount-view side.  The proxy reports an authoritative
    // expectedMountFiles via mount_ready (Stufe 9) — that's what a
    // find -type f through the mount would see, with all of the
    // proxy's filter layers (dedup, predicate-chain, NSRL,
    // ADS-visibility rules, ads-filter chain) already applied.  We
    // use it verbatim instead of reassembling the number from the
    // raw counters here — that arithmetic kept producing off-by-X
    // results whenever a new filter layer was added on the proxy
    // side (Stufe 8 for ADS, Stufe 8b for excluded, Stufe 8c for
    // ADS-at-hardlinks).
    //
    // Backward-compatibility fallback: if the proxy is older and
    // didn't supply the field, expectedMountFiles is 0 and we use
    // the historical component formula.  The fallback is brittle by
    // design — sooner or later one of its assumptions breaks again —
    // but it keeps the build working against older proxies during
    // the rollout window.
    //
    // logFileList QA mode is excluded for the same reason as Source:
    // we need actual paths in proxyFiles for the coverage diff.
    if (m_phase == Phase::Mount
        && m_context->prescanTotalFiles > 0
        && !m_context->options.logFileList) {
        if (m_context->expectedMountFiles > 0) {
            m_context->fileCount = m_context->expectedMountFiles;
        } else {
            // Fallback for older proxies that don't supply expected_mount_files.
            // This reconstruction can go negative when the pre-filters exclude
            // everything: `excluded` already covers all files, and then
            // `dedup_hidden` — counted on the unfiltered set — is subtracted on
            // top.  A file count is never negative, so clamp to 0 (which is the
            // correct answer when nothing survives the filters).
            const qint64 reconstructed =
                m_context->prescanTotalFiles
                - m_context->prescanExcluded
                - m_context->prescanDedupHidden
                - m_context->prescanEfsEncrypted
                + m_context->proxyAdsStreams;
            m_context->fileCount = reconstructed > 0 ? reconstructed : 0;
        }

        m_detail = i18n("%1 files",
                        QLocale().toString(m_context->fileCount));
        if (m_context->proxyAdsStreams > 0)
            m_detail += i18n(" (incl. %1 Alternate Data Streams)",
                             QLocale().toString(m_context->proxyAdsStreams));
        Q_EMIT progressChanged(m_detail);
        qCInfo(lcFileCount) << "Mount phase short-circuit:"
                            << m_context->fileCount
                            << "files (source"
                            << (m_context->expectedMountFiles > 0
                                ? "expected_mount_files" : "component formula")
                            << ")";
        setState(State::Done);
        Q_EMIT finished(true);
        return;
    }

    // ── Determine the find target list ────────────────────────────────
    //
    // Each phase uses a different side of the proxyMounts mapping; the
    // standalone phase walks the user-given scanTargets directly.  All
    // three branches end up running the same find machinery below.
    QStringList findTargets;
    switch (m_phase) {
    case Phase::Source:
        // Source-FS walk on original paths: needed when prescanTotalFiles
        // wasn't filled by the proxy (no --dedup-hardlinks, or proxy
        // crashed in the Stufe-7b recovery path) or when logFileList QA
        // mode needs the paths for set-building.
        for (auto it = m_context->proxyMounts.constBegin();
             it != m_context->proxyMounts.constEnd(); ++it)
            findTargets << it.value();
        break;
    case Phase::Mount:
        // Mount-view walk: counts what the scanner will actually open,
        // post-dedup and post-filter through the FUSE proxy.
        for (auto it = m_context->proxyMounts.constBegin();
             it != m_context->proxyMounts.constEnd(); ++it)
            findTargets << it.key();
        break;
    case Phase::Standalone:
        findTargets = m_context->scanTargets;
        break;
    }

    if (findTargets.isEmpty()) {
        qCWarning(lcFileCount) << "No find targets for phase"
                               << static_cast<int>(m_phase);
        finalize(true);  // not an error, just nothing to count
        return;
    }

    // ── Initial UI state ──────────────────────────────────────────────
    //
    // Per-phase detail text and activity-log note.  Counter ticks below
    // overwrite the detail every 250 ms via progressChanged but won't
    // touch the activity log (that's what activityNote is for).
    //
    // When logFileList is on, we walk not because we need the count
    // (the proxy supplied it via the Source/Mount short-circuits
    // above) but because we need the actual paths in enumeratedFiles
    // / proxyFiles for the coverage diff against accessedFiles.  Make
    // that explicit in the wording — otherwise the activity log shows
    // a "Counting files" line and a result line that look exactly
    // like a normal count, with no hint that the walk was QA-only
    // and the headline number had already been settled.
    if (m_context->options.logFileList) {
        m_detail = i18n("Building file list for diagnostics\u2026");
        Q_EMIT progressChanged(m_detail);
        Q_EMIT activityNote(i18n("Building file list for diagnostics"));
    } else {
        m_detail = i18n("Counting files\u2026");
        Q_EMIT progressChanged(m_detail);
        Q_EMIT activityNote(i18n("Counting files"));
    }

    // df -i estimate only helps when the targets are mount roots —
    // pointless on sub-directories (df would report the parent mount's
    // entire inode usage, wildly over-estimating).  Source-walk targets
    // are typically not mount roots, so we skip the estimate there.
    if (m_phase != Phase::Source) {
        m_inodeEstimate = estimateInodeCount(findTargets);
        if (m_inodeEstimate > 0)
            qCInfo(lcFileCount) << "Inode upper bound from df -i:"
                                << m_inodeEstimate;
    }
    m_progressTimer->start();

    // ── Launch find ───────────────────────────────────────────────────
    QStringList findArgs = findTargets;
    findArgs << QStringLiteral("-type") << QStringLiteral("f")
             << QStringLiteral("-print");

    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.insert(QStringLiteral("LC_ALL"), QStringLiteral("C"));
    m_findProcess.setProcessEnvironment(env);

    qCInfo(lcFileCount) << "Starting" << name() << "on"
                        << findTargets.size() << "target(s)";
    m_findProcess.start(QStringLiteral("find"), findArgs);
}

void FileCountJob::stop()
{
    if (m_findProcess.state() != QProcess::NotRunning) {
        m_findProcess.terminate();
        if (!m_findProcess.waitForFinished(2000))
            m_findProcess.kill();
    }
    m_progressTimer->stop();
    setState(State::Failed);
    Q_EMIT finished(false);
}

void FileCountJob::onFindStdoutReadable()
{
    const QByteArray chunk = m_findProcess.readAllStandardOutput();
    // find uses `-print`, one path per line.  Count newlines in the
    // chunk; partial lines that fall across chunk boundaries still
    // contribute exactly one '\n' once their tail arrives in a later
    // chunk, so the running total is consistent regardless of how
    // many chunks split a single path.
    m_filesCountedSoFar += chunk.count('\n');
    // QA mode: also accumulate raw bytes so onFindFinished can parse
    // paths into enumeratedFiles / proxyFiles.
    if (m_context->options.logFileList)
        m_pathBuffer.append(chunk);
}

void FileCountJob::onFindFinished(int exitCode, QProcess::ExitStatus exitStatus)
{
    Q_UNUSED(exitCode)
    Q_UNUSED(exitStatus)

    // Drain trailing chunk that may have arrived just before exit.
    onFindStdoutReadable();

    // ── Write result into context based on phase ──────────────────────
    switch (m_phase) {
    case Phase::Source:
        // Only fill prescanTotalFiles if the proxy didn't already.
        // We get here when (a) the proxy didn't supply it, or
        // (b) logFileList forced us to walk anyway.
        if (m_context->prescanTotalFiles == 0)
            m_context->prescanTotalFiles = m_filesCountedSoFar;

        if (m_context->options.logFileList) {
            for (const QByteArray &line : m_pathBuffer.split('\n')) {
                if (!line.isEmpty())
                    m_context->enumeratedFiles.insert(QString::fromUtf8(line));
            }
            m_pathBuffer.clear();
        }
        qCInfo(lcFileCount) << "Source walk done:" << m_filesCountedSoFar
                            << "files (prescanTotalFiles now"
                            << m_context->prescanTotalFiles << ")";
        break;

    case Phase::Mount: {
        m_context->fileCount = m_filesCountedSoFar;

        if (m_context->options.logFileList) {
            qint64 adsCount = 0;
            for (const QByteArray &line : m_pathBuffer.split('\n')) {
                if (line.isEmpty()) continue;
                const QString proxyPath = QString::fromUtf8(line);
                if (proxyPath.endsWith(QLatin1Char(':')))
                    ++adsCount;
                m_context->proxyFiles.insert(
                    m_context->remapToOriginal(proxyPath));
            }
            m_pathBuffer.clear();
            if (m_context->proxyAdsStreams == 0 && adsCount > 0)
                m_context->proxyAdsStreams = adsCount;
        }
        qCInfo(lcFileCount) << "Mount walk done:" << m_filesCountedSoFar
                            << "files";
        break;
    }

    case Phase::Standalone:
        m_context->fileCount = m_filesCountedSoFar;

        if (m_context->options.logFileList) {
            for (const QByteArray &line : m_pathBuffer.split('\n')) {
                if (!line.isEmpty())
                    m_context->enumeratedFiles.insert(QString::fromUtf8(line));
            }
            m_pathBuffer.clear();
        }
        qCInfo(lcFileCount) << "Standalone walk done:" << m_filesCountedSoFar
                            << "files";
        break;
    }

    finalize(true);
}

void FileCountJob::onProgressTick()
{
    // Build the running detail string from m_filesCountedSoFar and,
    // if we have a usable estimate, a percentage.  Cap at 99 % until
    // finalize() flips the row to its final "N files" message.
    if (m_inodeEstimate > 0) {
        const int pct = qMin<qint64>(99,
                            (m_filesCountedSoFar * 100) / m_inodeEstimate);
        m_detail = i18n("Counting files: %1 (%2 %)",
                        QLocale().toString(m_filesCountedSoFar),
                        pct);
    } else {
        m_detail = i18n("Counting files: %1",
                        QLocale().toString(m_filesCountedSoFar));
    }
    Q_EMIT progressChanged(m_detail);
}

void FileCountJob::finalize(bool success)
{
    m_progressTimer->stop();

    // Build the final detail string.  For the Source phase the
    // headline value lives in prescanTotalFiles; for Mount and
    // Standalone it's fileCount.  Both go through QLocale for
    // thousands-grouping.
    const qint64 result = (m_phase == Phase::Source)
        ? m_context->prescanTotalFiles
        : m_context->fileCount;

    m_detail = i18n("%1 files", QLocale().toString(result));

    // The Mount phase is the only one that surfaces ADS streams in
    // the count — Source and Standalone don't go through the proxy
    // mount and thus don't see synthetic ADS path entries.
    if (m_phase == Phase::Mount && m_context->proxyAdsStreams > 0)
        m_detail += i18n(" (incl. %1 Alternate Data Streams)",
                         QLocale().toString(m_context->proxyAdsStreams));

    qCInfo(lcFileCount) << name() << "finalized:" << result;

    Q_EMIT progressChanged(m_detail);

    // Activity-log note from finalize() is for cases where the
    // pre-filter step didn't already write a balance sheet to the
    // log.  That balance sheet exists for Source/Mount whenever the
    // proxy ran a dedup walk (prescanTotalFiles > 0); in that case
    // the headline number is already visible in the log as the "="
    // line of the breakdown, and a second copy here is redundant.
    //
    // Standalone always emits — no FuseProxyJob runs in that path,
    // so FileCountJob is the only source of the headline number.
    //
    // Fallback for Source/Mount without proxy data (proxy crashed,
    // --dedup-hardlinks off, etc.) also emits — there's no balance
    // sheet upstream to defer to.
    const bool preFilterEmittedBalance =
        (m_phase == Phase::Source || m_phase == Phase::Mount)
        && m_context->prescanTotalFiles > 0;
    if (!preFilterEmittedBalance)
        Q_EMIT activityNote(m_detail);

    setState(success ? State::Done : State::Failed);
    Q_EMIT finished(success);
}

qint64 FileCountJob::estimateInodeCount(const QStringList &targets) const
{
    if (targets.isEmpty())
        return 0;

    qint64 total = 0;
    for (const QString &target : targets) {
        const QStorageInfo si(target);
        if (!si.isValid() || !si.isReady())
            return 0;
        // Only useful when the target IS the mount root — sub-directory
        // targets would over-estimate wildly because df reports the
        // whole partition.
        if (si.rootPath() != target)
            return 0;

        QProcess df;
        df.start(QStringLiteral("df"),
                 { QStringLiteral("-i"),
                   QStringLiteral("--output=iused"),
                   target });
        if (!df.waitForFinished(2000))
            return 0;

        const QString out = QString::fromUtf8(df.readAllStandardOutput());
        const QStringList lines = out.split(QLatin1Char('\n'),
                                            Qt::SkipEmptyParts);
        if (lines.size() < 2)
            return 0;
        bool ok = false;
        const qint64 iused = lines.last().trimmed().toLongLong(&ok);
        if (!ok || iused <= 0)
            return 0;  // FAT/exFAT often report 0 — bail out
        total += iused;
    }
    return total;
}

} // namespace AVRunner

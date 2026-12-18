// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "fuseproxyjob.h"
#include "nsrldatabase.h"

#include <KLocalizedString>

#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLoggingCategory>
#include <QRegularExpression>
#include <QSocketNotifier>
#include <QStandardPaths>
#include <QStorageInfo>
#include <QTemporaryDir>

#include <unistd.h>
#include <fcntl.h>
#include <sys/resource.h>

namespace AVRunner {

Q_LOGGING_CATEGORY(lcFuseProxy, "avrunner.fuseproxyjob")

// The proxy binary.  On the live stick this will be a Rust binary;
// during development it may be the Python prototype.
static const char *proxyBinaryName = "avrunner-fuse-proxy";

namespace {

/// True iff @p path lives on a real NTFS filesystem.
///
/// ADS (alternate data streams) are an NTFS concept.  Asking the proxy
/// to expose them on, say, an exFAT or ext4 target is pointless and
/// can produce surprising results when xattrs unrelated to ADS get
/// enumerated.  We therefore gate `--expose-ads` (and the ADS filter,
/// which only matters when ADS are exposed) on the actual filesystem
/// type behind the target path.
///
/// Detection:
///  * QStorageInfo reports `ntfs` for the kernel-side `ntfs3` driver
///    and the legacy `ntfs` kernel module.  Direct match.
///  * The userspace `ntfs-3g` driver appears as `fuseblk` to the
///    kernel — too generic to trust on its own (exFAT, sshfs, etc.
///    are also fuseblk).  Confirm by checking whether the mount
///    root follows AVRunner's `mountmanager` naming convention,
///    which puts ntfs-3g mounts in a directory ending in `/ntfs-3g`
///    (and ntfs in a directory ending in `/ntfs`).
bool sourceTargetIsNtfs(const QString &path)
{
    QStorageInfo si(path);
    const QByteArray fs = si.fileSystemType();
    if (fs == "ntfs" || fs == "ntfs3")
        return true;
    if (fs == "fuseblk") {
        const QString root = si.rootPath();
        return root.endsWith(QLatin1String("/ntfs-3g"))
            || root.endsWith(QLatin1String("/ntfs"));
    }
    return false;
}

} // anonymous namespace

FuseProxyJob::FuseProxyJob(const QString &sourceTarget, PipelineContext *ctx,
                           QObject *parent)
    : OrchestratorJob(parent)
    , m_sourceTarget(sourceTarget)
    , m_context(ctx)
{
    connect(&m_process,
            qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this, &FuseProxyJob::onProcessFinished);
    connect(&m_process, &QProcess::readyReadStandardError,
            this, &FuseProxyJob::onStderrReadable);
    connect(&m_process, &QProcess::errorOccurred,
            this, &FuseProxyJob::onProcessError);
}

FuseProxyJob::~FuseProxyJob()
{
    // Clean up the pipe fds if still open.
    if (m_progressReadFd >= 0) {
        ::close(m_progressReadFd);
        m_progressReadFd = -1;
    }

    // If the mount was never established, remove the empty directory.
    if (!m_mountPoint.isEmpty() && !m_mountReady)
        QDir().rmdir(m_mountPoint);
}

// -- Job interface ------------------------------------------------------------

void FuseProxyJob::start()
{
    setState(State::Running);

    // Locate the proxy binary.
    QString binaryPath = QStandardPaths::findExecutable(
        QString::fromLatin1(proxyBinaryName));

    // Fallback: try Python prototype.
    if (binaryPath.isEmpty()) {
        const QString protoDir = QStringLiteral("/usr/lib/avrunner/fuse-proxy");
        const QString cliPy = protoDir + QStringLiteral("/cli.py");
        if (QFile::exists(cliPy))
            binaryPath = QStringLiteral("python3");
    }

    if (binaryPath.isEmpty()) {
        qCWarning(lcFuseProxy) << "FUSE proxy binary not found:" << proxyBinaryName;
        m_detail = i18n("Proxy binary not found");
        setState(State::Failed);
        Q_EMIT finished(false);
        return;
    }

    // Query NSRL database info for the report (if NSRL is configured).
    if (!m_context->options.nsrlDatPath.isEmpty()
        && m_context->nsrlLabel.isEmpty()) {
        const NsrlDatabaseInfo info =
            NsrlDatabase::queryInfo(m_context->options.nsrlDatPath);
        if (info.valid) {
            m_context->nsrlLabel   = info.label;
            m_context->nsrlVersion = info.nsrlVersion;
        }
    }

    // Create a temporary directory as the FUSE mount point.
    QTemporaryDir mountDir(QDir::tempPath() + QStringLiteral("/avrunner-fuse-XXXXXX"));
    if (!mountDir.isValid()) {
        qCWarning(lcFuseProxy) << "Failed to create mount point directory";
        m_detail = i18n("Failed to create mount point");
        setState(State::Failed);
        Q_EMIT finished(false);
        return;
    }
    mountDir.setAutoRemove(false);
    m_mountPoint = mountDir.path();

    // Resolve any symlink components in the mount-point path up front.
    // The file monitor (avrunner-filemon) reports accessed files by
    // readlink()-ing /proc/self/fd/<event-fd>, which always returns the
    // *canonicalised* path.  The FileCountJob mount-view walk and the
    // scanner, by contrast, use this string verbatim (find(1) does not
    // resolve symlinks).  If $TMPDIR / the temp path contains a symlink
    // component, the two namespaces diverge and the coverage diff sees
    // zero overlap — every scanned file then shows up as "skipped by
    // scanner".  Canonicalising here keeps walk, scan target and monitor
    // paths in one namespace.  The directory already exists (QTemporaryDir
    // just created it), so canonicalFilePath() resolves cleanly; we only
    // adopt the result if it is non-empty.
    const QString canonicalMount = QFileInfo(m_mountPoint).canonicalFilePath();
    if (!canonicalMount.isEmpty())
        m_mountPoint = canonicalMount;

    qCInfo(lcFuseProxy) << "Mount point created:" << m_mountPoint
                        << "for source:" << m_sourceTarget;

    // Create a pipe for progress events.
    int pipeFds[2];
    if (::pipe2(pipeFds, O_CLOEXEC) != 0) {
        qCWarning(lcFuseProxy) << "Failed to create progress pipe:" << strerror(errno);
        m_detail = i18n("Failed to create progress pipe");
        setState(State::Failed);
        Q_EMIT finished(false);
        return;
    }
    m_progressReadFd  = pipeFds[0];
    m_progressWriteFd = pipeFds[1];

    int flags = ::fcntl(m_progressWriteFd, F_GETFD);
    ::fcntl(m_progressWriteFd, F_SETFD, flags & ~FD_CLOEXEC);

    m_notifier = new QSocketNotifier(m_progressReadFd,
                                      QSocketNotifier::Read, this);
    connect(m_notifier, &QSocketNotifier::activated,
            this, &FuseProxyJob::onProgressReadable);

    QStringList args = buildArguments();
    if (binaryPath == QStringLiteral("python3"))
        args.prepend(QStringLiteral("/usr/lib/avrunner/fuse-proxy/cli.py"));

    qCInfo(lcFuseProxy).noquote() << "Starting FUSE proxy:"
        << binaryPath << args.join(QLatin1Char(' '));
    // Initial detail before the proxy emits its first progress event.
    // Deliberately NOT "Counting files…" — that's what the later
    // FileCountJob step says, and using the same text here would make
    // the user think the counter is stuck on the wrong step.  This
    // phase is the proxy walking the source filesystem to build the
    // hardlink-dedup map and (with NSRL) the hash cache.  Once the
    // proxy emits prescan_start / mount_ready the detail is replaced
    // with the proxy's own progress text.
    m_detail = i18n("Preparing source filesystem\u2026");
    Q_EMIT progressChanged(m_detail);
    Q_EMIT activityNote(i18n("Preparing source filesystem (FUSE proxy starting)"));

    // Best-effort inode estimate for the source filesystem.  Drives
    // the "X of ~Y files" display in the source_walk_progress detail
    // text — gives the user a sense of completion during the 15-20 s
    // dedup walk on a typical NTFS volume.  Quietly stays at 0 if df
    // can't give us a useful answer; the detail text then falls back
    // to the bare counter.
    m_sourceInodeEstimate = estimateSourceInodes();
    if (m_sourceInodeEstimate > 0)
        qCInfo(lcFuseProxy) << "Source inode estimate (df -i):"
                            << m_sourceInodeEstimate
                            << "for" << m_sourceTarget;

    // The proxy is the single shared chokepoint for every scanner's file
    // reads (one proxy per target; all scanners — and WithSecure's many
    // fsanalyze workers — read through it).  It must hold a backing fd open
    // for every file any client currently has open, so the aggregate
    // concurrent demand can exceed the default RLIMIT_NOFILE (often 1024) and
    // surface as "Too many open files" on the scanner side.  Raise the proxy
    // process's soft limit to its hard limit before exec.
    //
    // This runs in the child between fork() and exec(), so it is restricted
    // to async-signal-safe calls — getrlimit/setrlimit qualify; no logging.
    // Diagnostic: log our own RLIMIT_NOFILE.  A non-root process can only
    // raise the proxy's soft limit up to *this* hard limit — so if the proxy
    // still reports a low fd_limit, this line tells us whether the ceiling is
    // the inherited hard limit (an environment/image-level concern) or
    // something else (the child modifier not landing, or the proxy resetting
    // its own soft limit).
    {
        struct rlimit rl;
        if (::getrlimit(RLIMIT_NOFILE, &rl) == 0) {
            const QString hard = (rl.rlim_max == RLIM_INFINITY)
                ? QStringLiteral("unlimited")
                : QString::number(static_cast<qulonglong>(rl.rlim_max));
            qCInfo(lcFuseProxy).nospace().noquote()
                << "RLIMIT_NOFILE (avrunner): soft="
                << static_cast<qulonglong>(rl.rlim_cur)
                << " hard=" << hard
                << " — proxy child's soft limit is raised to this hard limit";
        }
    }

    m_process.setChildProcessModifier([]() {
        struct rlimit rl;
        if (::getrlimit(RLIMIT_NOFILE, &rl) == 0) {
            // An unlimited hard cap must still stay <= /proc/sys/fs/nr_open;
            // fall back to a large concrete value the kernel will accept.
            rlim_t want = (rl.rlim_max == RLIM_INFINITY || rl.rlim_max > 1048576)
                ? 1048576 : rl.rlim_max;
            if (rl.rlim_cur < want) {
                rl.rlim_cur = want;
                (void)::setrlimit(RLIMIT_NOFILE, &rl);
            }
        }
    });

    m_process.start(binaryPath, args);

    ::close(m_progressWriteFd);
    m_progressWriteFd = -1;
}

void FuseProxyJob::stop()
{
    if (m_process.state() != QProcess::NotRunning) {
        m_process.terminate();
        if (!m_process.waitForFinished(5000))
            m_process.kill();
    }
    setState(State::Failed);
    Q_EMIT finished(false);
}

QString FuseProxyJob::name() const
{
    QStringList filters;
    if (!m_context->options.nsrlDatPath.isEmpty())
        filters << QStringLiteral("nsrl");
    if (m_context->options.exposeAds)
        filters << QStringLiteral("ads");
    if (!m_context->options.filterExpr.isEmpty())
        filters << QStringLiteral("find");

    if (filters.isEmpty())
        return i18n("Pre-filter");

    // Parentheses (not colon) so activity-log lines stay readable:
    // 'Pre-filter (find): Scanning for hardlinks' rather than
    // 'Pre-filter: find: Scanning for hardlinks' with two colons.
    return i18n("Pre-filter (%1)", filters.join(QStringLiteral(", ")));
}

QString FuseProxyJob::detail() const
{
    return m_detail;
}

// -- Argument building --------------------------------------------------------

QStringList FuseProxyJob::buildArguments() const
{
    QStringList args;

    args << QStringLiteral("--source") << m_sourceTarget;
    args << QStringLiteral("--mount")  << m_mountPoint;

    args << QStringLiteral("--progress-fd")
         << QString::number(m_progressWriteFd);

    // Run the proxy in the foreground so FUSE() blocks in
    // fuse_main_real and the Python parent process stays alive for
    // the entire mount lifetime.  Without this, libfuse calls
    // daemon(2) which terminates the parent via _exit(0) — bypassing
    // every atexit / try-finally / thread-join in the Python code.
    // That's the mechanism that killed our Stufe-7 mount-ready
    // watcher thread before it could emit its event.
    //
    // Foreground mode also gives us a clean lifecycle: one QProcess
    // == one mount, both die together.  No orphan daemon children
    // surviving an avrunner crash; SIGHUP from QProcess deletion is
    // enough to bring the mount down.  TeardownJob's fusermount -u
    // call still works the same way — libfuse's foreground loop
    // accepts the unmount and FUSE() returns, then Python exits
    // cleanly.
    args << QStringLiteral("--foreground");

    args << QStringLiteral("--cache-hashes");
    args << QStringLiteral("--allow-other");

    // Persistent hash cache: store per source target so re-scans
    // of the same volume skip the hashing phase.
    const QString cacheDir = QStringLiteral("/tmp/avrunner-hash-cache");
    QDir().mkpath(cacheDir);
    const QByteArray sourceHash = QCryptographicHash::hash(
        m_sourceTarget.toUtf8(), QCryptographicHash::Md5).toHex();
    const QString cachePath = cacheDir + QLatin1Char('/')
        + QString::fromLatin1(sourceHash) + QStringLiteral(".cache");
    args << QStringLiteral("--hash-cache-file") << cachePath;

    if (!m_context->options.nsrlDatPath.isEmpty()) {
        args << QStringLiteral("--nsrl") << m_context->options.nsrlDatPath;
    }

    // ADS options apply only to NTFS sources.  Asking the proxy to
    // expose ADS on an exFAT/ext4/vfat target would either no-op or
    // enumerate xattrs that look like ADS but aren't — confusing the
    // scanners.  Drop the options silently for non-NTFS sources, but
    // log it so the user can later understand why ADS coverage was
    // reported as zero for a non-NTFS volume.
    const bool sourceIsNtfs = sourceTargetIsNtfs(m_sourceTarget);

    if (m_context->options.exposeAds) {
        if (sourceIsNtfs) {
            args << QStringLiteral("--expose-ads");
        } else {
            qCInfo(lcFuseProxy).noquote()
                << "Source target is not NTFS; --expose-ads dropped:"
                << m_sourceTarget;
        }
    }

    if (!m_context->options.adsFilterExpr.isEmpty() && sourceIsNtfs) {
        args << QStringLiteral("--ads-filter")
             << m_context->options.adsFilterExpr;
    }

    if (!m_context->options.filterExpr.isEmpty())
        args << QStringLiteral("--filter") << m_context->options.filterExpr;

    // Pass --dedup-hardlinks unless the user disabled it in avrunnerrc.
    // Default is on: WOF-deduplicated Windows files and ordinary
    // hardlinks would otherwise be scanned several times via their
    // different paths, wasting scan time.  Disable only for
    // diagnostics (e.g. when investigating coverage discrepancies).
    if (m_context->options.dedupHardlinks)
        args << QStringLiteral("--dedup-hardlinks");

    return args;
}

// -- Progress parsing ---------------------------------------------------------

void FuseProxyJob::onProgressReadable()
{
    char buf[4096];
    const ssize_t n = ::read(m_progressReadFd, buf, sizeof(buf));
    if (n <= 0) {
        if (m_notifier) {
            m_notifier->setEnabled(false);
            m_notifier->deleteLater();
            m_notifier = nullptr;
        }
        return;
    }

    m_progressBuffer.append(buf, static_cast<int>(n));

    int pos;
    while ((pos = m_progressBuffer.indexOf('\n')) >= 0) {
        const QByteArray line = m_progressBuffer.left(pos).trimmed();
        m_progressBuffer.remove(0, pos + 1);
        if (!line.isEmpty())
            parseProgressLine(line);
    }
}

// The proxy logs human-readable diagnostics (including a periodic health line
// with rss/vm/fds/fd_limit/ops counters) to stderr.  We read it live so the
// fd telemetry is visible during the run and accumulates into m_stderrLog for
// the end-of-process error reporting that used to read it only at the end.
void FuseProxyJob::onStderrReadable()
{
    m_stderrBuffer.append(m_process.readAllStandardError());
    int pos;
    while ((pos = m_stderrBuffer.indexOf('\n')) >= 0) {
        const QByteArray line = m_stderrBuffer.left(pos);
        m_stderrBuffer.remove(0, pos + 1);
        handleStderrLine(line.trimmed());
    }
}

void FuseProxyJob::handleStderrLine(const QByteArray &line)
{
    if (line.isEmpty())
        return;

    const QString text = QString::fromUtf8(line);

    // Keep the raw stream so the end-of-process error reporting (which used to
    // read stderr only at the end) still has it.  We deliberately do NOT log
    // the proxy's verbose stderr per line — the periodic health line and the
    // dedup/walk progress lines would otherwise flood the console and the
    // (unfiltered) avrunner.log.  Instead we silently extract the fd telemetry
    // and report only a one-line high-water summary at the end, plus a warning
    // if we ever approach the limit.
    m_stderrLog += text;
    m_stderrLog += QLatin1Char('\n');

    if (text.contains(QLatin1String("health:"))) {
        static const QRegularExpression fdsRe(QStringLiteral("\\bfds=(\\d+)"));
        static const QRegularExpression limRe(QStringLiteral("\\bfd_limit=(\\d+)"));
        const QRegularExpressionMatch fm = fdsRe.match(text);
        const QRegularExpressionMatch lm = limRe.match(text);
        if (fm.hasMatch()) {
            const qint64 fds = fm.captured(1).toLongLong();
            if (fds > m_proxyFdHighWater)
                m_proxyFdHighWater = fds;
        }
        if (lm.hasMatch())
            m_proxyFdLimit = lm.captured(1).toLongLong();

        // Warn once we cross within 10% of the limit — the EMFILE precursor.
        if (!m_proxyFdWarned && m_proxyFdLimit > 0 && m_proxyFdHighWater >= 0
                && m_proxyFdHighWater * 10 >= m_proxyFdLimit * 9) {
            m_proxyFdWarned = true;
            qCWarning(lcFuseProxy).nospace()
                << "Proxy nearing its open-file limit: fds high-water="
                << m_proxyFdHighWater << " of fd_limit=" << m_proxyFdLimit;
        }
    }
}

void FuseProxyJob::parseProgressLine(const QByteArray &line)
{
    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(line, &err);
    if (doc.isNull()) {
        qCWarning(lcFuseProxy) << "Invalid JSON from proxy:" << line << err.errorString();
        return;
    }

    const QJsonObject obj = doc.object();
    const QString event = obj.value(QStringLiteral("event")).toString();

    if (event == QStringLiteral("source_walk_progress")) {
        // Periodic update from the proxy while walking the source
        // filesystem for hardlink dedup or NSRL hash collection.
        // Two phases share this event with a discriminating field.
        // See ARCHITECTURE.md and progress.py in the proxy.
        const QString phase = obj.value(QStringLiteral("phase")).toString();
        const qint64 files = obj.value(QStringLiteral("files")).toInteger();
        const QJsonValue bytesVal = obj.value(QStringLiteral("bytes"));

        // Emit a one-shot activityNote on the first event of each
        // walk phase — that drives the activity log; the per-tick
        // progressChanged below drives the checklist + status label
        // live counter but is suppressed for the log.
        if (phase != m_lastWalkPhase) {
            m_lastWalkPhase = phase;
            if (phase == QStringLiteral("dedup"))
                Q_EMIT activityNote(i18n("Searching scan target for hardlinks"));
            else if (phase == QStringLiteral("nsrl_prescan"))
                Q_EMIT activityNote(i18n("Collecting file list for NSRL prescan"));
            else if (phase == QStringLiteral("mount_view"))
                Q_EMIT activityNote(i18n("Determining scan extent"));
        }

        if (phase == QStringLiteral("dedup")) {
            // If we have a usable inode estimate from df -i (set in
            // start()), include it as "X von ~Y" so the user has a
            // sense of completion — the proxy walk on a 200 k-file
            // volume takes 15-20 s and a bare counter feels indefinite.
            // The ~ prefix is deliberate: df -i counts all inodes
            // (including directories), find counts files only, so
            // the estimate is an upper bound, not the precise total.
            if (m_sourceInodeEstimate > 0 && m_targetIsSubdir) {
                m_detail = i18n("Scanning for hardlinks: %1 files (volume total ~%2)\u2026",
                                QLocale().toString(files),
                                QLocale().toString(m_sourceInodeEstimate));
            } else if (m_sourceInodeEstimate > 0) {
                m_detail = i18n("Scanning for hardlinks: %1 of ~%2 files\u2026",
                                QLocale().toString(files),
                                QLocale().toString(m_sourceInodeEstimate));
            } else {
                m_detail = i18n("Scanning for hardlinks: %1 files\u2026",
                                QLocale().toString(files));
            }
        } else if (phase == QStringLiteral("nsrl_prescan")) {
            // Part of the same initial source walk as the dedup phase
            // (still before prescan_done), so the file total is not yet
            // known and the df estimate is the only upper bound.  In a
            // subdirectory scan that estimate is volume-wide, so it is
            // labelled as such — consistent with the dedup phase.  Bytes-
            // collected stays as an extra component when present, since it
            // gives a sense of how much work the next phase (hashing) faces.
            const bool haveBytes =
                !bytesVal.isNull() && bytesVal.toInteger() > 0;
            const QString bytesStr = haveBytes
                ? QLocale().formattedDataSize(bytesVal.toInteger())
                : QString();
            const QString filesStr = QLocale().toString(files);
            const QString est = QLocale().toString(m_sourceInodeEstimate);
            if (m_sourceInodeEstimate > 0 && m_targetIsSubdir) {
                m_detail = haveBytes
                    ? i18n("Collecting files on scan target: %1 (%2), volume total ~%3\u2026",
                           filesStr, bytesStr, est)
                    : i18n("Collecting files on scan target: %1, volume total ~%2\u2026",
                           filesStr, est);
            } else if (m_sourceInodeEstimate > 0) {
                m_detail = haveBytes
                    ? i18n("Collecting files on scan target: %1 of ~%2 (%3)\u2026",
                           filesStr, est, bytesStr)
                    : i18n("Collecting files on scan target: %1 of ~%2\u2026",
                           filesStr, est);
            } else {
                m_detail = haveBytes
                    ? i18n("Collecting files on scan target: %1 (%2)\u2026",
                           filesStr, bytesStr)
                    : i18n("Collecting files on scan target: %1\u2026",
                           filesStr);
            }
        } else if (phase == QStringLiteral("mount_view")) {
            // compute_expected_mount_files-Walk (proxy Stufe 11):
            // second pass over the source tree after dedup, applying
            // visibility rules and (when --expose-ads is active)
            // probing each visible carrier file for ADS streams.
            // The ADS probe is the dominant cost on volumes with
            // many ADS-carrying files, so showing progress here
            // matters most for that scenario — but the wording is
            // generic ("scan extent") because the same walk also
            // runs without --expose-ads, just faster.
            // By now prescan_done has set the real source file count, so
            // prefer it as the bound: it is the target's actual count and
            // is correct even for a subdirectory scan, where the df
            // estimate (whole filesystem) would be far too high.  Fall
            // back to the df estimate only if the real count is somehow
            // not available yet.
            const qint64 bound = m_prescanTotalFiles > 0
                ? m_prescanTotalFiles : m_sourceInodeEstimate;
            if (bound > 0) {
                m_detail = i18n("Determining scan extent: %1 of ~%2 files\u2026",
                                QLocale().toString(files),
                                QLocale().toString(bound));
            } else {
                m_detail = i18n("Determining scan extent: %1 files\u2026",
                                QLocale().toString(files));
            }
        } else {
            // Unknown phase — display the file count generically rather
            // than dropping the update entirely.  Keeps the UI moving
            // if the proxy adds new phases later.
            m_detail = i18n("Pre-scanning: %1 files\u2026",
                            QLocale().toString(files));
        }
        Q_EMIT progressChanged(m_detail);

    } else if (event == QStringLiteral("prescan_start")) {
        const qint64 files = obj.value(QStringLiteral("files")).toInteger();
        Q_EMIT activityNote(i18n("Hashing %1 files on scan target against NSRL",
                                 QLocale().toString(files)));
        m_detail = i18n("Hashing %1 files\u2026", files);
        Q_EMIT progressChanged(m_detail);

    } else if (event == QStringLiteral("prescan_progress")) {
        // X of Y files + excluded count.  ETA from the proxy's
        // weighted-percentage calculation used to live here too, but
        // the estimate ran several factors off reality in practice
        // (hash speed varies a lot between cached / cold-cache files,
        // small vs. large files, etc.) — a wrong time prediction is
        // worse than no prediction.  The file counters give the user
        // a sense of progress without false precision; if the wait
        // matters, the user can read the rate out of the moving
        // counter themselves.
        const qint64 done = obj.value(QStringLiteral("done")).toInteger();
        const qint64 totalFiles = obj.value(QStringLiteral("files")).toInteger();
        const qint64 excluded = obj.value(QStringLiteral("excluded")).toInteger();

        m_detail = i18n("Hashing %1 of %2 files \u2014 %3 excluded",
                        QLocale().toString(done),
                        QLocale().toString(totalFiles),
                        excluded);
        Q_EMIT progressChanged(m_detail);

    } else if (event == QStringLiteral("prescan_done")) {
        const qint64 totalFiles = obj.value(QStringLiteral("files")).toInteger();
        const qint64 excluded = obj.value(QStringLiteral("excluded")).toInteger();
        const qint64 remaining = obj.value(QStringLiteral("remaining")).toInteger();
        const qint64 adsStreams = obj.value(QStringLiteral("ads_streams")).toInteger();
        const qint64 dedupHidden = obj.value(QStringLiteral("dedup_hidden")).toInteger();
        const double elapsed = obj.value(QStringLiteral("elapsed_s")).toDouble();

        // Store locally — will be written to context in mount_ready.
        m_remaining = remaining;
        m_adsStreams = adsStreams;
        m_prescanTotalFiles = totalFiles;
        m_prescanExcluded = excluded;
        m_prescanDedupHidden = dedupHidden;

        // Detail-column text shows briefly between prescan_done and
        // the start of the mount_view walk — keep the elapsed-time
        // info, drop the 'remaining' counter.  That value (defined
        // in the proxy as `remaining_files + ads_streams_raw`,
        // filters/nsrl.py:1058) is an internal hybrid number that
        // doesn't match anything in the user's mental model: not
        // the post-NSRL source count, not the mount-view count.
        // Showing it just invites confusion.
        m_detail = i18n("%1 excluded (%2 s)",
                        excluded,
                        QString::number(elapsed, 'f', 0));
        Q_EMIT progressChanged(m_detail);

        // No activityNote here: the NSRL-prescan phase has no
        // separate end-of-phase line in the log, same as the dedup
        // and mount_view phases.  The next phase's start-note
        // ('Determining scan extent') marks the transition.  The
        // excluded count gets shown once, in the balance sheet's
        // '− N durch Filter ausgeschlossen' line — duplicating it
        // here used to confuse readers who tried to mentally match
        // the two numbers against the also-shown (and meaningless)
        // 'remaining' count.
        qCInfo(lcFuseProxy) << "Pre-scan done:" << totalFiles << "total,"
                            << excluded << "excluded,"
                            << remaining << "remaining,"
                            << adsStreams << "ADS streams,"
                            << dedupHidden << "dedup hidden,"
                            << elapsed << "s";

    } else if (event == QStringLiteral("mount_ready")) {
        const qint64 remaining   = obj.value(QStringLiteral("remaining")).toInteger();
        const qint64 adsStreams  = obj.value(QStringLiteral("ads_streams")).toInteger();
        const qint64 totalFiles  = obj.value(QStringLiteral("files")).toInteger();
        const qint64 dedupHidden = obj.value(QStringLiteral("dedup_hidden")).toInteger();
        const qint64 excluded    = obj.value(QStringLiteral("excluded")).toInteger();
        const qint64 efsEncrypted = obj.value(QStringLiteral("efs_encrypted")).toInteger();
        const qint64 expectedMountFiles =
            obj.value(QStringLiteral("expected_mount_files")).toInteger();

        // Register the proxy→original mapping.
        m_context->proxyMounts.insert(m_mountPoint, m_sourceTarget);

        // Five raw counters (`files`, `excluded`, `dedup_hidden`,
        // `ads_streams`, `remaining`) drive the UI breakdown in the
        // 'Mount ready' activity note and the pre-filter rows in the
        // scan report.  They are explanatory numbers — they tell the
        // user what the proxy saved them.
        //
        // The sixth field, `expected_mount_files` (proxy Stufe 9),
        // is the SINGLE SOURCE OF TRUTH about what `find -type f`
        // through the mount would see.  Used by the FileCountJob
        // Mount-phase short-circuit instead of reassembling the
        // number from the raw counters ourselves.  See
        // pipelinecontext.h on why the two roles are separate.
        if (m_remaining == 0 && remaining > 0)
            m_remaining = remaining;
        // ads_streams: mount_ready is authoritative since proxy
        // Stufe 10.  prescan_done's ads_streams is the raw count
        // from the NSRL hash walk (all ADS on the source, including
        // at hardlink duplicates that won't appear in the mount),
        // whereas mount_ready's value comes from
        // compute_expected_mount_files and already mirrors readdir()
        // visibility rules — that's the count that matches the
        // balance-sheet's '+ N Alternate Data Streams' line.
        // Overwrite without the "only if zero" guard the other
        // fields use.
        if (adsStreams > 0)
            m_adsStreams = adsStreams;
        if (m_prescanTotalFiles == 0 && totalFiles > 0)
            m_prescanTotalFiles = totalFiles;
        if (m_prescanDedupHidden == 0 && dedupHidden > 0)
            m_prescanDedupHidden = dedupHidden;
        if (m_prescanExcluded == 0 && excluded > 0)
            m_prescanExcluded = excluded;
        // efs_encrypted comes only from mount_ready (proxy Stufe 10), like
        // ads_streams — overwrite without the "only if zero" guard.
        if (efsEncrypted > 0)
            m_efsEncrypted = efsEncrypted;
        if (m_expectedMountFiles == 0 && expectedMountFiles > 0)
            m_expectedMountFiles = expectedMountFiles;

        // Consistency check: if both the authoritative value and all
        // the components we used to assemble from are present, warn
        // when they disagree.  Drift is a sign of a proxy bug we
        // should fix at the source, not paper over with a fallback.
        if (m_expectedMountFiles > 0 && m_prescanTotalFiles > 0) {
            const qint64 computed = m_prescanTotalFiles
                                  - m_prescanExcluded
                                  - m_prescanDedupHidden
                                  - m_efsEncrypted
                                  + m_adsStreams;
            if (computed != m_expectedMountFiles) {
                qCWarning(lcFuseProxy)
                    << "Mount-count consistency check failed:"
                    << "expected_mount_files=" << m_expectedMountFiles
                    << "but components yield" << computed
                    << "(files=" << m_prescanTotalFiles
                    << ", excluded=" << m_prescanExcluded
                    << ", dedup_hidden=" << m_prescanDedupHidden
                    << ", efs_encrypted=" << m_efsEncrypted
                    << ", ads_streams=" << m_adsStreams << ").  Using "
                       "expected_mount_files as authoritative.";
            }
        }

        // Add this job's counts to the context totals (once).
        // proxyRemaining / proxyAdsStreams retained for diagnostics
        // and the pre-filter breakdown — they no longer drive fileCount
        // (see FileCountJob and ARCHITECTURE.md on dedup mismatch).
        m_context->proxyRemaining += m_remaining;
        m_context->proxyAdsStreams += m_adsStreams;
        m_context->prescanTotalFiles += m_prescanTotalFiles;
        m_context->prescanExcluded += m_prescanExcluded;
        m_context->prescanDedupHidden += m_prescanDedupHidden;
        m_context->prescanEfsEncrypted += m_efsEncrypted;
        m_context->expectedMountFiles += m_expectedMountFiles;

        m_mountReady = true;
        // Phase-end detail text.  Without this, the row keeps showing
        // the last mount_view-walk tick ('Determining scan extent:
        // 219.265 of ~229.910 files…') even after the phase has fully
        // wrapped — and that last tick fires up to 2 seconds before
        // mount_ready arrives, so its counter sits visibly below the
        // real total.  Setting an explicit 'Ready' marks the row as
        // done and avoids the user wondering why two adjacent rows
        // disagree about file counts.
        //
        // Earlier versions guarded this on m_prescanExcluded == 0
        // because there used to be an NSRL-specific else branch with
        // 'X excluded, Y remaining'.  The else branch is gone (the
        // NSRL prescan_done activity note was removed in commit
        // 3345532 along with its detail-text variant), but the guard
        // got left behind — which is exactly what made the row look
        // unfinished on NSRL runs.  No guard now, no asymmetry.
        m_detail = i18n("Ready");
        Q_EMIT progressChanged(m_detail);
        // Activity-log marker: phase done, mount is up.  Includes the
        // headline numbers so the log line is informative on its own,
        // without depending on what the checklist row currently shows.
        // Activity-log breakdown of what the pre-filter accomplished,
        // laid out as a balance sheet a non-technical reader can
        // follow line by line:
        //
        //     N files on scan target
        //   − M hardlink duplicates
        //   − K excluded (NSRL / predicate filter)
        //   + L Alternate Data Streams
        //   = T files to scan
        //
        // Every "−" / "+" line is conditional on its value being > 0,
        // so the noise stays out for setups that don't use the
        // corresponding feature.  The "=" line always shows — it
        // ties the activity log to the headline number, and keeping
        // it unconditional makes the structure recognisable across
        // runs even when components vary.
        //
        // The total (T) comes from the proxy's authoritative
        // expected_mount_files when available (Stufe 9), else from
        // the component formula as a fallback for older proxies.
        // Both yield the same number when the proxy is consistent —
        // a divergence triggers the qCWarning above, not a different
        // headline in the UI.
        //
        // Mathematical minus / plus (U+2212 / U+002B) for the
        // subtraction/addition lines, picked over ASCII hyphen for
        // visual cleanliness in a fixed-position column.
        if (m_prescanTotalFiles > 0) {
            Q_EMIT activityNote(i18n("%1 files on scan target",
                                     QLocale().toString(m_prescanTotalFiles)));
            if (m_prescanDedupHidden > 0)
                Q_EMIT activityNote(i18n("\u2212 %1 hardlink duplicates",
                                         QLocale().toString(m_prescanDedupHidden)));
            if (m_efsEncrypted > 0)
                Q_EMIT activityNote(i18n("\u2212 %1 EFS encrypted (not scannable)",
                                         QLocale().toString(m_efsEncrypted)));
            if (m_prescanExcluded > 0)
                Q_EMIT activityNote(i18n("\u2212 %1 excluded by filter",
                                         QLocale().toString(m_prescanExcluded)));
            if (m_adsStreams > 0)
                Q_EMIT activityNote(i18n("+ %1 Alternate Data Streams",
                                         QLocale().toString(m_adsStreams)));

            const qint64 total = (m_expectedMountFiles > 0)
                ? m_expectedMountFiles
                : (m_prescanTotalFiles - m_prescanExcluded
                   - m_prescanDedupHidden + m_adsStreams);
            Q_EMIT activityNote(i18n("= %1 files to scan",
                                     QLocale().toString(total)));
        } else {
            // No pre-scan data — the proxy didn't run a dedup walk
            // (e.g. --dedup-hardlinks disabled), so the headline
            // number gets settled later by FileCountJob's walk.
            Q_EMIT activityNote(i18n("Mount ready"));
        }
        qCInfo(lcFuseProxy) << "Mount ready at" << m_mountPoint
                            << "for" << m_sourceTarget
                            << "remaining:" << remaining
                            << "totalFiles:" << totalFiles
                            << "dedupHidden:" << dedupHidden;

        // The proxy guarantees (since Stufe 7) that mount_ready is
        // only emitted after os.path.ismount() is true — see the
        // mount-ready watcher thread in avrunner-fuse-proxy/cli.py.
        // So we can finish immediately; the FUSE filesystem is up
        // and the next pipeline step (FileCountJob) can walk it
        // straight away.
        setState(State::Done);
        Q_EMIT finished(true);

    } else {
        qCDebug(lcFuseProxy) << "Unknown progress event:" << event;
    }
}

// -- Process finished ---------------------------------------------------------

void FuseProxyJob::onProcessFinished(int exitCode, QProcess::ExitStatus exitStatus)
{
    if (m_notifier) {
        m_notifier->setEnabled(false);
        m_notifier->deleteLater();
        m_notifier = nullptr;
    }
    if (m_progressReadFd >= 0) {
        ::close(m_progressReadFd);
        m_progressReadFd = -1;
    }

    // One-line fd telemetry summary (from the proxy's periodic health lines,
    // parsed silently in handleStderrLine).  This is the distilled "vital
    // sign": the high-water mark tells us whether the proxy ever neared its
    // open-file limit, without logging every health tick.
    if (m_proxyFdHighWater >= 0) {
        qCInfo(lcFuseProxy).nospace()
            << "Proxy open-file high-water: " << m_proxyFdHighWater
            << " of fd_limit=" << m_proxyFdLimit;
    }

    if (m_mountReady) {
        qCInfo(lcFuseProxy) << "Proxy exited after mount (exit code" << exitCode << ")";
        return;
    }

    const bool crashed = (exitStatus == QProcess::CrashExit);
    // stderr is drained live into m_stderrLog (onStderrReadable); pick up any
    // trailing partial line still buffered.
    onStderrReadable();
    if (!m_stderrBuffer.isEmpty()) {
        m_stderrLog += QString::fromUtf8(m_stderrBuffer);
        m_stderrBuffer.clear();
    }
    const QString stderr = m_stderrLog.trimmed();

    // Proxy exited cleanly but mount_ready never arrived — check whether
    // the mount is actually up.  This handles a race in the proxy's
    // background-mode startup where the mount-ready watcher thread is
    // killed by the parent process exiting before its first poll
    // completed.  See Stufe-7b in the chat log; once the proxy fix
    // (join the watcher thread before exit) is in, this fallback is
    // dead code — leaving it in as defensive depth costs nothing.
    if (!crashed && exitCode == 0) {
        const QByteArray fsType =
            QStorageInfo(m_mountPoint).fileSystemType().toLower();
        if (fsType.startsWith("fuse")) {
            // Diagnose info stays in the log; user-facing detail is
            // the same 'Ready' they'd see on a clean mount_ready path.
            // The proxy stderr would dump a few KB of progress lines
            // here that aren't useful for understanding why the
            // event was lost — see Stufe-7b for the actual root cause.
            qCWarning(lcFuseProxy)
                << "Proxy exited without mount_ready, but mount is live "
                   "(fs type:" << fsType << ") — treating as success.  "
                   "Pre-filter breakdown in the report will be empty for "
                   "this target; the FileCountJob source walk will run "
                   "instead.";

            m_context->proxyMounts.insert(m_mountPoint, m_sourceTarget);
            m_mountReady = true;
            m_detail = i18n("Ready");
            Q_EMIT progressChanged(m_detail);
            setState(State::Done);
            Q_EMIT finished(true);
            return;
        }
    }

    qCWarning(lcFuseProxy) << "Proxy failed before mount_ready:"
                           << (crashed ? "crashed" : "exited")
                           << "exit code:" << exitCode;
    if (!stderr.isEmpty())
        qCWarning(lcFuseProxy) << "stderr:" << stderr;

    m_detail = crashed ? i18n("FUSE proxy crashed")
                       : i18n("FUSE proxy failed (exit %1)", exitCode);

    if (state() == State::Running) {
        setState(State::Failed);
        Q_EMIT finished(false);
    }
}

void FuseProxyJob::onProcessError(QProcess::ProcessError error)
{
    // Clean crashes and post-mount hiccups surface via onProcessFinished; the
    // one case that produces no finished() at all is a launch/exec failure
    // (FailedToStart) — that was the silent path: nothing in avrunner.log, the
    // pipeline stalling, only a brief GUI flash.
    if (m_mountReady)
        return;

    qCWarning(lcFuseProxy).noquote()
        << "FUSE proxy process error:" << m_process.errorString()
        << "(code" << static_cast<int>(error) << ")";

    if (error != QProcess::FailedToStart)
        return;   // finished()/onProcessFinished will follow and report there

    // No finished() is coming — drain any stderr, log it, and fail the job so
    // the pipeline aborts with a real reason instead of hanging.
    onStderrReadable();
    const QString err = m_stderrLog.trimmed();
    if (!err.isEmpty())
        qCWarning(lcFuseProxy) << "stderr:" << err;

    m_detail = i18n("FUSE proxy could not be started");
    if (state() == State::Running) {
        setState(State::Failed);
        Q_EMIT finished(false);
    }
}

qint64 FuseProxyJob::estimateSourceInodes()
{
    // Query df -i for the source filesystem's used-inode count.  This
    // gives an upper bound on the file count (df reports inodes,
    // including directories and other non-file objects) — close enough
    // for a "%1 of ~%2" display while the proxy walks the tree.
    //
    // We also pull the mount point (--output=…,target): df reports
    // per-filesystem, so iused is the *whole volume's* count.  When the
    // scan target is a subdirectory rather than the mount point, that
    // figure overcounts the target — recorded in m_targetIsSubdir so the
    // walk display can present it as a volume-wide figure instead of the
    // target's own total.
    //
    // Empirically df works on the kinds of NTFS-via-FUSE mounts
    // AVRunner sets up (ntfs-3g, dislocker→BitLocker→ntfs-3g, etc.) —
    // it returns the MFT used-record count, which sits a few percent
    // above the actual reg-file count.  Earlier versions guarded the
    // df call with a QStorageInfo::isReady() check; that turned out
    // to bail too eagerly on AVRunner's own mounts and was removed.
    //
    // Bails out on filesystems that report 0 or '-' (some FAT/exFAT
    // setups) or when df misbehaves.  Each failure path logs at info
    // level so users can diagnose missing "of ~Y" displays from the
    // session log.
    QProcess df;
    df.start(QStringLiteral("df"),
             { QStringLiteral("--output=iused,target"),
               m_sourceTarget });
    if (!df.waitForFinished(2000)) {
        qCInfo(lcFuseProxy) << "Source inode estimate: df -i timed out for"
                            << m_sourceTarget;
        return 0;
    }

    const QString out = QString::fromUtf8(df.readAllStandardOutput());
    const QString err = QString::fromUtf8(df.readAllStandardError());
    if (df.exitCode() != 0) {
        qCInfo(lcFuseProxy) << "Source inode estimate: df -i exited"
                            << df.exitCode() << "for" << m_sourceTarget
                            << "stderr:" << err.trimmed();
        return 0;
    }

    const QStringList lines = out.split(QLatin1Char('\n'),
                                        Qt::SkipEmptyParts);
    if (lines.size() < 2) {
        qCInfo(lcFuseProxy) << "Source inode estimate: df -i output too short"
                            << "for" << m_sourceTarget
                            << "(lines:" << lines.size() << ")";
        return 0;
    }
    // Data line: "<iused> <mount point>".  iused is the first token; the
    // mount point is the remainder (it can contain spaces).
    const QString dataLine = lines.last().trimmed();
    const qsizetype sp = dataLine.indexOf(QLatin1Char(' '));
    bool ok = false;
    const qint64 iused = (sp < 0 ? dataLine : dataLine.left(sp))
                             .toLongLong(&ok);
    if (!ok || iused <= 0) {
        qCInfo(lcFuseProxy) << "Source inode estimate: df -i returned"
                            << "non-numeric or zero value"
                            << dataLine
                            << "for" << m_sourceTarget;
        return 0;
    }

    // The estimate is the whole filesystem's inode count; it only matches
    // the target's own count when the target is the mount point itself.
    const QString mountPoint = (sp < 0) ? QString()
                                        : dataLine.mid(sp).trimmed();
    const QString canonTarget = QFileInfo(m_sourceTarget).canonicalFilePath();
    const QString canonMount  = mountPoint.isEmpty()
        ? QString() : QFileInfo(mountPoint).canonicalFilePath();
    m_targetIsSubdir = !canonTarget.isEmpty() && !canonMount.isEmpty()
                       && canonTarget != canonMount;
    if (m_targetIsSubdir)
        qCInfo(lcFuseProxy) << "Source target" << m_sourceTarget
                            << "is a subdirectory of" << mountPoint
                            << "- inode estimate" << iused
                            << "is volume-wide, not target-specific";
    return iused;
}

} // namespace AVRunner

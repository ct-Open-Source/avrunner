// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "mountmanager.h"
#include "scansession.h"
#include "lifecycle_debug.h"
#include "pathutils.h"
#include "resourcewarningformatter.h"

#include <algorithm>
#include <climits>

#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonValue>
#include <QFileInfo>
#include <QLocale>
#include <QLoggingCategory>
#include <QProcess>
#include <QRegularExpression>

#ifdef AVRUNNER_NO_KI18N
#include <QString>
inline QString i18n(const char *text) { return QString::fromUtf8(text); }
template<typename A>
inline QString i18n(const char *text, A a) {
    return QString::fromUtf8(text).arg(a);
}
template<typename A, typename B>
inline QString i18n(const char *text, A a, B b) {
    return QString::fromUtf8(text).arg(a).arg(b);
}
template<typename A, typename B, typename C>
inline QString i18n(const char *text, A a, B b, C c) {
    return QString::fromUtf8(text).arg(a).arg(b).arg(c);
}
#else
#include <KLocalizedString>
#endif

namespace {
// Info-warning threshold: no line/progress for this long → stallDetected.
constexpr int kStallWarningMs = 300 * 1000;
// Escalation wall-time: no line/progress for this long → escalationDue.
// Kept independent of the warning above and measured from the last
// activity event, not from when the warning fired.
constexpr int kStallEscalationMs =
    AVRunner::ScanSession::kEscalationMinutes * 60 * 1000;
} // namespace

namespace AVRunner {

Q_LOGGING_CATEGORY(lcSessionUpdate, "avrunner.update")
Q_LOGGING_CATEGORY(lcSession, "avrunner.session")

namespace {
/// Probe one target's volume identity with findmnt.  Uses the pairs
/// (KEY="value") output and matches by key name, so an empty LABEL does not
/// shift the columns the way a plain whitespace split would.  Returns an
/// all-empty VolumeInfo if findmnt is unavailable or the path is unresolved.
VolumeInfo probeVolumeInfo(const QString &target)
{
    VolumeInfo vi;
    if (target.isEmpty())
        return vi;

    QProcess findmnt;
    findmnt.start(QStringLiteral("findmnt"),
        { QStringLiteral("-n"), QStringLiteral("-P"),
          QStringLiteral("-o"), QStringLiteral("UUID,LABEL,SOURCE"),
          QStringLiteral("-T"), target });
    if (!findmnt.waitForStarted(3000) || !findmnt.waitForFinished(3000))
        return vi;

    const QString out =
        QString::fromLocal8Bit(findmnt.readAllStandardOutput()).trimmed();
    static const QRegularExpression re(QStringLiteral("(\\w+)=\"([^\"]*)\""));
    auto it = re.globalMatch(out);
    while (it.hasNext()) {
        const QRegularExpressionMatch m = it.next();
        const QString key = m.captured(1);
        const QString val = m.captured(2);
        if (key == QLatin1String("UUID"))        vi.uuid   = val;
        else if (key == QLatin1String("LABEL"))  vi.label  = val;
        else if (key == QLatin1String("SOURCE")) vi.device = val;
    }
    return vi;
}
} // namespace

ScanSession::ScanSession(const ScannerProfile &profile,
                         const ParserProfile &parserProfile,
                         QObject *parent)
    : QObject(parent)
    , m_profile(profile)
    , m_parserProfile(parserProfile)
{
    LIFECYCLE_CTOR("ScanSession");

    // ── Configure process controller ──────────────────────────────────────
    m_controller.setProfile(profile);
    m_controller.parser()->setProfile(parserProfile);

    if (!parserProfile.subObjectPattern.isEmpty())
        m_aggregator.setSubObjectPattern(parserProfile.subObjectPattern);
    if (!parserProfile.versionPattern.isEmpty())
        m_aggregator.setVersionPattern(parserProfile.versionPattern);
    m_aggregator.setPathEncoding(parserProfile.pathEncoding);
    if (!parserProfile.skipSignatures.isEmpty())
        m_aggregator.setSkipSignatures(parserProfile.skipSignatures);

    // ── Wire controller → aggregator ──────────────────────────────────────
    connect(&m_controller, &ProcessController::lineParsed,
            &m_aggregator, &ResultAggregator::onLineParsed);

    // ── Forward controller signals ────────────────────────────────────────
    connect(&m_controller, &ProcessController::stateChanged,
            this, &ScanSession::onStateChanged);
    connect(&m_controller, &ProcessController::processFinished,
            this, &ScanSession::onProcessFinished);
    connect(&m_controller, &ProcessController::newLine,
            this, &ScanSession::newLine);
    connect(&m_controller, &ProcessController::lineParsed,
            this, &ScanSession::onLineParsed);
    connect(&m_controller, &ProcessController::scanProgress,
            this, &ScanSession::scanProgress);
    connect(&m_controller, &ProcessController::statusMessage,
            this, &ScanSession::statusMessage);

    // ── Post-update confirmation poll timer (single-shot, reschedules) ────
    m_pollTimer.setSingleShot(true);
    connect(&m_pollTimer, &QTimer::timeout,
            this, &ScanSession::pollSignatureChange);

    // Watchdog on the update process itself (see onUpdateProcessTimeout).
    m_updateProcessTimer.setSingleShot(true);
    connect(&m_updateProcessTimer, &QTimer::timeout,
            this, &ScanSession::onUpdateProcessTimeout);

    // ── Track filemon count ───────────────────────────────────────────────
    connect(&m_controller, &ProcessController::scanProgress,
            this, [this](qint64 scannedCount, qint64 /*totalCount*/) {
                m_filemonScanned = scannedCount;
            });

    // ── Forward resource monitor signals ──────────────────────────────────
    // Also record them in the central avrunner.log (via qCWarning/qCCritical) —
    // the tab shows a banner and writes the per-scanner log, but these runtime
    // warnings otherwise never reached the main application log.  Same wording
    // as the GUI, prefixed with the scanner so the log says who was affected.
    connect(&m_resourceMonitor, &ResourceMonitor::resourceLow,
            this, [this](ResourceMonitor::Resource res,
                         qint64 available, qint64 threshold) {
                qCWarning(lcSession).noquote()
                    << "[" << m_profile.displayName << "] resource low:"
                    << ResourceWarningFormatter::headline(res, available);
                Q_EMIT resourceWarning(res, available, threshold);
            });
    connect(&m_resourceMonitor, &ResourceMonitor::resourceCritical,
            this, [this](ResourceMonitor::Resource res,
                         qint64 available, qint64 threshold) {
                qCCritical(lcSession).noquote()
                    << "[" << m_profile.displayName << "] resource critical:"
                    << ResourceWarningFormatter::headline(res, available);
                Q_EMIT resourceCritical(res, available, threshold);
            });

    // ── Stall detection (info warning) ────────────────────────────────────
    m_stallTimer.setInterval(kStallWarningMs);
    m_stallTimer.setSingleShot(true);
    connect(&m_stallTimer, &QTimer::timeout,
            this, &ScanSession::onStallTimeout);

    // ── Prolonged-stall escalation (longer wall-time) ─────────────────────
    // Independent of the info-warning threshold above: it is measured from
    // the same last-activity events, but with a longer interval, so the
    // escalation point does not move when the warning threshold changes.
    m_escalationTimer.setInterval(kStallEscalationMs);
    m_escalationTimer.setSingleShot(true);
    connect(&m_escalationTimer, &QTimer::timeout,
            this, &ScanSession::onEscalationTimeout);

    // Any scanner activity rearms both watchdogs.  Rearming is
    // unconditional while the scan runs — NOT gated on the timer still
    // being active.  A single-shot timer is inactive after it has fired,
    // so an isActive() gate would mean a watchdog never recovers once it
    // trips: stallResolved/escalationCleared would never be emitted, the
    // stall banner would never auto-hide, and a second stall episode in
    // the same scan would go undetected.
    auto onActivity = [this]() {
        if (!m_controller.isRunning())
            return;
        if (m_stallWarningShown) {
            m_stallWarningShown = false;
            Q_EMIT stallResolved();
        }
        m_stallTimer.start();
        if (m_escalationDue) {
            m_escalationDue = false;
            Q_EMIT escalationCleared();
        }
        m_escalationTimer.start();
    };
    connect(&m_controller, &ProcessController::lineParsed,
            this, onActivity);
    connect(&m_controller, &ProcessController::scanProgress,
            this, [this, onActivity](qint64 scanned, qint64 total) {
                m_lastScanned = scanned;
                m_lastTotal   = total;
                onActivity();
            });
}

ScanSession::~ScanSession()
{
    LIFECYCLE_DTOR("ScanSession");
}

// ── Configuration ─────────────────────────────────────────────────────────────

void ScanSession::setTargets(const QStringList &targets)
{
    m_targets = targets;
    // Any change of targets invalidates a stale report override from a
    // previous run; callers that want one (ScanJob) re-apply it right
    // after via setReportTargets().
    m_reportTargets.clear();
}

void ScanSession::setVolumeInfo(const QString &label, const QString &uuid,
                                const QString &device)
{
    m_volumeLabel  = label;
    m_volumeUuid   = uuid;
    m_volumeDevice = device;
}

void ScanSession::setTerminateTimeoutMs(int ms)
{
    m_controller.setTerminateTimeoutMs(ms);
}

// ── Operations ────────────────────────────────────────────────────────────────

void ScanSession::startUpdate()
{
    // Capture the wall-clock moment the update is kicked off; the poll
    // compares the post-update on-disk signature date against this (robust
    // across the various exit-code conventions and async daemon lag).
    m_updateRunStartedAt        = QDateTime::currentDateTime();
    m_updateToolReportedNoChange = false;
    m_updateToolReportedSuccess  = false;
    m_lastUpdateExitCode        = 0;
    m_updateAborting            = false;
    m_updatePollingActive       = false;
    m_pollAttempt               = 0;
    m_preUpdateFingerprint.clear();
    m_currentFingerprint.clear();

    // Async scanners confirm via a before/after fingerprint diff: snapshot the
    // current signature fingerprint now, before the update tool can change it.
    // The probe is a fast local query (ESET upd -l, WithSecure atlantctl
    // status) that returns long before the network download finishes, so the
    // snapshot reliably reflects the pre-update state.
    if (m_profile.updateAsync) {
        captureSignatureFingerprint([this](const QString &fp) {
            m_preUpdateFingerprint = fp;
            qCInfo(lcSessionUpdate).noquote()
                << "[" << m_profile.displayName << "]"
                << "pre-update signature fingerprint:"
                << (fp.isEmpty() ? QStringLiteral("<empty>") : fp);
        });
    }

    m_controller.startUpdate();

    // Arm the update-process watchdog: if atlantctl/upd/freshclam/... hangs
    // and never returns, onUpdateProcessTimeout() aborts it instead of leaving
    // the run stuck forever (0 disables it — previous behaviour).
    if (m_profile.updateProcessTimeoutSeconds > 0)
        m_updateProcessTimer.start(m_profile.updateProcessTimeoutSeconds * 1000);
}

void ScanSession::reportUpdateOutcome(AVRunner::UpdateOutcome outcome)
{
    Q_EMIT updateOutcome(outcome);
}

void ScanSession::refreshOnDiskSignatureDate()
{
    // Two mechanisms, mirroring the per-profile config: file mtime (sync) or
    // an external command (async).  GUI-free: the result is delivered via
    // signatureDateRead() and stored in m_onDiskSigDate.
    if (!m_profile.signatureFiles.isEmpty()) {
        QDateTime newest;
        for (const QString &path : m_profile.signatureFiles) {
            const QString p = path.trimmed();
            if (p.isEmpty()) continue;
            const QFileInfo fi(p);
            if (!fi.exists()) continue;
            const QDateTime t = fi.lastModified();
            if (!newest.isValid() || t > newest)
                newest = t;
        }
        m_onDiskSigDate = newest;
        Q_EMIT signatureDateRead(newest);
        return;
    }

    if (!m_profile.sigDateBinary.isEmpty()) {
        Q_EMIT signatureDateChecking();

        auto *proc = new QProcess(this);
        QStringList args;
        if (m_profile.sigDateRunAs == RunAs::Pkexec) {
            args << QStringLiteral("/usr/lib/avrunner/avrunner-run-as-root")
                 << m_profile.sigDateBinary << m_profile.sigDateArgs;
            proc->setProgram(QStringLiteral("pkexec"));
        } else if (m_profile.sigDateRunAs == RunAs::Sudo) {
            args << m_profile.sigDateBinary << m_profile.sigDateArgs;
            proc->setProgram(QStringLiteral("sudo"));
        } else {
            args = m_profile.sigDateArgs;
            proc->setProgram(m_profile.sigDateBinary);
        }
        proc->setArguments(args);

        connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
                this, [this, proc](int exitCode, QProcess::ExitStatus) {
            proc->deleteLater();

            if (exitCode != 0) {
                m_onDiskSigDate = QDateTime();
                Q_EMIT signatureDateRead(QDateTime());
                return;
            }

            const QByteArray output = proc->readAllStandardOutput().trimmed();
            QString dateStr;
            if (!m_profile.sigDateJsonPath.isEmpty()) {
                // Simple dot-separated JSON path extraction.
                QJsonDocument doc = QJsonDocument::fromJson(output);
                QJsonValue val = doc.object();
                const QStringList keys =
                    m_profile.sigDateJsonPath.split(QLatin1Char('.'));
                for (const QString &key : keys) {
                    if (val.isObject())
                        val = val.toObject().value(key);
                    else
                        break;
                }
                dateStr = val.toString();
            } else {
                dateStr = QString::fromUtf8(output);
            }

            QDateTime sigDate;
            if (m_profile.sigDateFormat.isEmpty())
                sigDate = QDateTime::fromString(dateStr, Qt::ISODate);
            else
                sigDate = QDateTime::fromString(dateStr, m_profile.sigDateFormat);

            m_onDiskSigDate = sigDate;  // invalid if parsing failed
            Q_EMIT signatureDateRead(sigDate);
        });

        proc->start();
        return;
    }

    // No reader configured for this scanner.
    m_onDiskSigDate = QDateTime();
    Q_EMIT signatureDateRead(QDateTime());
}

void ScanSession::refreshQueriedVersion()
{
    m_queriedVersion.clear();
    if (m_profile.versionBinary.isEmpty())
        return;

    // Mirror the SigDate query's privilege handling, though a bare "--version"
    // call normally needs none.  Run synchronously with a short timeout: it is
    // a one-shot, instant command and the result must be ready by the time the
    // report is built at scan end.
    QProcess proc;
    QStringList args;
    if (m_profile.versionRunAs == RunAs::Pkexec) {
        args << QStringLiteral("/usr/lib/avrunner/avrunner-run-as-root")
             << m_profile.versionBinary << m_profile.versionArgs;
        proc.setProgram(QStringLiteral("pkexec"));
    } else if (m_profile.versionRunAs == RunAs::Sudo) {
        args << m_profile.versionBinary << m_profile.versionArgs;
        proc.setProgram(QStringLiteral("sudo"));
    } else {
        args = m_profile.versionArgs;
        proc.setProgram(m_profile.versionBinary);
    }
    proc.setArguments(args);

    proc.start();
    if (!proc.waitForFinished(3000)) {
        proc.kill();
        proc.waitForFinished(500);
        qCInfo(lcSessionUpdate) << "Version query timed out for"
                              << m_profile.versionBinary;
        return;
    }

    // Some tools print their version banner to stderr — read both streams.
    const QString out = QString::fromUtf8(proc.readAllStandardOutput())
                        + QLatin1Char('\n')
                        + QString::fromUtf8(proc.readAllStandardError());

    if (m_profile.versionQueryPattern.isEmpty()) {
        m_queriedVersion = out.trimmed();
        return;
    }
    const QRegularExpression re(m_profile.versionQueryPattern,
                                QRegularExpression::UseUnicodePropertiesOption);
    if (!re.isValid()) {
        qCWarning(lcSessionUpdate) << "Invalid VersionQueryPattern for"
                                 << m_profile.versionBinary
                                 << ":" << re.errorString();
        return;
    }
    const QRegularExpressionMatch m = re.match(out);
    if (m.hasMatch())
        m_queriedVersion = m.captured(QStringLiteral("version")).trimmed();
}

void ScanSession::startScan(const ScanOptions &options)
{
    m_activeOptions = options;

    // Learn the program version up front (cheap, one-shot) so it is available
    // for buildScanReport() at scan end — only does anything for scanners with
    // a VersionBinary configured.
    refreshQueriedVersion();

    ScannerProfile effectiveProfile = applyOptions(options);
    m_controller.setProfile(effectiveProfile);
    m_controller.startScan(m_targets);
}

void ScanSession::stop()
{
    m_userAborted = true;
    m_controller.stopProcess();
}

void ScanSession::clearResult()
{
    m_lastReport = ScanReport{};
}

void ScanSession::rearmEscalation()
{
    if (!m_controller.isRunning())
        return;
    m_escalationDue = false;
    m_escalationTimer.start();
}

// ── Accessors ─────────────────────────────────────────────────────────────────

bool ScanSession::isRunning() const
{
    return m_controller.isRunning();
}

const ScanResult &ScanSession::result() const
{
    return m_aggregator.result();
}

// ── Private slots ─────────────────────────────────────────────────────────────

void ScanSession::onStateChanged(ProcessController::State state)
{
    if (state == ProcessController::State::Running &&
            m_controller.runMode() == ProcessController::RunMode::Scan) {
        m_aggregator.beginScan(
            m_profile.id,
            m_profile.displayName,
            m_targets.join(QStringLiteral(", ")));

        if (!m_orchestratedInhibit) {
            m_inhibitor.setInhibitScreen(m_activeOptions.inhibitScreen);
            m_inhibitor.inhibit(
                QStringLiteral("Antivirus scan running (%1)").arg(m_profile.displayName));
        }

        m_userAborted = false;
        m_filemonScanned = 0;
        m_stallWarningShown = false;
        m_escalationDue = false;

        m_resourceMonitor.start();
        m_stallTimer.start();
        m_escalationTimer.start();
    } else if (state == ProcessController::State::Idle) {
        m_resourceMonitor.stop();
        m_stallTimer.stop();
        m_escalationTimer.stop();
    }

    Q_EMIT stateChanged(state);
}

void ScanSession::onProcessFinished(int exitCode, QProcess::ExitStatus exitStatus)
{
    const bool wasUpdate =
        (m_controller.runMode() == ProcessController::RunMode::Update);

    // The update process returned (normally or via kill) — the watchdog has
    // done its job or is no longer needed.  Harmless if already stopped.
    if (wasUpdate)
        m_updateProcessTimer.stop();

    if (m_aggregator.isActive()) {
        ScanResult::State state;
        if (m_userAborted)
            state = ScanResult::State::Aborted;
        else if (exitStatus == QProcess::CrashExit)
            state = ScanResult::State::Crashed;
        else
            state = ScanResult::State::Finished;

        m_aggregator.endScan(state);
        m_lastReport = buildScanReport(exitCode);

        Q_EMIT scanReportReady(m_lastReport);
        Q_EMIT scanFinished(m_aggregator.result());
    }

    m_userAborted = false;
    if (!m_orchestratedInhibit)
        m_inhibitor.uninhibit();

    Q_EMIT processFinished(exitCode, exitStatus);

    // For an update run, the tool returning is not necessarily the end.
    // Asynchronous (daemon-based) scanners — ESET upd, WithSecure atlantctl —
    // may still be writing signatures in the background, so we poll.
    // Synchronous scanners have no daemon: when the tool returns, the
    // signatures are either written or there was nothing to do, so we settle
    // at once.  Either path is skipped if the run was aborted (the process we
    // see finishing is the one we just killed).
    if (wasUpdate && !m_updateAborting) {
        m_lastUpdateExitCode = exitCode;
        if (m_profile.updateAsync)
            startUpdatePolling();
        else
            settleUpdateImmediately();
    }
}

void ScanSession::onLineParsed(const QString &rawLine, const QJsonObject &parsed)
{
    // Update run: if the tool announces that the database was already
    // current, latch the flag so the poll can short-circuit to
    // AlreadyCurrent.  Checked on every line because the message may appear
    // on stdout or stderr, and the parser sees both.
    if (m_controller.runMode() == ProcessController::RunMode::Update
        && !m_updateToolReportedNoChange
        && !m_profile.updateAlreadyCurrentPattern.isEmpty()) {
        const QRegularExpression re(m_profile.updateAlreadyCurrentPattern,
                                    QRegularExpression::CaseInsensitiveOption);
        if (re.isValid() && re.match(rawLine).hasMatch()) {
            m_updateToolReportedNoChange = true;
            qCInfo(lcSessionUpdate).noquote()
                << "[" << m_profile.displayName << "]"
                << "update tool reported 'already current' on output:"
                << rawLine.trimmed();
        }
    }

    // Likewise latch an authoritative "update succeeded" line (e.g. atlantctl's
    // "product is now up-to-date"), so the poll can settle as Updated even if
    // the on-disk date read lags behind the daemon.
    if (m_controller.runMode() == ProcessController::RunMode::Update
        && !m_updateToolReportedSuccess
        && !m_profile.updateSucceededPattern.isEmpty()) {
        const QRegularExpression re(m_profile.updateSucceededPattern,
                                    QRegularExpression::CaseInsensitiveOption);
        if (re.isValid() && re.match(rawLine).hasMatch()) {
            m_updateToolReportedSuccess = true;
            qCInfo(lcSessionUpdate).noquote()
                << "[" << m_profile.displayName << "]"
                << "update tool reported 'succeeded' on output:"
                << rawLine.trimmed();
        }
    }

    Q_EMIT lineParsed(rawLine, parsed);
}

void ScanSession::captureSignatureFingerprint(std::function<void(const QString &)> cb)
{
    // Source priority: explicit fingerprint probe → date command → file mtime.
    QString binary;
    QStringList args;
    RunAs runAs = RunAs::None;
    bool applyFingerprintPattern = false;  // probe: reduce via SigFingerprintPattern
    bool extractJsonDate = false;          // date command: extract via SigDateJsonPath

    if (!m_profile.sigFingerprintBinary.isEmpty()) {
        binary = m_profile.sigFingerprintBinary;
        args   = m_profile.sigFingerprintArgs;
        runAs  = m_profile.sigFingerprintRunAs;
        applyFingerprintPattern = true;
    } else if (!m_profile.sigDateBinary.isEmpty()) {
        binary = m_profile.sigDateBinary;
        args   = m_profile.sigDateArgs;
        runAs  = m_profile.sigDateRunAs;
        extractJsonDate = !m_profile.sigDateJsonPath.isEmpty();
    } else {
        // File-based: fingerprint = newest signature-file mtime (synchronous).
        QDateTime newest;
        for (const QString &path : m_profile.signatureFiles) {
            const QString p = path.trimmed();
            if (p.isEmpty()) continue;
            const QFileInfo fi(p);
            if (!fi.exists()) continue;
            const QDateTime t = fi.lastModified();
            if (!newest.isValid() || t > newest)
                newest = t;
        }
        cb(newest.isValid() ? newest.toString(Qt::ISODate) : QString());
        return;
    }

    auto *proc = new QProcess(this);
    QStringList procArgs;
    if (runAs == RunAs::Pkexec) {
        procArgs << QStringLiteral("/usr/lib/avrunner/avrunner-run-as-root")
                 << binary << args;
        proc->setProgram(QStringLiteral("pkexec"));
    } else if (runAs == RunAs::Sudo) {
        procArgs << binary << args;
        proc->setProgram(QStringLiteral("sudo"));
    } else {
        procArgs = args;
        proc->setProgram(binary);
    }
    proc->setArguments(procArgs);

    connect(proc, QOverload<int, QProcess::ExitStatus>::of(&QProcess::finished),
            this, [this, proc, applyFingerprintPattern, extractJsonDate, cb]
                  (int exitCode, QProcess::ExitStatus) {
        proc->deleteLater();
        if (exitCode != 0) {
            cb(QString());
            return;
        }

        const QByteArray output = proc->readAllStandardOutput();
        QString fp;

        if (applyFingerprintPattern) {
            if (m_profile.sigFingerprintPattern.isEmpty()) {
                fp = QString::fromUtf8(output).trimmed();
            } else {
                const QRegularExpression re(m_profile.sigFingerprintPattern,
                                            QRegularExpression::MultilineOption);
                if (re.isValid()) {
                    QStringList parts;
                    auto it = re.globalMatch(QString::fromUtf8(output));
                    while (it.hasNext()) {
                        const QRegularExpressionMatch m = it.next();
                        parts << (m.lastCapturedIndex() >= 1 ? m.captured(1)
                                                             : m.captured(0));
                    }
                    fp = parts.join(QLatin1Char(';'));
                }
            }
        } else if (extractJsonDate) {
            // Date command (e.g. WithSecure atlantctl status): the definition
            // timestamp is the fingerprint — it advances when new definitions
            // are installed.  Extract the raw value via the JSON path.
            QJsonDocument doc = QJsonDocument::fromJson(output);
            QJsonValue val = doc.object();
            const QStringList keys =
                m_profile.sigDateJsonPath.split(QLatin1Char('.'));
            for (const QString &key : keys) {
                if (val.isObject())
                    val = val.toObject().value(key);
                else
                    break;
            }
            fp = val.toString();
        } else {
            fp = QString::fromUtf8(output).trimmed();
        }

        cb(fp);
    });

    proc->start();
}

void ScanSession::settleUpdateImmediately()
{
    // Synchronous scanner: no background daemon.  The on-disk date source is
    // file-based for every sync scanner, so refreshOnDiskSignatureDate()
    // resolves synchronously and m_onDiskSigDate is current right after it.
    refreshOnDiskSignatureDate();

    const bool dateAfterStart = m_onDiskSigDate.isValid()
        && m_updateRunStartedAt.isValid()
        && m_onDiskSigDate >= m_updateRunStartedAt;

    // Tool returned + wrote newer signatures  -> Updated.
    // Tool returned + nothing written          -> already current.
    const UpdateOutcome outcome =
        dateAfterStart ? UpdateOutcome::Updated : UpdateOutcome::AlreadyCurrent;

    qCInfo(lcSessionUpdate).noquote()
        << "[" << m_profile.displayName << "]"
        << "synchronous update settled —"
        << (outcome == UpdateOutcome::Updated ? "Updated" : "AlreadyCurrent")
        << "; exit code" << m_lastUpdateExitCode
        << "; on-disk signature date:"
        << (m_onDiskSigDate.isValid()
                ? m_onDiskSigDate.toString(Qt::ISODate)
                : QStringLiteral("<unknown>"));

    Q_EMIT updateOutcome(outcome);
}

void ScanSession::startUpdatePolling()
{
    m_updatePollingActive = true;
    m_pollAttempt = 0;
    qCInfo(lcSessionUpdate).noquote()
        << "[" << m_profile.displayName << "]"
        << "update tool finished — exit code" << m_lastUpdateExitCode
        << "; tool reported 'already current':" << m_updateToolReportedNoChange
        << "; starting poll cycle (timeout"
        << m_profile.updatePollTimeoutSeconds << "s)";
    Q_EMIT updatePollingStarted();
    pollSignatureChange();
}

void ScanSession::pollSignatureChange()
{
    if (!m_updatePollingActive)
        return;  // cancelled

    // Adaptive schedule based on the per-profile poll timeout.  Default
    // (15s) gives 0, 2, 5, 10, 15; longer timeouts get proportionally
    // longer late steps so we don't poll a hundred times for a 120s window.
    const int totalTimeout = std::max(5, m_profile.updatePollTimeoutSeconds);
    QList<int> schedule;
    schedule << 0 << 2;
    if (totalTimeout >= 5)  schedule << 5;
    if (totalTimeout >= 10) schedule << 10;
    if (totalTimeout >= 20) schedule << 20;
    if (totalTimeout >= 40) schedule << 40;
    if (totalTimeout >= 80) schedule << 80;
    if (schedule.last() < totalTimeout) schedule << totalTimeout;
    const int kAttemptCount = schedule.size();

    // Re-read the signature fingerprint.  The capture is async for the
    // command-based sources, so the value lands a moment later and the next
    // iteration catches up — same lag-tolerant pattern the date read used.
    // The robust signal is: did the fingerprint change versus the snapshot
    // we took before the update (m_preUpdateFingerprint)?  This works where
    // an absolute "date >= run start" comparison fails — e.g. WithSecure's
    // definition timestamp is a publish time that is never >= now, and
    // ESET's signatures live in module versions, not file mtimes.
    captureSignatureFingerprint([this](const QString &fp) {
        m_currentFingerprint = fp;
    });

    const bool changed = !m_preUpdateFingerprint.isEmpty()
        && !m_currentFingerprint.isEmpty()
        && m_currentFingerprint != m_preUpdateFingerprint;

    qCInfo(lcSessionUpdate).noquote()
        << "[" << m_profile.displayName << "]"
        << "poll iter" << m_pollAttempt << "/" << (kAttemptCount - 1)
        << "; fingerprint pre:"
        << (m_preUpdateFingerprint.isEmpty()
                ? QStringLiteral("<empty>") : m_preUpdateFingerprint)
        << "now:"
        << (m_currentFingerprint.isEmpty()
                ? QStringLiteral("<empty>") : m_currentFingerprint)
        << "; changed=" << changed
        << "; toolReportedNoChange=" << m_updateToolReportedNoChange;

    if (m_updateToolReportedNoChange) {
        finishUpdatePolling(UpdateOutcome::AlreadyCurrent);
        return;
    }
    if (changed) {
        finishUpdatePolling(UpdateOutcome::Updated);
        return;
    }
    if (m_pollAttempt >= kAttemptCount - 1) {
        // Timed out without a fingerprint change.  If the tool authoritatively
        // reported success, trust it: the daemon just wrote the new signatures
        // and our date read is only lagging -> Updated.  Otherwise, if we did
        // get readings, nothing was installed -> already current; and if we
        // never got a single fingerprint (probe failing), we can't say.
        const bool everRead = !m_currentFingerprint.isEmpty()
                           || !m_preUpdateFingerprint.isEmpty();
        UpdateOutcome outcome;
        if (m_updateToolReportedSuccess)
            outcome = UpdateOutcome::Updated;
        else if (everRead)
            outcome = UpdateOutcome::AlreadyCurrent;
        else
            outcome = UpdateOutcome::Unconfirmed;
        finishUpdatePolling(outcome);
        return;
    }

    const int nextDelay =
        (schedule[m_pollAttempt + 1] - schedule[m_pollAttempt]) * 1000;
    ++m_pollAttempt;
    m_pollTimer.start(nextDelay);
}

void ScanSession::finishUpdatePolling(AVRunner::UpdateOutcome outcome)
{
    if (!m_updatePollingActive)
        return;
    m_updatePollingActive = false;
    m_pollTimer.stop();

    qCInfo(lcSessionUpdate).noquote()
        << "[" << m_profile.displayName << "]"
        << "poll cycle settled; on-disk signature date:"
        << (m_onDiskSigDate.isValid()
                ? m_onDiskSigDate.toString(Qt::ISODate)
                : QStringLiteral("<unknown>"));

    Q_EMIT updateOutcome(outcome);
}

void ScanSession::cancelUpdatePolling()
{
    // Suppress a poll that a just-killed update process would start in
    // onProcessFinished(), and stop one already in flight.
    m_updateAborting = true;
    m_updateProcessTimer.stop();   // abort also cancels the process watchdog
    if (m_updatePollingActive) {
        m_updatePollingActive = false;
        m_pollTimer.stop();
        qCInfo(lcSessionUpdate).noquote()
            << "[" << m_profile.displayName << "]"
            << "post-update poll cancelled (update aborted)";
    }
}

void ScanSession::onUpdateProcessTimeout()
{
    // The update tool has not returned within updateProcessTimeoutSeconds.
    // Treat it as hung: abort it (suppress the poll and kill the update
    // process — signalScannerProcess now targets the update binary) and
    // report a failed update so the run settles instead of hanging forever.
    if (m_controller.runMode() != ProcessController::RunMode::Update
        || !m_controller.isRunning())
        return;

    qCWarning(lcSessionUpdate).noquote()
        << "[" << m_profile.displayName << "]"
        << "update process did not return within"
        << m_profile.updateProcessTimeoutSeconds << "s — aborting";

    cancelUpdatePolling();          // sets m_updateAborting, stops watchdog+poll
    m_controller.stopProcess();     // SIGTERM → SIGKILL on the update process
    reportUpdateOutcome(UpdateOutcome::Failed);
}

void ScanSession::onStallTimeout()
{
    if (!m_controller.isRunning())
        return;

    // Only emit the stall warning once per scan.  Repeating it every
    // Repeated warnings flood the activity log without adding information.
    if (m_stallWarningShown)
        return;

    const int secs = m_stallTimer.interval() / 1000;
    // Plain sachverhalt only — the receiver (ScannerTab) annotates
    // the message with the current scan-progress via its
    // progressSuffix() helper so resource warnings, stall warnings
    // and similar async events all share the same '(at N% – x / y
    // files)' presentation.  Earlier this message embedded its own
    // progress text, which then differed in format from the
    // resource-warning messages.
    const QString msg = i18n(
        "No activity from the scanner for %1 seconds. A large file or "
        "archive can cause this; if it continues much longer, the scan "
        "may be stalled — you can keep waiting or stop the scan.",
        QString::number(secs));
    m_aggregator.addWarning(msg);
    m_stallWarningShown = true;

    // Record in the central avrunner.log too (banner + aggregator warning are
    // GUI-only otherwise), with the scanner prefix.
    qCWarning(lcSession).noquote()
        << "[" << m_profile.displayName << "] stall:" << msg;

    Q_EMIT stallDetected(msg);
}

void ScanSession::onEscalationTimeout()
{
    if (!m_controller.isRunning())
        return;
    if (m_escalationDue)
        return;
    m_escalationDue = true;
    qCWarning(lcSession).noquote()
        << "[" << m_profile.displayName << "] stall escalation: no activity for"
        << (m_escalationTimer.interval() / 1000) << "seconds";
    Q_EMIT escalationDue();
}

// ── Private helpers ───────────────────────────────────────────────────────────

ScannerProfile ScanSession::applyOptions(const ScanOptions &opts) const
{
    ScannerProfile p = m_profile;

    // ── Elevated scan ─────────────────────────────────────────────────────
    if (opts.elevated) {
        const bool allNtfsMounts = !m_targets.isEmpty() &&
            std::all_of(m_targets.cbegin(), m_targets.cend(),
                [](const QString &t) {
                    return t.startsWith(MountManager::runtimePrefix());
                });
        if (!allNtfsMounts)
            p.runAs = RunAs::Pkexec;
    }

    // ── Verbose log ───────────────────────────────────────────────────────
    if (opts.verboseLog && !p.verboseScanArgs.isEmpty())
        p.scanArgs << p.verboseScanArgs;

    // ── Max file size ─────────────────────────────────────────────────────
    if (opts.maxFileSizeMiB > 0 && !p.maxFileSizeArg.isEmpty()) {
        QString arg = p.maxFileSizeArg;
        arg.replace(QLatin1String("{value}"), QString::number(opts.maxFileSizeMiB));
        arg.replace(QLatin1String("{value_bytes}"),
                    QString::number(static_cast<qint64>(opts.maxFileSizeMiB) * 1024 * 1024));
        const QStringList parts = arg.split(QLatin1Char(','), Qt::SkipEmptyParts);
        p.scanArgs << parts;
    }

    // ── Archive scanning ──────────────────────────────────────────────────
    if (!opts.scanArchives && !p.noArchiveArgs.isEmpty())
        p.scanArgs << p.noArchiveArgs;

    // ── PUA / adware detection ────────────────────────────────────────────
    if (opts.detectPua) {
        if (!p.detectPuaArgs.isEmpty())
            p.scanArgs << p.detectPuaArgs;
    } else {
        if (!p.noPuaArgs.isEmpty())
            p.scanArgs << p.noPuaArgs;
    }

    // ── Pre-scan configuration (e.g. seteset for ESET) ────────────────────
    if (!p.preScanBinary.isEmpty() && !p.preScanArgs.isEmpty()) {
        // Check if the pre-scan args contain other placeholders besides
        // maxfilesize.  If not, the entire pre-scan is only for setting
        // the file size limit and can be skipped when maxfilesize is 0.
        bool hasOtherPlaceholders = false;
        bool hasMaxFileSizePlaceholder = false;
        for (const QString &arg : std::as_const(p.preScanArgs)) {
            if (arg.contains(QLatin1String("{maxfilesize")))
                hasMaxFileSizePlaceholder = true;
            if (arg.contains(QLatin1String("{archives}"))
                || arg.contains(QLatin1String("{pua}")))
                hasOtherPlaceholders = true;
        }

        // Skip the first pre-scan step if it's only for maxfilesize and
        // maxfilesize is 0 (no limit).  Keep preScanBinary so that
        // preScanArgs2/3 still run.
        if (opts.maxFileSizeMiB == 0 && hasMaxFileSizePlaceholder
            && !hasOtherPlaceholders) {
            p.preScanArgs.clear();
        } else {
            QStringList resolved;
            for (const QString &arg : std::as_const(p.preScanArgs)) {
                QString a = arg;
                a.replace(QLatin1String("{archives}"),
                          opts.scanArchives ? QStringLiteral("1") : QStringLiteral("0"));
                a.replace(QLatin1String("{pua}"),
                          opts.detectPua ? QStringLiteral("1") : QStringLiteral("0"));

                // When maxfilesize is 0, drop args that reference it.
                // The other args (archives, pua) are already resolved.
                if (opts.maxFileSizeMiB == 0
                    && arg.contains(QLatin1String("{maxfilesize"))) {
                    continue;
                }
                a.replace(QLatin1String("{maxfilesize}"),
                          QString::number(opts.maxFileSizeMiB));
                a.replace(QLatin1String("{maxfilesize_bytes}"),
                          QString::number(static_cast<qint64>(opts.maxFileSizeMiB) * 1024 * 1024));
                resolved << a;
            }
            p.preScanArgs = resolved;
        }
    }

    return p;
}

ScanReport ScanSession::buildScanReport(int exitCode) const
{
    const ScanResult &r = m_aggregator.result();
    ScanReport rpt;

    // ── Scanner identity ──────────────────────────────────────────────────
    rpt.scannerName      = m_profile.displayName;
    rpt.scannerVersion   = m_aggregator.scannerVersion();
    // Fall back to the queried program version (VersionBinary) when the
    // scanner printed none in its scan output (ESET, YARA).
    if (rpt.scannerVersion.isEmpty())
        rpt.scannerVersion = m_queriedVersion;
    rpt.engineVersion    = m_aggregator.engineVersion();
    rpt.signatureDate    = m_aggregator.signatureDate();
    // Canonical signature timestamp for uniform display: the newest
    // SignatureFiles mtime, or the SigDate helper result.  Every scanner
    // defines SignatureFiles or SigDateBinary, so this is populated for all
    // of them.  rpt.signatureDate keeps the scanner's own raw self-reported
    // string (native format, empty for ClamAV/ESET/YARA) for reference.
    rpt.signatureDateTime = onDiskSignatureDate();
    rpt.coverageNote     = m_profile.coverageNote;
    rpt.coverageThreshold = m_profile.coverageThreshold;
    rpt.coverageFromScannerCount = m_profile.coverageFromScannerCount;

    // ── Timing ────────────────────────────────────────────────────────────
    rpt.startedAt      = r.startedAt;
    rpt.finishedAt     = r.finishedAt;

    // ── Targets & volume info ─────────────────────────────────────────────
    // Show the user's original scan targets when a report override is set
    // (the FUSE proxy rewrites m_targets to internal /tmp mount points);
    // without the proxy m_reportTargets is empty and m_targets already
    // holds the real paths.
    rpt.targetPaths    = m_reportTargets.isEmpty() ? m_targets : m_reportTargets;
    rpt.volumeLabel    = m_volumeLabel;
    rpt.volumeUuid     = m_volumeUuid;
    rpt.volumeDevice   = m_volumeDevice;
    rpt.volumes        = m_volumeInfos;

    // If avrunner didn't supply volume info (headless mode, or a manually
    // mounted target), derive it with findmnt — one VolumeInfo per original
    // target, de-duplicated by UUID (or device when no UUID).
    //
    // Probe rpt.targetPaths (the ORIGINAL paths), never m_targets: for NTFS
    // the FUSE proxy has rewritten m_targets to its own mount point, so
    // probing those would describe the proxy ("UUID=Filterproxy") instead of
    // the real Windows volume.
    if (rpt.volumes.isEmpty() && rpt.volumeUuid.isEmpty()) {
        for (const QString &target : rpt.targetPaths) {
            // findmnt sees only the mountpoint's immediate backing — for an
            // NTFS volume mounted over a loop device that is /dev/loopN plus
            // the NTFS filesystem serial, with no label.  The real label and
            // partition device are encoded by MountManager in the mount-dir
            // name (avrunner-<LABEL>-<dev>), which is also what prettifyPath()
            // uses for the per-finding tags.  Prefer those; keep findmnt only
            // for the UUID (and as a fallback for non-avrunner mounts).
            const VolumeInfo probed = probeVolumeInfo(target);

            QString pathLabel;
            QString pathDev;
            {
                const int ntfsIdx = target.indexOf(QLatin1String("/ntfs"));
                const QString prefix =
                    (ntfsIdx >= 0) ? target.left(ntfsIdx) : target;
                const int lastSlash = prefix.lastIndexOf(QLatin1Char('/'));
                const QString dirName = (lastSlash >= 0)
                    ? prefix.mid(lastSlash + 1) : QString();
                if (dirName.startsWith(QLatin1String("avrunner-")))
                    splitPartitionDirName(dirName, pathLabel, pathDev);
            }

            VolumeInfo vi;
            vi.uuid   = probed.uuid;
            vi.label  = !pathLabel.isEmpty() ? pathLabel : probed.label;
            vi.device = !pathDev.isEmpty()
                ? (QStringLiteral("/dev/") + pathDev) : probed.device;

            if (vi.uuid.isEmpty() && vi.label.isEmpty() && vi.device.isEmpty())
                continue;
            bool dup = false;
            for (const VolumeInfo &e : rpt.volumes) {
                const bool same = vi.uuid.isEmpty()
                    ? (e.device == vi.device)
                    : (e.uuid == vi.uuid);
                if (same) { dup = true; break; }
            }
            if (!dup)
                rpt.volumes.append(vi);
        }
        // Mirror the first volume into the single-value fields, which the
        // report header and coverage logic still read as the primary volume.
        if (!rpt.volumes.isEmpty()) {
            rpt.volumeUuid   = rpt.volumes.first().uuid;
            rpt.volumeLabel  = rpt.volumes.first().label;
            rpt.volumeDevice = rpt.volumes.first().device;
        }
    }

    // ── File counts ───────────────────────────────────────────────────────
    rpt.preCountFiles     = m_controller.fileCount();
    rpt.scannerScanned    = r.summary.scannedCount;
    rpt.scannerItems      = r.summary.itemCount;
    rpt.fileMonitorCount  = m_controller.fileMonitorFinalCount();
    rpt.fileMonitorSkippedShortScan = m_controller.fileMonitorSkippedShortScan();
    rpt.scannerInfected   = r.summary.infectedCount;
    rpt.avrunnerInfected  = r.infectedCount();
    rpt.avrunnerSkipped   = r.skippedCount();

    // ── Scan options ──────────────────────────────────────────────────────
    rpt.elevated        = m_activeOptions.elevated;
    rpt.verboseLog      = m_activeOptions.verboseLog;
    rpt.maxFileSizeMiB  = m_activeOptions.maxFileSizeMiB;
    rpt.scanArchives    = m_activeOptions.scanArchives;
    rpt.detectPua       = m_activeOptions.detectPua;

    // ── Outcome ───────────────────────────────────────────────────────────
    rpt.state              = r.state;
    rpt.exitCode           = exitCode;
    rpt.exitCodeInfected   = m_profile.exitCodeInfected;
    rpt.partialExitCodes   = m_profile.partialExitCodes;

    return rpt;
}

} // namespace AVRunner

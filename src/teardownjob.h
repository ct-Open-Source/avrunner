// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "orchestratorjob.h"
#include "pipelinecontext.h"

#include <KLocalizedString>

#include <QDir>
#include <QLoggingCategory>
#include <QProcess>

namespace AVRunner {

Q_DECLARE_LOGGING_CATEGORY(lcTeardown)

/**
 * @brief Post-scan job that unmounts all FUSE filter proxies.
 *
 * Iterates over PipelineContext::proxyMounts and runs
 * `fusermount -u` for each mount point.  After unmounting,
 * restores the original scan targets and cleans up the
 * temporary mount directories.
 *
 * If no proxy mounts are registered, the job succeeds immediately.
 */
class TeardownJob : public OrchestratorJob
{
    Q_OBJECT

public:
    explicit TeardownJob(PipelineContext *ctx, QObject *parent = nullptr)
        : OrchestratorJob(parent)
        , m_context(ctx)
    {
    }

    void start() override
    {
        setState(State::Running);

        if (m_context->proxyMounts.isEmpty()) {
            setState(State::Skipped);
            Q_EMIT finished(true);
            return;
        }

        m_mountPoints = m_context->proxyMounts.keys();
        m_current = 0;
        unmountNext();
    }

    void stop() override
    {
        if (m_process.state() != QProcess::NotRunning) {
            m_process.kill();
            m_process.waitForFinished(3000);
        }
        setState(State::Failed);
        Q_EMIT finished(false);
    }

    [[nodiscard]] QString name() const override
    {
        return {};  // Hidden from checklist — runs too fast to show.
    }

private:
    void unmountNext()
    {
        if (m_current >= m_mountPoints.size()) {
            // All done — restore original targets.
            if (!m_context->originalTargets.isEmpty())
                m_context->scanTargets = m_context->originalTargets;
            m_context->proxyMounts.clear();
            m_context->proxyRemaining = 0;

            setState(m_hadFailure ? State::Failed : State::Done);
            Q_EMIT finished(!m_hadFailure);
            return;
        }

        const QString &mp = m_mountPoints[m_current];
        qCInfo(lcTeardown) << "Unmounting FUSE proxy at" << mp
                           << "(" << (m_current + 1) << "of"
                           << m_mountPoints.size() << ")";

        // Disconnect previous process signals if any.
        disconnect(&m_process, nullptr, this, nullptr);
        connect(&m_process,
                qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
                this, [this](int exitCode, QProcess::ExitStatus exitStatus) {
                    const QString &mp = m_mountPoints[m_current];
                    const bool ok = (exitStatus == QProcess::NormalExit && exitCode == 0);
                    if (!ok) {
                        qCWarning(lcTeardown)
                            << "fusermount failed for" << mp << ":" << exitCode
                            << QString::fromUtf8(m_process.readAllStandardError()).trimmed();
                        m_hadFailure = true;
                    } else {
                        qCInfo(lcTeardown) << "Unmounted:" << mp;
                        QDir().rmdir(mp);
                    }
                    ++m_current;
                    unmountNext();
                });

        m_process.start(QStringLiteral("fusermount"),
                        { QStringLiteral("-u"), mp });
    }

    PipelineContext *m_context;
    QProcess         m_process;
    QStringList      m_mountPoints;
    int              m_current { 0 };
    bool             m_hadFailure { false };
};

} // namespace AVRunner

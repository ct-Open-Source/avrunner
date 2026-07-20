// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "orchestratorjob.h"
#include "scansession.h"

#include <QProcess>

namespace AVRunner {

/**
 * @brief Pipeline job that wraps a ScanSession update operation.
 *
 * Adapter between the job interface and ScanSession::startUpdate().
 * The UpdateJob does NOT own the ScanSession — it borrows it.
 */
class UpdateJob : public OrchestratorJob
{
    Q_OBJECT

public:
    explicit UpdateJob(ScanSession *session, QObject *parent = nullptr)
        : OrchestratorJob(parent)
        , m_session(session)
    {
        connect(m_session, &ScanSession::processFinished,
                this, &UpdateJob::onProcessFinished);
    }

    void start() override
    {
        setState(State::Running);
        m_session->startUpdate();
    }

    void stop() override
    {
        m_session->stop();
    }

    [[nodiscard]] QString name() const override
    {
        return m_session->profile().displayName;
    }

    [[nodiscard]] ScanSession *session() const { return m_session; }

private Q_SLOTS:
    void onProcessFinished(int exitCode, QProcess::ExitStatus exitStatus)
    {
        const bool success = (exitStatus == QProcess::NormalExit && exitCode == 0);
        setState(success ? State::Done : State::Failed);
        Q_EMIT finished(success);
    }

private:
    ScanSession *m_session;
};

} // namespace AVRunner

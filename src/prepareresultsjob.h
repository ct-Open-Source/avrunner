// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "orchestratorjob.h"

#include <KLocalizedString>

namespace AVRunner {

/**
 * @brief Trivial post-scan job representing the "Prepare results" step.
 *
 * Currently this job succeeds immediately — it exists so the checklist
 * shows a "Prepare results" step that maps 1:1 to a pipeline job.
 * Future work (HTML report generation, hash computation) can be added
 * here without changing the pipeline structure.
 */
class PrepareResultsJob : public OrchestratorJob
{
    Q_OBJECT

public:
    explicit PrepareResultsJob(QObject *parent = nullptr)
        : OrchestratorJob(parent) {}

    void start() override
    {
        setState(State::Done);
        Q_EMIT finished(true);
    }

    void stop() override
    {
        setState(State::Failed);
        Q_EMIT finished(false);
    }

    [[nodiscard]] QString name() const override
    {
        return {};  // Hidden from checklist — runs instantly.
    }
};

} // namespace AVRunner

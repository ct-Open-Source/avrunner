// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QElapsedTimer>
#include <QObject>
#include <QString>

namespace AVRunner {

/**
 * @brief Abstract base class for pipeline jobs.
 *
 * Each job represents a discrete step in the scan pipeline
 * (file count, scan, update, FUSE proxy setup/teardown, etc.).
 *
 * The pipeline runner drives jobs via start()/stop() and listens
 * to finished()/progressChanged() to update the checklist UI.
 */
class OrchestratorJob : public QObject
{
    Q_OBJECT

public:
    enum class State { Pending, Running, Done, Failed, Skipped };
    Q_ENUM(State)

    explicit OrchestratorJob(QObject *parent = nullptr)
        : QObject(parent) {}

    ~OrchestratorJob() override = default;

    /// Start the job.  Implementations must emit finished() when done.
    virtual void start() = 0;

    /// Request the job to stop.  Implementations should emit finished()
    /// after cleanup.
    virtual void stop() = 0;

    /// Human-readable name for checklist display (e.g. "Count files").
    [[nodiscard]] virtual QString name() const = 0;

    /// Optional detail text (e.g. "148 709 files").
    [[nodiscard]] virtual QString detail() const { return {}; }

    [[nodiscard]] State state() const { return m_state; }

    /// Elapsed time in milliseconds since the job started running.
    /// Returns -1 if the job hasn't started yet.
    [[nodiscard]] qint64 elapsedMs() const {
        return m_elapsed.isValid() ? m_elapsed.elapsed() : -1;
    }

Q_SIGNALS:
    /// Emitted when the job completes.  @p success is false on error
    /// or if the job was stopped by the user.
    void finished(bool success);

    /// Emitted to update the checklist detail text and any live
    /// status display while running.  Fired frequently (e.g. on each
    /// counter tick).  Do NOT route this to per-line UI sinks like
    /// the activity log — use activityNote() for those, so the log
    /// stays readable.
    void progressChanged(const QString &detail);

    /// Emitted at structural phase boundaries — once per phase, not
    /// per tick.  Examples: 'Starting source-FS walk', 'Hashing
    /// phase done, 8 234 excluded', 'Mount ready'.  Drives the
    /// activity log; does NOT need to drive any live counter
    /// display (progressChanged covers that).  Fine if a job emits
    /// no activity notes at all — its checklist row + final result
    /// is enough.
    void activityNote(const QString &note);

protected:
    void setState(State s) {
        m_state = s;
        if (s == State::Running)
            m_elapsed.start();
    }

private:
    friend class PipelineRunner;
    State m_state { State::Pending };
    QElapsedTimer m_elapsed;
};

} // namespace AVRunner

// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "config/scannerprofile.h"
#include "scanresult.h"

#include <QJsonObject>
#include <QObject>

#include <functional>

namespace AVRunner {

/**
 * @brief Accumulates OutputParser events into a ScanResult.
 *
 * Connect OutputParser::lineParsed() to ResultAggregator::onLineParsed().
 * Call beginScan() when a new process starts, endScan() when it finishes.
 *
 * The aggregator emits findingAdded() for each infected-file event so the
 * ResultModel can append rows incrementally without polling.
 */
class ResultAggregator : public QObject
{
    Q_OBJECT

public:
    explicit ResultAggregator(QObject *parent = nullptr);
    ~ResultAggregator() override;

    /// Set an optional path remapping function.  Called on every finding
    /// path before it enters the result.  Used to map FUSE proxy mount
    /// paths back to the original source paths.
    void setPathRemapper(std::function<QString(const QString &)> remapper) {
        m_pathRemapper = std::move(remapper);
    }

    /// Start a new scan result; discards any previous accumulation.
    void beginScan(const QString &scannerId,
                   const QString &scannerName,
                   const QString &targetPath = {});

    /// Mark the current result as finished.
    /// Use the State overload to distinguish Finished / Aborted / Crashed.
    void endScan(bool aborted = false);
    void endScan(ScanResult::State terminalState);

    /// Returns the current (possibly still running) result.
    [[nodiscard]] const ScanResult &result() const { return m_result; }

    /// True between beginScan() and endScan().
    [[nodiscard]] bool isActive() const { return m_result.isRunning(); }

Q_SIGNALS:
    /// Emitted when a new finding has been appended to result().
    /// Covers both Infected and Skipped types.
    void findingAdded(const AVRunner::ScanFinding &finding);

    /// Emitted when a resource warning has been added (low RAM/disk etc.).
    void warningAdded(const QString &message);

    /// Emitted when the "summary" record has been updated.
    void summaryUpdated(const AVRunner::ScanSummary &summary);

    /// Emitted by endScan() with the completed result.
    void scanFinished(const AVRunner::ScanResult &result);

public Q_SLOTS:
    /// Fed from OutputParser::lineParsed().
    void onLineParsed(const QString &rawLine, const QJsonObject &parsed);

    /// Record a resource warning (low RAM / disk) in the result.
    void addWarning(const QString &message);

    /// Set a pattern to identify sub-object file paths (e.g. ":base64").
    /// Findings whose file path contains a match are suppressed from the
    /// results table but still appear in the activity log.
    void setSubObjectPattern(const QString &pattern);

    /// Set regex patterns to extract version info from progress/message lines.
    /// Named captures used: "version", "engine", "vdb".
    void setVersionPattern(const QString &pattern);

    /// Set how file paths in scanner output are encoded.
    void setPathEncoding(ParserProfile::PathEncoding enc) { m_pathEncoding = enc; }

    /// Set signature names that should be reclassified as Skipped.
    void setSkipSignatures(const QStringList &sigs) { m_skipSignatures = sigs; }

    /// Scanner version strings captured from output.
    [[nodiscard]] QString scannerVersion() const { return m_scannerVersion; }
    [[nodiscard]] QString engineVersion()  const { return m_engineVersion; }
    [[nodiscard]] QString signatureDate()  const { return m_signatureDate; }

private:
    /// Decode a file path according to the configured PathEncoding.
    [[nodiscard]] QString decodePath(const QString &raw) const;

    /// Decode and remap a file path (FUSE proxy → original).
    [[nodiscard]] QString decodeAndRemapPath(const QString &raw) const {
        QString path = decodePath(raw);
        if (m_pathRemapper)
            path = m_pathRemapper(path);
        return path;
    }

    ScanResult m_result;
    QString    m_subObjectPattern;
    QString    m_versionPattern;
    QString    m_scannerVersion;
    QString    m_engineVersion;
    std::function<QString(const QString &)> m_pathRemapper;
    QString    m_signatureDate;
    ParserProfile::PathEncoding m_pathEncoding { ParserProfile::PathEncoding::Plain };
    QStringList m_skipSignatures;
};

} // namespace AVRunner

// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "config/scannerprofile.h"

#include <QJsonObject>
#include <QObject>
#include <QRegularExpression>

namespace AVRunner {

/**
 * @brief Parses raw text lines from a subprocess into structured QJsonObjects.
 *
 * Each line is tested against the patterns defined in a ParserProfile.
 * The resulting JSON object has the shape:
 *
 *   {
 *     "type":      "infected" | "summary" | "error" | "progress" | "raw",
 *     "raw":       "<original line>",
 *     // type-specific keys:
 *     "file":      "<path>",          // infected
 *     "signature": "<name>",          // infected
 *     "count":     <number>,          // summary
 *     "message":   "<text>"           // error / progress
 *   }
 *
 * Lines that match no pattern are emitted with type "raw".
 */
class OutputParser : public QObject
{
    Q_OBJECT

public:
    explicit OutputParser(QObject *parent = nullptr);

    /// Replace the active parser profile (recompiles regexes).
    void setProfile(const ParserProfile &profile);
    [[nodiscard]] ParserProfile profile() const { return m_profile; }

    /// Parse one text line and return a JSON object.
    [[nodiscard]] QJsonObject parseLine(const QString &line) const;

Q_SIGNALS:
    /// Emitted for every parsed line together with its JSON representation.
    void lineParsed(const QString &rawLine, const QJsonObject &parsed);

public Q_SLOTS:
    /// Convenience slot: calls parseLine() and emits lineParsed().
    void feedLine(const QString &line);

    /// Emit any buffered (open) multi-line record.  Call when the input
    /// stream ends so a trailing record that wasn't terminated by a
    /// boundary line is not lost.  No-op in single-line mode.
    void flush();

private:
    void compileRegexes();
    void flushRecord();

    ParserProfile       m_profile;
    QRegularExpression  m_reInfected;
    QRegularExpression  m_reSummary;
    QRegularExpression  m_reError;
    QRegularExpression  m_reProgress;

    // Multi-line record state (active when m_reRecordStart is non-empty).
    QRegularExpression  m_reRecordStart;
    QRegularExpression  m_reRecordBoundary;
    QRegularExpression  m_reRecordFile;
    QRegularExpression  m_reRecordSignature;
    QStringList         m_recordLines;
    QJsonObject         m_recordHeader;   ///< named captures of the start line
    bool                m_recordOpen { false };
};

} // namespace AVRunner

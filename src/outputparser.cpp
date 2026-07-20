// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "outputparser.h"

#include <QJsonObject>
#include <QRegularExpressionMatch>

namespace AVRunner {

// ── helpers ───────────────────────────────────────────────────────────────────

static QRegularExpression compileOrEmpty(const QString &pattern)
{
    if (pattern.isEmpty())
        return QRegularExpression();

    QRegularExpression re(pattern,
        QRegularExpression::UseUnicodePropertiesOption);

    if (!re.isValid()) {
        qWarning("OutputParser: invalid regex pattern '%s': %s",
            qPrintable(pattern),
            qPrintable(re.errorString()));
        return QRegularExpression();
    }
    return re;
}

// Qt doesn't support Python-style (?P<name>…) directly,
// but QRegularExpression uses (?<name>…). We convert on load.
static QString normalizeNamedGroups(const QString &pattern)
{
    QString p = pattern;
    p.replace(QRegularExpression(QStringLiteral("\\(\\?P<")),
              QStringLiteral("(?<"));
    return p;
}

// ── OutputParser ──────────────────────────────────────────────────────────────

OutputParser::OutputParser(QObject *parent)
    : QObject(parent)
{}

void OutputParser::setProfile(const ParserProfile &profile)
{
    m_profile = profile;
    compileRegexes();
}

void OutputParser::compileRegexes()
{
    m_reInfected = compileOrEmpty(normalizeNamedGroups(m_profile.infectedPattern));
    m_reSummary  = compileOrEmpty(normalizeNamedGroups(m_profile.summaryPattern));
    m_reError    = compileOrEmpty(normalizeNamedGroups(m_profile.errorPattern));
    m_reProgress = compileOrEmpty(normalizeNamedGroups(m_profile.progressPattern));

    m_reRecordStart     = compileOrEmpty(normalizeNamedGroups(m_profile.recordStartPattern));
    m_reRecordBoundary  = compileOrEmpty(normalizeNamedGroups(m_profile.recordBoundaryPattern));
    m_reRecordFile      = compileOrEmpty(normalizeNamedGroups(m_profile.recordFilePattern));
    m_reRecordSignature = compileOrEmpty(normalizeNamedGroups(m_profile.recordSignaturePattern));
}

QJsonObject OutputParser::parseLine(const QString &line) const
{
    QJsonObject obj;
    obj[QStringLiteral("raw")] = line;

    // Helper lambda: try a regex, return named captures as QJsonObject extras.
    auto tryMatch = [&](const QRegularExpression &re,
                        const QString &type) -> bool {
        if (!re.isValid() || re.pattern().isEmpty())
            return false;
        const QRegularExpressionMatch m = re.match(line);
        if (!m.hasMatch())
            return false;
        obj[QStringLiteral("type")] = type;
        // Copy all named capture groups into the JSON object.
        for (const QString &name : re.namedCaptureGroups()) {
            if (name.isEmpty()) continue;
            const QString val = m.captured(name);
            if (!val.isNull())
                obj[name] = val;
        }
        return true;
    };

    if (tryMatch(m_reInfected, QStringLiteral("infected"))) return obj;
    if (tryMatch(m_reSummary,  QStringLiteral("summary")))  return obj;
    if (tryMatch(m_reError,    QStringLiteral("error")))    return obj;
    if (tryMatch(m_reProgress, QStringLiteral("progress"))) return obj;

    obj[QStringLiteral("type")] = QStringLiteral("raw");
    return obj;
}

void OutputParser::feedLine(const QString &line)
{
    // Single-line mode (classic): no multi-line record configured.
    if (m_reRecordStart.pattern().isEmpty()) {
        Q_EMIT lineParsed(line, parseLine(line));
        return;
    }

    // Multi-line mode: a finding spans a header line plus continuation
    // lines.  A line matching recordStartPattern opens a new record; the
    // following non-boundary lines are absorbed into it; a boundary line
    // (a new top-level log entry) or the next start line closes it.
    const QRegularExpressionMatch start = m_reRecordStart.match(line);
    if (start.hasMatch()) {
        flushRecord();                       // close a previous record, if any
        m_recordOpen   = true;
        m_recordLines  = QStringList{ line };
        m_recordHeader = QJsonObject();
        for (const QString &name : m_reRecordStart.namedCaptureGroups()) {
            if (name.isEmpty()) continue;
            const QString val = start.captured(name);
            if (!val.isNull())
                m_recordHeader[name] = val;
        }
        return;
    }

    const bool isBoundary =
        !m_reRecordBoundary.pattern().isEmpty()
        && m_reRecordBoundary.match(line).hasMatch();

    if (m_recordOpen && !isBoundary) {
        m_recordLines << line;               // continuation of the open record
        return;
    }

    // Boundary line or a line outside any record: close the record (if open)
    // and route this line through the normal single-line path.
    flushRecord();
    Q_EMIT lineParsed(line, parseLine(line));
}

void OutputParser::flushRecord()
{
    if (!m_recordOpen)
        return;
    m_recordOpen = false;

    const QString block = m_recordLines.join(QLatin1Char('\n'));
    m_recordLines.clear();

    QJsonObject obj = m_recordHeader;        // carry header captures
    m_recordHeader = QJsonObject();
    obj[QStringLiteral("raw")]  = block;
    obj[QStringLiteral("type")] = QStringLiteral("infected");

    // Extract fields from the whole block.
    auto extract = [&](const QRegularExpression &re) {
        if (re.pattern().isEmpty() || !re.isValid())
            return;
        const QRegularExpressionMatch m = re.match(block);
        if (!m.hasMatch())
            return;
        for (const QString &name : re.namedCaptureGroups()) {
            if (name.isEmpty()) continue;
            const QString val = m.captured(name);
            if (!val.isNull())
                obj[name] = val;
        }
    };
    extract(m_reRecordFile);
    extract(m_reRecordSignature);

    // Without a file we can't attribute the block to anything; downgrade it
    // to a raw log line rather than emitting a fileless "infected" event.
    if (obj.value(QStringLiteral("file")).toString().isEmpty())
        obj[QStringLiteral("type")] = QStringLiteral("raw");

    Q_EMIT lineParsed(block, obj);
}

void OutputParser::flush()
{
    flushRecord();
}

} // namespace AVRunner

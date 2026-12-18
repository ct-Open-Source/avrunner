// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "logview.h"

#include <KLocalizedString>

#include <QDateTime>
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFileInfo>
#include <QPalette>
#include <QRegularExpression>
#include <QScrollBar>
#include <QtEnvironmentVariables>
#include <QTextCharFormat>
#include <QTextCursor>

#include <utility>

namespace AVRunner {

namespace {
// Debug escape hatch (sibling of AVRUNNER_DISABLE_HASHING / AVRUNNER_LOG_FILE_LIST):
// when AVRUNNER_PERSIST_VERBOSE is set, the per-scanner log files
// (/var/log/avrunner/avrunner-<id>.log) also receive the verbose per-file
// lines that are normally kept GUI-only — i.e. the written log then mirrors
// what the log view shows.  Off by default so the on-disk logs stay compact.
// Evaluated (and logged) once.
bool persistVerboseToFile()
{
    static const bool on = [] {
        const bool v = qEnvironmentVariableIsSet("AVRUNNER_PERSIST_VERBOSE");
        if (v)
            qInfo("AVRUNNER_PERSIST_VERBOSE is set — verbose lines will also be "
                  "written to the per-scanner log files");
        return v;
    }();
    return on;
}
} // namespace

LogView::LogView(QWidget *parent)
    : QPlainTextEdit(parent)
{
    setReadOnly(true);
    setLineWrapMode(QPlainTextEdit::NoWrap);
    setMaximumBlockCount(m_maxLines);   // Qt handles truncation from the top

    // Monospace font for log readability.
    QFont f = font();
    f.setFamily(QStringLiteral("Monospace"));
    f.setFixedPitch(true);
    f.setPointSize(9);
    setFont(f);

    // Batched rendering: coalesce bursts of incoming lines into one
    // document update per interval instead of one per line.
    m_flushTimer.setSingleShot(true);
    m_flushTimer.setInterval(kFlushIntervalMs);
    connect(&m_flushTimer, &QTimer::timeout, this, &LogView::flushPending);
    m_progressClock.start();

    // Populate the colour set and the legend tooltip based on the
    // current palette (light vs. dark theme).  Re-evaluated when the
    // palette changes — see changeEvent().
    chooseColoursForPalette();
}

LogView::~LogView()
{
    closeScanLog();
}

void LogView::openScanLog(const QString &scannerId)
{
    closeScanLog();
    m_lastFileLine.clear();
    m_fileRepeatCount = 0;

    // Prefer /var/log/avrunner/ — fall back to /tmp on live systems where
    // /var/log may be read-only.  Mirrors the main log in main.cpp.
    QString logDir = QStringLiteral("/var/log/avrunner");
    if (!QDir().mkpath(logDir) || !QFileInfo(logDir).isWritable())
        logDir = QStringLiteral("/tmp");

    QString safe = scannerId;
    safe.replace(QRegularExpression(QStringLiteral("[^A-Za-z0-9._-]")),
                 QStringLiteral("_"));
    if (safe.isEmpty())
        safe = QStringLiteral("scanner");

    const QString path = logDir + QStringLiteral("/avrunner-") + safe
                       + QStringLiteral(".log");
    const QString prev = path + QStringLiteral(".1");

    // Keep one previous run, like the main log.
    QFile::remove(prev);
    QFile::rename(path, prev);

    m_scanLog = std::fopen(path.toLocal8Bit().constData(), "w");
    if (m_scanLog) {
        const QByteArray ts =
            QDateTime::currentDateTime().toString(Qt::ISODate).toUtf8();
        std::fprintf(m_scanLog,
                     "# avrunner scanner activity log (%s) started %s\n",
                     safe.toLocal8Bit().constData(), ts.constData());
        std::fflush(m_scanLog);
    }
}

void LogView::closeScanLog()
{
    if (m_scanLog) {
        // Flush a trailing run of suppressed repeats before closing.
        if (m_fileRepeatCount > 0)
            writeScanLogRaw(QStringLiteral("    \u2026 (repeated %1 more times)")
                                .arg(m_fileRepeatCount));
        std::fclose(m_scanLog);
        m_scanLog = nullptr;
    }
    m_lastFileLine.clear();
    m_fileRepeatCount = 0;
}

void LogView::writeScanLogRaw(const QString &plain)
{
    if (!m_scanLog)
        return;
    const QByteArray line = plain.toUtf8();
    std::fprintf(m_scanLog, "%s\n", line.constData());
    std::fflush(m_scanLog);
}

void LogView::writeScanLog(const QString &plain)
{
    if (!m_scanLog)
        return;

    // Dedup consecutive identical lines, mirroring the GUI log: a run of the
    // same line collapses to one line plus a "(repeated N more times)" note,
    // so e.g. "Detected: 1" emitted per finding doesn't fill the file.  No
    // per-line timestamp — it would defeat this comparison and adds little to
    // a scanner detail log; the start time is in the file header.
    if (plain == m_lastFileLine) {
        ++m_fileRepeatCount;
        return;
    }
    if (m_fileRepeatCount > 0) {
        writeScanLogRaw(QStringLiteral("    \u2026 (repeated %1 more times)")
                            .arg(m_fileRepeatCount));
        m_fileRepeatCount = 0;
    }
    m_lastFileLine = plain;
    writeScanLogRaw(plain);
}

void LogView::chooseColoursForPalette()
{
    // QPalette::Base is the background colour for text-editor widgets;
    // that is exactly what QPlainTextEdit paints, so it's the right
    // reference point to decide whether we're on a light or dark theme.
    // (QPalette::Window would be the window chrome, which under Breeze
    // can differ from the editor background.)
    const bool dark = palette().color(QPalette::Base).lightness() < 128;

    if (dark) {
        m_colours.infected = QStringLiteral("#ff5252");  // lighter red
        m_colours.error    = QStringLiteral("#ffab40");  // lighter orange
        m_colours.progress = QStringLiteral("#9e9e9e");  // medium grey
        m_colours.system   = QStringLiteral("#64b5f6");  // lighter blue
        m_colours.summary  = QStringLiteral("#4dd0e1");  // lighter teal
    } else {
        m_colours.infected = QStringLiteral("#cc0000");  // saturated red
        m_colours.error    = QStringLiteral("#e65c00");  // dark orange
        m_colours.progress = QStringLiteral("#888888");  // mid grey
        m_colours.system   = QStringLiteral("#1565c0");  // darker blue
        m_colours.summary  = QStringLiteral("#00838f");  // dark teal
    }

    // Rebuild the legend tooltip with the current palette's colours so
    // that the swatches in the tooltip match what the user actually
    // sees in the log lines below.
    setToolTip(i18nc(
        "Colour legend for the activity log",
        "<p><b>Colours in this log:</b></p>"
        "<p><span style=\"color:%1;font-weight:bold;\">Red, bold</span>"
        " — infected file detected<br>"
        "<span style=\"color:%2;\">Orange</span>"
        " — scanner error<br>"
        "<b>Bold</b> — scanner summary line<br>"
        "<span style=\"color:%3;font-style:italic;\">Grey, italic</span>"
        " — progress message<br>"
        "<span style=\"color:%4;\">Blue</span>"
        " — AVRunner status message<br>"
        "<span style=\"color:%5;\">Teal</span>"
        " — AVRunner end-of-scan summary<br>"
        "Plain text — other scanner output</p>",
        m_colours.infected, m_colours.error, m_colours.progress,
        m_colours.system, m_colours.summary));
}

void LogView::changeEvent(QEvent *event)
{
    QPlainTextEdit::changeEvent(event);
    // KDE palette switch (light <-> dark, accent change, …) sends
    // PaletteChange or ThemeChange.  Re-pick our colour set and rebuild
    // the legend tooltip so newly-appended lines match the new theme.
    // Existing lines in the buffer keep their old inline colours —
    // re-rendering the whole document is possible but not worth the
    // complexity for a runtime theme switch.
    if (event->type() == QEvent::PaletteChange
        || event->type() == QEvent::ThemeChange) {
        chooseColoursForPalette();
    }
}

void LogView::setMaxLineCount(int maxLines)
{
    m_maxLines = maxLines;
    setMaximumBlockCount(maxLines > 0 ? maxLines : 0);
}

// ── slots ─────────────────────────────────────────────────────────────────────

void LogView::appendRaw(const QString &line)
{
    // No-pattern scanner output: low volume without verbose, a per-file flood
    // with it.  Persist only when not verbose (verbose stays GUI-only) — unless
    // AVRUNNER_PERSIST_VERBOSE forces the flood into the file for debugging.
    if (!m_fileVerbose || persistVerboseToFile())
        writeScanLog(line);
    appendFormattedLine(line.toHtmlEscaped());
}

void LogView::appendSystemLine(const QString &line)
{
    // Blue marks AVRunner-originated messages (lifecycle, status,
    // health-check) so the user can tell them apart from scanner
    // output at a glance.  The exact blue is picked by
    // chooseColoursForPalette() to stay readable on both light and
    // dark themes; not bold/italic to keep visual weight similar to
    // a normal output line.
    const QString html =
        QStringLiteral("<span style=\"color:%1;\">%2</span>")
            .arg(m_colours.system, line.toHtmlEscaped());
    writeScanLog(line);
    appendFormattedLine(html);
}

void LogView::appendSummaryLine(const QString &line)
{
    // Teal marks the end-of-scan summary block: same 'AVRunner
    // originated' visual family as the blue system-line, but a
    // distinct accent so the final summary is recognisable as a
    // closing artefact rather than a moment-by-moment status update.
    const QString html =
        QStringLiteral("<span style=\"color:%1;\">%2</span>")
            .arg(m_colours.summary, line.toHtmlEscaped());
    writeScanLog(line);
    appendFormattedLine(html);
}

void LogView::appendParsed(const QString &rawLine, const QJsonObject &parsed)
{
    const QString type = parsed.value(QStringLiteral("type")).toString();
    const QString escaped = rawLine.toHtmlEscaped();
    QString html;

    if (type == QLatin1String("infected")) {
        // Red + bold for infections – most important feedback.
        html = QStringLiteral("<span style=\"color:%1;font-weight:bold;\">%2</span>")
                   .arg(m_colours.infected, escaped);
    } else if (type == QLatin1String("error")) {
        html = QStringLiteral("<span style=\"color:%1;\">%2</span>")
                   .arg(m_colours.error, escaped);
    } else if (type == QLatin1String("summary")) {
        html = QStringLiteral("<span style=\"font-weight:bold;\">%1</span>").arg(escaped);
    } else if (type == QLatin1String("progress")) {
        // Per-file progress chatter floods the log on large scans.  Keep
        // at most one progress line per interval; the progress bar (driven
        // by the file monitor) reflects real-time movement regardless.
        if (m_progressClock.isValid()
            && m_progressClock.elapsed() < kProgressMinIntervalMs)
            return;
        m_progressClock.restart();
        html = QStringLiteral("<span style=\"color:%1;font-style:italic;\">%2</span>")
                   .arg(m_colours.progress, escaped);
    } else {
        html = escaped;
    }

    // Persist the "verbose-off" view: always keep the diagnostic spine
    // (infected / error / summary / other), but exclude the per-file chatter
    // that only the GUI should carry — raw lines (verbose-only), and progress
    // lines while verbose is on.  Progress reaching this point is already
    // sampled by the gate above, so non-verbose progress stays bounded.
    // AVRUNNER_PERSIST_VERBOSE overrides the exclusion for debugging, so the
    // written log then mirrors the view.
    if (persistVerboseToFile()
        || (type != QLatin1String("raw")
            && !(m_fileVerbose && type == QLatin1String("progress")))) {
        writeScanLog(rawLine);
    }

    appendFormattedLine(html);
}

void LogView::clearLog()
{
    m_lastLine.clear();
    m_repeatCount = 0;
    m_pending.clear();
    m_flushTimer.stop();
    clear();
}

// ── private ───────────────────────────────────────────────────────────────────

void LogView::appendFormattedLine(const QString &html)
{
    // ── Deduplicate consecutive identical lines ──────────────────────────
    if (html == m_lastLine) {
        ++m_repeatCount;
        return;
    }

    // Flush a suppressed repeat count as its own line before the new one.
    if (m_repeatCount > 0) {
        m_pending.append(
            QStringLiteral("<span style=\"color:%1;font-style:italic;\">"
                           "  … (repeated %2 more times)</span>")
                .arg(m_colours.progress, QString::number(m_repeatCount)));
        m_repeatCount = 0;
    }

    m_lastLine = html;
    m_pending.append(html);

    // Bound the buffer even if a flush is delayed (e.g. while this tab is
    // hidden): lines beyond the document cap would be truncated by
    // setMaximumBlockCount the moment they are inserted anyway.
    if (m_maxLines > 0 && m_pending.size() > m_maxLines)
        m_pending = m_pending.mid(m_pending.size() - m_maxLines);

    if (!m_flushTimer.isActive())
        m_flushTimer.start();
}

void LogView::flushPending()
{
    if (m_pending.isEmpty())
        return;

    // Capture scroll state once for the whole batch.
    const bool atBottom = isScrolledToBottom();
    const int  hpos     = horizontalScrollBar()->value();

    QTextCursor cursor = textCursor();
    cursor.movePosition(QTextCursor::End);

    bool needSeparator = !document()->isEmpty();
    for (const QString &html : std::as_const(m_pending)) {
        if (needSeparator)
            cursor.insertText(QStringLiteral("\n"));
        cursor.insertHtml(html);
        needSeparator = true;
    }
    m_pending.clear();

    // Preserve the user's horizontal scroll (setTextCursor would shift it),
    // and only follow the tail if the view was already at the bottom.  Done
    // once per flush instead of once per line — that is the whole point.
    setTextCursor(cursor);
    horizontalScrollBar()->setValue(hpos);
    if (atBottom)
        verticalScrollBar()->setValue(verticalScrollBar()->maximum());
}

bool LogView::isScrolledToBottom() const
{
    const QScrollBar *sb = verticalScrollBar();
    return sb->value() >= sb->maximum() - 4; // small tolerance
}

} // namespace AVRunner

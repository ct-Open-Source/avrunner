// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QElapsedTimer>
#include <QJsonObject>
#include <QPlainTextEdit>
#include <QStringList>
#include <QTimer>

#include <cstdio>   // std::FILE

QT_FORWARD_DECLARE_CLASS(QEvent)

namespace AVRunner {

/**
 * @brief Scrolling log widget that colour-codes scanner output lines.
 *
 * Lines fall into two families with distinct colour treatments:
 *
 * **Scanner output** (from the running scanner process):
 *   infected  -> red / bold
 *   error     -> orange
 *   summary   -> bold
 *   progress  -> grey italic
 *   raw       -> default colour
 *
 * **AVRunner system messages** (status announcements, lifecycle events,
 * health-check results — anything written by avrunner itself, not by
 * the scanner):
 *   system    -> blue
 *   summary   -> teal (the end-of-scan summary block)
 *
 * The families are kept visually distinct so the user can tell at a
 * glance which messages came from the scanner and which from avrunner.
 *
 * The widget appends HTML fragments so that existing content is preserved.
 * Auto-scroll follows new lines unless the user has manually scrolled up.
 */
class LogView : public QPlainTextEdit
{
    Q_OBJECT

public:
    explicit LogView(QWidget *parent = nullptr);
    ~LogView() override;

    /// Maximum number of lines kept in the buffer (0 = unlimited).
    void setMaxLineCount(int maxLines);
    [[nodiscard]] int maxLineCount() const { return m_maxLines; }

    /// Start persisting this scanner's activity protocol to
    /// /var/log/avrunner/avrunner-<scannerId>.log (fallback /tmp).  Rotates
    /// the previous run's file to .log.1, like the main log.  Call at scan
    /// start.  The persisted stream is the "verbose-off" view: the low-volume
    /// diagnostic spine is always written, but the high-volume per-file
    /// chatter (raw / progress lines) is kept out of the file when verbose is
    /// on — it stays in the GUI only — so the file can't blow up RAM-backed
    /// storage on a live system.
    void openScanLog(const QString &scannerId);

    /// Stop persisting and close the file (also done on destruction).
    void closeScanLog();

    /// Whether the current scan runs with verbose logging.  Controls whether
    /// per-file chatter is excluded from the persisted file (see openScanLog).
    void setFileVerbose(bool verbose) { m_fileVerbose = verbose; }

public Q_SLOTS:
    /// Append a plain raw line (default theme colour).  Used for
    /// scanner-process output that didn't match any parser pattern.
    void appendRaw(const QString &line);

    /// Append a structured line using colour from parsed["type"].
    /// Used for scanner-process output classified by OutputParser.
    void appendParsed(const QString &rawLine, const QJsonObject &parsed);

    /// Append an AVRunner-originated message (lifecycle, status,
    /// health-check etc.) rendered in blue so the user can tell it
    /// apart from scanner output.
    void appendSystemLine(const QString &line);

    /// Append a line of AVRunner's end-of-scan summary block (the
    /// report layout, the 'Result: …' line, the framing rules).
    /// Rendered in teal — distinct from the regular system-line
    /// blue, so the user can visually separate the moment-by-moment
    /// status messages from the final summary block.
    void appendSummaryLine(const QString &line);

    /// Clear the log.
    void clearLog();

private:
    void appendFormattedLine(const QString &html);
    [[nodiscard]] bool isScrolledToBottom() const;

    /// Write one plain-text line to the per-scanner activity file, if open.
    /// Consecutive identical lines are collapsed (dedup), mirroring the GUI
    /// log; no per-line timestamp.  Flushed immediately so a crash keeps the
    /// tail.
    void writeScanLog(const QString &plain);

    /// Write @p plain to the scan-log file verbatim (no dedup), flushed.
    /// Used by writeScanLog and to flush a trailing repeat count.
    void writeScanLogRaw(const QString &plain);

    /// Render all buffered lines into the document in a single pass.
    void flushPending();

    /// Hex colour strings, picked once at construction based on whether
    /// the palette base (the text-editor background) is light or dark.
    /// Each entry is what gets dropped into a CSS color: value, so they
    /// include the leading '#'.  Re-evaluated on a palette change (KDE
    /// theme switch at runtime) via changeEvent() — see the .cpp.
    struct ColourSet {
        QString infected;
        QString error;
        QString progress;
        QString system;
        QString summary;
    };
    ColourSet m_colours;
    void chooseColoursForPalette();   ///< (Re)populate m_colours + tooltip.

protected:
    void changeEvent(QEvent *event) override;

private:
    int m_maxLines { 50000 };
    QString m_lastLine;     ///< Last appended line (for dedup)
    int     m_repeatCount { 0 }; ///< Consecutive repeats suppressed

    // Per-scanner activity log file (the "verbose-off" view; see openScanLog).
    std::FILE *m_scanLog     { nullptr };
    bool       m_fileVerbose { false };
    QString    m_lastFileLine;            ///< Last line written (for dedup)
    int        m_fileRepeatCount { 0 };   ///< Consecutive repeats suppressed

    // Batched rendering: incoming lines are buffered and flushed to the
    // document in one pass on a short timer, so a fast scanner emitting
    // thousands of lines per second does not stall the GUI thread with a
    // per-line cursor/scroll/repaint cycle.
    QStringList m_pending;
    QTimer      m_flushTimer;
    static constexpr int kFlushIntervalMs = 80;

    // Progress lines (per-file chatter) are sampled: at most one is kept
    // per interval, since the user reads findings and summaries, not every
    // "scanned X" line.  The progress *bar* is driven separately and is
    // unaffected.
    QElapsedTimer m_progressClock;
    static constexpr int kProgressMinIntervalMs = 150;
};

} // namespace AVRunner

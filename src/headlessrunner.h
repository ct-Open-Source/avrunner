// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include "config/avconfig.h"
#include "config/scanoptions.h"
#include "scanorchestrator.h"
#include "scansession.h"

#include <QCoreApplication>
#include <QObject>
#include <QStringList>

namespace AVRunner {

/**
 * @brief Runs a scan from the command line without any GUI.
 *
 * Uses QCoreApplication (no display server required).  All scans —
 * single or multi — run through the ScanOrchestrator pipeline.
 *
 * Exit codes:
 *   0  Clean (no threats found)
 *   1  Threats found
 *   2  Scanner error (crash, non-zero exit, stall)
 *   3  Configuration error (unknown scanner, no targets, etc.)
 *
 * Usage:
 *   avrunner --headless --scanner ClamAV --target /mnt/win
 *   avrunner --headless --scanner ClamAV --target /mnt/win --json
 *   avrunner --headless --scanner ClamAV --target /mnt/win --update-first
 *   avrunner --headless --all-scanners --target /mnt/win --update-first
 */
class HeadlessRunner : public QObject
{
    Q_OBJECT

public:
    /// Exit codes for headless mode.
    enum ExitCode {
        Clean       = 0,
        Infected    = 1,
        ScanError   = 2,
        ConfigError = 3,
    };

    explicit HeadlessRunner(QObject *parent = nullptr);

    /// Parse command-line arguments and run.  Calls QCoreApplication::exit()
    /// when done; the caller should return app.exec().
    void run();

    /// Print usage information to stdout.
    static void printUsage();

    /// Check whether --headless is present in raw argc/argv.
    static bool isHeadlessRequested(int argc, char *argv[]);

    /// Check whether --debug is present in raw argc/argv.  Enables this app's
    /// internal avrunner.* diagnostic logging on stderr (otherwise hidden in
    /// headless mode).  Read in main() before the event loop starts.
    static bool isDebugRequested(int argc, char *argv[]);

private Q_SLOTS:
    void onLineParsed(const QString &rawLine, const QJsonObject &parsed);

private:
    void setupOrchestrator();
    void startUpdates();
    void startScans();
    void finish(int exitCode);
    void printReportText(const ScanReport &report, const ScanResult &result);

    /// Build ScanOptions with CLI overrides applied.
    [[nodiscard]] ScanOptions buildOptions() const;

    AVConfig       m_config;
    ScanOrchestrator *m_orchestrator { nullptr };

    // ── CLI options ───────────────────────────────────────────────────────
    QStringList    m_scannerIds;
    QStringList    m_targets;
    QString        m_jsonOutputPath;
    QString        m_htmlOutputPath;
    bool           m_quiet        { false };
    bool           m_showProgress { false };
    bool           m_configFromRc { false };
    bool           m_updateFirst  { false };
    bool           m_verbose      { false };
    bool           m_allScanners  { false };
    bool           m_sequential   { true };
    ScanOptions    m_optionOverrides;
    bool           m_elevatedSet    { false };
    bool           m_verboseSet     { false };
    bool           m_maxFileSizeSet { false };
    bool           m_archivesSet    { false };
    bool           m_puaSet         { false };
    bool           m_exposeAdsSet   { false };
    bool           m_dedupSet       { false };
    bool           m_skipFuseSet    { false };
};

} // namespace AVRunner

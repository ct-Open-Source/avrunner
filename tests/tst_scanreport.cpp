// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Unit tests for ScanReport::verdict().
//
// Covers the three-stage outcome assessment introduced when ESET
// odscan returning 100 was incorrectly reported as Clean.

#include "scanresult.h"

#include <QTest>

using namespace AVRunner;

namespace {

ScanReport baseReport()
{
    ScanReport r;
    r.state             = ScanResult::State::Finished;
    r.exitCode          = 0;
    r.exitCodeInfected  = 50;     // matches ESET; never collides with 0
    r.preCountFiles     = 100;
    r.scannerScanned    = 100;
    r.fileMonitorCount  = 100;    // observed accesses — drives coverage
    r.coverageThreshold = 90;     // 90% — same as the runtime default
    return r;
}

} // namespace

class TestScanReport : public QObject
{
    Q_OBJECT

private Q_SLOTS:

    // ── Verdict::Ok ────────────────────────────────────────────────────────

    void verdict_cleanRun_isOk()
    {
        const auto r = baseReport();
        QCOMPARE(r.verdict(), ScanReport::Verdict::Ok);
    }

    void verdict_threatsFoundWithCorrectExitCode_isOk()
    {
        auto r = baseReport();
        r.exitCode = 50;  // matches exitCodeInfected
        r.avrunnerInfected = 3;
        QCOMPARE(r.verdict(), ScanReport::Verdict::Ok);
    }

    // ── Verdict::Failed ────────────────────────────────────────────────────

    void verdict_crash_isFailed()
    {
        auto r = baseReport();
        r.state = ScanResult::State::Crashed;
        QCOMPARE(r.verdict(), ScanReport::Verdict::Failed);
    }

    void verdict_userAbort_isFailed()
    {
        auto r = baseReport();
        r.state = ScanResult::State::Aborted;
        QCOMPARE(r.verdict(), ScanReport::Verdict::Failed);
    }

    void verdict_unexpectedExitCode_isFailed()
    {
        // The bug that prompted this whole feature: ESET odscan
        // returning 100 (= error) used to be reported as Clean
        // because state == Finished and avrunnerInfected == 0.
        auto r = baseReport();
        r.exitCode = 100;
        r.scannerScanned = -1;          // odscan didn't get to summary
        r.fileMonitorCount = -1;        // filemon saw nothing either
        QCOMPARE(r.verdict(), ScanReport::Verdict::Failed);
    }

    void verdict_zeroFilesScanned_isFailed()
    {
        // Scanner exited cleanly but didn't actually scan anything.
        // This is the milder cousin of the ESET-100 case: exit code
        // is 0 but bestScannedCount() == 0.
        auto r = baseReport();
        r.scannerScanned = 0;
        QCOMPARE(r.verdict(), ScanReport::Verdict::Failed);
    }

    // ── Partial-scan exit codes (e.g. ESET odscan 10) ──────────────────────

    void verdict_partialExitCode_isWarning()
    {
        // ESET odscan 10 = "some files could not be scanned".  The scan ran
        // and covered files, so this is a coverage warning, not a failure.
        auto r = baseReport();
        r.exitCode = 10;
        r.partialExitCodes = { 10 };
        QCOMPARE(r.verdict(), ScanReport::Verdict::Warning);
    }

    void verdict_partialExitCodeNotDeclared_isFailed()
    {
        // Without declaring 10 as a partial code, it's an unexpected exit
        // and must still fail — the leniency is opt-in per scanner.
        auto r = baseReport();
        r.exitCode = 10;
        // partialExitCodes left empty
        QCOMPARE(r.verdict(), ScanReport::Verdict::Failed);
    }

    void verdict_partialExitCodeButZeroScanned_isFailed()
    {
        // Exit 10 but nothing was scanned: the "some files skipped" story
        // doesn't hold when *no* file was scanned — still a failure.
        auto r = baseReport();
        r.exitCode = 10;
        r.partialExitCodes = { 10 };
        r.scannerScanned   = 0;
        r.fileMonitorCount = 0;
        QCOMPARE(r.verdict(), ScanReport::Verdict::Failed);
    }

    void threatsFound_partialExitCode_isFalse()
    {
        // Exit 10 ("may be threats") is not itself a detection signal.
        auto r = baseReport();
        r.exitCode = 10;
        r.partialExitCodes = { 10 };
        QVERIFY(!r.threatsFound());
    }

    // ── Verdict::Warning ───────────────────────────────────────────────────

    void verdict_lowCoverage_isWarning()
    {
        auto r = baseReport();
        r.fileMonitorCount = 50;        // observed 50 of 100 = 50% — below 90%
        QCOMPARE(r.verdict(), ScanReport::Verdict::Warning);
    }

    void verdict_coverageAtThreshold_isOk()
    {
        auto r = baseReport();
        r.fileMonitorCount = 90;        // 90 of 100 = exactly at threshold
        // hasCoverageWarning uses strict < (less than threshold)
        // so 90% is still OK.
        QCOMPARE(r.verdict(), ScanReport::Verdict::Ok);
    }

    void verdict_lowScannerSelfReportDoesNotTriggerCoverage()
    {
        // Regression: a scanner whose self-reported count is far below the
        // pre-count must NOT trigger a coverage warning as long as the
        // file monitor observed full coverage.  This is the IKARUS case:
        // it reports an archive as one "file scanned" while fanotify sees
        // every member accessed.  Coverage follows the monitor, not the
        // self-report.
        auto r = baseReport();
        r.scannerScanned   = 1;         // archive collapses to 1 in the summary
        r.fileMonitorCount = 100;       // but all 100 files were accessed
        QCOMPARE(r.hasCoverageWarning(), false);
        QCOMPARE(r.verdict(), ScanReport::Verdict::Ok);
    }

    // ── Layering: exitCode is checked before coverage ──────────────────────

    void verdict_unexpectedExitCodeBeatsCoverage()
    {
        // Bad exit code + low coverage — exit code wins, verdict
        // is Failed, not Warning.
        auto r = baseReport();
        r.exitCode = 100;
        r.fileMonitorCount = 50;        // would otherwise be Warning
        QCOMPARE(r.verdict(), ScanReport::Verdict::Failed);
    }

    // ── exitCodeInfected handling ──────────────────────────────────────────

    void verdict_profileWithoutExitCodeInfected_treats0AsOk()
    {
        // If a profile didn't set ExitCodeInfected, the field stays
        // at -1.  Exit code 0 must still be Ok in that case.
        auto r = baseReport();
        r.exitCodeInfected = -1;
        QCOMPARE(r.verdict(), ScanReport::Verdict::Ok);
    }

    void verdict_profileWithoutExitCodeInfected_treatsNonZeroAsFailed()
    {
        // No exitCodeInfected configured, scanner returns nonzero
        // → conservatively assume failure rather than success.
        auto r = baseReport();
        r.exitCodeInfected = -1;
        r.exitCode = 1;
        QCOMPARE(r.verdict(), ScanReport::Verdict::Failed);
    }

    // ── threatsFound() ─────────────────────────────────────────────────────
    // Regression: IKARUS without '-v' emits no per-file "detected:" lines,
    // only a summary "N files infected" and exit code 1. The verdict must
    // not read "Clean" just because avrunnerInfected is 0.

    void threats_perFileDetections()
    {
        auto r = baseReport();
        r.avrunnerInfected = 2;
        QVERIFY(r.threatsFound());
    }

    void threats_scannerSummaryCountOnly()
    {
        // The log12.txt case: no per-file lines, summary says 13 infected,
        // exit code matches exitCodeInfected.
        auto r = baseReport();
        r.avrunnerInfected = 0;
        r.scannerInfected  = 13;
        r.exitCode         = r.exitCodeInfected;  // 50
        QVERIFY(r.threatsFound());
        QCOMPARE(r.verdict(), ScanReport::Verdict::Ok);  // a found-threats run is still a completed scan
    }

    void threats_infectedExitCodeOnly()
    {
        // Neither side reported a count, but the scanner's infected exit
        // code fired.
        auto r = baseReport();
        r.avrunnerInfected = 0;
        r.scannerInfected  = -1;
        r.exitCode         = r.exitCodeInfected;
        QVERIFY(r.threatsFound());
    }

    void threats_cleanRunIsNotFlagged()
    {
        auto r = baseReport();   // exitCode 0, scannerInfected -1, avrunnerInfected 0
        QVERIFY(!r.threatsFound());
    }

    void threats_scannerReportsZeroInfectedIsNotFlagged()
    {
        // Scanner explicitly reported 0 infected — not a threat.
        auto r = baseReport();
        r.scannerInfected = 0;
        QVERIFY(!r.threatsFound());
    }

    void threats_noExitCodeInfectedProfileIgnoresExitCodeSignal()
    {
        // Profile has no infected exit code; a clean exit (0) must not be
        // misread as a threat via the exit-code branch.
        auto r = baseReport();
        r.exitCodeInfected = -1;
        r.exitCode         = 0;
        QVERIFY(!r.threatsFound());
    }
};

QTEST_MAIN(TestScanReport)
#include "tst_scanreport.moc"

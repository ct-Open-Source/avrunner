// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include <QtTest>
#include "outputparser.h"
#include "resultaggregator.h"

using namespace AVRunner;

// ── helpers ───────────────────────────────────────────────────────────────────

static ParserProfile clamAVProfile()
{
    ParserProfile p;
    p.id              = QStringLiteral("clamav");
    p.infectedPattern = QStringLiteral(R"(^(?P<file>.+): (?P<signature>.+) FOUND$)");
    p.summaryPattern  = QStringLiteral(R"(^Infected files: (?P<count>\d+)$)");
    p.errorPattern    = QStringLiteral(R"(^(?P<message>ERROR:.+)$)");
    return p;
}

// Mirrors packaging/scanners/THOR.conf: record-mode finding parsing plus the
// progress/version patterns that lift the program and signature-DB versions
// out of THOR's startup log lines.
static ParserProfile thorProfile()
{
    ParserProfile p;
    p.id                     = QStringLiteral("thor");
    p.recordStartPattern     = QStringLiteral(R"(^(?P<status>Alert|Warning|Notice)\s+.*\bSCORE:\s*(?P<score>\d+)\s*$)");
    p.recordBoundaryPattern  = QStringLiteral(R"(^(?:Info|Notice|Warning|Alert|Error|Debug)\b)");
    p.recordFilePattern      = QStringLiteral(R"(\bFILE:\s*(?P<file>.+?)\s+(?:EXT|TYPE|SIZE):)");
    p.recordSignaturePattern = QStringLiteral(R"(\bRULENAME_1:\s*(?P<signature>\S+))");
    p.progressPattern        = QStringLiteral(R"(^Info\s+(?:Scanning (?P<file>.+)|(?P<message>Thor Version: .+|Signature Database: .+))$)");
    p.versionPattern         = QStringLiteral(R"(^(?:Thor Version: (?P<version>\S+)|Signature Database: (?P<vdb>\S+))$)");
    p.suppressUnmatched      = true;
    return p;
}

/**
 * Convenience: feed a list of raw lines through an OutputParser connected
 * to an aggregator, as if they came from a real subprocess.
 */
static void feedLines(OutputParser &parser,
                      ResultAggregator &agg,
                      const QStringList &lines)
{
    QObject::connect(&parser, &OutputParser::lineParsed,
                     &agg,   &ResultAggregator::onLineParsed,
                     Qt::UniqueConnection);
    for (const QString &line : lines)
        parser.feedLine(line);
}

// ── Test class ────────────────────────────────────────────────────────────────

class TestResultAggregator : public QObject
{
    Q_OBJECT

private Q_SLOTS:

    void initTestCase()
    {
        qRegisterMetaType<AVRunner::ScanFinding>("AVRunner::ScanFinding");
        qRegisterMetaType<AVRunner::ScanSummary>("AVRunner::ScanSummary");
        qRegisterMetaType<AVRunner::ScanResult>("AVRunner::ScanResult");
    }

    // ── Lifecycle ─────────────────────────────────────────────────────────

    void initialState_notActive()
    {
        ResultAggregator agg;
        QVERIFY(!agg.isActive());
    }

    void beginScan_becomesActive()
    {
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("ClamAV"), QStringLiteral("ClamAV"),
                      QStringLiteral("/mnt/win"));
        QVERIFY(agg.isActive());
        QCOMPARE(agg.result().state, ScanResult::State::Running);
    }

    void endScan_finished_notActive()
    {
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("ClamAV"), QStringLiteral("ClamAV"));
        agg.endScan(false);
        QVERIFY(!agg.isActive());
        QCOMPARE(agg.result().state, ScanResult::State::Finished);
    }

    void endScan_aborted_stateAborted()
    {
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("ClamAV"), QStringLiteral("ClamAV"));
        agg.endScan(true);
        QCOMPARE(agg.result().state, ScanResult::State::Aborted);
    }

    void beginScan_resetsFindings()
    {
        OutputParser parser;
        parser.setProfile(clamAVProfile());
        ResultAggregator agg;

        agg.beginScan(QStringLiteral("ClamAV"), QStringLiteral("ClamAV"));
        feedLines(parser, agg, {QStringLiteral("/evil.exe: Trojan.A FOUND")});
        QCOMPARE(agg.result().findings.size(), 1);

        // Second run must start clean.
        agg.beginScan(QStringLiteral("ClamAV"), QStringLiteral("ClamAV"));
        QCOMPARE(agg.result().findings.size(), 0);
    }

    // ── Metadata ──────────────────────────────────────────────────────────

    void beginScan_storesMetadata()
    {
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("clamav"), QStringLiteral("ClamAV"),
                      QStringLiteral("/mnt/windows"));
        QCOMPARE(agg.result().scannerId,   QStringLiteral("clamav"));
        QCOMPARE(agg.result().scannerName, QStringLiteral("ClamAV"));
        QCOMPARE(agg.result().targetPath,  QStringLiteral("/mnt/windows"));
        QVERIFY(agg.result().startedAt.isValid());
    }

    void endScan_setsFinishedAt()
    {
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("x"), QStringLiteral("X"));
        const QDateTime before = QDateTime::currentDateTime();
        agg.endScan(false);
        QVERIFY(agg.result().finishedAt >= before);
    }

    // ── Version / signature DB ────────────────────────────────────────────

    void thor_versionAndVdbFromScanOutput()
    {
        OutputParser parser;
        parser.setProfile(thorProfile());
        ResultAggregator agg;
        agg.setVersionPattern(thorProfile().versionPattern);
        agg.beginScan(QStringLiteral("THOR"), QStringLiteral("THOR Lite"));

        // THOR prints these informational lines at the start of a scan.
        feedLines(parser, agg, {
            QStringLiteral("Info Thor Version: 10.7.30"),
            QStringLiteral("Info Signature Database: 1.260610.134255"),
            QStringLiteral("Info Scanning /run/x/avtests RECURSIVE"),
        });

        QCOMPARE(agg.scannerVersion(), QStringLiteral("10.7.30"));
        QCOMPARE(agg.signatureDate(), QStringLiteral("1.260610.134255"));
    }

    // ── Infected findings ─────────────────────────────────────────────────

    void infected_singleFinding_appendedCorrectly()
    {
        OutputParser parser;
        parser.setProfile(clamAVProfile());
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("clamav"), QStringLiteral("ClamAV"));

        feedLines(parser, agg,
            {QStringLiteral("/home/user/bad.exe: Win.Trojan.Agent FOUND")});

        QCOMPARE(agg.result().findings.size(), 1);
        const ScanFinding &f = agg.result().findings.first();
        QCOMPARE(f.file,      QStringLiteral("/home/user/bad.exe"));
        QCOMPARE(f.signature, QStringLiteral("Win.Trojan.Agent"));
    }

    void infected_multipleFindingsAccumulate()
    {
        OutputParser parser;
        parser.setProfile(clamAVProfile());
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("clamav"), QStringLiteral("ClamAV"));

        feedLines(parser, agg, {
            QStringLiteral("/a.exe: Mal.A FOUND"),
            QStringLiteral("/b.exe: Mal.B FOUND"),
            QStringLiteral("/c.exe: Mal.C FOUND"),
        });

        QCOMPARE(agg.result().findings.size(), 3);
        QCOMPARE(agg.result().findings.at(0).signature, QStringLiteral("Mal.A"));
        QCOMPARE(agg.result().findings.at(1).signature, QStringLiteral("Mal.B"));
        QCOMPARE(agg.result().findings.at(2).signature, QStringLiteral("Mal.C"));
    }

    void infected_cleanScanHasNoFindings()
    {
        OutputParser parser;
        parser.setProfile(clamAVProfile());
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("clamav"), QStringLiteral("ClamAV"));

        feedLines(parser, agg, {
            QStringLiteral("/home/user/document.pdf: OK"),
            QStringLiteral("Infected files: 0"),
        });

        QCOMPARE(agg.result().findings.size(), 0);
        QVERIFY(!agg.result().hasFindings());
    }

    // ── Signal: findingAdded ──────────────────────────────────────────────

    void signal_findingAdded_emittedPerInfectedLine()
    {
        OutputParser parser;
        parser.setProfile(clamAVProfile());
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("clamav"), QStringLiteral("ClamAV"));

        QSignalSpy spy(&agg, &ResultAggregator::findingAdded);
        QVERIFY(spy.isValid());

        feedLines(parser, agg, {
            QStringLiteral("/a.exe: Mal.A FOUND"),
            QStringLiteral("/b.exe: Mal.B FOUND"),
        });

        QCOMPARE(spy.count(), 2);
        const auto f0 = qvariant_cast<ScanFinding>(spy.at(0).at(0));
        QCOMPARE(f0.file, QStringLiteral("/a.exe"));
    }

    void signal_findingAdded_notEmittedForCleanLines()
    {
        OutputParser parser;
        parser.setProfile(clamAVProfile());
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("clamav"), QStringLiteral("ClamAV"));

        QSignalSpy spy(&agg, &ResultAggregator::findingAdded);

        feedLines(parser, agg, {
            QStringLiteral("/ok.pdf: OK"),
            QStringLiteral("Some log line"),
        });

        QCOMPARE(spy.count(), 0);
    }

    // ── Summary ───────────────────────────────────────────────────────────

    void summary_infectedCount_parsed()
    {
        OutputParser parser;
        parser.setProfile(clamAVProfile());
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("clamav"), QStringLiteral("ClamAV"));

        feedLines(parser, agg, {QStringLiteral("Infected files: 7")});

        QCOMPARE(agg.result().summary.infectedCount, 7);
    }

    void summary_rawTextStored()
    {
        OutputParser parser;
        parser.setProfile(clamAVProfile());
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("clamav"), QStringLiteral("ClamAV"));

        feedLines(parser, agg, {QStringLiteral("Infected files: 2")});

        QVERIFY(agg.result().summary.rawText.contains(
            QLatin1String("Infected files: 2")));
    }

    void signal_summaryUpdated_emitted()
    {
        OutputParser parser;
        parser.setProfile(clamAVProfile());
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("clamav"), QStringLiteral("ClamAV"));

        QSignalSpy spy(&agg, &ResultAggregator::summaryUpdated);
        QVERIFY(spy.isValid());

        feedLines(parser, agg, {QStringLiteral("Infected files: 0")});

        QCOMPARE(spy.count(), 1);
    }

    // ── Errors ────────────────────────────────────────────────────────────

    void error_lineStoredInErrorList()
    {
        OutputParser parser;
        parser.setProfile(clamAVProfile());
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("clamav"), QStringLiteral("ClamAV"));

        feedLines(parser, agg,
            {QStringLiteral("ERROR: Can't open /secret: Permission denied")});

        // ClamAV errors have no file path → stored as system warnings
        QCOMPARE(agg.result().warnings.size(), 1);
        QVERIFY(agg.result().warnings.first().contains(
            QLatin1String("Permission denied")));
    }

    void signal_warningAdded_emitted_for_errors_without_file()
    {
        OutputParser parser;
        parser.setProfile(clamAVProfile());
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("clamav"), QStringLiteral("ClamAV"));

        // Errors without a file path (e.g. ClamAV "ERROR: ...") become
        // system warnings, not Skipped findings.
        QSignalSpy spy(&agg, &ResultAggregator::warningAdded);
        QVERIFY(spy.isValid());

        feedLines(parser, agg,
            {QStringLiteral("ERROR: Something went wrong")});

        QCOMPARE(spy.count(), 1);
    }

    void error_with_file_becomes_skipped_finding()
    {
        // Simulate a post-scan lslog line (ESET not-scanned):
        // The OutputParser emits type=error with file= and message= fields.
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("eset"), QStringLiteral("ESET"));

        QSignalSpy findingSpy(&agg, &ResultAggregator::findingAdded);
        QSignalSpy warningSpy(&agg, &ResultAggregator::warningAdded);
        QVERIFY(findingSpy.isValid());
        QVERIFY(warningSpy.isValid());

        // Feed a pre-parsed error with a file path directly.
        const QJsonObject parsed {
            { QStringLiteral("type"),    QStringLiteral("error") },
            { QStringLiteral("file"),    QStringLiteral("file:///tmp/test.zip") },
            { QStringLiteral("message"), QStringLiteral("Fehler - Datei ist passwortgeschützt") },
        };
        agg.onLineParsed(QStringLiteral("file:///tmp/test.zip\tFehler - Datei ist passwortgeschützt"),
                         parsed);

        // Must become a Skipped finding, not a warning.
        QCOMPARE(findingSpy.count(), 1);
        QCOMPARE(warningSpy.count(), 0);

        const auto f = qvariant_cast<ScanFinding>(findingSpy.at(0).at(0));
        QCOMPARE(f.type, ScanFinding::Type::Skipped);
        QCOMPARE(f.file, QStringLiteral("file:///tmp/test.zip"));
        QVERIFY(f.skipReason.contains(QLatin1String("passwortgesch")));
        QCOMPARE(agg.result().skippedCount(), 1);
        QCOMPARE(agg.result().infectedCount(), 0);
    }

    // ── Signal: scanFinished ──────────────────────────────────────────────

    void signal_scanFinished_emittedOnEndScan()
    {
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("clamav"), QStringLiteral("ClamAV"));

        QSignalSpy spy(&agg, &ResultAggregator::scanFinished);
        QVERIFY(spy.isValid());

        agg.endScan(false);

        QCOMPARE(spy.count(), 1);
        const auto result = qvariant_cast<ScanResult>(spy.at(0).at(0));
        QCOMPARE(result.state, ScanResult::State::Finished);
    }

    void signal_scanFinished_containsAllFindings()
    {
        OutputParser parser;
        parser.setProfile(clamAVProfile());
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("clamav"), QStringLiteral("ClamAV"));

        feedLines(parser, agg, {
            QStringLiteral("/a.exe: Mal.A FOUND"),
            QStringLiteral("/b.exe: Mal.B FOUND"),
            QStringLiteral("Infected files: 2"),
        });

        QSignalSpy spy(&agg, &ResultAggregator::scanFinished);
        agg.endScan(false);

        const auto result = qvariant_cast<ScanResult>(spy.at(0).at(0));
        QCOMPARE(result.findings.size(), 2);
        QCOMPARE(result.summary.infectedCount, 2);
    }

    // ── Edge cases ────────────────────────────────────────────────────────

    void noBeginScan_linesAreIgnored()
    {
        // Feeding lines without beginScan must not crash.
        OutputParser parser;
        parser.setProfile(clamAVProfile());
        ResultAggregator agg;

        QSignalSpy spy(&agg, &ResultAggregator::findingAdded);
        connect(&parser, &OutputParser::lineParsed,
                &agg,   &ResultAggregator::onLineParsed);

        parser.feedLine(QStringLiteral("/evil.exe: Trojan FOUND"));

        // Findings arrive but aggregator state stays at its default.
        // The important thing: no crash, and state is not Running.
        QVERIFY(!agg.isActive());
    }

    void realWorldClamAVOutput()
    {
        // Feed a realistic chunk of clamscan output and verify end state.
        OutputParser parser;
        parser.setProfile(clamAVProfile());
        ResultAggregator agg;
        agg.beginScan(QStringLiteral("clamav"), QStringLiteral("ClamAV"),
                      QStringLiteral("/mnt/windows"));

        feedLines(parser, agg, {
            QStringLiteral("/mnt/windows/Windows/explorer.exe: OK"),
            QStringLiteral("/mnt/windows/Users/Public/Downloads/crack.exe: PUA.Win.Packer.Upx FOUND"),
            QStringLiteral("/mnt/windows/Users/Public/Downloads/keygen.exe: Win.Trojan.Ramnit FOUND"),
            QStringLiteral("ERROR: Can't access /mnt/windows/pagefile.sys: Permission denied"),
            QStringLiteral("----------- SCAN SUMMARY -----------"),
            QStringLiteral("Infected files: 2"),
        });
        agg.endScan(false);

        const ScanResult &r = agg.result();
        QCOMPARE(r.findings.size(),       2);
        // ClamAV "ERROR: ..." has no file path → stored as warning
        QCOMPARE(r.warnings.size(),       1);
        QCOMPARE(r.summary.infectedCount, 2);
        QCOMPARE(r.state, ScanResult::State::Finished);
        QVERIFY(!r.hasFindings() == false); // has findings
    }

    // ── Sub-object filtering (IKARUS :base64) ─────────────────────────────
    void subObjectPattern_suppressesBase64Findings()
    {
        ParserProfile pp;
        pp.id              = QStringLiteral("ikarus");
        pp.infectedPattern = QStringLiteral(R"(^(?P<file>.+) - detected: (?P<signature>.+)$)");
        pp.errorPattern    = QStringLiteral(R"(^(?P<file>/.+) - (?P<message>(?!detected: ).+)$)");
        pp.subObjectPattern = QStringLiteral(":base64");

        OutputParser parser;
        parser.setProfile(pp);

        ResultAggregator agg;
        agg.setSubObjectPattern(pp.subObjectPattern);
        agg.beginScan(QStringLiteral("IKARUS"),
                       QStringLiteral("IKARUS cmd.scan"));

        QSignalSpy spy(&agg, &ResultAggregator::findingAdded);

        feedLines(parser, agg, {
            // Container finding – should appear in results
            QStringLiteral("/mnt/win/mail.eml - detected: Trojan.Generic"),
            // Sub-object finding – should be suppressed
            QStringLiteral("/mnt/win/mail.eml\":base64:unnamed - detected: Trojan.Generic"),
            // Another sub-object variant
            QStringLiteral("/mnt/win/archive.zip\":base64 - detected: EICAR-Test-File"),
            // Regular finding – should appear
            QStringLiteral("/mnt/win/evil.exe - detected: Trojan.Ransom"),
            // Sub-object error – should be suppressed
            QStringLiteral("/mnt/win/doc.pdf\":base64:unnamed - file too big"),
        });
        agg.endScan(false);

        const ScanResult &r = agg.result();
        // Only the two real-file findings should be in the table
        QCOMPARE(r.findings.size(), 2);
        QCOMPARE(r.findings.at(0).file, QStringLiteral("/mnt/win/mail.eml"));
        QCOMPARE(r.findings.at(1).file, QStringLiteral("/mnt/win/evil.exe"));
        // All 5 lines should have triggered lineParsed (visible in log)
        QCOMPARE(spy.size(), 2);  // only non-sub-object findings emitted
    }

    // Regression: a real ADS finding must never be dropped as a "sub-object".
    // The proxy marks ADS as "<carrier>:<stream>:" (trailing colon); the
    // aggregator exempts that marker, so even a stream literally named
    // "base64" survives, while a genuine ":base64" archive member is still
    // suppressed.
    void subObjectPattern_keepsAdsStreamFindings()
    {
        ParserProfile pp;
        pp.id              = QStringLiteral("ikarus");
        pp.infectedPattern = QStringLiteral(
            R"(^(?P<file>.+?) - Signature \d+ '(?P<signature>[^']+)' found\s*$)");
        pp.subObjectPattern = QStringLiteral(":base64");

        OutputParser parser;
        parser.setProfile(pp);

        ResultAggregator agg;
        agg.setSubObjectPattern(pp.subObjectPattern);
        agg.beginScan(QStringLiteral("IKARUS"),
                       QStringLiteral("IKARUS cmd.scan"));

        feedLines(parser, agg, {
            // EICAR hidden in an ADS stream (path has literal colons) — KEEP
            QStringLiteral("/mnt/multi.txt:stream2: - Signature 462103 'EICAR-Test-File' found"),
            // ADS on a file that merely happens to be named like an archive — KEEP
            QStringLiteral("/mnt/archive.zip:hidden_eicar: - Signature 462103 'EICAR-Test-File' found"),
            // ADS whose stream is literally named "base64" — KEEP (the
            // trailing-colon marker beats the ":base64" substring).
            QStringLiteral("/mnt/sneaky.txt:base64: - Signature 462103 'EICAR-Test-File' found"),
            // A genuine Base64 sub-object (no trailing colon) — SUPPRESS
            QStringLiteral("/mnt/mail.eml:base64:unnamed - Signature 462103 'EICAR-Test-File' found"),
        });
        agg.endScan(false);

        const ScanResult &r = agg.result();
        QCOMPARE(r.findings.size(), 3);
        QCOMPARE(r.findings.at(0).file, QStringLiteral("/mnt/multi.txt:stream2:"));
        QCOMPARE(r.findings.at(1).file, QStringLiteral("/mnt/archive.zip:hidden_eicar:"));
        QCOMPARE(r.findings.at(2).file, QStringLiteral("/mnt/sneaky.txt:base64:"));
    }
};

QTEST_GUILESS_MAIN(TestResultAggregator)
#include "tst_resultaggregator.moc"

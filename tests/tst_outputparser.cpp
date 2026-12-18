// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include <QtTest>
#include "outputparser.h"

using namespace AVRunner;

// ── helpers ───────────────────────────────────────────────────────────────────

static ParserProfile makeClamAVProfile()
{
    ParserProfile p;
    p.id              = QStringLiteral("clamav");
    // Python-style named groups – the parser must convert these.
    p.infectedPattern = QStringLiteral(
        R"(^(?P<file>.+): (?P<signature>.+) FOUND$)");
    p.summaryPattern  = QStringLiteral(
        R"(^Infected files: (?P<count>\d+)$)");
    p.errorPattern    = QStringLiteral(
        R"(^(?P<message>ERROR:.+)$)");
    p.progressPattern = QStringLiteral(
        R"(^(?P<message>[\w/].*\.ldb.*loaded)$)");
    return p;
}

static ParserProfile makeIkarusProfile()
{
    // Mirrors packaging/scanners/IKARUS.conf with KConfig escaping already
    // resolved (so a single backslash here equals the doubled \\ in the .conf).
    ParserProfile p;
    p.id              = QStringLiteral("ikarus");
    p.infectedPattern = QStringLiteral(
        R"(^(?P<file>.+?) - (?:[A-Za-z][A-Za-z0-9-]* )?Signature \d+ '(?P<signature>[^']+)' found\s*$)");
    p.summaryPattern  = QStringLiteral(
        R"(^\s*(?:(?P<scanned>\d+) files? scanned|(?P<count>\d+) files? infected|\(\d+ files? contained (?P<items>\d+) items?, \d+ infected\))$)");
    p.errorPattern    = QStringLiteral(
        R"(^(?P<file>/.+) - (?P<message>file too big|File is protected.*|unable to open.*|Error.*)$)");
    p.progressPattern = QStringLiteral(
        R"(^(?P<message>IKARUS - T3SCAN.*|Engine version:.*|VDB:.*)$)");
    return p;
}

static ParserProfile makeWithSecureProfile()
{
    // Mirrors packaging/scanners/WithSecure.conf with KConfig escaping
    // resolved (a single backslash here equals the doubled \\ in the .conf).
    ParserProfile p;
    p.id              = QStringLiteral("withsecure");
    p.infectedPattern = QStringLiteral(
        R"(^(?P<file>.+): result=(?:infected|pua) infection=(?P<signature>.+)$)");
    p.summaryPattern  = QStringLiteral(
        R"(^(?:(?P<scanned>\d+) files? scanned|(?P<count>\d+) files? infected)$)");
    p.errorPattern    = QStringLiteral(
        R"(^fsanalyze: failed to process '(?P<file>.+)' \(Code: \d+, Explanation: (?P<message>.+)\)$)");
    p.progressPattern = QStringLiteral(
        R"(^(?P<message>Engine versions:.*)$)");
    return p;
}

static ParserProfile makeThorProfile()
{
    // Mirrors packaging/scanners/THOR.conf with KConfig escaping resolved
    // (a single backslash here equals the doubled \\ in the .conf).
    ParserProfile p;
    p.id = QStringLiteral("thor");
    p.recordStartPattern = QStringLiteral(
        R"(^(?P<status>Alert|Warning|Notice)\s+.*\bSCORE:\s*(?P<score>\d+)\s*$)");
    p.recordBoundaryPattern = QStringLiteral(
        R"(^(?:Info|Notice|Warning|Alert|Error|Debug)\b)");
    p.recordFilePattern = QStringLiteral(
        R"(\bFILE:\s*(?P<file>.+?)\s+(?:EXT|TYPE|SIZE):)");
    p.recordSignaturePattern = QStringLiteral(
        R"(\bRULENAME_1:\s*(?P<signature>\S+))");
    return p;
}

// ── Test class ────────────────────────────────────────────────────────────────

class TestOutputParser : public QObject
{
    Q_OBJECT

private Q_SLOTS:

    // ── Profile management ────────────────────────────────────────────────

    void defaultProfile_rawForEverything()
    {
        // With no profile set, every line must come back as type "raw".
        OutputParser parser;
        const QJsonObject result = parser.parseLine(
            QStringLiteral("/etc/passwd: Eicar-Test-Signature FOUND"));
        QCOMPARE(result.value(QStringLiteral("type")).toString(),
                 QStringLiteral("raw"));
    }

    void setProfile_recompilesRegexes()
    {
        OutputParser parser;
        parser.setProfile(makeClamAVProfile());
        // After setting a valid profile the same line must be classified.
        const QJsonObject result = parser.parseLine(
            QStringLiteral("/etc/passwd: Eicar-Test-Signature FOUND"));
        QCOMPARE(result.value(QStringLiteral("type")).toString(),
                 QStringLiteral("infected"));
    }

    // ── Multi-line records (THOR Lite) ────────────────────────────────────

    void multiline_thorEicarBlock()
    {
        OutputParser parser;
        parser.setProfile(makeThorProfile());

        QSignalSpy spy(&parser, &OutputParser::lineParsed);

        // A real THOR finding block (EICAR), header + continuation lines,
        // terminated by the next top-level "Info" line.
        parser.feedLine(QStringLiteral("Notice Suspicious file found SCORE: 40"));
        parser.feedLine(QStringLiteral(
            "FILE: /run/avrunner/x/avtests/eicar.com EXT: .com TYPE: UNKNOWN"));
        parser.feedLine(QStringLiteral("SIZE: 68"));
        parser.feedLine(QStringLiteral("MD5: 44d88612fea8a8f36de82e1278abb02f"));
        parser.feedLine(QStringLiteral(
            "REASON_1: YARA rule SUSP_Just_EICAR / Just an EICAR test file "
            "SUBSCORE_1: 40 RULENAME_1: SUSP_Just_EICAR AUTHOR_1: Florian Roth"));
        parser.feedLine(QStringLiteral("REASONS_COUNT: 1"));
        parser.feedLine(QStringLiteral("Info Finished module SCANNED_ELEMENTS: 3"));

        // Find the synthesized "infected" event among the emitted lines.
        QJsonObject found;
        for (const QList<QVariant> &args : spy) {
            const QJsonObject o = args.at(1).toJsonObject();
            if (o.value(QStringLiteral("type")).toString()
                    == QLatin1String("infected")) {
                found = o;
                break;
            }
        }

        QVERIFY(!found.isEmpty());
        QCOMPARE(found.value(QStringLiteral("file")).toString(),
                 QStringLiteral("/run/avrunner/x/avtests/eicar.com"));
        QCOMPARE(found.value(QStringLiteral("signature")).toString(),
                 QStringLiteral("SUSP_Just_EICAR"));
        QCOMPARE(found.value(QStringLiteral("status")).toString(),
                 QStringLiteral("Notice"));
    }

    void multiline_noiseBeforeAndBetweenRecordsIsNotInfected()
    {
        OutputParser parser;
        parser.setProfile(makeThorProfile());

        QSignalSpy spy(&parser, &OutputParser::lineParsed);

        // License/info Notices and Info lines must not be mistaken for finds.
        parser.feedLine(QStringLiteral(
            "Notice This THOR Lite license permits non-commercial use only."));
        parser.feedLine(QStringLiteral("Info Scanning /mnt/x RECURSIVE"));
        parser.feedLine(QStringLiteral(
            "Error Could not create ThorDB table PATH: /var/lib/thor/x"));

        int infected = 0;
        for (const QList<QVariant> &args : spy) {
            if (args.at(1).toJsonObject().value(QStringLiteral("type")).toString()
                    == QLatin1String("infected"))
                ++infected;
        }
        QCOMPARE(infected, 0);
    }

    void multiline_flushEmitsTrailingRecord()
    {
        // A record not followed by a boundary line is emitted on flush().
        OutputParser parser;
        parser.setProfile(makeThorProfile());

        QSignalSpy spy(&parser, &OutputParser::lineParsed);

        parser.feedLine(QStringLiteral("Warning Malware file found SCORE: 100"));
        parser.feedLine(QStringLiteral(
            "FILE: /mnt/x/evil.exe EXT: .exe TYPE: EXE"));
        parser.feedLine(QStringLiteral(
            "REASON_1: YARA rule MAL_Generic RULENAME_1: MAL_Generic"));
        parser.feedLine(QStringLiteral("REASONS_COUNT: 1"));
        // No trailing Info line — the record is still open until flush().
        parser.flush();

        QJsonObject found;
        for (const QList<QVariant> &args : spy) {
            const QJsonObject o = args.at(1).toJsonObject();
            if (o.value(QStringLiteral("type")).toString()
                    == QLatin1String("infected")) {
                found = o;
                break;
            }
        }
        QVERIFY(!found.isEmpty());
        QCOMPARE(found.value(QStringLiteral("file")).toString(),
                 QStringLiteral("/mnt/x/evil.exe"));
        QCOMPARE(found.value(QStringLiteral("signature")).toString(),
                 QStringLiteral("MAL_Generic"));
        QCOMPARE(found.value(QStringLiteral("status")).toString(),
                 QStringLiteral("Warning"));
    }

    // ── Infected lines ────────────────────────────────────────────────────

    void infected_simpleFile()
    {
        OutputParser parser;
        parser.setProfile(makeClamAVProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("/home/user/evil.exe: Win.Malware.Agent FOUND"));

        QCOMPARE(r[QStringLiteral("type")].toString(),      QStringLiteral("infected"));
        QCOMPARE(r[QStringLiteral("file")].toString(),      QStringLiteral("/home/user/evil.exe"));
        QCOMPARE(r[QStringLiteral("signature")].toString(), QStringLiteral("Win.Malware.Agent"));
        QCOMPARE(r[QStringLiteral("raw")].toString(),
                 QStringLiteral("/home/user/evil.exe: Win.Malware.Agent FOUND"));
    }

    void infected_pathWithSpaces()
    {
        OutputParser parser;
        parser.setProfile(makeClamAVProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("/mnt/win/Program Files/bad file.exe: Trojan.Generic FOUND"));

        QCOMPARE(r[QStringLiteral("type")].toString(),      QStringLiteral("infected"));
        QCOMPARE(r[QStringLiteral("file")].toString(),
                 QStringLiteral("/mnt/win/Program Files/bad file.exe"));
        QCOMPARE(r[QStringLiteral("signature")].toString(), QStringLiteral("Trojan.Generic"));
    }

    void infected_pathWithColonInFilename()
    {
        // NTFS alternate data streams produce paths like file.exe:Zone.Identifier
        OutputParser parser;
        parser.setProfile(makeClamAVProfile());

        // The greedy .+ in the file group should grab everything up to ": <sig> FOUND"
        const QJsonObject r = parser.parseLine(
            QStringLiteral("/mnt/win/doc.docx:Zone.Identifier: Heuristic.OLE2.ContainsMacros FOUND"));

        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("infected"));
        QVERIFY(!r[QStringLiteral("file")].toString().isEmpty());
        QVERIFY(!r[QStringLiteral("signature")].toString().isEmpty());
    }

    void notInfected_cleanLine()
    {
        OutputParser parser;
        parser.setProfile(makeClamAVProfile());

        // "OK" lines must not match the infected pattern.
        const QJsonObject r = parser.parseLine(
            QStringLiteral("/home/user/document.pdf: OK"));

        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("raw"));
    }

    // ── Summary lines ─────────────────────────────────────────────────────

    void summary_infectedCount()
    {
        OutputParser parser;
        parser.setProfile(makeClamAVProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("Infected files: 3"));

        QCOMPARE(r[QStringLiteral("type")].toString(),  QStringLiteral("summary"));
        QCOMPARE(r[QStringLiteral("count")].toString(), QStringLiteral("3"));
    }

    void summary_zeroInfected()
    {
        OutputParser parser;
        parser.setProfile(makeClamAVProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("Infected files: 0"));

        QCOMPARE(r[QStringLiteral("type")].toString(),  QStringLiteral("summary"));
        QCOMPARE(r[QStringLiteral("count")].toString(), QStringLiteral("0"));
    }

    void summary_doesNotMatchInfectedLine()
    {
        OutputParser parser;
        parser.setProfile(makeClamAVProfile());

        // An infected file line must not be misclassified as summary.
        const QJsonObject r = parser.parseLine(
            QStringLiteral("/bad.exe: Eicar FOUND"));

        QVERIFY(r[QStringLiteral("type")].toString() != QLatin1String("summary"));
    }

    // ── IKARUS detection lines (real t3scan format) ────────────────────────
    // t3scan reports "<path> - Signature <n> '<name>' found" (+ trailing
    // padding), NOT "<path> - detected: <sig>".  Regression: with the wrong
    // pattern these fell through to type=raw and were suppressed from the
    // activity log (and never reached the findings table).

    void ikarusDetection_normalFile()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("/tmp/peter.txt - Signature 462103 'EICAR-Test-File' found     "));

        QCOMPARE(r[QStringLiteral("type")].toString(),      QStringLiteral("infected"));
        QCOMPARE(r[QStringLiteral("file")].toString(),      QStringLiteral("/tmp/peter.txt"));
        QCOMPARE(r[QStringLiteral("signature")].toString(), QStringLiteral("EICAR-Test-File"));
    }

    void ikarusDetection_adsStreamKeepsTrailingColon()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(QStringLiteral(
            "/mnt/archive.zip:hidden_eicar: - Signature 462103 'EICAR-Test-File' found"));

        QCOMPARE(r[QStringLiteral("type")].toString(),      QStringLiteral("infected"));
        // The ADS path (carrier:stream:) must be captured verbatim, colon and all.
        QCOMPARE(r[QStringLiteral("file")].toString(),
                 QStringLiteral("/mnt/archive.zip:hidden_eicar:"));
        QCOMPARE(r[QStringLiteral("signature")].toString(), QStringLiteral("EICAR-Test-File"));
    }

    void ikarusVerbose_byPatternLineIsNotInfected()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(QStringLiteral(
            "/mnt/archive.zip:hidden_eicar: - by pattern"));

        QVERIFY(r[QStringLiteral("type")].toString() != QStringLiteral("infected"));
    }

    // ── PUA / adware detection (IKARUS + WithSecure) ──────────────────────

    void ikarusDetection_puaAdware()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        // PUA/adware findings carry a category word before "Signature";
        // without the optional-word allowance these were parsed as raw.
        const QJsonObject r = parser.parseLine(QStringLiteral(
            "/tmp/x/PotentiallyUnwanted.exe - Adware Signature 6156084 "
            "'PUA.TESTFILE.AMTSO' found"));

        QCOMPARE(r[QStringLiteral("type")].toString(),      QStringLiteral("infected"));
        QCOMPARE(r[QStringLiteral("file")].toString(),
                 QStringLiteral("/tmp/x/PotentiallyUnwanted.exe"));
        QCOMPARE(r[QStringLiteral("signature")].toString(),
                 QStringLiteral("PUA.TESTFILE.AMTSO"));
    }

    void ikarusVerbose_byAdwarePatternLineIsNotInfected()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        // The secondary "- by <category> Pattern" line accompanies a PUA
        // finding but is not itself a finding (no Signature/quoted name).
        const QJsonObject r = parser.parseLine(QStringLiteral(
            "/tmp/x/PotentiallyUnwanted.exe - by Adware Pattern"));

        QVERIFY(r[QStringLiteral("type")].toString() != QStringLiteral("infected"));
    }

    void withsecureDetection_infected()
    {
        OutputParser parser;
        parser.setProfile(makeWithSecureProfile());

        const QJsonObject r = parser.parseLine(QStringLiteral(
            "/tmp/x/eicar.com: result=infected infection=EICAR_Test_File"));

        QCOMPARE(r[QStringLiteral("type")].toString(),      QStringLiteral("infected"));
        QCOMPARE(r[QStringLiteral("file")].toString(),
                 QStringLiteral("/tmp/x/eicar.com"));
        QCOMPARE(r[QStringLiteral("signature")].toString(),
                 QStringLiteral("EICAR_Test_File"));
    }

    void withsecureDetection_pua()
    {
        OutputParser parser;
        parser.setProfile(makeWithSecureProfile());

        // fsanalyze reports PUA as result=pua (vs result=infected); it must
        // still be surfaced as a finding, with the full detection name kept.
        const QJsonObject r = parser.parseLine(QStringLiteral(
            "/tmp/x/PotentiallyUnwanted.exe: result=pua "
            "infection=Application:W32/AMTSOPUATestfile.A"));

        QCOMPARE(r[QStringLiteral("type")].toString(),      QStringLiteral("infected"));
        QCOMPARE(r[QStringLiteral("file")].toString(),
                 QStringLiteral("/tmp/x/PotentiallyUnwanted.exe"));
        QCOMPARE(r[QStringLiteral("signature")].toString(),
                 QStringLiteral("Application:W32/AMTSOPUATestfile.A"));
    }

    void ikarusVerbose_statusLinesAreNotInfected()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        // Bare per-file header and indented CRC/SigType lines (verbose mode).
        for (const QString &line : {
                 QStringLiteral("/mnt/harmless.txt"),
                 QStringLiteral("    Time: 0.000 seconds  CRC64: 0xba68a441243cde95  ft: 2823:\"Text - ISO-8859-1\" classified: 0"),
                 QStringLiteral("    SigType: SIG_TEXT") }) {
            const QJsonObject r = parser.parseLine(line);
            QVERIFY2(r[QStringLiteral("type")].toString() != QStringLiteral("infected"),
                     qPrintable(line));
        }
    }

    // ── IKARUS end-of-scan summary block ───────────────────────────────────
    // t3scan prints an indented block; the scanned/infected counts live on
    // separate lines, each captured via alternation and merged downstream.

    void ikarusSummary_scannedCount()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("    1 file scanned"));

        QCOMPARE(r[QStringLiteral("type")].toString(),    QStringLiteral("summary"));
        QCOMPARE(r[QStringLiteral("scanned")].toString(), QStringLiteral("1"));
        QVERIFY(!r.contains(QStringLiteral("count")));   // only the scanned line
    }

    void ikarusSummary_pluralScannedCount()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("    42 files scanned"));

        QCOMPARE(r[QStringLiteral("type")].toString(),    QStringLiteral("summary"));
        QCOMPARE(r[QStringLiteral("scanned")].toString(), QStringLiteral("42"));
    }

    void ikarusSummary_infectedCount()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("    0 files infected"));

        QCOMPARE(r[QStringLiteral("type")].toString(),  QStringLiteral("summary"));
        QCOMPARE(r[QStringLiteral("count")].toString(), QStringLiteral("0"));
        QVERIFY(!r.contains(QStringLiteral("scanned")));
    }

    void ikarusSummary_containedItems()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        // Sub-object line of an archive scan: only the 'items' count is
        // captured; the surrounding file/infected numbers must not leak
        // into scanned/count.
        const QJsonObject r = parser.parseLine(
            QStringLiteral("      (3 files contained 57 items, 4 infected)"));

        QCOMPARE(r[QStringLiteral("type")].toString(),  QStringLiteral("summary"));
        QCOMPARE(r[QStringLiteral("items")].toString(), QStringLiteral("57"));
        QVERIFY(!r.contains(QStringLiteral("scanned")));
        QVERIFY(!r.contains(QStringLiteral("count")));
    }

    void ikarusSummary_ignoresTimeAndRuleLines()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QStringList nonSummary = {
            QStringLiteral("Summary:"),
            QStringLiteral("    Used time: 0:00.017"),
            QStringLiteral("  =========================================="),
        };
        for (const QString &line : nonSummary) {
            const QJsonObject r = parser.parseLine(line);
            QVERIFY2(r[QStringLiteral("type")].toString() != QLatin1String("summary"),
                     qPrintable(line));
        }
    }

    // ── Error lines ───────────────────────────────────────────────────────

    void error_standardErrorLine()
    {
        OutputParser parser;
        parser.setProfile(makeClamAVProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("ERROR: Can't open file /root/secret: Permission denied"));

        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("error"));
        QVERIFY(r[QStringLiteral("message")].toString().startsWith(
            QLatin1String("ERROR:")));
    }

    // ── Progress lines ────────────────────────────────────────────────────

    void progress_loadingDatabase()
    {
        OutputParser parser;
        parser.setProfile(makeClamAVProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("daily.ldb loaded"));

        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("progress"));
    }

    // ── Raw / unmatched lines ─────────────────────────────────────────────

    void raw_unrecognisedLine()
    {
        OutputParser parser;
        parser.setProfile(makeClamAVProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("LibClamAV Warning: some internal message"));

        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("raw"));
    }

    void raw_emptyLine()
    {
        OutputParser parser;
        parser.setProfile(makeClamAVProfile());

        const QJsonObject r = parser.parseLine(QString());

        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("raw"));
        QCOMPARE(r[QStringLiteral("raw")].toString(),  QString());
    }

    // ── Named-group conversion (?P<n>) → (?<n>) ──────────────────────────

    void namedGroups_pythonStyleConverted()
    {
        // Verify that Python-style (?P<name>…) groups are transparently
        // converted and the capture name appears in the output object.
        ParserProfile p;
        p.id              = QStringLiteral("test");
        p.infectedPattern = QStringLiteral(R"(^(?P<file>\S+): (?P<signature>\S+) FOUND$)");

        OutputParser parser;
        parser.setProfile(p);

        const QJsonObject r = parser.parseLine(
            QStringLiteral("/tmp/evil: Trojan.Test FOUND"));

        QCOMPARE(r[QStringLiteral("type")].toString(),      QStringLiteral("infected"));
        QCOMPARE(r[QStringLiteral("file")].toString(),      QStringLiteral("/tmp/evil"));
        QCOMPARE(r[QStringLiteral("signature")].toString(), QStringLiteral("Trojan.Test"));
    }

    // ── Signal emission ───────────────────────────────────────────────────

    void signal_lineParsedEmittedOnFeedLine()
    {
        OutputParser parser;
        parser.setProfile(makeClamAVProfile());

        QSignalSpy spy(&parser, &OutputParser::lineParsed);
        QVERIFY(spy.isValid());

        parser.feedLine(QStringLiteral("/evil.exe: Eicar FOUND"));

        QCOMPARE(spy.count(), 1);
        const QString rawLine = spy.at(0).at(0).toString();
        const QJsonObject parsed = spy.at(0).at(1).toJsonObject();
        QCOMPARE(rawLine, QStringLiteral("/evil.exe: Eicar FOUND"));
        QCOMPARE(parsed[QStringLiteral("type")].toString(), QStringLiteral("infected"));
    }

    void signal_emittedForEveryFeedLine()
    {
        OutputParser parser;
        parser.setProfile(makeClamAVProfile());

        QSignalSpy spy(&parser, &OutputParser::lineParsed);

        const QStringList lines = {
            QStringLiteral("/a.exe: Mal.A FOUND"),
            QStringLiteral("Infected files: 1"),
            QStringLiteral("Some unmatched line"),
        };
        for (const QString &l : lines)
            parser.feedLine(l);

        QCOMPARE(spy.count(), 3);
    }

    // ── Invalid regex in profile ──────────────────────────────────────────

    void invalidRegex_doesNotCrash()
    {
        ParserProfile bad;
        bad.id              = QStringLiteral("broken");
        bad.infectedPattern = QStringLiteral("[unclosed");  // deliberately invalid

        OutputParser parser;
        // Must not crash or throw.
        parser.setProfile(bad);

        const QJsonObject r = parser.parseLine(
            QStringLiteral("/evil.exe: Eicar FOUND"));

        // Falls back to raw since the regex is invalid.
        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("raw"));
    }
};

QTEST_GUILESS_MAIN(TestOutputParser)
#include "tst_outputparser.moc"

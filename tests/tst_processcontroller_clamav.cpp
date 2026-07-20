// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

/**
 * @file tst_processcontroller_clamav.cpp
 * @brief Integrationstest: ProcessController gegen echtes ClamAV
 *
 * Testet ProcessController + OutputParser Ende-zu-Ende mit clamscan / freshclam.
 * Der Test wird übersprungen, wenn ClamAV nicht installiert ist (QSKIP).
 *
 * Build-Anforderungen:
 *   - Qt6::Test
 *   - Qt6::Core
 *   - processcontroller.cpp, outputparser.cpp, resultaggregator.cpp
 *   - ClamAV-Paket auf dem System (apt install clamav)
 *
 * Einbinden in tests/CMakeLists.txt:
 *
 *   avrunner_add_test(tst_processcontroller_clamav
 *       SRCS
 *           ${CMAKE_SOURCE_DIR}/src/processcontroller.cpp
 *           ${CMAKE_SOURCE_DIR}/src/outputparser.cpp
 *           ${CMAKE_SOURCE_DIR}/src/resultaggregator.cpp
 *       LIBS Qt6::Network          # nur für QTemporaryDir
 *   )
 *   # Integrationstest: separat ein-/ausschaltbar
 *   set_tests_properties(avrunner-tst_processcontroller_clamav
 *       PROPERTIES LABELS "integration" TIMEOUT 60)
 */

#include <QtTest>
#include <QProcess>
#include <QTemporaryDir>
#include <QFile>
#include <QJsonObject>
#include <QSignalSpy>

#include "processcontroller.h"
#include "resultaggregator.h"

using namespace AVRunner;

// ── Hilfsroutinen ─────────────────────────────────────────────────────────────

/** Gibt den absoluten Pfad von `binary` zurück, oder "" wenn nicht gefunden. */
static QString findBinary(const QString &binary)
{
    QProcess which;
    which.start(QStringLiteral("which"), {binary});
    which.waitForFinished(3000);
    const QString path = QString::fromLocal8Bit(which.readAllStandardOutput()).trimmed();
    return path.isEmpty() ? QString() : path;
}

/** Schreibt den EICAR-Teststring in eine temporäre Datei. */
static QString writeEicarFile(const QTemporaryDir &dir)
{
    // Der offizielle EICAR-Test-String (harmlos, wird von ClamAV als
    // "Eicar-Signature" erkannt).
    const QByteArray eicar =
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    const QString path = dir.filePath(QStringLiteral("eicar.com"));
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly))
        return {};
    f.write(eicar);
    return path;
}

/** Erstellt ein ScannerProfile, das auf den tatsächlich installierten clamscan zeigt. */
static ScannerProfile makeRealClamAVProfile(const QString &clamscanPath,
                                            const QString &freshclamPath = {})
{
    ScannerProfile p;
    p.id            = QStringLiteral("ClamAV");
    p.displayName   = QStringLiteral("ClamAV");
    p.scanBinary    = clamscanPath;
    // --no-summary unterdrückt die Summary-Zeilen NICHT – wir wollen sie parsen.
    // --infected   gibt nur infizierte Dateien aus (kein "OK" pro Datei).
    // --bell       ist optional; im Test weglassen (kein Terminal-Gerät).
    p.scanArgs      = { QStringLiteral("--recursive"),
                        QStringLiteral("--infected") };
    p.updateBinary  = freshclamPath;
    p.updateArgs    = { QStringLiteral("--verbose") };
    p.parserProfile = QStringLiteral("clamav");
    return p;
}

static ParserProfile makeClamAVParserProfile()
{
    ParserProfile pp;
    pp.id              = QStringLiteral("clamav");
    // Python-style (?P<n>…) – der Parser konvertiert automatisch zu (?<n>…)
    pp.infectedPattern = QStringLiteral(R"(^(?P<file>.+): (?P<signature>.+) FOUND$)");
    pp.summaryPattern  = QStringLiteral(R"(^Infected files: (?P<count>\d+)$)");
    pp.errorPattern    = QStringLiteral(R"(^(?P<message>ERROR:.+)$)");
    pp.progressPattern = QString();
    return pp;
}

// ── Testklasse ────────────────────────────────────────────────────────────────

class TestProcessControllerClamAV : public QObject
{
    Q_OBJECT

private:
    QString m_clamscanPath;
    QString m_freshclamPath;

private Q_SLOTS:

    // ── Testinfrastruktur ─────────────────────────────────────────────────

    void initTestCase()
    {
        m_clamscanPath  = findBinary(QStringLiteral("clamscan"));
        m_freshclamPath = findBinary(QStringLiteral("freshclam"));

        if (m_clamscanPath.isEmpty())
            QSKIP("clamscan nicht gefunden – ClamAV installieren: sudo apt install clamav");
    }

    // ── 1. Argübergabe: Argumentliste landet korrekt im Prozess ──────────

    /**
     * Startet clamscan mit '--version' und prüft, dass eine Ausgabe kommt
     * (Rauchertest für den Startmechanismus und die Argumentübergabe).
     */
    void startProcess_versionArgPassed()
    {
        ProcessController ctrl;

        ScannerProfile p;
        p.id         = QStringLiteral("ClamAV");
        p.scanBinary = m_clamscanPath;
        p.scanArgs   = { QStringLiteral("--version") };
        ctrl.setProfile(p);
        // Kein Parser-Profil – alle Zeilen kommen als "raw" zurück.

        QSignalSpy lineSpy(&ctrl, &ProcessController::newLine);
        QSignalSpy doneSpy(&ctrl, &ProcessController::processFinished);
        QVERIFY(lineSpy.isValid());
        QVERIFY(doneSpy.isValid());

        // "--version" als target path übergeben wäre falsch (wird angehängt).
        // Stattdessen steht es bereits in scanArgs; targetPath bleibt leer.
        ctrl.startScan(QString());

        // Bis zu 10 s auf Abschluss warten.
        QVERIFY(doneSpy.wait(10000));

        // clamscan --version gibt mindestens eine Zeile aus.
        QVERIFY(!lineSpy.isEmpty());

        const QString firstLine = lineSpy.at(0).at(0).toString();
        QVERIFY2(firstLine.startsWith(QLatin1String("ClamAV")),
                 qPrintable(QStringLiteral("Erwartet 'ClamAV …', bekommen: ") + firstLine));
    }

    // ── 2. Argumentübergabe: targetPath wird korrekt angehängt ────────────

    /**
     * Übergibt einen existierenden Pfad als targetPath und prüft, dass
     * clamscan diesen akzeptiert (kein "Pfad nicht gefunden"-Fehler).
     */
    void startScan_targetPathAppendedToArgs()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());

        // Leeres Verzeichnis – kein Fund erwartet, aber kein Fehler.
        ProcessController ctrl;
        ctrl.setProfile(makeRealClamAVProfile(m_clamscanPath));
        ctrl.parser()->setProfile(makeClamAVParserProfile());

        QStringList receivedLines;
        connect(&ctrl, &ProcessController::newLine,
                this, [&](const QString &l){ receivedLines << l; });

        QSignalSpy doneSpy(&ctrl, &ProcessController::processFinished);
        ctrl.startScan(dir.path());
        QVERIFY(doneSpy.wait(30000));

        // Kein "can't access" / "No such file"-Fehler erwartet.
        const bool hasAccessError = std::any_of(
            receivedLines.cbegin(), receivedLines.cend(),
            [](const QString &l){
                return l.contains(QLatin1String("Can't access"))
                    || l.contains(QLatin1String("No such file"));
            });
        QVERIFY2(!hasAccessError,
                 qPrintable(QStringLiteral("clamscan meldete Zugriffsfehler:\n")
                            + receivedLines.join(QLatin1Char('\n'))));
    }

    // ── 3. EICAR-Datei wird erkannt ───────────────────────────────────────

    /**
     * Scannt eine echte EICAR-Testdatei und prüft, dass:
     *  a) das Signal lineParsed mit type="infected" ausgelöst wird,
     *  b) das Feld "signature" nicht leer ist,
     *  c) das Summary "Infected files: 1" erscheint.
     */
    void scanEicar_detectedAsInfected()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());

        const QString eicarPath = writeEicarFile(dir);
        QVERIFY2(!eicarPath.isEmpty(), "Konnte EICAR-Datei nicht schreiben");

        ProcessController ctrl;
        ctrl.setProfile(makeRealClamAVProfile(m_clamscanPath));
        ctrl.parser()->setProfile(makeClamAVParserProfile());

        bool infectedSignalReceived = false;
        bool summaryReceived        = false;
        QString detectedSignature;

        connect(&ctrl, &ProcessController::lineParsed,
                this, [&](const QString &, const QJsonObject &obj)
        {
            const QString type = obj.value(QStringLiteral("type")).toString();
            if (type == QLatin1String("infected")) {
                infectedSignalReceived = true;
                detectedSignature = obj.value(QStringLiteral("signature")).toString();
            } else if (type == QLatin1String("summary")) {
                summaryReceived = true;
                QCOMPARE(obj.value(QStringLiteral("count")).toString(),
                         QStringLiteral("1"));
            }
        });

        QSignalSpy doneSpy(&ctrl, &ProcessController::processFinished);
        ctrl.startScan(dir.path());
        // ClamAV kann beim ersten Start Datenbanken laden – bis 60 s erlauben.
        QVERIFY(doneSpy.wait(60000));

        QVERIFY2(infectedSignalReceived,
                 "OutputParser hat kein 'infected'-Ereignis erzeugt – "
                 "Regex oder ClamAV-Ausgabeformat prüfen");
        QVERIFY2(!detectedSignature.isEmpty(),
                 "Signaturname fehlt im geparsten Objekt");
        QVERIFY2(summaryReceived,
                 "Summary-Zeile 'Infected files: N' nicht erkannt");

        qInfo("Erkannte Signatur: %s", qPrintable(detectedSignature));
    }

    // ── 4. ResultAggregator erhält den Fund ───────────────────────────────

    /**
     * Kombinierter Test: ProcessController → OutputParser → ResultAggregator.
     * Prüft, dass der Aggregator nach einem EICAR-Scan genau einen Eintrag enthält.
     */
    void scanEicar_aggregatorContainsOneResult()
    {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        QVERIFY(!writeEicarFile(dir).isEmpty());

        ProcessController ctrl;
        ResultAggregator  agg;

        ctrl.setProfile(makeRealClamAVProfile(m_clamscanPath));
        ctrl.parser()->setProfile(makeClamAVParserProfile());

        // Aggregator verbinden (wie ScannerTab es tut).
        connect(&ctrl, &ProcessController::lineParsed,
                &agg,  &ResultAggregator::onLineParsed);
        connect(&ctrl, &ProcessController::stateChanged,
                this, [&](ProcessController::State state){
                    if (state == ProcessController::State::Running)
                        agg.beginScan(QStringLiteral("ClamAV"),
                                      QStringLiteral("ClamAV"),
                                      dir.path());
                });

        QSignalSpy doneSpy(&ctrl, &ProcessController::processFinished);
        ctrl.startScan(dir.path());
        QVERIFY(doneSpy.wait(60000));

        if (agg.isActive())
            agg.endScan(false);

        QCOMPARE(agg.results().size(), 1);
        QVERIFY(agg.results().first().filePath.contains(QLatin1String("eicar")));
    }

    // ── 5. Stopp-Mechanismus (SIGTERM → SIGKILL) ──────────────────────────

    /**
     * Startet einen Scan auf '/' (der sehr lange laufen würde) und stoppt ihn
     * nach kurzem Warten. Prüft, dass der State korrekt nach Idle wechselt.
     */
    void stopProcess_terminatesClean()
    {
        ProcessController ctrl;
        ctrl.setProfile(makeRealClamAVProfile(m_clamscanPath));
        ctrl.setTerminateTimeoutMs(3000);  // 3 s bis SIGKILL

        QSignalSpy stateSpy(&ctrl, &ProcessController::stateChanged);
        QSignalSpy doneSpy (&ctrl, &ProcessController::processFinished);

        // /proc scannen: viele Einträge, aber nicht read-geschützt.
        ctrl.startScan(QStringLiteral("/proc/1"));

        // Kurz laufen lassen, dann stoppen.
        QTest::qWait(500);
        QCOMPARE(ctrl.state(), ProcessController::State::Running);

        ctrl.stopProcess();
        QVERIFY(doneSpy.wait(8000));   // max 3 s SIGTERM + 3 s SIGKILL + Puffer

        QCOMPARE(ctrl.state(), ProcessController::State::Idle);

        // Letzter State-Übergang muss Idle sein.
        const auto lastState = stateSpy.last().at(0)
            .value<ProcessController::State>();
        QCOMPARE(lastState, ProcessController::State::Idle);
    }

    // ── 6. Fehlerhafter Binärpfad → kein Absturz ─────────────────────────

    void startScan_invalidBinary_nocrash()
    {
        ProcessController ctrl;

        ScannerProfile p;
        p.id         = QStringLiteral("test");
        p.scanBinary = QStringLiteral("/nonexistent/bin/clamscan");
        p.scanArgs   = {};
        ctrl.setProfile(p);

        QSignalSpy statusSpy(&ctrl, &ProcessController::statusMessage);

        ctrl.startScan(QStringLiteral("/tmp"));

        // Kein waitForFinished nötig – startProcess() schlägt synchron fehl.
        QTest::qWait(100);

        QVERIFY2(!statusSpy.isEmpty(),
                 "Fehlermeldung erwartet, aber keine statusMessage emittiert");

        const QString msg = statusSpy.first().at(0).toString();
        QVERIFY2(msg.contains(QLatin1String("Failed")) ||
                 msg.contains(QLatin1String("failed")) ||
                 msg.contains(QLatin1String("Error")),
                 qPrintable(QStringLiteral("Unerwartete Meldung: ") + msg));

        // Controller muss wieder Idle sein.
        QCOMPARE(ctrl.state(), ProcessController::State::Idle);
    }
};

// ═════════════════════════════════════════════════════════════════════════════
// ESET esets_scan – OutputParser unit tests  (kein ESET nötig)
// ═════════════════════════════════════════════════════════════════════════════

class TestOutputParserEset : public QObject
{
    Q_OBJECT

private:
    static ParserProfile makeEsetProfile()
    {
        ParserProfile p;
        p.id = QStringLiteral("eset");
        p.infectedPattern =
            QStringLiteral(R"(^name="(?P<file>[^"]+)", threat="(?P<signature>[^"]+)")");
        p.summaryPattern =
            QStringLiteral(R"(^Infected:\s+files - (?P<count>\d+))");
        p.errorPattern =
            QStringLiteral(R"(^(?P<message>Error.+)$)");
        p.progressPattern =
            QStringLiteral(R"(^(?P<message>ESET Command-line scanner.*)"
                           R"(|Scan (?:started|completed) at:.*)"
                           R"(|Module .*)"
                           R"(|Total:\s+files.*)"
                           R"(|Cleaned:\s+files.*)"
                           R"(|Scan time:.*)$)");
        return p;
    }

private Q_SLOTS:

    // name="evil.exe", threat="Win32/Malware", action="", info=""
    void eset_infectedLine()
    {
        OutputParser parser;
        parser.setProfile(makeEsetProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral(R"(name="evil.exe", threat="Win32/Malware", action="", info="")"));

        QCOMPARE(r[QStringLiteral("type")].toString(),      QStringLiteral("infected"));
        QCOMPARE(r[QStringLiteral("file")].toString(),      QStringLiteral("evil.exe"));
        QCOMPARE(r[QStringLiteral("signature")].toString(), QStringLiteral("Win32/Malware"));
    }

    void eset_infectedLine_eicar()
    {
        OutputParser parser;
        parser.setProfile(makeEsetProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral(R"(name="eicar.com", threat="Eicar test file", action="", info="")"));

        QCOMPARE(r[QStringLiteral("type")].toString(),      QStringLiteral("infected"));
        QCOMPARE(r[QStringLiteral("file")].toString(),      QStringLiteral("eicar.com"));
        QCOMPARE(r[QStringLiteral("signature")].toString(), QStringLiteral("Eicar test file"));
    }

    // Infected: files - 3, objects 3
    void eset_summaryLine_withFinds()
    {
        OutputParser parser;
        parser.setProfile(makeEsetProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("Infected:          files - 3, objects 3"));

        QCOMPARE(r[QStringLiteral("type")].toString(),  QStringLiteral("summary"));
        QCOMPARE(r[QStringLiteral("count")].toString(), QStringLiteral("3"));
    }

    // Infected: files - 0, objects 0
    void eset_summaryLine_clean()
    {
        OutputParser parser;
        parser.setProfile(makeEsetProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("Infected:          files - 0, objects 0"));

        QCOMPARE(r[QStringLiteral("type")].toString(),  QStringLiteral("summary"));
        QCOMPARE(r[QStringLiteral("count")].toString(), QStringLiteral("0"));
    }

    void eset_headerLine_isProgress()
    {
        OutputParser parser;
        parser.setProfile(makeEsetProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("ESET Command-line scanner, version 4.5.11, (C) 1992-2018 ESET"));

        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("progress"));
    }

    void eset_scanStartedLine_isProgress()
    {
        OutputParser parser;
        parser.setProfile(makeEsetProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("Scan started at:   Sat 15 Dec 2018 01:04:39 PM CET"));

        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("progress"));
    }

    void eset_totalLine_isProgress()
    {
        OutputParser parser;
        parser.setProfile(makeEsetProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("Total:             files - 1, objects 1"));

        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("progress"));
    }

    void eset_moduleLine_isProgress()
    {
        OutputParser parser;
        parser.setProfile(makeEsetProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("Module scanner, version 18549 (20181215), build 39732"));

        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("progress"));
    }
};

// ═════════════════════════════════════════════════════════════════════════════
// IKARUS t3scan_l64 – OutputParser unit tests  (kein IKARUS nötig)
// ═════════════════════════════════════════════════════════════════════════════

class TestOutputParserIkarus : public QObject
{
    Q_OBJECT

private:
    static ParserProfile makeIkarusProfile()
    {
        ParserProfile p;
        p.id = QStringLiteral("ikarus");
        p.infectedPattern =
            QStringLiteral(R"(^(?P<file>.+) - detected: (?P<signature>.+)$)");
        p.summaryPattern =
            QStringLiteral(R"(^Scanned: \d+ file\(s\)\s+Found: (?P<count>\d+) virus)");
        p.errorPattern =
            QStringLiteral(R"(^(?P<file>/.+) - (?P<message>file too big|File is protected.*|unable to open.*|Error.*)$)");
        p.progressPattern =
            QStringLiteral(R"(^(?P<message>IKARUS - T3SCAN.*|Engine version:.*|VDB:.*)$)");
        return p;
    }

private Q_SLOTS:

    // /mnt/win/evil.exe - detected: Trojan.Generic
    void ikarus_infectedLine()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("/mnt/win/evil.exe - detected: Trojan.Generic"));

        QCOMPARE(r[QStringLiteral("type")].toString(),      QStringLiteral("infected"));
        QCOMPARE(r[QStringLiteral("file")].toString(),      QStringLiteral("/mnt/win/evil.exe"));
        QCOMPARE(r[QStringLiteral("signature")].toString(), QStringLiteral("Trojan.Generic"));
    }

    void ikarus_infectedLine_eicar()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("/mnt/win/eicar.com - detected: EICAR Test-NOT virus!!!"));

        QCOMPARE(r[QStringLiteral("type")].toString(),      QStringLiteral("infected"));
        QCOMPARE(r[QStringLiteral("file")].toString(),      QStringLiteral("/mnt/win/eicar.com"));
        QCOMPARE(r[QStringLiteral("signature")].toString(), QStringLiteral("EICAR Test-NOT virus!!!"));
    }

    void ikarus_infectedLine_spacesInPath()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("/mnt/win/Program Files/bad file.exe - detected: Win32.Backdoor"));

        QCOMPARE(r[QStringLiteral("type")].toString(),      QStringLiteral("infected"));
        QCOMPARE(r[QStringLiteral("file")].toString(),
                 QStringLiteral("/mnt/win/Program Files/bad file.exe"));
        QCOMPARE(r[QStringLiteral("signature")].toString(), QStringLiteral("Win32.Backdoor"));
    }

    // Scanned: 42 file(s)  Found: 1 virus(es)
    void ikarus_summaryLine_withFinds()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("Scanned: 42 file(s)  Found: 1 virus(es)"));

        QCOMPARE(r[QStringLiteral("type")].toString(),  QStringLiteral("summary"));
        QCOMPARE(r[QStringLiteral("count")].toString(), QStringLiteral("1"));
    }

    void ikarus_summaryLine_noFinds()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("Scanned: 100 file(s)  Found: 0 virus(es)"));

        QCOMPARE(r[QStringLiteral("type")].toString(),  QStringLiteral("summary"));
        QCOMPARE(r[QStringLiteral("count")].toString(), QStringLiteral("0"));
    }

    void ikarus_headerLine_isProgress()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("IKARUS - T3SCAN V6.03.09 (LINUX64)"));

        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("progress"));
    }

    void ikarus_engineLine_isProgress()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("Engine version: 6.03.23  VDB: 17.09.2024 12:16:35 (Build: 107436)"));

        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("progress"));
    }

    // Password-protected archive error line
    void ikarus_passwordProtectedArchive_isError()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("/mnt/win/archive.zip - File is protected with a password"
                           " or password is wrong. (Error Code: 21)"));

        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("error"));
    }

    // Verbose clean line: /mnt/win/clean.txt - OK  → should be raw (not matched)
    void ikarus_cleanVerboseLine_isRaw()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("/mnt/win/clean.txt - OK"));

        QCOMPARE(r[QStringLiteral("type")].toString(), QStringLiteral("raw"));
    }

    // IKARUS verbose status markers must NOT be treated as errors —
    // they are progress noise, not skip reasons.  The error pattern
    // is a positive list ('file too big', 'File is protected …',
    // 'unable to open …', 'Error …') for exactly this reason.
    void ikarus_verboseStatusMarkers_areRaw()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QStringList statusLines = {
            QStringLiteral("/opt/ikarus/libT3.so - * cached CRC *"),
            QStringLiteral("/boot/efi/EFI/BOOT/BOOTX64.EFI - known CRC64"),
            QStringLiteral("/boot/grub/locale/ca.mo - known header"),
        };
        for (const QString &line : statusLines) {
            const QJsonObject r = parser.parseLine(line);
            QCOMPARE(r[QStringLiteral("type")].toString(),
                     QStringLiteral("raw"));
        }
    }

    // 'file too big' is a real skip reason and stays in the error
    // category so it shows up in the Scanner Warnings tab.
    void ikarus_fileTooBig_isError()
    {
        OutputParser parser;
        parser.setProfile(makeIkarusProfile());

        const QJsonObject r = parser.parseLine(
            QStringLiteral("/boot/initrd.img - file too big"));

        QCOMPARE(r[QStringLiteral("type")].toString(),    QStringLiteral("error"));
        QCOMPARE(r[QStringLiteral("file")].toString(),    QStringLiteral("/boot/initrd.img"));
        QCOMPARE(r[QStringLiteral("message")].toString(), QStringLiteral("file too big"));
    }
};

// ── multi-class main ─────────────────────────────────────────────────────────

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);

    int status = 0;
    { TestProcessControllerClamAV t; status |= QTest::qExec(&t, argc, argv); }
    { TestOutputParserEset        t; status |= QTest::qExec(&t, argc, argv); }
    { TestOutputParserIkarus      t; status |= QTest::qExec(&t, argc, argv); }
    return status;
}

#include "tst_processcontroller_clamav.moc"

// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include <QtTest>
#include "resultmodel.h"

using namespace AVRunner;

// ── helpers ───────────────────────────────────────────────────────────────────

static ScanFinding makeFinding(const QString &file,
                               const QString &sig,
                               const QString &status = QStringLiteral("FOUND"))
{
    ScanFinding f;
    f.file      = file;
    f.signature = sig;
    f.status    = status;
    return f;
}

// ── Test class ────────────────────────────────────────────────────────────────

class TestResultModel : public QObject
{
    Q_OBJECT

private Q_SLOTS:

    // ── Initial state ─────────────────────────────────────────────────────

    void initialState_isEmpty()
    {
        ResultModel model;
        QCOMPARE(model.rowCount(), 0);
        QCOMPARE(model.columnCount(), ResultModel::ColumnCount);
    }

    void columnCount_isFour()
    {
        ResultModel model;
        QCOMPARE(model.columnCount(), 5);
    }

    // ── appendFinding ─────────────────────────────────────────────────────

    void append_singleFinding_rowCountOne()
    {
        ResultModel model;
        model.appendFinding(makeFinding(
            QStringLiteral("/evil.exe"), QStringLiteral("Trojan.A")));
        QCOMPARE(model.rowCount(), 1);
    }

    void append_multipleFindings_rowCountCorrect()
    {
        ResultModel model;
        for (int i = 0; i < 5; ++i)
            model.appendFinding(makeFinding(
                QStringLiteral("/f%1.exe").arg(i),
                QStringLiteral("Sig.%1").arg(i)));
        QCOMPARE(model.rowCount(), 5);
    }

    void append_emitsRowsInserted()
    {
        ResultModel model;
        QSignalSpy spy(&model, &QAbstractItemModel::rowsInserted);
        QVERIFY(spy.isValid());

        model.appendFinding(makeFinding(
            QStringLiteral("/a.exe"), QStringLiteral("Mal")));

        QCOMPARE(spy.count(), 1);
        // first/last row in the signal args must be 0.
        QCOMPARE(spy.at(0).at(1).toInt(), 0);
        QCOMPARE(spy.at(0).at(2).toInt(), 0);
    }

    // ── data() ────────────────────────────────────────────────────────────

    void data_colFile_returnsFilePath()
    {
        ResultModel model;
        model.appendFinding(makeFinding(
            QStringLiteral("/home/user/evil.exe"),
            QStringLiteral("Trojan.X")));

        const QModelIndex idx = model.index(0, ResultModel::ColFile);
        QCOMPARE(model.data(idx, Qt::DisplayRole).toString(),
                 QStringLiteral("/home/user/evil.exe"));
    }

    void data_colSignature_returnsSignature()
    {
        ResultModel model;
        model.appendFinding(makeFinding(
            QStringLiteral("/f.exe"), QStringLiteral("Win.Backdoor.Agent")));

        const QModelIndex idx = model.index(0, ResultModel::ColSignature);
        QCOMPARE(model.data(idx, Qt::DisplayRole).toString(),
                 QStringLiteral("Win.Backdoor.Agent"));
    }

    void data_colStatus_returnsStatus()
    {
        ResultModel model;
        model.appendFinding(makeFinding(
            QStringLiteral("/f.exe"), QStringLiteral("Sig"), QStringLiteral("FOUND")));

        const QModelIndex idx = model.index(0, ResultModel::ColStatus);
        QCOMPARE(model.data(idx, Qt::DisplayRole).toString(),
                 QStringLiteral("FOUND"));
    }

    void data_invalidIndex_returnsNullVariant()
    {
        ResultModel model;
        model.appendFinding(makeFinding(
            QStringLiteral("/f.exe"), QStringLiteral("Sig")));

        // Row out of range.
        QVERIFY(!model.data(model.index(99, 0)).isValid());
        // Invalid model index.
        QVERIFY(!model.data(QModelIndex()).isValid());
    }

    void data_toolTipRole_includesDisplayPath()
    {
        // Since 40a7744 the file-cell tooltip is no longer literally
        // the display path — it carries a discoverability hint
        // ('Double-click: show in file manager — Right-click for more')
        // appended after a blank line.  The path itself must still be
        // present in the tooltip, since that's what the user reads
        // when they want to see the long path that the cell elides.
        ResultModel model;
        model.appendFinding(makeFinding(
            QStringLiteral("/long/path/to/file.exe"),
            QStringLiteral("Trojan")));

        const QModelIndex idx = model.index(0, ResultModel::ColFile);
        const QString displayPath = model.data(idx, Qt::DisplayRole).toString();
        const QString tooltip = model.data(idx, Qt::ToolTipRole).toString();

        QVERIFY(!displayPath.isEmpty());
        QVERIFY(tooltip.contains(displayPath));
        QVERIFY(tooltip.contains(QStringLiteral("Double-click")));
    }

    void data_foregroundRole_returnsColor()
    {
        ResultModel model;
        model.appendFinding(makeFinding(
            QStringLiteral("/f.exe"), QStringLiteral("Sig")));

        const QModelIndex idx = model.index(0, 0);
        const QVariant v = model.data(idx, Qt::ForegroundRole);
        QVERIFY(v.isValid());
        QVERIFY(v.canConvert<QColor>());
    }

    // ── headerData() ──────────────────────────────────────────────────────

    void headerData_horizontalLabels_notEmpty()
    {
        ResultModel model;
        for (int col = 0; col < ResultModel::ColumnCount; ++col) {
            const QVariant v = model.headerData(
                col, Qt::Horizontal, Qt::DisplayRole);
            QVERIFY(v.isValid());
            QVERIFY(!v.toString().isEmpty());
        }
    }

    void headerData_verticalOrientation_returnsNullVariant()
    {
        ResultModel model;
        QVERIFY(!model.headerData(0, Qt::Vertical, Qt::DisplayRole).isValid());
    }

    // ── setFindings() ─────────────────────────────────────────────────────

    void setFindings_replacesAllRows()
    {
        ResultModel model;
        model.appendFinding(makeFinding(QStringLiteral("/old.exe"),
                                        QStringLiteral("Old.Sig")));
        QCOMPARE(model.rowCount(), 1);

        QList<ScanFinding> newList = {
            makeFinding(QStringLiteral("/new1.exe"), QStringLiteral("New.1")),
            makeFinding(QStringLiteral("/new2.exe"), QStringLiteral("New.2")),
            makeFinding(QStringLiteral("/new3.exe"), QStringLiteral("New.3")),
        };
        model.setFindings(newList);

        QCOMPARE(model.rowCount(), 3);
        QCOMPARE(model.data(model.index(0, ResultModel::ColFile)).toString(),
                 QStringLiteral("/new1.exe"));
    }

    void setFindings_emitsModelReset()
    {
        ResultModel model;
        QSignalSpy spy(&model, &QAbstractItemModel::modelReset);
        QVERIFY(spy.isValid());

        model.setFindings({makeFinding(QStringLiteral("/f.exe"),
                                       QStringLiteral("S"))});
        QCOMPARE(spy.count(), 1);
    }

    // ── clear() ───────────────────────────────────────────────────────────

    void clear_removesAllRows()
    {
        ResultModel model;
        for (int i = 0; i < 3; ++i)
            model.appendFinding(makeFinding(
                QStringLiteral("/f%1.exe").arg(i),
                QStringLiteral("Sig")));

        model.clear();
        QCOMPARE(model.rowCount(), 0);
    }

    void clear_emitsModelReset()
    {
        ResultModel model;
        model.appendFinding(makeFinding(
            QStringLiteral("/f.exe"), QStringLiteral("S")));

        QSignalSpy spy(&model, &QAbstractItemModel::modelReset);
        model.clear();
        QCOMPARE(spy.count(), 1);
    }

    void clear_onEmptyModel_doesNotCrash()
    {
        ResultModel model;
        model.clear(); // must not crash
        QCOMPARE(model.rowCount(), 0);
    }

    // ── findingAt() ───────────────────────────────────────────────────────

    void findingAt_validRow_returnsFinding()
    {
        ResultModel model;
        model.appendFinding(makeFinding(
            QStringLiteral("/target.exe"), QStringLiteral("Ransomware.X")));

        const ScanFinding f = model.findingAt(0);
        QCOMPARE(f.file,      QStringLiteral("/target.exe"));
        QCOMPARE(f.signature, QStringLiteral("Ransomware.X"));
    }

    void findingAt_outOfBounds_returnsEmpty()
    {
        ResultModel model;
        const ScanFinding f = model.findingAt(0);   // empty model
        QVERIFY(f.file.isEmpty());
        QVERIFY(f.signature.isEmpty());
    }

    void findingAt_negativeRow_returnsEmpty()
    {
        ResultModel model;
        model.appendFinding(makeFinding(
            QStringLiteral("/f.exe"), QStringLiteral("S")));
        const ScanFinding f = model.findingAt(-1);
        QVERIFY(f.file.isEmpty());
    }

    // ── Order preservation ────────────────────────────────────────────────

    void appendOrder_preserved()
    {
        ResultModel model;
        const QStringList paths = {
            QStringLiteral("/c.exe"),
            QStringLiteral("/a.exe"),
            QStringLiteral("/b.exe"),
        };
        for (const QString &p : paths)
            model.appendFinding(makeFinding(p, QStringLiteral("Sig")));

        // Without sorting, insertion order must be maintained.
        for (int i = 0; i < paths.size(); ++i) {
            QCOMPARE(model.data(model.index(i, ResultModel::ColFile)).toString(),
                     paths.at(i));
        }
    }

    // ── ResultFilterProxy (category filter) ───────────────────────────────

    void filterProxy_byCategory()
    {
        ResultModel model;
        auto inf = makeFinding(QStringLiteral("/evil.exe"),
                               QStringLiteral("Trojan.A"));
        inf.type = ScanFinding::Type::Infected;
        auto skp = makeFinding(QStringLiteral("/big.iso"), QString(),
                               QStringLiteral("SKIPPED"));
        skp.type       = ScanFinding::Type::Skipped;
        skp.skipReason = QStringLiteral("file too big");
        model.appendFinding(inf);
        model.appendFinding(skp);
        model.appendFinding(inf);

        ResultFilterProxy proxy;
        proxy.setSourceModel(&model);

        QCOMPARE(proxy.rowCount(), 3);   // All (default)

        proxy.setTypeFilter(ResultFilterProxy::TypeFilter::Infected);
        QCOMPARE(proxy.rowCount(), 2);

        proxy.setTypeFilter(ResultFilterProxy::TypeFilter::Skipped);
        QCOMPARE(proxy.rowCount(), 1);
        QCOMPARE(proxy.index(0, ResultModel::ColFile).data().toString(),
                 QStringLiteral("/big.iso"));

        proxy.setTypeFilter(ResultFilterProxy::TypeFilter::All);
        QCOMPARE(proxy.rowCount(), 3);
    }

    void filterProxy_categoryComposesWithText()
    {
        ResultModel model;
        // Infected signature and skipped reason share a token so a text
        // filter matches both; the category filter then narrows it down.
        auto inf = makeFinding(QStringLiteral("/x/evil.exe"),
                               QStringLiteral("SharedToken.Trojan"));
        inf.type = ScanFinding::Type::Infected;
        auto skp = makeFinding(QStringLiteral("/y/big.iso"), QString(),
                               QStringLiteral("SKIPPED"));
        skp.type       = ScanFinding::Type::Skipped;
        skp.skipReason = QStringLiteral("SharedToken too big");
        model.appendFinding(inf);
        model.appendFinding(skp);

        ResultFilterProxy proxy;
        proxy.setSourceModel(&model);
        proxy.setFilterCaseSensitivity(Qt::CaseInsensitive);
        proxy.setFilterKeyColumn(-1);

        proxy.setFilterFixedString(QStringLiteral("SharedToken"));
        QCOMPARE(proxy.rowCount(), 2);   // text alone matches both

        proxy.setTypeFilter(ResultFilterProxy::TypeFilter::Infected);
        QCOMPARE(proxy.rowCount(), 1);   // text AND category
        QCOMPARE(proxy.index(0, ResultModel::ColFile).data().toString(),
                 QStringLiteral("/x/evil.exe"));
    }

    void filterProxy_sizeSortsNumerically()
    {
        // Regression: the Size column must sort by raw byte count, not by
        // the formatted "1.5 KB" string.  Lexicographically the formatted
        // values sort  "1.5 KB" < "2.0 MB" < "900 B"  — numerically the
        // order is  900 < 1500 < 2 MiB.
        ResultModel model;
        auto small = makeFinding(QStringLiteral("/small.bin"),
                                 QStringLiteral("S"));
        small.fileSize = 900;                 // "900 B"
        auto mid = makeFinding(QStringLiteral("/mid.bin"),
                               QStringLiteral("M"));
        mid.fileSize = 1500;                  // "1.5 KB"
        auto big = makeFinding(QStringLiteral("/big.bin"),
                               QStringLiteral("B"));
        big.fileSize = 2 * 1024 * 1024;       // "2.0 MB"
        // Insert in an order that is wrong both numerically and lexically.
        model.appendFinding(mid);
        model.appendFinding(big);
        model.appendFinding(small);

        ResultFilterProxy proxy;
        proxy.setSourceModel(&model);
        proxy.sort(ResultModel::ColSize, Qt::AscendingOrder);

        QCOMPARE(proxy.index(0, ResultModel::ColFile).data().toString(),
                 QStringLiteral("/small.bin"));
        QCOMPARE(proxy.index(1, ResultModel::ColFile).data().toString(),
                 QStringLiteral("/mid.bin"));
        QCOMPARE(proxy.index(2, ResultModel::ColFile).data().toString(),
                 QStringLiteral("/big.bin"));
    }
};

QTEST_GUILESS_MAIN(TestResultModel)
#include "tst_resultmodel.moc"

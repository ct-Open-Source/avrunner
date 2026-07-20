// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Unit tests for composeScanArgs(): appending target paths vs. substituting
// them into a "{target}" placeholder (THOR's --path=<p> case).

#include "scanargs.h"

#include <QTest>

using namespace AVRunner;

class TestScanArgs : public QObject
{
    Q_OBJECT

private Q_SLOTS:

    // ── Classic append mode (no placeholder) ──────────────────────────────

    void noPlaceholder_appendsTarget()
    {
        const QStringList out = composeScanArgs(
            {QStringLiteral("--recursive"), QStringLiteral("--block-encrypted")},
            {QStringLiteral("/mnt/win")});
        QCOMPARE(out, QStringList({QStringLiteral("--recursive"),
                                   QStringLiteral("--block-encrypted"),
                                   QStringLiteral("/mnt/win")}));
    }

    void noPlaceholder_multipleTargetsAppended()
    {
        const QStringList out = composeScanArgs(
            {QStringLiteral("-r")},
            {QStringLiteral("/a"), QStringLiteral("/b")});
        QCOMPARE(out, QStringList({QStringLiteral("-r"),
                                   QStringLiteral("/a"), QStringLiteral("/b")}));
    }

    void noPlaceholder_emptyTargetsTrimmedAndDropped()
    {
        const QStringList out = composeScanArgs(
            {QStringLiteral("-r")},
            {QStringLiteral("  "), QString()});
        QCOMPARE(out, QStringList({QStringLiteral("-r")}));
    }

    // ── Placeholder mode (THOR's --path=<p>) ──────────────────────────────

    void placeholder_substitutesPath()
    {
        const QStringList out = composeScanArgs(
            {QStringLiteral("-aFilescan"), QStringLiteral("--path={target}")},
            {QStringLiteral("/mnt/win")});
        QCOMPARE(out, QStringList({QStringLiteral("-aFilescan"),
                                   QStringLiteral("--path=/mnt/win")}));
    }

    // The crux: an option flag follows the path flag.  A plain trailing
    // append would have put the option between the path flag and the path
    // (… --path --max_file_size=… /mnt/win), so THOR would read the option
    // as the path.  The placeholder keeps --path self-contained.
    void placeholder_optionAfterPathStaysIntact()
    {
        const QStringList out = composeScanArgs(
            {QStringLiteral("-aFilescan"),
             QStringLiteral("--path={target}"),
             QStringLiteral("--max_file_size=104857600")},
            {QStringLiteral("/mnt/win")});
        QCOMPARE(out, QStringList({QStringLiteral("-aFilescan"),
                                   QStringLiteral("--path=/mnt/win"),
                                   QStringLiteral("--max_file_size=104857600")}));
    }

    void placeholder_expandsOncePerTarget()
    {
        const QStringList out = composeScanArgs(
            {QStringLiteral("--path={target}")},
            {QStringLiteral("/a"), QStringLiteral("/b")});
        QCOMPARE(out, QStringList({QStringLiteral("--path=/a"),
                                   QStringLiteral("--path=/b")}));
    }

    void placeholder_trimsTarget()
    {
        const QStringList out = composeScanArgs(
            {QStringLiteral("--path={target}")},
            {QStringLiteral("  /mnt/win  ")});
        QCOMPARE(out, QStringList({QStringLiteral("--path=/mnt/win")}));
    }
};

QTEST_MAIN(TestScanArgs)
#include "tst_scanargs.moc"

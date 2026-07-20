// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <QDialog>
#include <QFile>
#include <QFileInfo>
#include <QLocale>
#include <QTextBrowser>
#include <QVBoxLayout>
#include <QPushButton>
#include <QCoreApplication>
#include <QFileInfo>

#include <KLocalizedString>

#include "uimetrics.h"

namespace AVRunner {

/**
 * @brief Shows the filter syntax help document in a dialog.
 *
 * Loads filter-syntax.html from:
 *   1. /usr/share/avrunner/doc/filter-syntax.html
 *   2. <binary-dir>/../packaging/doc/filter-syntax.html  (dev fallback)
 */
class FilterHelpDialog : public QDialog
{
public:
    explicit FilterHelpDialog(QWidget *parent = nullptr)
        : QDialog(parent)
    {
        setWindowTitle(i18n("Filter Syntax Help"));
        resize(UiMetrics::chars(this, 62), UiMetrics::lines(this, 26));

        auto *layout = new QVBoxLayout(this);

        auto *browser = new QTextBrowser(this);
        browser->setOpenExternalLinks(true);

        // Find the help file — prefer the user's language.
        const QString lang = QLocale().name().section(QLatin1Char('_'), 0, 0);
        const bool useGerman = (lang == QLatin1String("de"));
        const QString suffix = useGerman ? QStringLiteral("filter-syntax.html")
                                         : QStringLiteral("filter-syntax-en.html");

        const QString sysPath =
            QStringLiteral("/usr/share/avrunner/doc/") + suffix;
        const QString devPath = QCoreApplication::applicationDirPath()
            + QStringLiteral("/../packaging/doc/") + suffix;

        // Fallback to German if English not found (and vice versa).
        const QString sysFallback =
            QStringLiteral("/usr/share/avrunner/doc/")
            + (useGerman ? QStringLiteral("filter-syntax-en.html")
                         : QStringLiteral("filter-syntax.html"));
        const QString devFallback = QCoreApplication::applicationDirPath()
            + QStringLiteral("/../packaging/doc/")
            + (useGerman ? QStringLiteral("filter-syntax-en.html")
                         : QStringLiteral("filter-syntax.html"));

        QString htmlPath;
        if (QFileInfo::exists(sysPath))
            htmlPath = sysPath;
        else if (QFileInfo::exists(devPath))
            htmlPath = devPath;
        else if (QFileInfo::exists(sysFallback))
            htmlPath = sysFallback;
        else if (QFileInfo::exists(devFallback))
            htmlPath = devFallback;

        if (!htmlPath.isEmpty()) {
            QFile f(htmlPath);
            if (f.open(QIODevice::ReadOnly | QIODevice::Text))
                browser->setHtml(QString::fromUtf8(f.readAll()));
        } else {
            browser->setPlainText(
                i18n("Help file not found.\n\n"
                     "Expected at:\n  %1\nor:\n  %2",
                     sysPath, devPath));
        }

        layout->addWidget(browser);

        auto *closeBtn = new QPushButton(i18n("Close"), this);
        connect(closeBtn, &QPushButton::clicked, this, &QDialog::accept);
        layout->addWidget(closeBtn);
    }
};

} // namespace AVRunner

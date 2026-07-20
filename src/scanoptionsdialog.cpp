// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "scanoptionsdialog.h"
#include "uimetrics.h"
#include "filterhelpdialog.h"
#include "filterpresets.h"
#include "nsrldatabase.h"
#include "config/avconfig.h"

#include <KLocalizedString>

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QScrollArea>
#include <QTabWidget>
#include <QVBoxLayout>

namespace AVRunner {

// Helper: build an italic "Applies to: X, Y" label from scanner profiles.
// @p test is a predicate that checks whether a ScannerProfile supports
// the option in question.
template<typename Pred>
static QLabel *makeAppliesLabel(AVConfig &config, QWidget *parent, Pred test)
{
    QStringList names;
    for (const auto &p : config.scannerProfiles()) {
        if (test(p))
            names << p.displayName;
    }
    const QString text = names.isEmpty()
        ? i18n("<i>Not supported by any configured scanner</i>")
        : i18n("<i>Applies to: %1</i>", names.join(QStringLiteral(", ")));
    auto *label = new QLabel(text, parent);
    label->setTextFormat(Qt::RichText);
    label->setWordWrap(true);
    label->setEnabled(false);
    return label;
}

/// Insert zero-width break opportunities (U+200B) after path separators so a
/// long filesystem path can wrap inside a word-wrapped label.  Without them the
/// path is a single unbreakable token whose width pins the group box's minimum
/// width, preventing the box (and the dialog) from getting any narrower.
static QString breakablePath(const QString &path)
{
    QString out = path;
    out.replace(QLatin1Char('/'), QStringLiteral("/\u200B"));
    return out;
}

/// Check if a scanner's preScanArgs contain a given placeholder.
static bool preScanSupports(const ScannerProfile &p, QLatin1String placeholder)
{
    for (const QString &arg : p.preScanArgs) {
        if (arg.contains(placeholder))
            return true;
    }
    return false;
}

ScanOptionsDialog::ScanOptionsDialog(AVConfig &config, QWidget *parent)
    : QDialog(parent)
    , m_config(config)
{
    setWindowTitle(i18n("Scan Options"));
    setMinimumWidth(UiMetrics::chars(this, 58));

    auto *topLayout = new QVBoxLayout(this);

    auto *tabs = new QTabWidget(this);
    topLayout->addWidget(tabs);

    // Each tab page goes into a frameless scroll area.  AdjustToContents keeps
    // the dialog opening at the page's natural size, widgetResizable lets the
    // page track the viewport width (so word-wrapped labels compute their full
    // height with no vertical pressure), and a vertical scrollbar appears only
    // when the window is too short — instead of the text being clipped.
    auto wrapScrollable = [](QWidget *page) -> QScrollArea * {
        auto *area = new QScrollArea;
        area->setWidget(page);
        area->setWidgetResizable(true);
        area->setFrameShape(QFrame::NoFrame);
        area->setSizeAdjustPolicy(QAbstractScrollArea::AdjustToContents);
        return area;
    };

    // ══════════════════════════════════════════════════════════════════════
    //  Tab 1 – Scan
    // ══════════════════════════════════════════════════════════════════════
    auto *scanPage   = new QWidget(tabs);
    auto *scanLayout = new QVBoxLayout(scanPage);
    scanLayout->setSpacing(12);

    // ── Scan scope ────────────────────────────────────────────────────────
    auto *scopeGroup  = new QGroupBox(i18n("Scope"), scanPage);
    auto *scopeLayout = new QVBoxLayout(scopeGroup);

    // Archive scanning
    m_scanArchives = new QCheckBox(
        i18n("Scan inside archives (ZIP, RAR, …)"), scopeGroup);
    m_scanArchives->setChecked(m_config.scanArchivesEnabled());
    scopeLayout->addWidget(m_scanArchives);

    scopeLayout->addWidget(makeAppliesLabel(m_config, scopeGroup,
        [](const ScannerProfile &p) {
            return !p.noArchiveArgs.isEmpty()
                || preScanSupports(p, QLatin1String("{archives}"));
        }));

    // Max file size
    auto *sizeRow   = new QHBoxLayout;
    auto *sizeLabel = new QLabel(i18n("Maximum file size:"), scopeGroup);
    m_maxFileSize   = new QSpinBox(scopeGroup);
    m_maxFileSize->setRange(0, 10240);
    m_maxFileSize->setSuffix(QStringLiteral(" MiB"));
    m_maxFileSize->setSpecialValueText(i18n("No override (defaults)"));
    m_maxFileSize->setValue(m_config.maxFileSizeMiB());
    sizeRow->addWidget(sizeLabel);
    sizeRow->addWidget(m_maxFileSize);
    sizeRow->addStretch();
    scopeLayout->addLayout(sizeRow);

    auto *sizeHint = new QLabel(
        i18n("Files larger than this limit are skipped. "
             "Set to 0 (\"No override (defaults)\") to use the scanner's default. "
             "With IKARUS cmd.scan, \"No override (defaults)\" means files larger "
             "than 64 MB are skipped; the other scanners set no size limit."),
        scopeGroup);
    sizeHint->setWordWrap(true);
    sizeHint->setEnabled(false);
    scopeLayout->addWidget(sizeHint);

    scopeLayout->addWidget(makeAppliesLabel(m_config, scopeGroup,
        [](const ScannerProfile &p) {
            return !p.maxFileSizeArg.isEmpty()
                || preScanSupports(p, QLatin1String("{maxfilesize}"))
                || preScanSupports(p, QLatin1String("{maxfilesize_bytes}"));
        }));

    scanLayout->addWidget(scopeGroup);

    // ── Detection ─────────────────────────────────────────────────────────
    auto *detGroup  = new QGroupBox(i18n("Detection"), scanPage);
    auto *detLayout = new QVBoxLayout(detGroup);

    m_detectPua = new QCheckBox(
        i18n("Detect potentially unwanted applications (PUA/adware)"), detGroup);
    m_detectPua->setChecked(m_config.detectPuaEnabled());
    detLayout->addWidget(m_detectPua);

    auto *puaHint = new QLabel(
        i18n("PUA detection finds adware, spyware, and other potentially "
             "unwanted software. This may produce additional findings that "
             "are not necessarily malicious."),
        detGroup);
    puaHint->setWordWrap(true);
    puaHint->setEnabled(false);
    detLayout->addWidget(puaHint);

    detLayout->addWidget(makeAppliesLabel(m_config, detGroup,
        [](const ScannerProfile &p) {
            return !p.detectPuaArgs.isEmpty() || !p.noPuaArgs.isEmpty()
                || preScanSupports(p, QLatin1String("{pua}"));
        }));

    scanLayout->addWidget(detGroup);
    scanLayout->addStretch();

    tabs->addTab(wrapScrollable(scanPage), i18n("Scan"));

    // ══════════════════════════════════════════════════════════════════════
    //  Tab 2 – General
    // ══════════════════════════════════════════════════════════════════════
    auto *generalPage   = new QWidget(tabs);
    auto *generalLayout = new QVBoxLayout(generalPage);
    generalLayout->setSpacing(12);

    // ── Privileges ────────────────────────────────────────────────────────
    auto *privGroup  = new QGroupBox(i18n("Privileges"), generalPage);
    auto *privLayout = new QVBoxLayout(privGroup);

    m_elevatedScan = new QCheckBox(
        i18n("Run scans with elevated privileges"), privGroup);
    m_elevatedScan->setChecked(m_config.elevatedScanEnabled());
    privLayout->addWidget(m_elevatedScan);

    auto *privHint = new QLabel(
        i18n("Allows scanning Unix filesystems that are not readable by the "
             "current user, such as other users' home directories. "
             "It is also required to scan volumes mounted by VeraCrypt."),
        privGroup);
    privHint->setWordWrap(true);
    privHint->setEnabled(false);
    privLayout->addWidget(privHint);

    auto *privApplies = new QLabel(
        i18n("<i>Applies to: all scanners</i>"), privGroup);
    privApplies->setTextFormat(Qt::RichText);
    privApplies->setWordWrap(true);
    privApplies->setEnabled(false);
    privLayout->addWidget(privApplies);

    // ── Output ────────────────────────────────────────────────────────────
    auto *outGroup  = new QGroupBox(i18n("Output"), generalPage);
    auto *outLayout = new QVBoxLayout(outGroup);

    m_verboseLog = new QCheckBox(
        i18n("Verbose log (show every scanned file)"), outGroup);
    m_verboseLog->setChecked(m_config.verboseLogEnabled());
    outLayout->addWidget(m_verboseLog);

    auto *verboseHint = new QLabel(
        i18n("When enabled, the scanner prints every file it processes to the "
             "activity log. This slows down the scan significantly on large "
             "volumes. Especially helpful when scanners unexpectedly skip files "
             "or quit mid-scan."),
        outGroup);
    verboseHint->setWordWrap(true);
    verboseHint->setEnabled(false);
    outLayout->addWidget(verboseHint);

    outLayout->addWidget(makeAppliesLabel(m_config, outGroup,
        [](const ScannerProfile &p) { return !p.verboseScanArgs.isEmpty(); }));

    // ── Scan Execution ────────────────────────────────────────────────────
    auto *execGroup  = new QGroupBox(i18n("Scan Execution"), generalPage);
    auto *execLayout = new QVBoxLayout(execGroup);

    m_parallelScan = new QCheckBox(
        i18n("Run scanners in parallel (instead of sequentially)"), execGroup);
    m_parallelScan->setChecked(m_config.parallelScanEnabled());
    execLayout->addWidget(m_parallelScan);

    auto *parallelHint = new QLabel(
        i18n("When enabled, all scanners start simultaneously. "
             "This is faster but uses more system resources. "
             "Recommended only for well-equipped machines."),
        execGroup);
    parallelHint->setWordWrap(true);
    parallelHint->setEnabled(false);
    execLayout->addWidget(parallelHint);

    // ── Display ───────────────────────────────────────────────────────────
    auto *dispGroup  = new QGroupBox(i18n("Display"), generalPage);
    auto *dispLayout = new QVBoxLayout(dispGroup);

    m_inhibitScreen = new QCheckBox(
        i18n("Prevent screen blanking during scans"), dispGroup);
    m_inhibitScreen->setChecked(m_config.inhibitScreenEnabled());
    dispLayout->addWidget(m_inhibitScreen);

    auto *screenHint = new QLabel(
        i18n("When enabled, the screen stays on while a scan is running."),
        dispGroup);
    screenHint->setWordWrap(true);
    screenHint->setEnabled(false);
    dispLayout->addWidget(screenHint);

    // "Display" is hidden for now; the feature is planned to return in a later
    // version.  The group and its wiring are kept intact — the inhibit-screen
    // setting still applies at its stored default — so restoring it is just a
    // matter of dropping this hide().
    dispGroup->hide();

    // ── Drives ────────────────────────────────────────────────────────────
    auto *drvGroup  = new QGroupBox(i18n("Drives"), generalPage);
    auto *drvLayout = new QVBoxLayout(drvGroup);

    m_showAllPartitions = new QCheckBox(
        i18n("Show all partitions (including EFI, boot, and system partitions)"),
        drvGroup);
    m_showAllPartitions->setChecked(m_config.showAllPartitionsEnabled());
    drvLayout->addWidget(m_showAllPartitions);

    auto *partHint = new QLabel(
        i18n("By default, system partitions such as EFI, boot, and partitions "
             "on the boot medium are hidden when selecting Windows partitions. "
             "Caution: operating on such partitions is dangerous."),
        drvGroup);
    partHint->setWordWrap(true);
    partHint->setEnabled(false);
    drvLayout->addWidget(partHint);

    // ── General-tab group order ────────────────────────────────────────────
    generalLayout->addWidget(execGroup);   // 1. Scan Execution
    generalLayout->addWidget(drvGroup);    // 2. Drives
    generalLayout->addWidget(privGroup);   // 3. Privileges
    generalLayout->addWidget(outGroup);    // 4. Output
    generalLayout->addWidget(dispGroup);   // Display — created above, kept hidden
    generalLayout->addStretch();

    tabs->addTab(wrapScrollable(generalPage), i18n("General"));

    // ══════════════════════════════════════════════════════════════════════
    //  Tab 3 – Filter (FUSE proxy)
    // ══════════════════════════════════════════════════════════════════════
    auto *filterPage   = new QWidget(tabs);
    auto *filterLayout = new QVBoxLayout(filterPage);
    filterLayout->setSpacing(12);

    // ── NSRL filter ──────────────────────────────────────────────────────
    auto *nsrlGroup  = new QGroupBox(i18n("NSRL Known-Good Filter"), filterPage);
    auto *nsrlLayout = new QVBoxLayout(nsrlGroup);

    auto *nsrlHint = new QLabel(
        i18n("The NSRL database contains SHA-256 hashes of known software. "
             "Files matching the NSRL are hidden from scanners, significantly "
             "reducing scan time."),
        nsrlGroup);
    nsrlHint->setWordWrap(true);
    nsrlHint->setEnabled(false);
    nsrlLayout->addWidget(nsrlHint);

    auto *nsrlRow = new QHBoxLayout;
    auto *nsrlLabel = new QLabel(i18n("NSRL database:"), nsrlGroup);
    m_nsrlCombo = new QComboBox(nsrlGroup);
    m_nsrlCombo->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);

    // Populate with discovered databases.
    m_nsrlCombo->addItem(i18n("Disabled"), QString());
    const auto databases = NsrlDatabase::discoverDatabases();
    for (const auto &db : databases)
        m_nsrlCombo->addItem(db.displayText(), db.filePath);

    // Select the currently configured database.
    const QString currentPath = m_config.nsrlDatPath();
    if (!currentPath.isEmpty()) {
        int idx = m_nsrlCombo->findData(currentPath);
        if (idx >= 0) {
            m_nsrlCombo->setCurrentIndex(idx);
        } else {
            // Configured path not in discovered list — add it manually.
            const QFileInfo fi(currentPath);
            m_nsrlCombo->addItem(fi.fileName(), currentPath);
            m_nsrlCombo->setCurrentIndex(m_nsrlCombo->count() - 1);
        }
    }

    auto *nsrlBrowse = new QPushButton(i18n("Browse\u2026"), nsrlGroup);
    connect(nsrlBrowse, &QPushButton::clicked, this, [this]() {
        const QString startDir = m_nsrlCombo->currentData().toString().isEmpty()
            ? NsrlDatabase::userNsrlDir()
            : QFileInfo(m_nsrlCombo->currentData().toString()).absolutePath();
        const QString path = QFileDialog::getOpenFileName(
            this, i18n("Select NSRL Database"),
            startDir,
            i18n("NSRL database (*.dat);;All files (*)"));
        if (path.isEmpty()) return;

        // Check if this file is already in the list.
        int idx = m_nsrlCombo->findData(path);
        if (idx >= 0) {
            m_nsrlCombo->setCurrentIndex(idx);
        } else {
            // Query info for the selected file.
            const NsrlDatabaseInfo info = NsrlDatabase::queryInfo(path);
            const QString text = info.valid ? info.displayText()
                                            : QFileInfo(path).fileName();
            m_nsrlCombo->addItem(text, path);
            m_nsrlCombo->setCurrentIndex(m_nsrlCombo->count() - 1);
        }
    });
    nsrlRow->addWidget(nsrlLabel);
    nsrlRow->addWidget(m_nsrlCombo, 1);
    nsrlRow->addWidget(nsrlBrowse);
    nsrlLayout->addLayout(nsrlRow);

    // Show the search directories as a hint.
    auto *nsrlDirHint = new QLabel(
        i18n("Place nsrl*.dat files in <tt>%1</tt> for automatic discovery.",
             breakablePath(NsrlDatabase::userNsrlDir())),
        nsrlGroup);
    nsrlDirHint->setWordWrap(true);
    nsrlDirHint->setEnabled(false);
    nsrlDirHint->setTextFormat(Qt::RichText);
    nsrlLayout->addWidget(nsrlDirHint);

    // ── NTFS options ─────────────────────────────────────────────────────
    auto *ntfsGroup  = new QGroupBox(i18n("NTFS Options"), filterPage);
    auto *ntfsLayout = new QVBoxLayout(ntfsGroup);

    m_exposeAds = new QCheckBox(
        i18n("Expose Alternate Data Streams (ADS)"), ntfsGroup);
    m_exposeAds->setChecked(m_config.exposeAdsEnabled());
    ntfsLayout->addWidget(m_exposeAds);

    auto *adsHint = new QLabel(
        i18n("Makes NTFS Alternate Data Streams visible to scanners as "
             "separate files. Malware can hide in ADS attached to legitimate "
             "files."),
        ntfsGroup);
    adsHint->setWordWrap(true);
    adsHint->setEnabled(false);
    ntfsLayout->addWidget(adsHint);

    // ADS filter: preset combo + custom expression.
    auto *adsFilterLabel = new QLabel(i18n("Alternate Data Streams filter:"), ntfsGroup);
    ntfsLayout->addWidget(adsFilterLabel);

    m_adsFilterCombo = new QComboBox(ntfsGroup);
    m_adsFilterCombo->addItem(i18n("All streams (no filter)"), QString());

    QList<FilterPreset> adsPresets, prePresets;
    FilterPresets::load(adsPresets, prePresets);
    for (const FilterPreset &p : adsPresets) {
        m_adsFilterCombo->addItem(p.label, p.expression);
        m_adsFilterCombo->setItemData(
            m_adsFilterCombo->count() - 1, p.expression, Qt::ToolTipRole);
    }
    m_adsFilterCombo->addItem(i18n("Custom\u2026"), QStringLiteral("__custom__"));

    m_adsFilterExpr = new QLineEdit(ntfsGroup);
    m_adsFilterExpr->setPlaceholderText(
        i18n("e.g.  -name '*.exe' -o -name '*.dll'"));

    // Restore saved value: match against presets or show custom.
    const QString savedAdsFilter = m_config.adsFilterExpression();
    if (savedAdsFilter.isEmpty()) {
        m_adsFilterCombo->setCurrentIndex(0);
        m_adsFilterExpr->setVisible(false);
    } else {
        int idx = m_adsFilterCombo->findData(savedAdsFilter);
        if (idx >= 0) {
            m_adsFilterCombo->setCurrentIndex(idx);
            m_adsFilterExpr->setVisible(false);
        } else {
            // Custom expression.
            m_adsFilterCombo->setCurrentIndex(m_adsFilterCombo->count() - 1);
            m_adsFilterExpr->setText(savedAdsFilter);
            m_adsFilterExpr->setVisible(true);
        }
    }

    connect(m_adsFilterCombo, qOverload<int>(&QComboBox::currentIndexChanged),
            this, [this](int) {
                const bool isCustom =
                    m_adsFilterCombo->currentData().toString()
                        == QLatin1String("__custom__");
                m_adsFilterExpr->setVisible(isCustom);
                if (!isCustom)
                    m_adsFilterExpr->clear();
            });

    ntfsLayout->addWidget(m_adsFilterCombo);
    ntfsLayout->addWidget(m_adsFilterExpr);

    // Enable/disable ADS filter controls based on ADS checkbox.
    auto updateAdsFilterState = [this]() {
        const bool enabled = m_exposeAds->isChecked();
        m_adsFilterCombo->setEnabled(enabled);
        m_adsFilterExpr->setEnabled(enabled);
    };
    connect(m_exposeAds, &QCheckBox::toggled, this, updateAdsFilterState);
    updateAdsFilterState();

    // ── Custom filter ────────────────────────────────────────────────────
    auto *customGroup  = new QGroupBox(i18n("Custom Pre-filter"), filterPage);
    auto *customLayout = new QVBoxLayout(customGroup);

    m_preFilterCombo = new QComboBox(customGroup);
    m_preFilterCombo->addItem(i18n("No filter"), QString());
    for (const FilterPreset &p : prePresets) {
        m_preFilterCombo->addItem(p.label, p.expression);
        m_preFilterCombo->setItemData(
            m_preFilterCombo->count() - 1, p.expression, Qt::ToolTipRole);
    }
    m_preFilterCombo->addItem(i18n("Custom\u2026"), QStringLiteral("__custom__"));

    m_filterExpr = new QLineEdit(customGroup);
    m_filterExpr->setPlaceholderText(
        i18n("e.g.  -not -path '*/Windows/*'"));

    // Restore saved value.
    const QString savedFilter = m_config.filterExpression();
    if (savedFilter.isEmpty()) {
        m_preFilterCombo->setCurrentIndex(0);
        m_filterExpr->setVisible(false);
    } else {
        int idx = m_preFilterCombo->findData(savedFilter);
        if (idx >= 0) {
            m_preFilterCombo->setCurrentIndex(idx);
            m_filterExpr->setVisible(false);
        } else {
            m_preFilterCombo->setCurrentIndex(m_preFilterCombo->count() - 1);
            m_filterExpr->setText(savedFilter);
            m_filterExpr->setVisible(true);
        }
    }

    connect(m_preFilterCombo, qOverload<int>(&QComboBox::currentIndexChanged),
            this, [this](int) {
                const bool isCustom =
                    m_preFilterCombo->currentData().toString()
                        == QLatin1String("__custom__");
                m_filterExpr->setVisible(isCustom);
                if (!isCustom)
                    m_filterExpr->clear();
            });

    customLayout->addWidget(m_preFilterCombo);
    customLayout->addWidget(m_filterExpr);

    // Syntax help link.
    auto *helpLink = new QLabel(
        QStringLiteral("<a href='#'>") + i18n("Filter syntax help\u2026")
        + QStringLiteral("</a>"), customGroup);
    helpLink->setCursor(Qt::PointingHandCursor);
    connect(helpLink, &QLabel::linkActivated, this, [this]() {
        FilterHelpDialog dlg(this);
        dlg.exec();
    });
    customLayout->addWidget(helpLink);

    // ── Pre-filter tab group order ─────────────────────────────────────────
    // NSRL goes last, and only appears when NSRL databases are actually
    // available (discovered, or one already configured) — otherwise it is an
    // empty, confusing control.  A configured path stays saved even while the
    // group is hidden (the combo keeps its selection), so hiding loses nothing.
    filterLayout->addWidget(customGroup);   // 1. Custom pre-filter
    filterLayout->addWidget(ntfsGroup);     // 2. NTFS options
    filterLayout->addWidget(nsrlGroup);     // 3. NSRL (conditional)
    if (databases.isEmpty() && currentPath.isEmpty())
        nsrlGroup->hide();
    filterLayout->addStretch();

    tabs->addTab(wrapScrollable(filterPage), i18n("Pre-filter"));

    // ── Buttons ───────────────────────────────────────────────────────────
    auto *buttons = new QDialogButtonBox(
        QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    topLayout->addWidget(buttons);

    connect(buttons, &QDialogButtonBox::accepted, this, &ScanOptionsDialog::onAccepted);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
}

void ScanOptionsDialog::onAccepted()
{
    m_config.setElevatedScanEnabled(m_elevatedScan->isChecked());
    m_config.setVerboseLogEnabled(m_verboseLog->isChecked());
    m_config.setMaxFileSizeMiB(m_maxFileSize->value());
    m_config.setScanArchivesEnabled(m_scanArchives->isChecked());
    m_config.setDetectPuaEnabled(m_detectPua->isChecked());
    m_config.setParallelScanEnabled(m_parallelScan->isChecked());
    m_config.setInhibitScreenEnabled(m_inhibitScreen->isChecked());
    m_config.setShowAllPartitionsEnabled(m_showAllPartitions->isChecked());

    // FUSE filter proxy options
    m_config.setNsrlDatPath(m_nsrlCombo->currentData().toString());
    m_config.setExposeAdsEnabled(m_exposeAds->isChecked());

    // ADS filter: use preset value or custom expression.
    {
        const QString comboVal = m_adsFilterCombo->currentData().toString();
        if (comboVal == QLatin1String("__custom__"))
            m_config.setAdsFilterExpression(m_adsFilterExpr->text().trimmed());
        else
            m_config.setAdsFilterExpression(comboVal);
    }

    // Pre-filter: use preset value or custom expression.
    {
        const QString comboVal = m_preFilterCombo->currentData().toString();
        if (comboVal == QLatin1String("__custom__"))
            m_config.setFilterExpression(m_filterExpr->text().trimmed());
        else
            m_config.setFilterExpression(comboVal);
    }

    accept();
}

} // namespace AVRunner

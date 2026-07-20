// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "managescannersdialog.h"
#include "uimetrics.h"
#include "config/avconfig.h"

#include <KLocalizedString>

#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QListWidget>
#include <QPushButton>
#include <QVBoxLayout>

namespace AVRunner {

ManageScannersDialog::ManageScannersDialog(AVConfig &config, QWidget *parent)
    : QDialog(parent)
    , m_config(config)
{
    setWindowTitle(i18n("Manage Scanners"));
    setMinimumWidth(UiMetrics::chars(this, 46));

    auto *root = new QVBoxLayout(this);

    auto *desc = new QLabel(
        i18n("Enable or disable scanners and change their order.\n"
             "Disabled scanners are skipped by \"Scan All\" and \"Signature Update\"\n"
             "but remain accessible in their tab."), this);
    desc->setWordWrap(true);
    root->addWidget(desc);

    // ── List + buttons row ───────────────────────────────────────────────
    auto *row = new QHBoxLayout;

    m_list = new QListWidget(this);
    m_list->setDragDropMode(QAbstractItemView::InternalMove);

    // Populate from config: scanner profiles in current order.
    const QList<ScannerProfile> profiles = config.scannerProfiles();
    const QStringList order = config.scannerOrder();

    // Build ordered list: ordered IDs first, then any remaining.
    // For the "remaining" group (scanners that aren't in the saved
    // ScannerOrder yet — typically all of them on a fresh install),
    // sort enabled scanners before disabled ones so the default
    // arrangement matches what a new user would expect: scanners
    // they'll actually use up front, the shipped-but-off fallbacks
    // (currently ClamAV) at the end.  Within each group, alphabetical.
    QStringList orderedIds;
    for (const QString &id : order) {
        for (const ScannerProfile &p : profiles) {
            if (p.id == id) {
                orderedIds << id;
                break;
            }
        }
    }
    QStringList remainingEnabled;
    QStringList remainingDisabled;
    for (const ScannerProfile &p : profiles) {
        if (orderedIds.contains(p.id))
            continue;
        if (config.scannerEnabled(p.id))
            remainingEnabled << p.id;
        else
            remainingDisabled << p.id;
    }
    orderedIds << remainingEnabled << remainingDisabled;

    for (const QString &id : orderedIds) {
        for (const ScannerProfile &p : profiles) {
            if (p.id != id) continue;
            auto *item = new QListWidgetItem(p.displayName, m_list);
            item->setData(Qt::UserRole, p.id);
            item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
            item->setCheckState(config.scannerEnabled(p.id)
                                    ? Qt::Checked : Qt::Unchecked);
            break;
        }
    }

    row->addWidget(m_list, 1);

    // Up/Down buttons.
    auto *btnCol = new QVBoxLayout;
    btnCol->addStretch();

    auto *upBtn = new QPushButton(
        QIcon::fromTheme(QStringLiteral("go-up")), i18n("Up"), this);
    connect(upBtn, &QPushButton::clicked, this, [this]() { moveSelected(-1); });
    btnCol->addWidget(upBtn);

    auto *downBtn = new QPushButton(
        QIcon::fromTheme(QStringLiteral("go-down")), i18n("Down"), this);
    connect(downBtn, &QPushButton::clicked, this, [this]() { moveSelected(+1); });
    btnCol->addWidget(downBtn);

    btnCol->addStretch();
    row->addLayout(btnCol);
    root->addLayout(row);

    // ── Dialog buttons ───────────────────────────────────────────────────
    auto *buttons = new QDialogButtonBox(
        QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    connect(buttons, &QDialogButtonBox::accepted, this, [this]() {
        apply();
        accept();
    });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    root->addWidget(buttons);
}

void ManageScannersDialog::moveSelected(int direction)
{
    const int cur = m_list->currentRow();
    const int target = cur + direction;
    if (cur < 0 || target < 0 || target >= m_list->count())
        return;

    auto *item = m_list->takeItem(cur);
    m_list->insertItem(target, item);
    m_list->setCurrentRow(target);
}

void ManageScannersDialog::apply()
{
    QStringList order;
    bool changed = false;

    for (int i = 0; i < m_list->count(); ++i) {
        const auto *item = m_list->item(i);
        const QString id = item->data(Qt::UserRole).toString();
        const bool enabled = (item->checkState() == Qt::Checked);

        order << id;
        if (m_config.scannerEnabled(id) != enabled) {
            m_config.setScannerEnabled(id, enabled);
            changed = true;
        }
    }

    if (order != m_config.scannerOrder()) {
        m_config.setScannerOrder(order);
        changed = true;
    }

    if (changed)
        Q_EMIT scannersChanged();
}

} // namespace AVRunner

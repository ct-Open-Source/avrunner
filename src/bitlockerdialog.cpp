// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "bitlockerdialog.h"
#include "uimetrics.h"

#include <KLocalizedString>

#include <QApplication>
#include <QDesktopServices>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QUrl>
#include <QVBoxLayout>

namespace AVRunner {

// Microsoft's short URL for the recovery key portal.
static const char kMsRecoveryUrl[] =
    "https://account.microsoft.com/devices/recoverykey";

// ── Helpers ───────────────────────────────────────────────────────────────────

/**
 * Return true if the input consists solely of digits and hyphens
 * (i.e. it looks like a recovery key, not a password).
 */
static bool isNumericInput(const QString &text)
{
    const QString trimmed = text.trimmed();
    if (trimmed.isEmpty()) return false;
    for (const QChar &c : trimmed)
        if (!c.isDigit() && c != QLatin1Char('-'))
            return false;
    return true;
}

/**
 * Validate a BitLocker recovery key.
 *
 * Valid formats (both accepted):
 *   123456-234567-345678-456789-567890-678901-789012-890123  (with hyphens)
 *   12345623456734567845678956789067890178901289012          (digits only)
 *
 * The key consists of exactly 8 groups of 6 decimal digits.
 */
static bool isValidRecoveryKey(const QString &text)
{
    const QString stripped = QString(text).remove(QLatin1Char('-')).trimmed();
    if (stripped.length() != 48) return false;
    static const QRegularExpression digits(QStringLiteral("^\\d{48}$"));
    return digits.match(stripped).hasMatch();
}

/** Format a stripped 48-digit key as XXXXXX-XXXXXX-… for display. */
static QString formatRecoveryKey(const QString &raw)
{
    const QString stripped = QString(raw).remove(QLatin1Char('-'));
    if (stripped.length() != 48) return raw;
    QStringList groups;
    groups.reserve(8);
    for (int i = 0; i < 48; i += 6)
        groups.append(stripped.mid(i, 6));
    return groups.join(QLatin1Char('-'));
}

// ── Construction ──────────────────────────────────────────────────────────────

BitLockerDialog::BitLockerDialog(const WindowsPartition &partition,
                                 QWidget *parent,
                                 const QString &prefillKey)
    : QDialog(parent)
{
    setWindowTitle(i18n("BitLocker – Unlock Encrypted Partition"));
    setMinimumWidth(UiMetrics::chars(this, 62));
    setupUi(partition, prefillKey);
}

void BitLockerDialog::setupUi(const WindowsPartition &partition,
                               const QString &prefillKey)
{
    auto *root = new QVBoxLayout(this);
    root->setSpacing(12);

    // ── Header ────────────────────────────────────────────────────────────
    auto *headerRow = new QHBoxLayout;
    auto *lockIcon  = new QLabel(this);
    lockIcon->setPixmap(
        QIcon::fromTheme(QStringLiteral("object-locked"))
            .pixmap(48, 48));
    auto *headerText = new QLabel(
        QStringLiteral("<b>%1</b>")
            .arg(i18n("BitLocker Encryption Detected")),
        this);
    headerText->setTextFormat(Qt::RichText);
    headerRow->addWidget(lockIcon);
    headerRow->addWidget(headerText, 1);
    root->addLayout(headerRow);

    // ── Partition info ────────────────────────────────────────────────────
    auto *infoForm = new QFormLayout;
    infoForm->setLabelAlignment(Qt::AlignRight);

    auto addInfo = [&](const QString &label, const QString &value) {
        auto *v = new QLabel(value, this);
        v->setTextInteractionFlags(Qt::TextSelectableByMouse);
        infoForm->addRow(label, v);
    };

    const QString name = partition.label.isEmpty()
        ? partition.devicePath
        : QStringLiteral("%1 (%2)").arg(partition.label, partition.devicePath);
    addInfo(i18n("Partition:"), name);
    if (partition.sizeBytes > 0)
        addInfo(i18n("Size:"),      partition.sizeString());

    // Show the BitLocker Key Protector Identifier(s) so the user can look up
    // the correct recovery key in the Microsoft account recovery portal.
    // These are read from dislocker-metadata during scan and differ from the
    // Linux partition UUID shown by blkid.
    if (!partition.keyProtectorIds.isEmpty()) {
        for (const QString &id : partition.keyProtectorIds)
            addInfo(i18n("Key Protector ID:"), id);
    } else if (!partition.uuid.isEmpty()) {
        // Fallback: show the partition UUID if metadata was unavailable
        addInfo(i18n("Volume ID (fallback):"), partition.uuid);
    }

    root->addLayout(infoForm);

    // ── Explanation ───────────────────────────────────────────────────────
    auto *explanation = new QLabel(
        i18n("This partition is encrypted with BitLocker. "
             "Enter the 48-digit recovery key or the BitLocker password "
             "to mount it <b>read-only</b> for virus scanning."),
        this);
    explanation->setTextFormat(Qt::RichText);
    explanation->setWordWrap(true);
    root->addWidget(explanation);

    // ── Key input ─────────────────────────────────────────────────────────
    auto *keyRow = new QHBoxLayout;

    m_keyEdit = new QLineEdit(this);
    m_keyEdit->setPlaceholderText(
        i18n("Recovery key or BitLocker password"));
    m_keyEdit->setEchoMode(QLineEdit::Password);
    // BitLocker passwords may be up to 256 characters; the 48-digit recovery
    // key is well within that.  (Was 128, which could silently truncate a long
    // passphrase.)
    m_keyEdit->setMaxLength(256);
    m_keyEdit->setMinimumWidth(UiMetrics::chars(this, 40));

    auto *toggleBtn = new QPushButton(
        QIcon::fromTheme(QStringLiteral("password-show-on")),
        i18n("Show"), this);
    toggleBtn->setCheckable(true);
    toggleBtn->setMinimumWidth(UiMetrics::chars(this, 10));

    keyRow->addWidget(m_keyEdit, 1);
    keyRow->addWidget(toggleBtn);

    auto *keyForm = new QFormLayout;
    keyForm->addRow(i18n("Key / Password:"), keyRow);
    root->addLayout(keyForm);

    // Pre-fill with cached key from a previous attempt (if any).
    if (!prefillKey.isEmpty()) {
        if (isNumericInput(prefillKey)) {
            const QString formatted = formatRecoveryKey(prefillKey);
            m_keyEdit->setText(formatted);
        } else {
            m_keyEdit->setText(prefillKey);
        }
        m_keyEdit->selectAll();
    }

    // ── Validation indicator ──────────────────────────────────────────────
    auto *validationLabel = new QLabel(this);
    validationLabel->setTextFormat(Qt::RichText);
    root->addWidget(validationLabel);

    // ── Microsoft recovery key link ───────────────────────────────────────
    auto *linkBox = new QHBoxLayout;
    auto *linkIcon = new QLabel(this);
    linkIcon->setPixmap(
        QIcon::fromTheme(QStringLiteral("help-hint"))
            .pixmap(16, 16));
    auto *linkText = new QLabel(
        i18n("Don't have the key? Retrieve it from your Microsoft account:"),
        this);
    linkText->setWordWrap(true);
    linkBox->addWidget(linkIcon);
    linkBox->addWidget(linkText, 1);
    root->addLayout(linkBox);

    auto *msLinkBtn = new QPushButton(
        QIcon::fromTheme(QStringLiteral("internet-web-browser")),
        i18n("Open Microsoft Account Recovery Keys Page"),
        this);
    msLinkBtn->setToolTip(QString::fromUtf8(kMsRecoveryUrl));
    root->addWidget(msLinkBtn);

    // ── Separator ─────────────────────────────────────────────────────────
    auto *sep = new QFrame(this);
    sep->setFrameShape(QFrame::HLine);
    sep->setFrameShadow(QFrame::Sunken);
    root->addWidget(sep);

    // ── Buttons ───────────────────────────────────────────────────────────
    m_buttons = new QDialogButtonBox(this);

    auto *unlockBtn = m_buttons->addButton(
        i18n("Unlock && Mount"), QDialogButtonBox::AcceptRole);
    unlockBtn->setIcon(
        QIcon::fromTheme(QStringLiteral("object-unlocked")));
    unlockBtn->setEnabled(false);   // enabled when key is valid

    auto *skipBtn = m_buttons->addButton(
        i18n("Skip this Partition"), QDialogButtonBox::RejectRole);
    skipBtn->setIcon(
        QIcon::fromTheme(QStringLiteral("go-next-skip")));

    auto *cancelBtn = m_buttons->addButton(QDialogButtonBox::Cancel);
    cancelBtn->setToolTip(
        i18n("Cancel mounting all remaining partitions"));

    root->addWidget(m_buttons);

    // ── Connections ───────────────────────────────────────────────────────
    connect(m_keyEdit, &QLineEdit::textChanged,
            this, [this, unlockBtn, validationLabel](const QString &text) {
        const bool empty = text.trimmed().isEmpty();
        const bool numeric = isNumericInput(text);

        // Auto-format: only when purely numeric (recovery key mode).
        // After pasting a stripped 48-digit key, insert hyphens.
        if (numeric) {
            const QString stripped = QString(text).remove(QLatin1Char('-'));
            if (stripped.length() == 48 && !text.contains(QLatin1Char('-'))) {
                const QString formatted = formatRecoveryKey(stripped);
                m_keyEdit->blockSignals(true);
                m_keyEdit->setText(formatted);
                m_keyEdit->blockSignals(false);
            }
        }

        if (empty) {
            unlockBtn->setEnabled(false);
            validationLabel->clear();
        } else if (isValidRecoveryKey(text)) {
            // A complete 48-digit recovery key.
            unlockBtn->setEnabled(true);
            validationLabel->setText(
                QStringLiteral("<span style='color:#007700'>✓ %1</span>")
                    .arg(i18n("Valid 48-digit recovery key")));
        } else {
            // Anything else non-empty is treated as a BitLocker password.
            // A BitLocker password may be purely numeric and much shorter than
            // 48 digits, so numeric input that is not a full recovery key must
            // NOT disable the button — otherwise a numeric password can never
            // be submitted (the reported symptom: the button stayed greyed out
            // after 8 digits because all-digit input was taken for a recovery
            // key and gated at 48).
            unlockBtn->setEnabled(true);
            if (numeric) {
                // Ambiguous: a numeric password, or a recovery key still being
                // typed.  Show digit progress as neutral guidance only — never
                // as a blocking error, since the button is now enabled.
                const int digits = QString(text)
                    .remove(QLatin1Char('-')).length();
                validationLabel->setText(
                    QStringLiteral("<span style='color:#888888'>%1</span>")
                        .arg(i18n("%1/48 recovery-key digits — or a BitLocker password",
                                  QString::number(digits))));
            } else {
                validationLabel->setText(
                    QStringLiteral("<span style='color:#007700'>✓ %1</span>")
                        .arg(i18n("Password mode")));
            }
        }
    });

    connect(toggleBtn, &QPushButton::toggled,
            this, [this, toggleBtn](bool checked) {
        m_keyEdit->setEchoMode(
            checked ? QLineEdit::Normal : QLineEdit::Password);
        toggleBtn->setIcon(QIcon::fromTheme(
            checked ? QStringLiteral("password-show-off")
                    : QStringLiteral("password-show-on")));
        toggleBtn->setText(checked ? i18n("Hide") : i18n("Show"));
    });

    connect(msLinkBtn, &QPushButton::clicked,
            this, &BitLockerDialog::onOpenMicrosoftPage);

    connect(unlockBtn, &QPushButton::clicked,
            this, &BitLockerDialog::onUnlock);
    connect(skipBtn,   &QPushButton::clicked,
            this, &BitLockerDialog::onSkip);
    connect(cancelBtn, &QPushButton::clicked,
            this, &QDialog::reject);
}

// ── Public interface ──────────────────────────────────────────────────────────

QString BitLockerDialog::recoveryKey() const
{
    const QString text = m_keyEdit->text().trimmed();
    if (isNumericInput(text)) {
        // Recovery key mode: return in 123456-234567-... format.
        // dislocker -p requires hyphens; formatRecoveryKey() guarantees
        // exactly 8 groups of 6 digits regardless of how the user typed it.
        const QString stripped = QString(text).remove(QLatin1Char('-'));
        return formatRecoveryKey(stripped);
    }
    // Password mode: return as-is.
    return text;
}

// ── Private slots ─────────────────────────────────────────────────────────────

void BitLockerDialog::onUnlock()
{
    m_result = Result::Unlock;
    accept();
}

void BitLockerDialog::onSkip()
{
    m_result = Result::Skip;
    reject();
}

void BitLockerDialog::onOpenMicrosoftPage()
{
    QDesktopServices::openUrl(QUrl(QString::fromUtf8(kMsRecoveryUrl)));
}

void BitLockerDialog::onKeyTextChanged(const QString &)
{
    // Handled inline in the lambda above.
}

void BitLockerDialog::onToggleVisibility()
{
    // Handled inline in the lambda above.
}

} // namespace AVRunner

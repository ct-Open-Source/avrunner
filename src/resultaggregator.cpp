// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "resultaggregator.h"
#include "lifecycle_debug.h"

#include <QRegularExpression>
#include <QUrl>

#ifdef AVRUNNER_NO_KI18N
static inline QString i18n(const char *s) { return QString::fromUtf8(s); }
#else
#include <KLocalizedString>
#endif

namespace AVRunner {


ResultAggregator::ResultAggregator(QObject *parent)
    : QObject(parent)
{
    LIFECYCLE_CTOR("ResultAggregator");
}

ResultAggregator::~ResultAggregator()
{
    LIFECYCLE_DTOR("ResultAggregator");
}

void ResultAggregator::beginScan(const QString &scannerId,
                                 const QString &scannerName,
                                 const QString &targetPath)
{
    m_result            = ScanResult{};
    m_result.scannerId  = scannerId;
    m_result.scannerName= scannerName;
    m_result.targetPath = targetPath;
    m_result.startedAt  = QDateTime::currentDateTime();
    m_result.state      = ScanResult::State::Running;
    m_scannerVersion.clear();
    m_engineVersion.clear();
    m_signatureDate.clear();
}

void ResultAggregator::endScan(bool aborted)
{
    endScan(aborted ? ScanResult::State::Aborted : ScanResult::State::Finished);
}

void ResultAggregator::endScan(ScanResult::State terminalState)
{
    m_result.finishedAt = QDateTime::currentDateTime();
    m_result.state = terminalState;
    Q_EMIT scanFinished(m_result);
}

void ResultAggregator::onLineParsed(const QString &rawLine,
                                    const QJsonObject &parsed)
{
    // Silently ignore output arriving outside an active scan.
    if (!isActive())
        return;

    const QString type = parsed.value(QStringLiteral("type")).toString();

    if (type == QLatin1String("infected")) {
        const QString rawFile = parsed.value(QStringLiteral("file")).toString();
        const QString file = decodeAndRemapPath(rawFile);
        const QString sig  = parsed.value(QStringLiteral("signature")).toString();

        // The FUSE proxy renders a synthetic ADS entry as
        // "<carrier>:<stream>:" — the *trailing* colon is its deliberate
        // marker (NTFS forbids colons in real filenames), set so an ADS can
        // be told apart from a scanner's archive-member notation such as
        // IKARUS' "container:base64:unnamed".  A finding on such an entry is
        // a real threat hidden in a stream, never a sub-object duplicate, so
        // it must never be suppressed.  Tested on the *raw* scanner path:
        // decodeAndRemapPath() runs the remapper, which strips the trailing
        // colon, so its output cannot be used for this check.
        const bool isAdsEntry = rawFile.endsWith(QLatin1Char(':'));

        if (!isAdsEntry && !m_subObjectPattern.isEmpty() && !file.isEmpty()) {
            // Case 1: Pattern matches in the FILE PATH (e.g. IKARUS
            // ":base64:unnamed").  The container was already reported as a
            // separate finding without the sub-object suffix, so we simply
            // skip the duplicate.
            if (file.contains(m_subObjectPattern))
                return;

            // Case 2: Pattern matches in the SIGNATURE (e.g. WithSecure
            // "member-name=").  There is no separate container-level line,
            // so the first match creates a single finding for the container
            // path with a cleaned-up signature; subsequent matches for the
            // same path are skipped.
            if (sig.contains(m_subObjectPattern)) {
                const bool seen = std::any_of(
                    m_result.findings.cbegin(), m_result.findings.cend(),
                    [&file](const ScanFinding &f) {
                        return (f.type == ScanFinding::Type::Infected
                                || f.type == ScanFinding::Type::Skipped)
                            && f.file == file;
                    });
                if (seen)
                    return;

                // First sub-object for this container.
                ScanFinding f;
                f.type = ScanFinding::Type::Infected;
                f.file = file;
                // Strip the sub-object marker and everything after it
                // (e.g. "Encrypted_archive member-name=7z.exe"
                //     → "Encrypted_archive").
                const int pos = sig.indexOf(m_subObjectPattern);
                f.signature = (pos > 0)
                    ? sig.left(pos).trimmed()
                    : sig;
                f.status = parsed.value(QStringLiteral("status")).toString();
                f.raw    = parsed;

                // Reclassify pseudo-detections as Skipped.
                if (m_skipSignatures.contains(f.signature)) {
                    f.type       = ScanFinding::Type::Skipped;
                    f.skipReason = f.signature;
                    f.signature.clear();
                }

                m_result.findings.append(f);
                Q_EMIT findingAdded(f);
                return;
            }
        }

        ScanFinding f;
        f.type      = ScanFinding::Type::Infected;
        f.file      = file;
        f.signature = parsed.value(QStringLiteral("signature")).toString();
        f.status    = parsed.value(QStringLiteral("status")).toString();
        f.raw       = parsed;

        // Reclassify pseudo-detections as Skipped.
        if (m_skipSignatures.contains(f.signature)) {
            f.type       = ScanFinding::Type::Skipped;
            f.skipReason = f.signature;
            f.signature.clear();
        }

        m_result.findings.append(f);
        Q_EMIT findingAdded(f);

    } else if (type == QLatin1String("error")) {
        // Errors with a file path (e.g. not-scanned files) become Skipped
        // findings so they appear in the table alongside infected files.
        // Errors without a file path (scanner errors) become system warnings.
        const QString msg  = parsed.value(QStringLiteral("message")).toString();
        const QString rawFile = parsed.value(QStringLiteral("file")).toString();
        const QString file = decodeAndRemapPath(rawFile);

        // Skip sub-object error entries as well — but never an ADS entry
        // (trailing-colon proxy marker), which is a real stream, not a
        // sub-object duplicate.  See the infected branch above.
        if (!rawFile.endsWith(QLatin1Char(':'))
            && !m_subObjectPattern.isEmpty() && !file.isEmpty()
            && file.contains(m_subObjectPattern)) {
            return;
        }

        if (!file.isEmpty()) {
            ScanFinding f;
            f.type       = ScanFinding::Type::Skipped;
            f.file       = file;
            f.skipReason = msg.isEmpty() ? i18n("Not scanned") : msg;
            f.status     = QStringLiteral("SKIPPED");
            f.raw        = parsed;
            m_result.findings.append(f);
            Q_EMIT findingAdded(f);
        } else {
            const QString text = msg.isEmpty() ? rawLine : msg;
            m_result.warnings.append(text);
            Q_EMIT warningAdded(text);
        }

    } else if (type == QLatin1String("summary")) {
        // Multiple summary lines may arrive; merge them.
        auto readInt = [&](const QString &key) -> int {
            const QJsonValue v = parsed.value(key);
            if (v.isString())  return v.toString().toInt();
            if (v.isDouble())  return static_cast<int>(v.toDouble());
            return -1;
        };

        if (const int n = readInt(QStringLiteral("count")); n >= 0)
            m_result.summary.infectedCount = n;
        if (const int n = readInt(QStringLiteral("scanned")); n >= 0)
            m_result.summary.scannedCount = n;
        if (const int n = readInt(QStringLiteral("items")); n >= 0)
            m_result.summary.itemCount = n;
        if (const int n = readInt(QStringLiteral("errors")); n >= 0)
            m_result.summary.errorCount = n;

        if (!m_result.summary.rawText.isEmpty())
            m_result.summary.rawText += QLatin1Char('\n');
        m_result.summary.rawText += rawLine;

        Q_EMIT summaryUpdated(m_result.summary);

    } else if (type == QLatin1String("progress") && !m_versionPattern.isEmpty()) {
        // Try to extract version/engine/VDB info from progress lines.
        const QString msg = parsed.value(QStringLiteral("message")).toString();
        if (!msg.isEmpty()) {
            static const QRegularExpression reVersion(
                QStringLiteral("(?P<n>.*)")  // dummy – overridden below
            );
            QRegularExpression re(m_versionPattern,
                QRegularExpression::UseUnicodePropertiesOption);
            if (re.isValid()) {
                const QRegularExpressionMatch m = re.match(msg);
                if (m.hasMatch()) {
                    const QString v = m.captured(QStringLiteral("version"));
                    const QString e = m.captured(QStringLiteral("engine"));
                    const QString d = m.captured(QStringLiteral("vdb"));
                    if (!v.isNull() && m_scannerVersion.isEmpty())
                        m_scannerVersion = v;
                    if (!e.isNull() && m_engineVersion.isEmpty())
                        m_engineVersion = e;
                    if (!d.isNull() && m_signatureDate.isEmpty())
                        m_signatureDate = d;
                }
            }
        }
    }
}

void ResultAggregator::addWarning(const QString &message)
{
    m_result.warnings.append(message);
    Q_EMIT warningAdded(message);
}

void ResultAggregator::setSubObjectPattern(const QString &pattern)
{
    m_subObjectPattern = pattern;
}

void ResultAggregator::setVersionPattern(const QString &pattern)
{
    m_versionPattern = pattern;
}

QString ResultAggregator::decodePath(const QString &raw) const
{
    switch (m_pathEncoding) {
    case ParserProfile::PathEncoding::Uri:
        if (raw.startsWith(QLatin1String("file://")))
            return QUrl(raw).toLocalFile();
        return raw;
    case ParserProfile::PathEncoding::Url: {
        QString p = raw;
        p.replace(QLatin1Char('+'), QLatin1Char(' '));
        return QUrl::fromPercentEncoding(p.toUtf8());
    }
    case ParserProfile::PathEncoding::Plain:
    default:
        return raw;
    }
}

} // namespace AVRunner

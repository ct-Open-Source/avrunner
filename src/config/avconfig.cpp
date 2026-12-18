// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "avconfig.h"

#include <KConfig>
#include <KConfigGroup>

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QStandardPaths>

namespace AVRunner {

// ── Helpers ──────────────────────────────────────────────────────────────────

/// Read a bool entry case-insensitively.  KConfig's readEntry(key, bool)
/// only recognises lowercase "true"/"false"; user-edited config files
/// commonly contain "True"/"False" or "TRUE"/"FALSE".
static bool readBool(const KConfigGroup &g, const char *key, bool fallback)
{
    const QString val = g.readEntry(key, QString());
    if (val.isEmpty())
        return fallback;
    return val.compare(QLatin1String("true"), Qt::CaseInsensitive) == 0
        || val == QLatin1String("1");
}

static QStringList splitArgs(const QString &s)
{
    if (s.isEmpty()) return {};
    return s.split(QLatin1Char(','), Qt::SkipEmptyParts);
}

RunAs AVConfig::parseRunAs(const QString &value)
{
    const QString v = value.trimmed().toLower();
    if (v == QLatin1String("sudo"))   return RunAs::Sudo;
    if (v == QLatin1String("pkexec")) return RunAs::Pkexec;
    return RunAs::None;
}

// ── Constructor / reload ─────────────────────────────────────────────────────

AVConfig::AVConfig()
    : m_config(KSharedConfig::openConfig())
{
    ensureDefaults();
}

void AVConfig::reload()
{
    m_config->reparseConfiguration();
}

// ── Scanner definitions from .conf files ─────────────────────────────────────

QStringList AVConfig::scannerConfFiles() const
{
    // Collect *.conf from XDG data dirs + development fallback:
    //   ~/.local/share/avrunner/scanners/  (user overrides, highest priority)
    //   /usr/share/avrunner/scanners/      (system defaults)
    //   <binary-dir>/../packaging/scanners/ (development fallback)
    QStringList searchDirs;

    const QStringList dataDirs = QStandardPaths::standardLocations(
        QStandardPaths::GenericDataLocation);
    for (const QString &dir : dataDirs)
        searchDirs << dir + QStringLiteral("/avrunner/scanners");

    // Development fallback: packaging/scanners/ relative to the binary.
    const QString devDir = QCoreApplication::applicationDirPath()
        + QStringLiteral("/../packaging/scanners");
    if (QDir(devDir).exists())
        searchDirs << devDir;

    // Build map: id → path (first occurrence wins = user override)
    QMap<QString, QString> byId;
    for (const QString &scannerDir : searchDirs) {
        const QDir d(scannerDir);
        if (!d.exists()) continue;
        const auto entries = d.entryInfoList(
            {QStringLiteral("*.conf")}, QDir::Files, QDir::Name);
        for (const QFileInfo &fi : entries) {
            const QString id = fi.completeBaseName();
            if (!byId.contains(id))
                byId.insert(id, fi.absoluteFilePath());
        }
    }

    return byId.values();
}

QString AVConfig::findScannerConfFile(const QString &id) const
{
    QStringList searchDirs;

    const QStringList dataDirs = QStandardPaths::standardLocations(
        QStandardPaths::GenericDataLocation);
    for (const QString &dir : dataDirs)
        searchDirs << dir + QStringLiteral("/avrunner/scanners");

    const QString devDir = QCoreApplication::applicationDirPath()
        + QStringLiteral("/../packaging/scanners");
    if (QDir(devDir).exists())
        searchDirs << devDir;

    const QString filename = id + QStringLiteral(".conf");
    for (const QString &dir : searchDirs) {
        const QString path = dir + QLatin1Char('/') + filename;
        if (QFileInfo::exists(path))
            return path;
    }
    return {};
}

ScannerProfile AVConfig::loadScannerFromFile(const QString &path)
{
    ScannerProfile p;
    KConfig ini(path, KConfig::SimpleConfig);
    KConfigGroup g = ini.group(QStringLiteral("Scanner"));

    p.id             = QFileInfo(path).completeBaseName();
    p.displayName    = g.readEntry("DisplayName", p.id);
    p.sortOrder      = g.readEntry("SortOrder", 0);
    p.scanBinary     = g.readEntry("ScanBinary", QString());
    p.scanArgs       = splitArgs(g.readEntry("ScanArgs", QString()));
    p.verboseScanArgs = splitArgs(g.readEntry("VerboseScanArgs", QString()));
    p.maxFileSizeArg = g.readEntry("MaxFileSizeArg", QString());
    p.noArchiveArgs  = splitArgs(g.readEntry("NoArchiveArgs", QString()));
    p.detectPuaArgs  = splitArgs(g.readEntry("DetectPuaArgs", QString()));
    p.noPuaArgs      = splitArgs(g.readEntry("NoPuaArgs", QString()));

    // Pre-scan configuration step (optional)
    p.preScanBinary  = g.readEntry("PreScanBinary", QString());
    p.preScanArgs    = splitArgs(g.readEntry("PreScanArgs", QString()));
    p.preScanArgs2   = splitArgs(g.readEntry("PreScanArgs2", QString()));
    p.preScanArgs3   = splitArgs(g.readEntry("PreScanArgs3", QString()));
    {
        const QString ra = g.readEntry("PreScanRunAs", QString());
        if (ra == QLatin1String("pkexec"))
            p.preScanRunAs = RunAs::Pkexec;
        else if (ra == QLatin1String("sudo"))
            p.preScanRunAs = RunAs::Sudo;
    }
    p.parserProfile  = g.readEntry("OutputParser", QString());
    p.scanInfoPattern = g.readEntry("ScanInfoPattern", QString());
    p.countFilesBefore = readBool(g, "CountFilesBefore", false);
    p.exitCodeInfected = g.readEntry("ExitCodeInfected", 1);
    // Comma-separated "partial scan" exit codes (scan ran, some files
    // skipped — e.g. ESET odscan 10).  verdict() treats these as a Warning,
    // not a failure.
    const QStringList partialCodes = splitArgs(g.readEntry("ExitCodesPartial", QString()));
    for (const QString &s : partialCodes) {
        bool ok = false;
        const int code = s.trimmed().toInt(&ok);
        if (ok)
            p.partialExitCodes << code;
    }
    p.eicarDetects   = readBool(g, "EicarDetects", true);

    p.updateBinary   = g.readEntry("UpdateBinary", QString());
    p.updateArgs     = splitArgs(g.readEntry("UpdateArgs", QString()));
    p.updateRunAs    = parseRunAs(g.readEntry("UpdateRunAs", QStringLiteral("none")));
    p.updateLockFiles = splitArgs(g.readEntry("UpdateLockFiles", QString()));
    p.updateAsync    = readBool(g, "UpdateAsync", false);
    p.updatePollTimeoutSeconds = g.readEntry("UpdatePollTimeoutSeconds", 15);
    p.updateProcessTimeoutSeconds = g.readEntry("UpdateProcessTimeoutSeconds", 300);
    p.updateAlreadyCurrentPattern = g.readEntry("UpdateAlreadyCurrentPattern", QString());
    p.updateSucceededPattern = g.readEntry("UpdateSucceededPattern", QString());
    p.signatureFiles = splitArgs(g.readEntry("SignatureFiles", QString()));
    p.sigDateBinary  = g.readEntry("SigDateBinary", QString());
    p.sigDateArgs    = splitArgs(g.readEntry("SigDateArgs", QString()));
    p.sigDateRunAs   = parseRunAs(g.readEntry("SigDateRunAs", QStringLiteral("none")));
    p.sigDateJsonPath = g.readEntry("SigDateJsonPath", QString());
    p.sigDateFormat  = g.readEntry("SigDateFormat", QString());

    p.sigFingerprintBinary  = g.readEntry("SigFingerprintBinary", QString());
    p.sigFingerprintArgs    = splitArgs(g.readEntry("SigFingerprintArgs", QString()));
    p.sigFingerprintRunAs   = parseRunAs(g.readEntry("SigFingerprintRunAs", QStringLiteral("none")));
    p.sigFingerprintPattern = g.readEntry("SigFingerprintPattern", QString());

    p.versionBinary       = g.readEntry("VersionBinary", QString());
    p.versionArgs         = splitArgs(g.readEntry("VersionArgs", QString()));
    p.versionRunAs        = parseRunAs(g.readEntry("VersionRunAs", QStringLiteral("none")));
    p.versionQueryPattern = g.readEntry("VersionQueryPattern", QString());

    p.runAs          = parseRunAs(g.readEntry("RunAs", QStringLiteral("none")));

    p.monitorBinary  = g.readEntry("MonitorBinary", QString());
    p.monitorArgs    = splitArgs(g.readEntry("MonitorArgs", QString()));
    p.monitorIntervalMs = g.readEntry("MonitorIntervalMs", 2000);
    p.scanDaemonProcess = g.readEntry("ScanDaemonProcess", QString());
    p.scanDaemonRoot    = g.readEntry("ScanDaemonRoot", QString());
    p.monitorAllPids    = readBool(g, "MonitorAllPids", false);
    p.monitorPidTree    = readBool(g, "MonitorPidTree", false);

    p.postScanBinary = g.readEntry("PostScanBinary", QString());
    p.postScanArgs   = splitArgs(g.readEntry("PostScanArgs", QString()));
    p.postScanArgs2  = splitArgs(g.readEntry("PostScanArgs2", QString()));
    p.postScanArgs3  = splitArgs(g.readEntry("PostScanArgs3", QString()));
    p.postScanRunAs  = parseRunAs(g.readEntry("PostScanRunAs", QStringLiteral("none")));

    p.healthCheckBinary = g.readEntry("HealthCheckBinary", QString());
    p.healthCheckArgs   = splitArgs(g.readEntry("HealthCheckArgs", QString()));
    p.healthCheckRunAs  = parseRunAs(g.readEntry("HealthCheckRunAs", QStringLiteral("none")));
    p.healthCheckSuccessPattern = g.readEntry("HealthCheckSuccessPattern", QString());

    p.coverageNote      = g.readEntry("CoverageNote", QString());
    p.coverageThreshold = g.readEntry("CoverageThreshold", 0);
    p.coverageFromScannerCount = g.readEntry("CoverageFromScannerCount", false);

    return p;
}

ParserProfile AVConfig::loadParserFromFile(const QString &path)
{
    ParserProfile p;
    KConfig ini(path, KConfig::SimpleConfig);
    KConfigGroup g = ini.group(QStringLiteral("OutputParser"));

    p.id               = QFileInfo(path).completeBaseName();
    p.infectedPattern  = g.readEntry("InfectedPattern", QString());
    p.summaryPattern   = g.readEntry("SummaryPattern", QString());
    p.errorPattern     = g.readEntry("ErrorPattern", QString());
    p.progressPattern  = g.readEntry("ProgressPattern", QString());
    p.recordStartPattern     = g.readEntry("RecordStartPattern", QString());
    p.recordBoundaryPattern  = g.readEntry("RecordBoundaryPattern", QString());
    p.recordFilePattern      = g.readEntry("RecordFilePattern", QString());
    p.recordSignaturePattern = g.readEntry("RecordSignaturePattern", QString());
    p.logStderr        = readBool(g, "LogStderr", true);
    p.subObjectPattern = g.readEntry("SubObjectPattern", QString());
    p.suppressUnmatched = readBool(g, "SuppressUnmatched", false);
    p.versionPattern   = g.readEntry("VersionPattern", QString());

    const QString enc = g.readEntry("PathEncoding", QStringLiteral("plain")).toLower();
    if (enc == QLatin1String("uri"))
        p.pathEncoding = ParserProfile::PathEncoding::Uri;
    else if (enc == QLatin1String("url"))
        p.pathEncoding = ParserProfile::PathEncoding::Url;
    else
        p.pathEncoding = ParserProfile::PathEncoding::Plain;

    const QString skipSigs = g.readEntry("SkipSignatures", QString());
    if (!skipSigs.isEmpty())
        p.skipSignatures = skipSigs.split(QLatin1Char(','), Qt::SkipEmptyParts);

    return p;
}

QList<ScannerProfile> AVConfig::scannerProfiles() const
{
    QList<ScannerProfile> result;
    const QStringList files = scannerConfFiles();
    for (const QString &file : files) {
        ScannerProfile p = loadScannerFromFile(file);
        if (p.isValid())
            result.append(std::move(p));
    }
    return result;
}

ParserProfile AVConfig::parserProfile(const QString &id) const
{
    if (id.isEmpty())
        return {};

    // The parser ID is the OutputParser value from the [Scanner] section.
    // This may differ in case from the filename (e.g. "clamav" vs "ClamAV").
    // Search all .conf files and match case-insensitively.
    const QStringList files = scannerConfFiles();
    for (const QString &file : files) {
        const QString basename = QFileInfo(file).completeBaseName();
        if (basename.compare(id, Qt::CaseInsensitive) == 0)
            return loadParserFromFile(file);
    }

    // Also try exact match via findScannerConfFile (case-sensitive).
    const QString file = findScannerConfFile(id);
    if (!file.isEmpty())
        return loadParserFromFile(file);

    return {};
}

// ── User settings (stored in avrunnerrc) ─────────────────────────────────────

void AVConfig::ensureDefaults()
{
    auto set = [](KConfigGroup &g, const char *key, const auto &value) {
        if (!g.hasKey(key))
            g.writeEntry(key, value);
    };

    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    set(gen, "TerminateTimeoutMs", 5000);
    set(gen, "ElevatedScan", false);
    set(gen, "VerboseLog", false);
    set(gen, "MaxFileSizeMiB", 0);
    set(gen, "ScanArchives", true);
    set(gen, "DetectPUA", false);
    // ClamAV is shipped as a fallback scanner but disabled by default
    // because the commercial scanners (ESET, IKARUS, WithSecure) are
    // the primary tools in the intended deployment.
    set(gen, "ScannerEnabled_ClamAV", false);
    // THOR Lite is an optional, user-installed extra (its binary/licence
    // are not bundled), so it also ships paused; the user enables it once
    // they have installed it.
    set(gen, "ScannerEnabled_THOR", false);
    // YARA is optional too — it needs rule sets cloned under
    // /opt/yara-patterns/ first — so it ships paused as well.
    set(gen, "ScannerEnabled_YARA", false);
    m_config->sync();
}

int AVConfig::terminateTimeoutMs() const
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    return gen.readEntry("TerminateTimeoutMs", 5000);
}

QString AVConfig::ntfsDriver() const
{
    // Valid values: "auto", "ntfs3", "ntfs-3g".
    //
    // Default is ntfs-3g.  Three reasons:
    //
    //   1. Reliability — ntfs3 (kernel) has well-documented filesystem
    //      corruption history, mainly on writes.
    //   2. ADS support — ntfs-3g is the *only* driver that exposes
    //      Alternate Data Streams via xattrs (streams_interface=xattr,
    //      default).  ntfs3 has no ADS mapping layer at all.  For an
    //      antivirus tool that wants to see streams (a classic
    //      malware hiding place), this is a hard requirement.
    //   3. WOF parity — a bare ntfs-3g build would miss Windows WOF/
    //      CompactOS-compressed files; the desinfect distribution
    //      ships the ntfs-3g-system-compression plugin
    //      (https://github.com/ebiggers/ntfs-3g-system-compression)
    //      which closes that gap.
    //
    // Users who want ntfs3 can opt in via NtfsDriver=ntfs3 in
    // [General] — useful e.g. for speed measurements or when working
    // without ADS interest.  "auto" tries kernel first, ntfs-3g as
    // fallback — kept available for users who want the old behaviour
    // explicitly.  See doc/design/ntfs3-vs-ntfs3g.md.
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    return gen.readEntry("NtfsDriver", QStringLiteral("ntfs-3g"));
}

bool AVConfig::elevatedScanEnabled() const
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    return readBool(gen, "ElevatedScan", false);
}

void AVConfig::setElevatedScanEnabled(bool enabled)
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    gen.writeEntry("ElevatedScan", enabled);
    m_config->sync();
}

bool AVConfig::verboseLogEnabled() const
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    return readBool(gen, "VerboseLog", false);
}

void AVConfig::setVerboseLogEnabled(bool enabled)
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    gen.writeEntry("VerboseLog", enabled);
    m_config->sync();
}

int AVConfig::maxFileSizeMiB() const
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    return gen.readEntry("MaxFileSizeMiB", 0);
}

int AVConfig::skippedHashSizeCapMiB() const
{
    // Size cap for the on-export hashing of not-scanned files.  Files larger
    // than this are left "not computed (too large)" when the user picks the
    // capped option in the report export dialog, so a handful of huge files
    // (pagefile.sys, *.wim, …) don't make report generation read tens of GB.
    // Optional key with a sane default; a value <= 0 is treated as the default.
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    const int v = gen.readEntry("SkippedHashSizeCapMiB", 256);
    return v > 0 ? v : 256;
}

void AVConfig::setMaxFileSizeMiB(int mib)
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    gen.writeEntry("MaxFileSizeMiB", mib);
    m_config->sync();
}

bool AVConfig::scanArchivesEnabled() const
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    return readBool(gen, "ScanArchives", true);
}

void AVConfig::setScanArchivesEnabled(bool enabled)
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    gen.writeEntry("ScanArchives", enabled);
    m_config->sync();
}

bool AVConfig::detectPuaEnabled() const
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    return readBool(gen, "DetectPUA", false);
}

void AVConfig::setDetectPuaEnabled(bool enabled)
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    gen.writeEntry("DetectPUA", enabled);
    m_config->sync();
}

bool AVConfig::parallelScanEnabled() const
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    return readBool(gen, "ParallelScan", false);
}

void AVConfig::setParallelScanEnabled(bool enabled)
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    gen.writeEntry("ParallelScan", enabled);
    m_config->sync();
}

bool AVConfig::inhibitScreenEnabled() const
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    return readBool(gen, "InhibitScreen", true);
}

void AVConfig::setInhibitScreenEnabled(bool enabled)
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    gen.writeEntry("InhibitScreen", enabled);
    m_config->sync();
}

bool AVConfig::showAllPartitionsEnabled() const
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    return readBool(gen, "ShowAllPartitions", false);
}

void AVConfig::setShowAllPartitionsEnabled(bool enabled)
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    gen.writeEntry("ShowAllPartitions", enabled);
    m_config->sync();
}

QStringList AVConfig::scannerOrder() const
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    return gen.readEntry("ScannerOrder", QStringList());
}

void AVConfig::setScannerOrder(const QStringList &order)
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    gen.writeEntry("ScannerOrder", order);
    m_config->sync();
}

bool AVConfig::scannerEnabled(const QString &scannerId) const
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    return readBool(gen, qPrintable(QStringLiteral("ScannerEnabled_%1").arg(scannerId)), true);
}

void AVConfig::setScannerEnabled(const QString &scannerId, bool enabled)
{
    KConfigGroup gen = m_config->group(QStringLiteral("General"));
    gen.writeEntry(QStringLiteral("ScannerEnabled_%1").arg(scannerId), enabled);
    m_config->sync();
}

ScanOptions AVConfig::currentScanOptions() const
{
    ScanOptions opts;
    opts.elevated      = elevatedScanEnabled();
    opts.verboseLog    = verboseLogEnabled();
    opts.maxFileSizeMiB = maxFileSizeMiB();
    opts.scanArchives  = scanArchivesEnabled();
    opts.detectPua     = detectPuaEnabled();
    opts.inhibitScreen = inhibitScreenEnabled();

    // FUSE filter proxy options
    const KConfigGroup g = m_config->group(QStringLiteral("FuseProxy"));
    opts.nsrlDatPath = g.readEntry("NsrlDatPath", QString());
    opts.exposeAds   = readBool(g, "ExposeAds", false);
    opts.adsFilterExpr = g.readEntry("AdsFilterExpression", QString());
    opts.filterExpr  = g.readEntry("FilterExpression", QString());
    opts.skipFuseProxy = readBool(g, "SkipFuseProxy", false);
    // Default true: hardlink dedup is the right thing in practice
    // (avoids double-scanning of WOF-deduplicated Windows files and
    // ordinary hardlinks).  The user can flip to false in avrunnerrc
    // for diagnostic purposes — e.g. when investigating whether a
    // missing detection is due to dedup skipping a path that the
    // scanner should have seen via its other names.
    opts.dedupHardlinks = readBool(g, "DedupHardlinks", true);

    // Debug / QA options
    const KConfigGroup dbg = m_config->group(QStringLiteral("Debug"));
    opts.logFileList   = readBool(dbg, "LogFileList", false);
    opts.disableHashing = readBool(dbg, "DisableHashing", false);

    return opts;
}

// ── FUSE proxy filter options ────────────────────────────────────────────────

QString AVConfig::nsrlDatPath() const
{
    return m_config->group(QStringLiteral("FuseProxy"))
               .readEntry("NsrlDatPath", QString());
}

void AVConfig::setNsrlDatPath(const QString &path)
{
    m_config->group(QStringLiteral("FuseProxy"))
        .writeEntry("NsrlDatPath", path);
    m_config->sync();
}

bool AVConfig::exposeAdsEnabled() const
{
    const KConfigGroup g = m_config->group(QStringLiteral("FuseProxy"));
    return readBool(g, "ExposeAds", false);
}

void AVConfig::setExposeAdsEnabled(bool enabled)
{
    m_config->group(QStringLiteral("FuseProxy"))
        .writeEntry("ExposeAds", enabled);
    m_config->sync();
}

QString AVConfig::filterExpression() const
{
    return m_config->group(QStringLiteral("FuseProxy"))
               .readEntry("FilterExpression", QString());
}

void AVConfig::setFilterExpression(const QString &expr)
{
    m_config->group(QStringLiteral("FuseProxy"))
        .writeEntry("FilterExpression", expr);
    m_config->sync();
}

QString AVConfig::adsFilterExpression() const
{
    return m_config->group(QStringLiteral("FuseProxy"))
               .readEntry("AdsFilterExpression", QString());
}

void AVConfig::setAdsFilterExpression(const QString &expr)
{
    m_config->group(QStringLiteral("FuseProxy"))
        .writeEntry("AdsFilterExpression", expr);
    m_config->sync();
}

bool AVConfig::skipFuseProxy() const
{
    const KConfigGroup g = m_config->group(QStringLiteral("FuseProxy"));
    return readBool(g, "SkipFuseProxy", false);
}

void AVConfig::setSkipFuseProxy(bool skip)
{
    m_config->group(QStringLiteral("FuseProxy"))
        .writeEntry("SkipFuseProxy", skip);
    m_config->sync();
}

bool AVConfig::dedupHardlinks() const
{
    const KConfigGroup g = m_config->group(QStringLiteral("FuseProxy"));
    return readBool(g, "DedupHardlinks", true);
}

void AVConfig::setDedupHardlinks(bool dedup)
{
    m_config->group(QStringLiteral("FuseProxy"))
        .writeEntry("DedupHardlinks", dedup);
    m_config->sync();
}

} // namespace AVRunner

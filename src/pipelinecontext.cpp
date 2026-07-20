// SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
// SPDX-License-Identifier: GPL-3.0-or-later

#include "pipelinecontext.h"

namespace AVRunner {

QString PipelineContext::remapToOriginal(const QString &proxyPath) const
{
    // Try each proxy mount → find the longest matching prefix.
    QString bestProxy;
    QString bestOriginal;

    for (auto it = proxyMounts.constBegin(); it != proxyMounts.constEnd(); ++it) {
        const QString &proxyMount = it.key();
        if (proxyPath.startsWith(proxyMount)
            && proxyMount.size() > bestProxy.size()) {
            bestProxy    = proxyMount;
            bestOriginal = it.value();
        }
    }

    if (bestProxy.isEmpty())
        return proxyPath;  // No mapping — return unchanged.

    // Replace the proxy prefix with the original source path.
    // proxyPath:    /tmp/avrunner-fuse-aB3x/Windows/System32/evil.dll
    // bestProxy:    /tmp/avrunner-fuse-aB3x
    // bestOriginal: /tmp/avrunner-12345/avrunner-VOL_C/ntfs
    // result:       /tmp/avrunner-12345/avrunner-VOL_C/ntfs/Windows/System32/evil.dll
    QString result = bestOriginal + proxyPath.mid(bestProxy.size());

    // If this is an ADS path (ends with ':'), strip the trailing ':'
    // for the remap result — the original filesystem uses the native
    // NTFS ADS notation without the trailing marker.
    if (isAdsPath(result))
        result.chop(1);

    return result;
}

bool PipelineContext::isAdsPath(const QString &path)
{
    // The proxy marks ADS files by appending ':' to the name.
    // Example: peter.txt:ads.iso:
    // A regular file with colons (unlikely on NTFS but possible) would
    // NOT end with ':' — only the proxy-added marker does.
    return path.endsWith(QLatin1Char(':'));
}

QString PipelineContext::adsParentPath(const QString &path)
{
    if (!isAdsPath(path))
        return path;

    // Strip the trailing ':' marker first.
    // peter.txt:ads.iso:  →  peter.txt:ads.iso
    QString stripped = path.left(path.size() - 1);

    // Now find the ':' that separates the parent file from the stream name.
    // peter.txt:ads.iso  →  parent is peter.txt
    // The stream separator is the LAST ':' in the remaining path's filename.
    const int lastSlash = stripped.lastIndexOf(QLatin1Char('/'));
    const int colonPos = stripped.lastIndexOf(QLatin1Char(':'));

    if (colonPos > lastSlash)
        return stripped.left(colonPos);

    // No colon found after the last slash — shouldn't happen for ADS paths.
    return stripped;
}

} // namespace AVRunner

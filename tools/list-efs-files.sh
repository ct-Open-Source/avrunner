#!/bin/bash
# SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
# SPDX-License-Identifier: GPL-3.0-or-later
# tools/list-efs-files.sh — EFS-verschlüsselte Dateien auf einem NTFS-Volume auflisten
#
# EFS (Encrypting File System) ist die an den Windows-Nutzer-/Maschinenschlüssel
# gebundene NTFS-Dateiverschlüsselung.  Unter Linux liefert read() auf solche
# Dateien rohes Chiffrat — kein Virenscanner kann sie prüfen.  avrunner blendet
# sie im Mount-View aus und weist sie im Bericht als "EFS-verschlüsselt (nicht
# scanbar)" aus; dieses Werkzeug listet sie direkt auf.
#
# Erkennung exakt wie im avrunner-FUSE-Proxy: das NTFS-Attribut
# FILE_ATTRIBUTE_ENCRYPTED (0x4000) aus dem erweiterten Attribut
# system.ntfs_attrib_be.  Dieses Attribut stellen sowohl ntfs-3g als auch der
# Kernel-Treiber ntfs3 (aktuelle Kernel) bereit — das Skript funktioniert also
# mit beiden Treibern.  (Nur sehr alte ntfs3-Kernel kannten ausschließlich das
# CPU-endian system.ntfs_attrib; auf denen müsste man byte-swappen.)
#
# Usage: tools/list-efs-files.sh <mountpoint> [-c|--count]
#   <mountpoint>   ntfs-3g-Mountpunkt des NTFS-Volumes
#   -c, --count    nur die Anzahl ausgeben, nicht die Pfade

set -eu

usage() { echo "Usage: $0 <mountpoint> [-c|--count]" >&2; exit 2; }

MOUNT=""
COUNT_ONLY=0
for arg in "$@"; do
    case "$arg" in
        -c|--count) COUNT_ONLY=1 ;;
        -h|--help)  usage ;;
        -*)         echo "Unbekannte Option: $arg" >&2; usage ;;
        *)          MOUNT="$arg" ;;
    esac
done

[ -n "$MOUNT" ] && [ -d "$MOUNT" ] || usage

command -v getfattr >/dev/null 2>&1 || {
    echo "getfattr fehlt — bitte das Paket 'attr' installieren." >&2
    exit 3
}

# Plausibilitätscheck: liefert der Mountpunkt das Attribut überhaupt?
if ! getfattr --only-values -n system.ntfs_attrib_be "$MOUNT" >/dev/null 2>&1; then
    echo "Warnung: '$MOUNT' liefert kein system.ntfs_attrib_be." >&2
    echo "         Ist es ein gemountetes NTFS-Volume (ntfs-3g oder ntfs3)?" >&2
fi

# Ein einziger rekursiver getfattr-Lauf (schnell), dann je Datei Bit 0x4000 testen.
# Prozess-Substitution, damit der Zähler im aktuellen Shell erhalten bleibt.
count=0
f=""
while IFS= read -r line; do
    case "$line" in
        "# file: "*)
            f=${line#\# file: }
            ;;
        system.ntfs_attrib_be=0x*)
            v=${line#system.ntfs_attrib_be=0x}
            if [ "$(( 0x$v & 0x4000 ))" -ne 0 ]; then
                count=$((count + 1))
                [ "$COUNT_ONLY" -eq 1 ] || printf '%s\n' "$f"
            fi
            ;;
    esac
done < <(getfattr -R -h -n system.ntfs_attrib_be -e hex --absolute-names "$MOUNT" 2>/dev/null || true)

if [ "$COUNT_ONLY" -eq 1 ]; then
    printf '%s\n' "$count"
else
    echo "" >&2
    echo "$count EFS-verschlüsselte Datei(en) auf $MOUNT" >&2
fi

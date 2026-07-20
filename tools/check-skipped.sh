#!/bin/bash
# SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
# SPDX-License-Identifier: GPL-3.0-or-later
# tools/check-skipped.sh — Analyse übersprungener Dateien
#
# Untersucht die Dateien in avrunner-file-diff-scanner.txt und prüft
# ob ein Namensvetter (gleicher Dateiname in Unter-/Elternverzeichnis)
# existiert.  Vergleicht MD5-Hashes um festzustellen ob es sich um
# identische Dateien oder verschiedene Versionen handelt.
#
# Usage: tools/check-skipped.sh [log-dir-or-file]
#
# Argument can be:
#   - a directory (uses avrunner-file-diff-scanner.txt inside it)
#   - a file path (uses that file directly)
#   - omitted (searches /var/log/avrunner, then /tmp)

set -euo pipefail

ARG="${1:-}"
if [ -d "$ARG" ]; then
    DIFF_FILE="$ARG/avrunner-file-diff-scanner.txt"
elif [ -n "$ARG" ] && [ -f "$ARG" ]; then
    DIFF_FILE="$ARG"
elif [ -f "/var/log/avrunner/avrunner-file-diff-scanner.txt" ]; then
    DIFF_FILE="/var/log/avrunner/avrunner-file-diff-scanner.txt"
elif [ -f "/tmp/avrunner-file-diff-scanner.txt" ]; then
    DIFF_FILE="/tmp/avrunner-file-diff-scanner.txt"
else
    echo "Usage: $0 [log-dir | scanner-diff-file]"
    exit 1
fi

echo "Using: $DIFF_FILE"
echo ""

total=0
has_sibling=0
no_sibling=0
sibling_same_hash=0
sibling_diff_hash=0

while IFS= read -r filepath; do
    [ -z "$filepath" ] && continue
    [ ! -f "$filepath" ] && continue
    total=$((total + 1))

    filename=$(basename "$filepath")
    dirpath=$(dirname "$filepath")

    # Search for a file with the same name in parent or subdirectories.
    parent=$(dirname "$dirpath")
    siblings=$(find "$parent" -name "$filename" -type f 2>/dev/null | grep -v "^${filepath}$") || true

    if [ -n "$siblings" ]; then
        has_sibling=$((has_sibling + 1))
        my_hash=$(md5sum "$filepath" 2>/dev/null | cut -d' ' -f1)

        while IFS= read -r sib; do
            sib_hash=$(md5sum "$sib" 2>/dev/null | cut -d' ' -f1)
            if [ "$my_hash" = "$sib_hash" ]; then
                rel="SAME_HASH"
                sibling_same_hash=$((sibling_same_hash + 1))
            else
                rel="DIFF_HASH"
                sibling_diff_hash=$((sibling_diff_hash + 1))
            fi
            sib_rel=$(echo "$sib" | sed "s|$parent/||")
            my_rel=$(echo "$filepath" | sed "s|$parent/||")
            echo "$rel: $my_rel  <->  $sib_rel"
            break  # Show only the first match.
        done <<< "$siblings"
    else
        no_sibling=$((no_sibling + 1))
        echo "NO_SIBLING: $filepath"
    fi
done < "$DIFF_FILE"

echo ""
echo "=== Summary ==="
echo "Checked:                $total"
echo "With name sibling:      $has_sibling"
echo "  same hash:            $sibling_same_hash"
echo "  different hash:       $sibling_diff_hash"
echo "Without name sibling:   $no_sibling"

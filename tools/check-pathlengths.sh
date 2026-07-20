#!/bin/bash
# SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
# SPDX-License-Identifier: GPL-3.0-or-later
# tools/check-pathlengths.sh — Pfadlängen-Analyse für übersprungene Dateien
#
# Analysiert ob ein Scanner Dateien aufgrund zu langer Pfade überspringt.
# Vergleicht die Pfadlängen der übersprungenen Dateien mit dem längsten
# gescannten Pfad und berechnet die Pfadlänge aus Scanner-Sicht
# (relativ zum Proxy-Mount).
#
# Usage: tools/check-pathlengths.sh [log-dir-or-file] <mount-base> [proxy-mount]
#
# First argument can be:
#   - a directory (uses avrunner-file-diff-scanner.txt inside it)
#   - a file path (uses that file directly)

set -euo pipefail

ARG1="${1:-}"
MOUNT_BASE="${2:-}"
PROXY_MOUNT="${3:-}"

# If first arg is a directory, use the scanner diff file inside it.
if [ -d "$ARG1" ]; then
    DIFF_FILE="$ARG1/avrunner-file-diff-scanner.txt"
    # Shift: mount-base is now $2, proxy-mount is $3
elif [ -n "$ARG1" ] && [ -f "$ARG1" ]; then
    DIFF_FILE="$ARG1"
else
    # Try default locations
    if [ -f "/var/log/avrunner/avrunner-file-diff-scanner.txt" ]; then
        DIFF_FILE="/var/log/avrunner/avrunner-file-diff-scanner.txt"
    elif [ -f "/tmp/avrunner-file-diff-scanner.txt" ]; then
        DIFF_FILE="/tmp/avrunner-file-diff-scanner.txt"
    else
        echo "Usage: $0 [log-dir | scanner-diff-file] <mount-base> [proxy-mount]"
        exit 1
    fi
    MOUNT_BASE="$ARG1"
    PROXY_MOUNT="$MOUNT_BASE"  # will be empty
fi

if [ -z "$MOUNT_BASE" ]; then
    echo "Usage: $0 [log-dir | scanner-diff-file] <mount-base> [proxy-mount]"
    echo ""
    echo "  mount-base    Original NTFS mount path"
    echo "  proxy-mount   FUSE proxy mount path (optional)"
    exit 1
fi

echo "Using: $DIFF_FILE"
echo ""

base_len=${#MOUNT_BASE}
if [ -n "$PROXY_MOUNT" ]; then
    proxy_len=${#PROXY_MOUNT}
else
    proxy_len=$base_len
fi

echo "=== Path Length Analysis ==="
echo "Mount base:   $MOUNT_BASE ($base_len chars)"
[ -n "$PROXY_MOUNT" ] && echo "Proxy mount:  $PROXY_MOUNT ($proxy_len chars)"
echo ""

echo "--- Skipped files (by path length, descending) ---"
while IFS= read -r filepath; do
    [ -z "$filepath" ] && continue
    [ ! -f "$filepath" ] && continue
    full_len=${#filepath}
    if [ -n "$PROXY_MOUNT" ]; then
        scanner_len=$((full_len - base_len + proxy_len))
    else
        scanner_len=$full_len
    fi
    echo "$full_len (scanner: $scanner_len) $filepath"
done < "$DIFF_FILE" | sort -rn | head -20

echo ""

# Find the boundary: shortest skipped vs longest not-skipped.
min_skipped=99999
while IFS= read -r filepath; do
    [ -z "$filepath" ] && continue
    len=${#filepath}
    [ "$len" -lt "$min_skipped" ] && min_skipped=$len
done < "$DIFF_FILE"

echo "--- Shortest skipped path: $min_skipped chars ---"
if [ -n "$PROXY_MOUNT" ]; then
    scanner_min=$((min_skipped - base_len + proxy_len))
    echo "    From scanner perspective: $scanner_min chars"
fi

echo ""
echo "--- Files just below the threshold (length $((min_skipped-8)) to $((min_skipped-1))) ---"
if [ -d "$MOUNT_BASE" ]; then
    find "$MOUNT_BASE" -type f -not -type l | awk -v lo=$((min_skipped-8)) -v hi=$((min_skipped-1)) \
        'length >= lo && length <= hi {print length, $0}' | sort -rn | head -10
else
    echo "(mount not available)"
fi

echo ""
echo "--- Hardlink check (link count > 1) ---"
hardlink_count=0
total=0
while IFS= read -r filepath; do
    [ -z "$filepath" ] && continue
    [ ! -f "$filepath" ] && continue
    total=$((total + 1))
    links=$(stat -c '%h' "$filepath" 2>/dev/null || echo 1)
    [ "$links" -gt 1 ] && hardlink_count=$((hardlink_count + 1))
done < "$DIFF_FILE"
echo "Files with link count > 1: $hardlink_count / $total"

echo ""
echo "--- Inode uniqueness (deduplication check) ---"
if [ -d "$MOUNT_BASE" ]; then
    total_files=$(find "$MOUNT_BASE" -type f -not -type l | wc -l)
    unique_inodes=$(find "$MOUNT_BASE" -type f -not -type l -printf '%i\n' | sort -u | wc -l)
    echo "Total regular files:   $total_files"
    echo "Unique inodes:         $unique_inodes"
    echo "Hardlink duplicates:   $((total_files - unique_inodes))"
else
    echo "(mount not available)"
fi

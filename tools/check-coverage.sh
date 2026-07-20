#!/bin/bash
# SPDX-FileCopyrightText: 2026 Heise Medien GmbH & Co. KG
# SPDX-License-Identifier: GPL-3.0-or-later
# tools/check-coverage.sh — Scanner-Coverage-Zusammenfassung
#
# Liest avrunner-file-diff.txt (Summary) und avrunner-file-diff-scanner.txt
# und gibt eine übersichtliche Zusammenfassung der Coverage-Daten.
#
# Usage: tools/check-coverage.sh [log-dir]

set -euo pipefail

LOG_DIR="${1:-}"
if [ -z "$LOG_DIR" ]; then
    if [ -d "/var/log/avrunner" ]; then
        LOG_DIR="/var/log/avrunner"
    else
        LOG_DIR="/tmp"
    fi
elif [ ! -d "$LOG_DIR" ]; then
    echo "Usage: $0 [log-dir]"
    echo "  Default: /var/log/avrunner (fallback: /tmp)"
    exit 1
fi

echo "Using: $LOG_DIR"
echo ""

SUMMARY="$LOG_DIR/avrunner-file-diff.txt"
SCANNER="$LOG_DIR/avrunner-file-diff-scanner.txt"
PROXY="$LOG_DIR/avrunner-file-diff-proxy.txt"

echo "=== AVRunner Coverage Analysis ==="
echo ""

if [ -f "$SUMMARY" ]; then
    echo "--- Summary ($SUMMARY) ---"
    cat "$SUMMARY"
    echo ""
fi

if [ -f "$PROXY" ]; then
    proxy_count=$(wc -l < "$PROXY")
    echo "--- Proxy-filtered files: $proxy_count ---"
    echo "  (see $PROXY for full list)"
    echo ""
fi

if [ -f "$SCANNER" ]; then
    scanner_count=$(wc -l < "$SCANNER")
    echo "--- Scanner-skipped files: $scanner_count ---"

    if [ "$scanner_count" -gt 0 ]; then
        echo ""
        echo "  By directory (top 15):"
        sed 's|/[^/]*$||' "$SCANNER" | sort | uniq -c | sort -rn | head -15
        echo ""
        echo "  By extension (top 10):"
        sed 's/.*\.//' "$SCANNER" | sort | uniq -c | sort -rn | head -10
        echo ""
        echo "  Path length range:"
        min=$(awk '{print length}' "$SCANNER" | sort -n | head -1)
        max=$(awk '{print length}' "$SCANNER" | sort -rn | head -1)
        echo "    Shortest: $min chars"
        echo "    Longest:  $max chars"
    fi
else
    echo "(no scanner-skipped file list found)"
fi

#!/usr/bin/env bash
# Evaluate SOTA attacks for Table VI (Deep) and Fig. 11 (Longitudinal) directly from packet captures.
#
#   PCAP_DIR=<deep pcaps> ./sota/run_sota.sh [deep]
#   LONG_PCAP_DIR=<folder with semana0..semana3> ./sota/run_sota.sh long
#   ./sota/run_sota.sh deep long
#
# Optional env vars:
#   SOTA_JOBS    worker processes (defaults to all cores; use 1 for Table VI timing runs)
#   ATTACKS      space-separated list (default: "CUMUL FineWP HolmesWatson")
#   NST_DATA     dataset folder override (default: data/)
#   NST_RESULTS  output folder override (default: results/)
set -eo pipefail
cd "$(dirname "$0")/.."

# default to Deep if no campaign argument is given
CAMPAIGNS=("$@")
if [ ${#CAMPAIGNS[@]} -eq 0 ]; then
    CAMPAIGNS=(deep)
fi
ATTACKS=${ATTACKS:-CUMUL FineWP HolmesWatson}

for c in "${CAMPAIGNS[@]}"; do
    case "$c" in
    deep)
        if [ -n "$DEEP_INDEX" ]; then
            src=(--index "$DEEP_INDEX")
        else
            : "${PCAP_DIR:?set PCAP_DIR to the folder with the captures of Deep (or DEEP_INDEX)}"
            src=(--pcaps "$PCAP_DIR" --template "${DEEP_TEMPLATE:-{file_id\}.pcap}")
        fi
        echo "=== extracting Deep"
        python3 sota/extract.py deep "${src[@]}"
        echo "=== closed world (Table VI)"
        python3 sota/run_closed_world.py --attacks $ATTACKS
        if [ -f "${NST_RESULTS:-results}/sec08_classifiers.csv" ]; then
            python3 analysis/sec08_table_vi.py > /dev/null
        fi
        ;;
    long)
        if [ -n "$LONG_INDEX" ]; then
            src=(--index "$LONG_INDEX")
        else
            : "${LONG_PCAP_DIR:?set LONG_PCAP_DIR (folder with semana0..semana3) or LONG_INDEX}"
            src=(--pcaps "$LONG_PCAP_DIR")
            if [ -n "$LONG_TEMPLATE" ]; then
                src+=(--template "$LONG_TEMPLATE")
            fi
        fi
        echo "=== extracting Longitudinal"
        python3 sota/extract.py long "${src[@]}"
        echo "=== concept drift (Fig. 11)"
        python3 sota/run_drift.py --attacks $ATTACKS
        python3 analysis/sec08_drift.py > /dev/null
        ;;
    *)
        echo "unknown campaign $c (deep or long)"
        exit 1
        ;;
    esac
done

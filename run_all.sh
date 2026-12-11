#!/usr/bin/env bash
# Run the paper analysis scripts in order; outputs go to results/ (or $NST_RESULTS).
#
#   ./run_all.sh                  all analyses except the two slow ones (~1 hour)
#   ./run_all.sh --all            everything including sec08_classifiers and sec08_rf_evaluation
#   ./run_all.sh name [name ...]  run only the listed scripts (e.g. sec07_information)
set -eo pipefail
cd "$(dirname "$0")"

# fast scripts finish in seconds or a few minutes, whereas SLOW ones take ~1-2h each
FAST=(sec05_campaigns sec06_concentration sec06_lab_tables sec06_shared_frontends sec06_stability sec06_persistence
      sec07_information sec07_anonymity_set
      sec08_page_signature sec08_closed_world sec08_address_agility sec08_open_world sec08_ip_rotation sec08_drift
      sec09_padding)
SLOW=(sec08_classifiers sec08_rf_evaluation)

# Pick which scripts to run based on CLI arguments.
if [ "$1" = "--all" ]; then
    LIST=("${FAST[@]}" "${SLOW[@]}")
elif [ $# -gt 0 ]; then
    LIST=("$@")
else
    LIST=("${FAST[@]}")
fi

mkdir -p "${NST_RESULTS:-results}"
for name in "${LIST[@]}"; do
    # strip optional analysis/ prefix and .py suffix so callers can pass either form cleanly
    name="${name%.py}"
    name="${name#analysis/}"
    echo "=== $name"
    start=$SECONDS
    python3 "analysis/$name.py"
    echo "=== $name: $((SECONDS - start)) s"
done

# Assemble Table VI only once all three prerequisite classifier/page outputs exist on disk
R="${NST_RESULTS:-results}"
if [ -f "$R/sec08_classifiers.csv" ] && [ -f "$R/sec08_closed_world.csv" ] && [ -f "$R/sec08_page_signature.json" ]; then
    echo "=== sec08_table_vi"
    python3 analysis/sec08_table_vi.py > /dev/null
else
    echo "=== sec08_table_vi skipped: run sec08_classifiers first (./run_all.sh sec08_classifiers)"
fi

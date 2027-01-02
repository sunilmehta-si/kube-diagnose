#!/usr/bin/env bash
# Scores a whole run of the fault suite in .faults, whether one cluster ran it or several parts of it were joined
# (faultsuite join). It fails when kube-diagnose reports anything on a healthy control, when a control was not healthy
# itself, and when kube-diagnose misses too many faults. FAULTS_ONLY is the one the run had.
set -euo pipefail
cd "$(dirname "$0")/.."
work=.faults
only_args=()
# A few faults show themselves late or not at all on a slow runner, so a run may miss some and pass; the results list
# each one. More than that is a rule that has stopped working.
max_missed=4
[ -n "${FAULTS_ONLY:-}" ] && { max_missed=0; only_args=(--only "$FAULTS_ONLY"); }
# The ${a[@]+"${a[@]}"} form expands an empty array under set -u on every bash, including macOS's 3.2.
go run ./cmd/faultsuite score --results "$work/results" --markdown "$work/results.md" --json "$work/results.json" \
  --snapshots "$work/snapshots" --require-clean --max-missed "$max_missed" ${only_args[@]+"${only_args[@]}"}

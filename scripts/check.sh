#!/usr/bin/env bash
# Generate the example output and validate the rule files with promtool and vmalert -dryRun.
# usage: scripts/check.sh <registry.json> <dashboards dir> [out dir]
set -euo pipefail
reg=${1:?registry.json}; dash=${2:?dashboards dir}; out=${3:-${TMPDIR:-/tmp}/cprm-check}
cargo run -q -- --registry "$reg" --dashboards "$dash" --out "$out"
r="$out/prometheus/rules"
nix shell nixpkgs#prometheus.cli --command promtool check rules "$r/alerts.yml" "$r/recording.yml"
nix shell nixpkgs#victoriametrics --command vmalert -dryRun -rule="$r/alerts.yml" -rule="$r/recording.yml"

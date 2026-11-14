# cprm

Writes every file the Prometheus-compatible engine (vmagent, vmalert on VictoriaMetrics) reads on the observability
box: scrape and probe targets, alert rules, recording rules, the metric allow-list and the exporter settings.
Contract: `todo/active/observability/contracts/CONTRACTS.md` (section 4 is this tool's output).

cprm grew out of `obs-gen` (infra repository, `tools/obs-gen`). The obs-gen code is kept verbatim in `src/obsgen.rs`
and stays available as a subcommand, so today's `rules.json` and `allowlist-critical.json` can still be produced from
the same inputs (checked byte for byte against the files committed in infra's `catalog/observability/`).

## Use

```
cprm --registry registry.json --dashboards <cgrf out dir> --out <dir> [--target-suffix nb.corbet.ch]
cprm obs-gen --rules vmrules.json --names names.txt [--exclude-alert NAME]... --out-rules rules.json --out-allowlist allowlist-critical.json
```

Output goes to `<dir>/prometheus/`: `targets/<job>.json`, `rules/alerts.yml`, `rules/recording.yml`, `allowlist.json`,
`exporters.json`, `manifest.json` (written last). Output is deterministic; `generation` is the SHA-256 of the registry
bytes, and cprm refuses dashboards carrying another generation. Files are overwritten, never deleted: remove a stale
`targets/<job>.json` by hand when a job disappears.

Check: `scripts/check.sh registry.json <dashboards dir>` runs `promtool check rules` and `vmalert -dryRun`; `cargo test`
runs promtool too when it is on `PATH` (`nix shell nixpkgs#prometheus.cli`; promtool lives in the `cli` output).

## Alerts

Alerts read `registry.json` alone (B9). One group `device.<name>` per device; labels `host_name`, `site` (site code),
`severity`, `screen` (= device name); every rule is filtered by the device's own `readings` matchers (`{M}` below).
A device with `collected: false` gets no alert; a device gets only what its readings can feed.

| Alert | Expression (M = the matchers) | for | Origin |
|---|---|---|---|
| `DeviceDown` (probe) | `probe_success{M} == 0` | 3m | adapted: blackbox probe |
| `DeviceDown` (node) | `up{M} == 0` | 5m | mixin-style target-down |
| `DeviceCpuSaturated` | busy share `> 90` | 15m | node-mixin `NodeCPUHighUsage` (90 percent, 15m) |
| `DeviceMemoryLow` | `100 - MemAvailable/MemTotal*100 > 90` | 15m | node-mixin `NodeMemoryHighUtilization` (90 percent, 15m) |
| `DeviceDiskFull` | avail/size `< 5` percent and not read-only | 30m | node-mixin `NodeFilesystemAlmostOutOfSpace` critical (5 percent, 30m); virtual filesystems excluded |
| `DeviceIoSaturated` | `rate(node_pressure_io_waiting_seconds_total[5m]) * 100 > 40` | 15m | not in the mixin (it has none on PSI); our threshold |
| `DeviceNetErrors` | receive or transmit errors per packet `> 0.01` | 1h | node-mixin `NodeNetworkReceiveErrs` / `NodeNetworkTransmitErrs` (2m rate, 1 percent, 1h) |
| `DeviceKernelErrors` | EDAC errors in 1h, failed MD disks, OOM kills in 15m | 0 | not in the mixin; node_exporter `edac`, `mdadm`, `vmstat` series. Not for `lxc`/`vm` |
| `DeviceHeartbeatLate` | `absent_over_time({heartbeat matchers}[deadline_s])` | 0 | `readings.heartbeat`; the deadline is the window |

Severity: `critical` pages for the classes `host`, `k8s-node`, `cld`, `cloud-vm`, `obs` on `DeviceDown`, `DeviceDiskFull`
and `DeviceHeartbeatLate`; everything else is `warning` (displayed). Class picks: `cld` has only the probe `DeviceDown`;
`lxc` and `vm` skip `DeviceKernelErrors`.

## Recording rules

One rule per dashboard panel with `corbet.record` (internal and public files), identical ones merged:
`record: corbet:tile:value`, `expr` = `targets[0].expr`, `labels` = `record.labels`. Panels without an expression
(greyed tiles) and panels that already read `corbet:tile:value` are skipped.

## Allow-list and exporters

`allowlist.json` lists every raw metric name the alert and recording expressions read, found by parsing PromQL with the
`promql-parser` crate. `le_keep` keeps obs-gen's rule: a `_bucket` metric keeps only the `le` values every reading
selector names. Series the engine itself writes (`ALERTS`, names with a colon) are not listed. `exporters.json` maps
the metric names of each class (its devices' alerts, plus the recordings of its screens; site, overview and topology
recordings count for every class) to node_exporter collectors (`disable_defaults` plus `collectors`; names no table
entry maps are listed as `unmapped_metrics`) and kube-state-metrics `--metric-allowlist` regexes.

## Targets

`targets/<job>.json` (file_sd): one group per probed `cld` device (job from its `probe` matchers, target
`<name>.<suffix>`) and the `obs` device's own node exporter (`127.0.0.1:9100`); every group has `host_name` and `site`.
Other nodes push their series, so they have no target.

## CONTRACT QUESTIONS

1. Nameless heartbeat selectors (`{job="watch-alive"}`) have no metric name for `metrics[]`. cprm adds an optional
   `selectors[]` array to `allowlist.json`.
2. The registry holds no addresses (B8); probe targets are `<device name>.<--target-suffix>` (default `nb.corbet.ch`).
3. `manifest.json` `files[]` paths are relative to the `prometheus/` directory.
4. cgrf's public panels read the recorded series (`corbet:tile:value{...}`) instead of the raw expression: cprm skips them
   (a rule reading itself). Please confirm this is intended.
5. Internal and public overview tiles share `(screen, tile)` but differ in expression (public counts public devices
   only, in cgrf's golden files). One series cannot hold both: the internal rule wins and cprm warns on stderr.
   Needs a decision (a `door` label would be the clean fix, but cmqt then has to know it).
6. Greyed tiles carry `corbet.record` but no expression; cprm records nothing for them.
7. `DeviceDown` also exists for node-reading devices (`up{M} == 0`), beyond the contract's probe-only `cld` case, since
   the `alive` tile lists it for every device. Whether `up` carries the `node=` label of today's selectors is unverified.
8. Severity classes and the PSI/EDAC thresholds above are my choice; the contract names none.

## Licence

`LGPL-3.0-only WITH LGPL-3.0-linking-exception`, as `cdate`.

//! Per-device alert rules (contract section 4). The expressions follow the upstream
//! `prometheus/node_exporter` `docs/node-mixin` alerts, adapted to the `Device*` names and filtered by the
//! device's own `readings` matchers. They read registry.json alone, never cgrf output (B9).

use crate::registry::{Device, Registry, Thresholds};

#[derive(Debug, Clone, PartialEq)]
pub struct Alert {
    pub name: &'static str,
    pub expr: String,
    pub for_: &'static str,
    pub severity: &'static str,
    pub summary: String,
}

#[derive(Debug, Clone)]
pub struct DeviceAlerts {
    pub device: Device,
    pub alerts: Vec<Alert>,
}

/// Classes whose failures page (`critical`); the rest only display (`warning`).
fn pages(class: &str) -> bool {
    matches!(class, "host" | "k8s-node" | "cld" | "cloud-vm" | "obs")
}

fn sev(class: &str) -> &'static str {
    if pages(class) {
        "critical"
    } else {
        "warning"
    }
}

/// The alerts of one device, picked by `class` and by what its `readings` can feed, bounded by the registry's `thresholds`.
/// A device with `collected: false` gets none.
pub fn for_device(d: &Device, t: &Thresholds) -> Vec<Alert> {
    let mut out = Vec::new();
    if !d.collected {
        return out;
    }
    if let Some(m) = &d.probe {
        out.push(Alert {
            name: "DeviceDown",
            expr: format!(
                "(probe_success{{{m}}} == 0) or absent_over_time(probe_success{{{m}}}[5m])"
            ),
            for_: "3m",
            severity: sev(&d.class),
            summary: "The probe of the device fails".into(),
        });
    }
    if let Some(m) = &d.node {
        out.extend(node_alerts(d, m, t));
    }
    if let Some(m) = &d.kernel {
        out.push(Alert {
            name: "DeviceKernelErrors",
            expr: format!(
                "increase(node_edac_uncorrectable_errors_total{{{m}}}[1h]) > 0 \
                 or increase(node_edac_correctable_errors_total{{{m}}}[1h]) > 0 \
                 or node_md_disks{{{m},state=\"failed\"}} > 0 \
                 or increase(node_vmstat_oom_kill{{{m}}}[15m]) > 0"
            ),
            for_: "0m",
            severity: "warning",
            summary: "Memory (EDAC), RAID or OOM-kill errors reported by the kernel".into(),
        });
    }
    // One rule per heartbeat: late = the last success is older than the deadline, or no sample at all arrived within the deadline. Both read the
    // whole deadline window (`last_over_time`, `absent_over_time`), so a transport gap shorter than the deadline (the relay, the box) is not a
    // late heartbeat: an instant selector went empty after 5 minutes without samples and paged every heartbeat of srv at once (2026-11-16 02:55).
    // `for` rides out one evaluation that sees a half-written window after a restart. Alertmanager inhibits it while DeviceDown fires with the
    // same `host_name` (the inhibit rule lives with the box's Alertmanager config).
    // The selector always names its metric (an unnamed `{job="x"}` selector also matches ALERTS series, among them the rule's own: the
    // self-masking of the old `absent_over_time` rule).
    for h in &d.heartbeat {
        out.push(Alert {
            name: "DeviceHeartbeatLate",
            expr: heartbeat_late(h),
            for_: "5m",
            severity: sev(&d.class),
            summary: format!(
                "No heartbeat ({}) within the deadline of {} s",
                if h.rest.is_empty() { h.metric.as_str() } else { h.rest.as_str() },
                h.deadline_s
            ),
        });
    }
    out
}

/// The CPU busy share in percent for the node exporter selector `m`: 1 - idle / number of CPUs, summed over cpu and mode.
/// The number of CPUs is the larger of the count of `idle` series (one per CPU) and the summed rate of every mode. That covers the three shapes
/// the fleet sends (2026-11-16): one series per CPU with every mode (archlxc); one series per CPU with only `idle` and `iowait` kept by the
/// allow-list (Frankfurt, cld), where summing the non-idle modes measured only iowait; and counters already summed over the CPUs per mode
/// (srv's Collector aggregates node_cpu at the edge), where `avg without (cpu)` averaged nothing and read 32 CPUs as one (30 % busy showed as
/// 950 %, a false DeviceCpuSaturated).
pub fn cpu_busy(m: &str) -> String {
    let idle = format!("sum without (cpu, mode) (rate(node_cpu_seconds_total{{{m},mode=\"idle\"}}[2m]))");
    let series = format!("count without (cpu, mode) (node_cpu_seconds_total{{{m},mode=\"idle\"}})");
    let rate = format!("sum without (cpu, mode) (rate(node_cpu_seconds_total{{{m}}}[2m]))");
    format!("(1 - {idle} / (({series} >= {rate}) or {rate})) * 100")
}

/// A number as the rules print it: at most four decimals, no trailing zeros (90, 6.25, 0.008).
pub fn num(x: f64) -> String {
    let s = format!("{x:.4}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Real filesystems: the virtual ones are excluded.
pub const FS: &str = r#"fstype!~"tmpfs|overlay|squashfs|ramfs|nsfs|proc|devtmpfs|fuse\\..*""#;

/// Memory used, percent, per series of the selector `m`.
pub fn memory_used(m: &str) -> String {
    format!("100 - (node_memory_MemAvailable_bytes{{{m}}} / node_memory_MemTotal_bytes{{{m}}} * 100)")
}

/// Free space, percent, per real filesystem.
pub fn fs_free(m: &str) -> String {
    format!("node_filesystem_avail_bytes{{{m},{FS}}} / node_filesystem_size_bytes{{{m},{FS}}} * 100")
}

/// The read-only filesystems, to be removed with `unless`. A device whose Collector does not keep `node_filesystem_readonly` (Frankfurt and cld
/// on 2026-11-16) loses nothing: `unless` an empty vector keeps every series, where the old `and ... readonly == 0` join kept none and
/// DeviceDiskFull could never fire there.
pub fn readonly(m: &str) -> String {
    format!("node_filesystem_readonly{{{m},{FS}}} == 1")
}

/// I/O pressure (PSI some), percent, over `window`.
pub fn io_pressure(m: &str, window: &str) -> String {
    format!("rate(node_pressure_io_waiting_seconds_total{{{m}}}[{window}]) * 100")
}

/// Errors per packet of one direction (`receive` or `transmit`), per interface, over 2 minutes.
pub fn net_error_ratio(m: &str, dir: &str) -> String {
    format!("rate(node_network_{dir}_errs_total{{{m}}}[2m]) / rate(node_network_{dir}_packets_total{{{m}}}[2m])")
}

/// One heartbeat is late: its last success is older than the deadline, or no sample at all arrived within the deadline.
pub fn heartbeat_late(h: &crate::registry::Heartbeat) -> String {
    let sel = if h.rest.is_empty() {
        h.metric.clone()
    } else {
        format!("{}{{{}}}", h.metric, h.rest)
    };
    let (d, w) = (h.deadline_s, format!("{}s", h.deadline_s));
    format!("(time() - last_over_time({sel}[{w}]) > {d}) or absent_over_time({sel}[{w}])")
}

fn node_alerts(d: &Device, m: &str, t: &Thresholds) -> Vec<Alert> {
    vec![
        Alert {
            name: "DeviceDown",
            expr: format!("(up{{{m}}} == 0) or absent(up{{{m}}})"),
            for_: "5m",
            severity: sev(&d.class),
            summary: "The node exporter of the device cannot be scraped".into(),
        },
        Alert {
            name: "DeviceCpuSaturated",
            expr: format!("{} > {}", cpu_busy(m), num(t.cpu_busy_pct)),
            for_: "15m",
            severity: "warning",
            summary: format!("CPU busy share above {} percent", num(t.cpu_busy_pct)),
        },
        Alert {
            name: "DeviceMemoryLow",
            expr: format!("{} > {}", memory_used(m), num(t.memory_used_pct)),
            for_: "15m",
            severity: "warning",
            summary: format!("Less than {} percent of memory available", num(100.0 - t.memory_used_pct)),
        },
        Alert {
            name: "DeviceDiskFull",
            expr: format!("({} < {}) unless ({})", fs_free(m), num(t.disk_free_pct), readonly(m)),
            for_: "30m",
            severity: sev(&d.class),
            summary: format!("A filesystem has less than {} percent space left", num(t.disk_free_pct)),
        },
        Alert {
            name: "DeviceIoSaturated",
            expr: format!("{} > {}", io_pressure(m, "5m"), num(t.io_pressure_pct)),
            for_: "15m",
            severity: "warning",
            summary: format!("I/O pressure (PSI some) above {} percent", num(t.io_pressure_pct)),
        },
        Alert {
            name: "DeviceNetErrors",
            expr: format!(
                "{rx} > {r} or {tx} > {r}",
                rx = net_error_ratio(m, "receive"),
                tx = net_error_ratio(m, "transmit"),
                r = num(t.net_error_ratio)
            ),
            for_: "1h",
            severity: "warning",
            summary: format!("More than {} percent of packets have errors", num(100.0 * t.net_error_ratio)),
        },
    ]
}

pub fn all(r: &Registry) -> Vec<DeviceAlerts> {
    r.devices
        .iter()
        .map(|d| DeviceAlerts {
            device: d.clone(),
            alerts: for_device(d, &r.thresholds),
        })
        .filter(|x| !x.alerts.is_empty())
        .collect()
}

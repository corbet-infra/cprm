//! Per-device alert rules (contract section 4). The expressions follow the upstream
//! `prometheus/node_exporter` `docs/node-mixin` alerts, adapted to the `Device*` names and filtered by the
//! device's own `readings` matchers. They read registry.json alone, never cgrf output (B9).

use crate::registry::{Device, Registry};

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

/// The alerts of one device, picked by `class` and by what its `readings` can feed.
/// A device with `collected: false` gets none.
pub fn for_device(d: &Device) -> Vec<Alert> {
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
        out.extend(node_alerts(d, m));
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
    // One rule per heartbeat: late = the last-success timestamp is older than the deadline, or the series is
    // absent. The selector always names its metric (an unnamed `{job="x"}` selector also matches ALERTS series,
    // among them the rule's own: the self-masking of the old `absent_over_time` rule).
    for h in &d.heartbeat {
        let sel = if h.rest.is_empty() {
            h.metric.clone()
        } else {
            format!("{}{{{}}}", h.metric, h.rest)
        };
        out.push(Alert {
            name: "DeviceHeartbeatLate",
            expr: format!("(time() - {sel} > {}) or absent({sel})", h.deadline_s),
            for_: "0m",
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

fn node_alerts(d: &Device, m: &str) -> Vec<Alert> {
    let fs = r#"fstype!~"tmpfs|overlay|squashfs|ramfs|nsfs|proc|devtmpfs|fuse\\..*""#;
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
            expr: format!("{} > 90", cpu_busy(m)),
            for_: "15m",
            severity: "warning",
            summary: "CPU busy share above 90 percent".into(),
        },
        Alert {
            name: "DeviceMemoryLow",
            expr: format!(
                "100 - (node_memory_MemAvailable_bytes{{{m}}} / node_memory_MemTotal_bytes{{{m}}} * 100) > 90"
            ),
            for_: "15m",
            severity: "warning",
            summary: "Less than 10 percent of memory available".into(),
        },
        Alert {
            name: "DeviceDiskFull",
            expr: format!(
                "node_filesystem_avail_bytes{{{m},{fs}}} / node_filesystem_size_bytes{{{m},{fs}}} * 100 < 5 \
                 and node_filesystem_readonly{{{m},{fs}}} == 0"
            ),
            for_: "30m",
            severity: sev(&d.class),
            summary: "A filesystem has less than 5 percent space left".into(),
        },
        Alert {
            name: "DeviceIoSaturated",
            expr: format!("rate(node_pressure_io_waiting_seconds_total{{{m}}}[5m]) * 100 > 40"),
            for_: "15m",
            severity: "warning",
            summary: "I/O pressure (PSI some) above 40 percent".into(),
        },
        Alert {
            name: "DeviceNetErrors",
            expr: format!(
                "rate(node_network_receive_errs_total{{{m}}}[2m]) / rate(node_network_receive_packets_total{{{m}}}[2m]) > 0.01 \
                 or rate(node_network_transmit_errs_total{{{m}}}[2m]) / rate(node_network_transmit_packets_total{{{m}}}[2m]) > 0.01"
            ),
            for_: "1h",
            severity: "warning",
            summary: "More than 1 percent of packets have errors".into(),
        },
    ]
}

pub fn all(r: &Registry) -> Vec<DeviceAlerts> {
    r.devices
        .iter()
        .map(|d| DeviceAlerts {
            device: d.clone(),
            alerts: for_device(d),
        })
        .filter(|x| !x.alerts.is_empty())
        .collect()
}

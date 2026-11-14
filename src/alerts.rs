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
    pub summary: &'static str,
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
            summary: "The probe of the device fails",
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
            summary: "Memory (EDAC), RAID or OOM-kill errors reported by the kernel",
        });
    }
    if let Some(h) = &d.heartbeat {
        out.push(Alert {
            name: "DeviceHeartbeatLate",
            expr: format!("absent_over_time({{{}}}[{}s])", h.matchers, h.deadline_s),
            for_: "0m",
            severity: sev(&d.class),
            summary: "No heartbeat sample within the device's deadline",
        });
    }
    out
}

fn node_alerts(d: &Device, m: &str) -> Vec<Alert> {
    let fs = r#"fstype!~"tmpfs|overlay|squashfs|ramfs|nsfs|proc|devtmpfs|fuse\\..*""#;
    vec![
        Alert {
            name: "DeviceDown",
            expr: format!("(up{{{m}}} == 0) or absent(up{{{m}}})"),
            for_: "5m",
            severity: sev(&d.class),
            summary: "The node exporter of the device cannot be scraped",
        },
        Alert {
            name: "DeviceCpuSaturated",
            expr: format!(
                "sum without (mode) (avg without (cpu) (rate(node_cpu_seconds_total{{{m},mode!=\"idle\"}}[2m]))) * 100 > 90"
            ),
            for_: "15m",
            severity: "warning",
            summary: "CPU busy share above 90 percent",
        },
        Alert {
            name: "DeviceMemoryLow",
            expr: format!(
                "100 - (node_memory_MemAvailable_bytes{{{m}}} / node_memory_MemTotal_bytes{{{m}}} * 100) > 90"
            ),
            for_: "15m",
            severity: "warning",
            summary: "Less than 10 percent of memory available",
        },
        Alert {
            name: "DeviceDiskFull",
            expr: format!(
                "node_filesystem_avail_bytes{{{m},{fs}}} / node_filesystem_size_bytes{{{m},{fs}}} * 100 < 5 \
                 and node_filesystem_readonly{{{m},{fs}}} == 0"
            ),
            for_: "30m",
            severity: sev(&d.class),
            summary: "A filesystem has less than 5 percent space left",
        },
        Alert {
            name: "DeviceIoSaturated",
            expr: format!("rate(node_pressure_io_waiting_seconds_total{{{m}}}[5m]) * 100 > 40"),
            for_: "15m",
            severity: "warning",
            summary: "I/O pressure (PSI some) above 40 percent",
        },
        Alert {
            name: "DeviceNetErrors",
            expr: format!(
                "rate(node_network_receive_errs_total{{{m}}}[2m]) / rate(node_network_receive_packets_total{{{m}}}[2m]) > 0.01 \
                 or rate(node_network_transmit_errs_total{{{m}}}[2m]) / rate(node_network_transmit_packets_total{{{m}}}[2m]) > 0.01"
            ),
            for_: "1h",
            severity: "warning",
            summary: "More than 1 percent of packets have errors",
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

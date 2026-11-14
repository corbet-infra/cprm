//! `exporters.json`: per device class, the node_exporter collectors and kube-state-metrics allow-list that emit
//! only what the generated rules read (D38 lever 1). Derived from the allow-list, never written by hand.

use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

/// Metric-name prefix -> node_exporter collector. Checked in order; the first match wins.
const COLLECTORS: &[(&str, &str)] = &[
    ("node_cpu_", "cpu"),
    ("node_memory_", "meminfo"),
    ("node_filesystem_", "filesystem"),
    ("node_network_", "netdev"),
    ("node_pressure_", "pressure"),
    ("node_vmstat_", "vmstat"),
    ("node_edac_", "edac"),
    ("node_md_", "mdadm"),
    ("node_load", "loadavg"),
    ("node_time_", "time"),
    ("node_timex_", "timex"),
    ("node_disk_", "diskstats"),
    ("node_hwmon_", "hwmon"),
    ("node_boot_time_", "stat"),
    ("node_context_switches_", "stat"),
    ("node_forks_", "stat"),
    ("node_intr_", "stat"),
    ("node_procs_", "stat"),
    ("node_filefd_", "filefd"),
    ("node_systemd_", "systemd"),
    ("node_nf_conntrack_", "conntrack"),
    ("node_textfile_", "textfile"),
    ("node_thermal_zone_", "thermal_zone"),
    ("node_zfs_", "zfs"),
    ("node_netstat_", "netstat"),
    ("node_sockstat_", "sockstat"),
    ("node_uname_", "uname"),
    ("node_os_", "os"),
    ("node_exporter_", ""),
    ("node_scrape_", ""),
];

pub fn class_settings(metrics: &BTreeSet<String>) -> Value {
    let mut collectors = BTreeSet::new();
    let mut unmapped = BTreeSet::new();
    let mut ksm = BTreeSet::new();
    for m in metrics {
        if m.starts_with("kube_") {
            ksm.insert(format!("^{m}$"));
        } else if m.starts_with("node_") {
            match COLLECTORS.iter().find(|(p, _)| m.starts_with(p)) {
                Some((_, "")) => {}
                Some((_, c)) => {
                    collectors.insert((*c).to_string());
                }
                None => {
                    unmapped.insert(m.clone());
                }
            }
        }
    }
    let mut o = Map::new();
    if metrics.iter().any(|m| m.starts_with("node_")) {
        o.insert(
            "node_exporter".into(),
            json!({ "disable_defaults": true, "collectors": collectors, "unmapped_metrics": unmapped }),
        );
    }
    if !ksm.is_empty() {
        o.insert(
            "kube_state_metrics".into(),
            json!({ "metric_allowlist": ksm }),
        );
    }
    Value::Object(o)
}

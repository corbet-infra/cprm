//! Attention rules (charter D64): one rule per subsystem of a node-reading device that fires BEFORE the matching alert does.
//! Their firing state puts the device and subsystem into focus (the relay serves the focus list, the device's Collector then scrapes
//! that subsystem at 1 Hz). They are generated next to the alert rules from the same registry and carry NO `severity`, so
//! Alertmanager's default route drops them: they never page.
//!
//! Two triggers per subsystem:
//! * level: the reading is within 80 percent of the alert's threshold. For an upper bound (`> T`) that is `> 0.8 * T`; for a lower
//!   bound (`< T`, free space) it is `< T / 0.8`, the same distance on the other side.
//! * fast change: `predict_linear` over a subquery says the reading reaches the alert threshold within a horizon, and the reading
//!   already is above a floor (half the threshold), so a tiny absolute move never draws the eye.
//!
//! The expressions are the alert rules' (`alerts.rs`) with the same device matchers; only the windows are shorter (2 minutes of
//! rate, the periphery scrapes every 30 s). The subsystem names are the focus jobs of the device's Collector: cpu, memory, disk-io (diskstats, pressure), disk-space (filesystem, scraped every 10 s), network.

use crate::registry::Device;

pub const SUBSYSTEMS: [&str; 5] = ["cpu", "memory", "disk-io", "disk-space", "network"];

#[derive(Debug, Clone, PartialEq)]
pub struct Attention {
    pub subsystem: &'static str,
    /// what part of the subsystem the rule watches (a label, for the board and for debugging)
    pub reason: &'static str,
    pub expr: String,
    pub summary: &'static str,
}

/// level or fast-change rule for an upper-bound reading `e` with alert threshold `t`.
fn upper(e: &str, t: f64, window: &str, ahead_s: u32) -> String {
    format!(
        "({e}) > {lvl} or (predict_linear(({e})[{window}:30s], {ahead_s}) > {t} and ({e}) > {floor})",
        lvl = num(t * 0.8),
        t = num(t),
        floor = num(t * 0.5)
    )
}

fn num(x: f64) -> String {
    let s = format!("{x:.4}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// The attention rules of one device: none unless it is collected and reads a node exporter.
pub fn for_device(d: &Device) -> Vec<Attention> {
    let Some(m) = d.node.as_deref().filter(|_| d.collected) else {
        return Vec::new();
    };
    let fs = r#"fstype!~"tmpfs|overlay|squashfs|ramfs|nsfs|proc|devtmpfs|fuse\\..*""#;
    let cpu = format!(
        "sum without (mode) (avg without (cpu) (rate(node_cpu_seconds_total{{{m},mode!=\"idle\"}}[2m]))) * 100"
    );
    let mem = format!(
        "100 - (node_memory_MemAvailable_bytes{{{m}}} / node_memory_MemTotal_bytes{{{m}}} * 100)"
    );
    let free = format!(
        "node_filesystem_avail_bytes{{{m},{fs}}} / node_filesystem_size_bytes{{{m},{fs}}} * 100"
    );
    let io = format!("rate(node_pressure_io_waiting_seconds_total{{{m}}}[2m]) * 100");
    let neterr = format!(
        "rate(node_network_receive_errs_total{{{m}}}[2m]) / rate(node_network_receive_packets_total{{{m}}}[2m]) \
         or rate(node_network_transmit_errs_total{{{m}}}[2m]) / rate(node_network_transmit_packets_total{{{m}}}[2m])"
    );
    vec![
        Attention {
            subsystem: "cpu",
            reason: "busy",
            expr: upper(&cpu, 90.0, "5m", 300),
            summary: "CPU busy share is heading for the 90 percent alert",
        },
        Attention {
            subsystem: "memory",
            reason: "used",
            expr: upper(&mem, 90.0, "10m", 600),
            summary: "Memory use is heading for the 90 percent alert",
        },
        Attention {
            subsystem: "disk-space",
            reason: "space",
            // lower bound: alert at 5 percent free; level at 5 / 0.8, fast change = free space predicted below 5 within 4 hours
            expr: format!(
                "({free}) < {lvl} or (predict_linear(({free})[1h:1m], 14400) < 5 and ({free}) < 10)",
                lvl = num(5.0 / 0.8)
            ),
            summary: "A filesystem is heading for the 5 percent free-space alert",
        },
        Attention {
            subsystem: "disk-io",
            reason: "io",
            expr: upper(&io, 40.0, "5m", 300),
            summary: "I/O pressure is heading for the 40 percent alert",
        },
        Attention {
            subsystem: "network",
            reason: "errors",
            expr: format!("({neterr}) > {}", num(0.01 * 0.8)),
            summary: "Packet error ratio is within 80 percent of the 1 percent alert",
        },
    ]
}

//! Attention rules (charter D64): one rule per subsystem of a node-reading device that fires BEFORE the matching alert does.
//! Their firing state puts the device and subsystem into focus (the relay serves the focus list, the device's Collector then scrapes
//! that subsystem at 1 Hz). They are generated next to the alert rules from the same registry and carry NO `severity`, so
//! Alertmanager's default route drops them: they never page.
//!
//! Two triggers per subsystem:
//! * level: the reading is within the attention share (registry `thresholds.attention_share`, 0.8 = 80 percent) of the alert's threshold.
//!   For an upper bound (`> T`) that is `> 0.8 * T`; for a lower bound (`< T`, free space) it is `< T / 0.8`, the same distance on the other side.
//! * fast change: `predict_linear` over a subquery says the reading reaches the alert threshold within a horizon, and the reading
//!   already is above a floor (half the threshold), so a tiny absolute move never draws the eye.
//!
//! The expressions are the alert rules' (`alerts.rs`) with the same device matchers; only the windows are shorter (2 minutes of
//! rate, the periphery scrapes every 30 s). The subsystem names are the focus jobs of the device's Collector: cpu, memory, disk-io (diskstats, pressure), disk-space (filesystem, scraped every 10 s), network.

use crate::alerts::{cpu_busy, fs_free, io_pressure, memory_used, net_error_ratio, num, readonly};
use crate::registry::{Device, Thresholds};

pub const SUBSYSTEMS: [&str; 5] = ["cpu", "memory", "disk-io", "disk-space", "network"];

#[derive(Debug, Clone, PartialEq)]
pub struct Attention {
    pub subsystem: &'static str,
    /// what part of the subsystem the rule watches (a label, for the board and for debugging)
    pub reason: &'static str,
    pub expr: String,
    pub summary: String,
}

/// level or fast-change rule for an upper-bound reading `e` with alert threshold `t` and attention share `a`.
fn upper(e: &str, t: f64, a: f64, window: &str, ahead_s: u32) -> String {
    format!(
        "({e}) > {lvl} or (predict_linear(({e})[{window}:30s], {ahead_s}) > {t} and ({e}) > {floor})",
        lvl = num(t * a),
        t = num(t),
        floor = num(t * 0.5)
    )
}

/// The attention rules of one device: none unless it is collected and reads a node exporter. The readings and the bounds are the alert
/// rules' own (`alerts.rs`, the registry's `thresholds`).
pub fn for_device(d: &Device, t: &Thresholds) -> Vec<Attention> {
    let Some(m) = d.node.as_deref().filter(|_| d.collected) else {
        return Vec::new();
    };
    let a = t.attention_share;
    let cpu = cpu_busy(m);
    let mem = memory_used(m);
    let free = fs_free(m);
    let io = io_pressure(m, "2m");
    let (rx, tx) = (
        net_error_ratio(m, "receive"),
        net_error_ratio(m, "transmit"),
    );
    let f = t.disk_free_pct;
    vec![
        Attention {
            subsystem: "cpu",
            reason: "busy",
            expr: upper(&cpu, t.cpu_busy_pct, a, "5m", 300),
            summary: format!("CPU busy share is heading for the {} percent alert", num(t.cpu_busy_pct)),
        },
        Attention {
            subsystem: "memory",
            reason: "used",
            expr: upper(&mem, t.memory_used_pct, a, "10m", 600),
            summary: format!("Memory use is heading for the {} percent alert", num(t.memory_used_pct)),
        },
        Attention {
            subsystem: "disk-space",
            reason: "space",
            // lower bound: alert at f percent free; level at f / share, fast change = free space predicted below f within 4 hours
            // while below 2f. Read-only filesystems are left out, as in DeviceDiskFull.
            expr: format!(
                "(({free}) < {lvl} or (predict_linear(({free})[1h:1m], 14400) < {f} and ({free}) < {f2})) unless ({ro})",
                lvl = num(f / a),
                f = num(f),
                f2 = num(2.0 * f),
                ro = readonly(m)
            ),
            summary: format!("A filesystem is heading for the {} percent free-space alert", num(f)),
        },
        Attention {
            subsystem: "disk-io",
            reason: "io",
            expr: upper(&io, t.io_pressure_pct, a, "5m", 300),
            summary: format!("I/O pressure is heading for the {} percent alert", num(t.io_pressure_pct)),
        },
        Attention {
            subsystem: "network",
            reason: "errors",
            // Each direction against the level BEFORE `or`: the two ratios carry identical labels, so `(rx or tx) > x` kept the receive
            // side only and never saw transmit errors. The worst interface of each direction: the rule's static `device` label (the
            // board's device name) replaces the interface's `device` label, so two interfaces firing at once had one label set twice.
            expr: format!(
                "max without (device) ({rx}) > {lvl} or max without (device) ({tx}) > {lvl}",
                lvl = num(t.net_error_ratio * a)
            ),
            summary: format!(
                "Packet error ratio is within {} percent of the {} percent alert",
                num(100.0 * a),
                num(100.0 * t.net_error_ratio)
            ),
        },
    ]
}

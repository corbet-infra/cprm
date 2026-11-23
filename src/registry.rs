//! registry.json (`corbet.obs.registry/1`): parsing into the few fields cprm reads.

use serde_json::Value;

pub const REGISTRY_SCHEMA: &str = "corbet.obs.registry/1";

#[derive(Debug, Clone)]
pub struct Site {
    pub c: String,
    pub code: String,
}

#[derive(Debug, Clone, Default)]
pub struct Heartbeat {
    pub matchers: String,
    /// the metric name taken from `__name__="..."` in `matchers` (required)
    pub metric: String,
    /// the remaining matchers, without `__name__`
    pub rest: String,
    pub deadline_s: u64,
}

/// Split `__name__="x",a="b"` into the metric name and the other matchers. A heartbeat selector without a
/// metric name is an error: it would also match the ALERTS series of its own rule.
fn split_matchers(device: &str, m: &str) -> Result<(String, String), String> {
    let mut metric = None;
    let mut rest = Vec::new();
    for part in m.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match part.strip_prefix("__name__=") {
            Some(v) => metric = Some(v.trim_matches('"').to_string()),
            None => rest.push(part),
        }
    }
    let metric = metric.filter(|n| !n.is_empty()).ok_or_else(|| {
        format!("registry: device {device}: heartbeat matchers `{m}` must name the metric (`__name__=\"...\"`)")
    })?;
    Ok((metric, rest.join(",")))
}

#[derive(Debug, Clone)]
pub struct Device {
    pub name: String,
    pub site_c: String,
    pub site: String,
    pub class: String,
    pub collected: bool,
    pub node: Option<String>,
    pub probe: Option<String>,
    pub kernel: Option<String>,
    /// `host:port` the probe targets; absent = `<name>.<suffix>`
    pub probe_target: Option<String>,
    pub heartbeat: Vec<Heartbeat>,
}

/// `thresholds`: the bounds of the device alerts, ONE table for the alert rules (cprm) and the tile colours (cgrf, which
/// reads the same registry). Every key is required and no other key is accepted: a typo never falls back to a default.
#[derive(Debug, Clone, PartialEq)]
pub struct Thresholds {
    /// DeviceCpuSaturated: busy share above this, percent
    pub cpu_busy_pct: f64,
    /// DeviceMemoryLow: used share above this, percent
    pub memory_used_pct: f64,
    /// DeviceDiskFull: free space below this, percent
    pub disk_free_pct: f64,
    /// DeviceIoSaturated: I/O pressure (PSI some) above this, percent
    pub io_pressure_pct: f64,
    /// DeviceNetErrors: errors per packet above this, a ratio (receive and transmit each)
    pub net_error_ratio: f64,
    /// Attention level (charter D64) as a share of the threshold: `> share * T` for an upper bound, `< T / share` for a lower one
    pub attention_share: f64,
}

impl Thresholds {
    pub const KEYS: [&'static str; 6] = [
        "cpu_busy_pct",
        "memory_used_pct",
        "disk_free_pct",
        "io_pressure_pct",
        "net_error_ratio",
        "attention_share",
    ];

    fn parse(v: Option<&Value>) -> Result<Thresholds, String> {
        let o = v
            .and_then(Value::as_object)
            .ok_or("registry: missing object `thresholds` (the alert bounds, shared with cgrf)")?;
        if let Some(k) = o.keys().find(|k| !Self::KEYS.contains(&k.as_str())) {
            return Err(format!("registry: thresholds: unknown key `{k}`"));
        }
        // Every bound is a number strictly inside its range with at most four decimals, so every derived level (a bound times the
        // attention share) is exact at the eight decimals the rules print (`alerts::num`) and cgrf rounds its tile steps to; a finer
        // value would make the alert and the tile disagree. cgrf applies the same checks.
        let n = |k: &str, hi: f64| -> Result<f64, String> {
            let x = o
                .get(k)
                .and_then(Value::as_f64)
                .ok_or_else(|| format!("registry: thresholds.{k} must be a number"))?;
            if !(x > 0.0 && x < hi) {
                return Err(format!(
                    "registry: thresholds.{k} = {x} is outside (0, {hi})"
                ));
            }
            if ((x * 1e4).round() / 1e4 - x).abs() > 1e-9 {
                return Err(format!(
                    "registry: thresholds.{k} = {x} has more than four decimals"
                ));
            }
            Ok(x)
        };
        let t = Thresholds {
            cpu_busy_pct: n("cpu_busy_pct", 100.0)?,
            memory_used_pct: n("memory_used_pct", 100.0)?,
            disk_free_pct: n("disk_free_pct", 100.0)?,
            io_pressure_pct: n("io_pressure_pct", 100.0)?,
            net_error_ratio: n("net_error_ratio", 1.0)?,
            attention_share: n("attention_share", 1.0)?,
        };
        if t.disk_free_pct / t.attention_share >= 100.0 {
            return Err(format!(
                "registry: thresholds: the free-space attention level disk_free_pct / attention_share = {} must be below 100",
                t.disk_free_pct / t.attention_share
            ));
        }
        Ok(t)
    }
}

#[derive(Debug)]
pub struct Registry {
    pub devices: Vec<Device>,
    pub thresholds: Thresholds,
}

fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("registry: missing string field `{k}`"))
}

fn parse_heartbeat(name: &str, h: &Value) -> Result<Heartbeat, String> {
    let matchers = s(h, "matchers")?.to_string();
    let (metric, rest) = split_matchers(name, &matchers)?;
    let deadline_s = h
        .get("deadline_s")
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
        .ok_or_else(|| {
            format!("registry: device {name}: heartbeat.deadline_s must be a positive integer")
        })?;
    Ok(Heartbeat {
        matchers,
        metric,
        rest,
        deadline_s,
    })
}

pub fn parse(text: &str) -> Result<Registry, String> {
    let root: Value =
        serde_json::from_str(text).map_err(|e| format!("registry: invalid JSON: {e}"))?;
    if root.get("schema").and_then(Value::as_str) != Some(REGISTRY_SCHEMA) {
        return Err(format!("registry: schema must be \"{REGISTRY_SCHEMA}\""));
    }
    let mut sites = Vec::new();
    for v in root
        .get("sites")
        .and_then(Value::as_array)
        .ok_or("registry: missing sites[]")?
    {
        sites.push(Site {
            c: s(v, "c")?.to_string(),
            code: s(v, "code")?.to_string(),
        });
    }
    let mut devices = Vec::new();
    for v in root
        .get("devices")
        .and_then(Value::as_array)
        .ok_or("registry: missing devices[]")?
    {
        let name = s(v, "name")?.to_string();
        let site_c = s(v, "site")?.to_string();
        let site = sites
            .iter()
            .find(|x| x.c == site_c)
            .map(|x| x.code.clone())
            .ok_or_else(|| format!("registry: device {name}: unknown site {site_c}"))?;
        let r = v.get("readings");
        let rs = |k: &str| {
            r.and_then(|r| r.get(k))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        // `readings.heartbeat`: one object, or a list of them (a device with several senders)
        let mut heartbeat = Vec::new();
        match r.and_then(|r| r.get("heartbeat")) {
            Some(Value::Array(l)) => {
                for h in l {
                    heartbeat.push(parse_heartbeat(&name, h)?);
                }
            }
            Some(h) => heartbeat.push(parse_heartbeat(&name, h)?),
            None => {}
        }
        devices.push(Device {
            name,
            site_c,
            site,
            class: s(v, "class")?.to_string(),
            collected: v.get("collected").and_then(Value::as_bool).unwrap_or(false),
            node: rs("node"),
            probe: rs("probe"),
            kernel: rs("kernel"),
            probe_target: rs("probe_target"),
            heartbeat,
        });
    }
    let thresholds = Thresholds::parse(root.get("thresholds"))?;
    Ok(Registry {
        devices,
        thresholds,
    })
}

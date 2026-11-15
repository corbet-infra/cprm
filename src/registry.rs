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

#[derive(Debug)]
pub struct Registry {
    pub devices: Vec<Device>,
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
        .ok_or_else(|| format!("registry: device {name}: heartbeat.deadline_s must be a positive integer"))?;
    Ok(Heartbeat { matchers, metric, rest, deadline_s })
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
    Ok(Registry { devices })
}

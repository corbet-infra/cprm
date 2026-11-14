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
    pub deadline_s: u64,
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
    pub heartbeat: Option<Heartbeat>,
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
        let heartbeat = match r.and_then(|r| r.get("heartbeat")) {
            Some(h) => Some(Heartbeat {
                matchers: s(h, "matchers")?.to_string(),
                deadline_s: h
                    .get("deadline_s")
                    .and_then(Value::as_u64)
                    .filter(|n| *n > 0)
                    .ok_or_else(|| format!("registry: device {name}: heartbeat.deadline_s must be a positive integer"))?,
            }),
            None => None,
        };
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

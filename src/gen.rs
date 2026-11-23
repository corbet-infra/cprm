//! The pure generator: registry text + dashboards directory in, relative path -> file content out.

use crate::alerts::{self, DeviceAlerts};
use crate::allow;
use crate::attention;
use crate::dashboards::{self, Recording};
use crate::exporters;
use crate::registry;
use promql_parser::label::MatchOp;
use promql_parser::parser::{self, Expr};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const MANIFEST_SCHEMA: &str = "corbet.obs.prometheus/1";

pub struct Options<'a> {
    /// fallback DNS suffix: a probe without `readings.probe_target` is `<name>.<suffix>`
    pub target_suffix: &'a str,
    /// `--rules-file`: (name, JSON text) of Prometheus rule files the box evaluates besides cprm's own (the generic, domain and
    /// ported groups). Their reads join the allow-list and every class of the exporter settings; cprm writes no rule from them.
    pub rule_files: &'a [(String, String)],
}

/// A YAML document as JSON (the shapes a rule file uses: maps with string keys, lists, scalars).
fn yaml_to_json(y: &yaml_rust2::Yaml) -> Result<Value, String> {
    use yaml_rust2::Yaml;
    Ok(match y {
        Yaml::Null => Value::Null,
        Yaml::Boolean(b) => json!(b),
        Yaml::Integer(i) => json!(i),
        Yaml::Real(r) => json!(r.parse::<f64>().map_err(|e| format!("number {r}: {e}"))?),
        Yaml::String(s) => json!(s),
        Yaml::Array(a) => Value::Array(a.iter().map(yaml_to_json).collect::<Result<_, _>>()?),
        Yaml::Hash(h) => {
            let mut m = Map::new();
            for (k, v) in h {
                let k = match k {
                    Yaml::String(s) => s.clone(),
                    Yaml::Integer(i) => i.to_string(),
                    Yaml::Boolean(b) => b.to_string(),
                    other => return Err(format!("unsupported map key {other:?}")),
                };
                m.insert(k, yaml_to_json(v)?);
            }
            Value::Object(m)
        }
        Yaml::Alias(_) | Yaml::BadValue => {
            return Err("unsupported YAML node (alias or bad value)".into())
        }
    })
}

/// A rule file's document: JSON (Nix's toJSONFile), else YAML (vmalert's own files, `%YAML 1.1\n--- {}` included). An empty YAML
/// stream is an empty rule file; more than one document is refused.
fn rule_file_value(file: &str, text: &str) -> Result<Value, String> {
    let json_err = match serde_json::from_str::<Value>(text) {
        Ok(v) => return Ok(v),
        Err(e) => e,
    };
    let docs = yaml_rust2::YamlLoader::load_from_str(text)
        .map_err(|e| format!("{file}: neither JSON ({json_err}) nor YAML ({e})"))?;
    match docs.as_slice() {
        [] => Ok(json!({})),
        [d] => yaml_to_json(d).map_err(|e| format!("{file}: YAML: {e}")),
        _ => Err(format!(
            "{file}: {} YAML documents, a rule file has one",
            docs.len()
        )),
    }
}

/// Every expression of a Prometheus rule file (`{"groups":[{"rules":[{"expr": ...}]}]}`, JSON as Nix's toJSONFile writes it, or YAML),
/// with a label for errors, and the names its `record` rules write.
type RuleFileReads = (Vec<(String, String)>, BTreeSet<String>);

fn rule_file_exprs(file: &str, text: &str) -> Result<RuleFileReads, String> {
    let v = rule_file_value(file, text)?;
    // `{}` is an empty rule file (vmalert's own rules.yml is one); any other document needs groups[]
    if v.as_object().is_some_and(|o| o.is_empty()) {
        return Ok((Vec::new(), BTreeSet::new()));
    }
    let groups = v
        .get("groups")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{file}: no groups[]"))?;
    let (mut exprs, mut recorded) = (Vec::new(), BTreeSet::new());
    for g in groups {
        let gname = g.get("name").and_then(Value::as_str).unwrap_or("?");
        for r in g
            .get("rules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let rname = r
                .get("alert")
                .or_else(|| r.get("record"))
                .and_then(Value::as_str)
                .unwrap_or("?");
            let expr = r
                .get("expr")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("{file}: group {gname}, rule {rname}: no string expr"))?;
            if let Some(n) = r.get("record").and_then(Value::as_str) {
                recorded.insert(n.to_string());
            }
            exprs.push((
                format!("{file}: group {gname}, rule {rname}"),
                expr.to_string(),
            ));
        }
    }
    Ok((exprs, recorded))
}

/// Which exporter class an expression's reads feed.
enum Feeds<'a> {
    Class(&'a str),
    Every,
}

/// Add one expression's reads to the allow-list and to the exporter classes it feeds.
fn take(
    total: &mut allow::Allow,
    acc: &mut Vec<allow::Read>,
    by_class: &mut BTreeMap<String, BTreeSet<String>>,
    expr: &str,
    feeds: Feeds,
) -> Result<(), String> {
    let mut one = allow::Allow::default();
    allow::add(&mut one, acc, expr)?;
    total.metrics.extend(one.metrics.iter().cloned());
    total.selectors.extend(one.selectors);
    match feeds {
        Feeds::Class(c) => by_class
            .entry(c.to_string())
            .or_default()
            .extend(one.metrics),
        Feeds::Every => by_class
            .values_mut()
            .for_each(|s| s.extend(one.metrics.iter().cloned())),
    }
    Ok(())
}

pub fn generation(registry_bytes: &[u8]) -> String {
    Sha256::digest(registry_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn q(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_default()
}

fn alerts_yaml(gen: &str, devs: &[DeviceAlerts]) -> String {
    let mut s = format!(
        "# generation: {gen}\n# generated by cprm from registry.json; do not edit\ngroups:\n"
    );
    if devs.is_empty() {
        s = s.replace("groups:\n", "groups: []\n");
    }
    for d in devs {
        s += &format!(
            "- name: {}\n  rules:\n",
            q(&format!("device.{}", d.device.name))
        );
        for a in &d.alerts {
            s += &format!("  - alert: {}\n    expr: {}\n", a.name, q(&a.expr));
            if a.for_ != "0m" {
                s += &format!("    for: {}\n", a.for_);
            }
            s += &format!(
                "    labels:\n      host_name: {}\n      site: {}\n      severity: {}\n      screen: {}\n",
                q(&d.device.name),
                q(&d.device.site),
                a.severity,
                q(&d.device.name)
            );
            for (k, v) in &a.labels {
                s += &format!("      {k}: {}\n", q(v));
            }
            s += &format!(
                "    annotations:\n      summary: {}\n",
                q(&format!("{}: {}", d.device.name, a.summary))
            );
        }
    }
    s
}

/// `rules/attention.yml`: the foveal-collection rules (charter D64), next to the alert rules and in a file of their own so that
/// `alerts.yml` stays byte for byte what it was. Evaluated every 15 s; no `severity` label, so Alertmanager drops them.
fn attention_yaml(gen: &str, reg: &registry::Registry) -> String {
    let mut s = format!(
        "# generation: {gen}\n# generated by cprm from registry.json; do not edit\n# attention rules (charter D64): they put a device subsystem in focus, they never page\ngroups:\n"
    );
    let mut any = false;
    for d in &reg.devices {
        let rules = attention::for_device(d, &reg.thresholds);
        if rules.is_empty() {
            continue;
        }
        any = true;
        s += &format!(
            "- name: {}\n  interval: 15s\n  rules:\n",
            q(&format!("attention.{}", d.name))
        );
        for a in &rules {
            s += &format!(
                "  - alert: DeviceAttention\n    expr: {}\n    labels:\n      kind: \"attention\"\n      device: {}\n      host_name: {}\n      site: {}\n      subsystem: {}\n      reason: {}\n    annotations:\n      summary: {}\n",
                q(&a.expr),
                q(&d.name),
                q(&d.name),
                q(&d.site),
                q(a.subsystem),
                q(a.reason),
                q(&format!("{}: {}", d.name, a.summary))
            );
        }
    }
    if !any {
        s = s.replace("groups:\n", "groups: []\n");
    }
    s
}

fn recording_yaml(gen: &str, recs: &[Recording]) -> String {
    let mut s =
        format!("# generation: {gen}\n# generated by cprm from cgrf's dashboards; do not edit\n");
    if recs.is_empty() {
        return s + "groups: []\n";
    }
    s += "groups:\n- name: \"corbet.tiles\"\n  rules:\n";
    for r in recs {
        s += &format!(
            "  - record: {}\n    expr: {}\n    labels:\n",
            r.metric,
            q(&r.expr)
        );
        for (k, v) in &r.labels {
            s += &format!("      {}: {}\n", k, q(v));
        }
    }
    s
}

/// `job` of a matcher list such as `job="bb-seaweedfs",instance=~".*cld-0.*"`.
fn job_of(matchers: &str) -> Option<String> {
    match parser::parse(&format!("{{{matchers}}}")).ok()? {
        Expr::VectorSelector(v) => v
            .matchers
            .matchers
            .iter()
            .find(|m| m.name == "job" && matches!(m.op, MatchOp::Equal))
            .map(|m| m.value.clone()),
        _ => None,
    }
}

fn targets(reg: &registry::Registry, o: &Options) -> BTreeMap<String, String> {
    let mut jobs: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for d in reg.devices.iter().filter(|d| d.collected) {
        let labels = json!({ "host_name": d.name, "site": d.site });
        if let Some(job) = d.probe.as_deref().and_then(job_of) {
            jobs.entry(job).or_default().push(
                json!({ "targets": [d.probe_target.clone().unwrap_or_else(|| format!("{}.{}", d.name, o.target_suffix))], "labels": labels }),
            );
        }
        // The observability box scrapes its own node exporter; every other node pushes (remote write).
        if d.class == "obs" {
            if let Some(job) = d.node.as_deref().and_then(job_of) {
                jobs.entry(job)
                    .or_default()
                    .push(json!({ "targets": ["127.0.0.1:9100"], "labels": labels }));
            }
        }
    }
    jobs.into_iter()
        .map(|(j, g)| (format!("targets/{j}.json"), pretty(&Value::Array(g))))
        .collect()
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default() + "\n"
}

pub fn generate(
    registry_text: &str,
    dashboards_dir: &Path,
    o: &Options,
) -> Result<BTreeMap<String, String>, String> {
    let gen = generation(registry_text.as_bytes());
    let reg = registry::parse(registry_text)?;
    let devs = alerts::all(&reg);
    let recs = dashboards::recordings(dashboards_dir, &gen)?;

    // Allow-list over every expression; the per-class sets feed exporters.json.
    let mut total = allow::Allow::default();
    let mut acc = Vec::new();
    let mut by_class: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for d in reg.devices.iter().filter(|d| d.collected) {
        by_class.entry(d.class.clone()).or_default();
    }
    let class_of: BTreeMap<&str, &str> = reg
        .devices
        .iter()
        .map(|d| (d.name.as_str(), d.class.as_str()))
        .collect();
    for d in &devs {
        for a in &d.alerts {
            take(
                &mut total,
                &mut acc,
                &mut by_class,
                &a.expr,
                Feeds::Class(&d.device.class),
            )
            .map_err(|e| format!("{}/{}: {e}", d.device.name, a.name))?;
        }
    }
    // The attention rules read what the alerts read today; they are listed anyway, so a reading only they use is never dropped.
    for d in &reg.devices {
        for a in attention::for_device(d, &reg.thresholds) {
            take(
                &mut total,
                &mut acc,
                &mut by_class,
                &a.expr,
                Feeds::Class(&d.class),
            )
            .map_err(|e| format!("{}/attention {}: {e}", d.name, a.subsystem))?;
        }
    }
    for r in &recs {
        // A device screen feeds its own class; any other screen (site, overview, topology) feeds every class.
        let feeds = match r
            .labels
            .get("screen")
            .and_then(|s| class_of.get(s.as_str()))
        {
            Some(c) => Feeds::Class(c),
            None => Feeds::Every,
        };
        take(&mut total, &mut acc, &mut by_class, &r.expr, feeds)
            .map_err(|e| format!("recording {:?}: {e}", r.labels))?;
    }
    // The box's other rule files, like a non-device screen: every class. Names they record themselves are not raw series.
    let mut produced = BTreeSet::new();
    for (file, text) in o.rule_files {
        let (exprs, recorded) = rule_file_exprs(file, text)?;
        produced.extend(recorded);
        for (at, e) in exprs {
            take(&mut total, &mut acc, &mut by_class, &e, Feeds::Every)
                .map_err(|x| format!("{at}: {x}"))?;
        }
    }
    total.metrics.retain(|m| !produced.contains(m));
    acc.retain(|r| !produced.contains(&r.name));
    by_class
        .values_mut()
        .for_each(|s| s.retain(|m| !produced.contains(m)));
    let total = allow::finish(total, acc);

    let mut files: BTreeMap<String, String> = BTreeMap::new();
    files.insert("rules/alerts.yml".into(), alerts_yaml(&gen, &devs));
    files.insert("rules/recording.yml".into(), recording_yaml(&gen, &recs));
    files.insert("rules/attention.yml".into(), attention_yaml(&gen, &reg));
    let mut a = Map::new();
    a.insert("generation".into(), json!(gen));
    a.insert("metrics".into(), json!(total.metrics));
    a.insert("le_keep".into(), json!(total.le_keep));
    a.insert("job_keep".into(), json!(total.job_keep));
    if !total.selectors.is_empty() {
        a.insert("selectors".into(), json!(total.selectors));
    }
    files.insert("allowlist.json".into(), pretty(&Value::Object(a)));
    let classes: Map<String, Value> = by_class
        .iter()
        .map(|(c, m)| (c.clone(), exporters::class_settings(m)))
        .collect();
    files.insert(
        "exporters.json".into(),
        pretty(&json!({ "generation": gen, "classes": classes })),
    );
    files.extend(targets(&reg, o));
    let list: Vec<&String> = files.keys().collect();
    let manifest = json!({ "schema": MANIFEST_SCHEMA, "generation": gen, "files": list });
    files.insert("manifest.json".into(), pretty(&manifest));
    Ok(files)
}

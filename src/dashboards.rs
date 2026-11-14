//! Reads cgrf's output (contract section 3): only the panels that carry `corbet.record`.

use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Recording {
    pub metric: String,
    pub labels: BTreeMap<String, String>,
    pub expr: String,
}

fn json_files(dir: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    let mut v: Vec<_> = rd
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    v.sort();
    Ok(v)
}

/// Every recording of the internal dashboards (public ones only read the recorded series, contract 3b), identical ones merged, sorted.
/// Two recordings with the same labels but different expressions would write one series twice: the first wins.
pub fn recordings(dir: &Path, generation: &str) -> Result<Vec<Recording>, String> {
    let manifest = dir.join("manifest.json");
    let text = fs::read_to_string(&manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let m: Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let g = m.get("generation").and_then(Value::as_str).unwrap_or("");
    if g != generation {
        return Err(format!(
            "dashboards were generated from another registry (manifest generation {g}, registry {generation})"
        ));
    }
    let mut set: BTreeMap<(String, BTreeMap<String, String>), Recording> = BTreeMap::new();
    for door in ["internal"] {
        for f in json_files(&dir.join(door))? {
            let t = fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
            let d: Value = serde_json::from_str(&t).map_err(|e| format!("{}: {e}", f.display()))?;
            let dg = d
                .pointer("/corbet/generation")
                .and_then(Value::as_str)
                .unwrap_or("");
            if dg != generation {
                return Err(format!(
                    "{}: generation {dg} differs from the registry's {generation}",
                    f.display()
                ));
            }
            for p in d
                .get("panels")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(rec) = p.pointer("/corbet/record") else {
                    continue;
                };
                let metric = rec.get("metric").and_then(Value::as_str).unwrap_or("");
                if metric != "corbet:tile:value" {
                    return Err(format!(
                        "{}: record.metric must be corbet:tile:value, got {metric:?}",
                        f.display()
                    ));
                }
                let labels: BTreeMap<String, String> = rec
                    .get("labels")
                    .and_then(Value::as_object)
                    .map(|o| {
                        o.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                            .collect()
                    })
                    .unwrap_or_default();
                // A greyed tile ("exists, no data") has no query and so records nothing.
                let Some(expr) = p
                    .pointer("/targets/0/expr")
                    .and_then(Value::as_str)
                    .filter(|e| !e.trim().is_empty())
                else {
                    continue;
                };
                // A panel that already reads the recorded series (cgrf's public projection) is a consumer of
                // the rule, not its source; recording it would make the rule read itself.
                if crate::allow::of_exprs([expr])?.metrics.contains(metric) {
                    continue;
                }
                let expr = expr.to_string();
                let new = Recording {
                    metric: metric.to_string(),
                    labels: labels.clone(),
                    expr,
                };
                match set.get(&(metric.to_string(), labels)) {
                    // CONTRACT QUESTION: internal and public projections of one tile may differ (the public
                    // overview counts public devices only) yet share (screen, tile). The internal rule, read
                    // first, wins; the public variant is dropped with a warning.
                    Some(old) if old.expr != new.expr => {
                        eprintln!(
                            "cprm: warning: {}: {:?} already recorded by another door with a different expression; kept {:?}, dropped {:?}",
                            f.display(),
                            new.labels,
                            old.expr,
                            new.expr
                        );
                    }
                    Some(_) => {}
                    None => {
                        set.insert((new.metric.clone(), new.labels.clone()), new);
                    }
                }
            }
        }
    }
    Ok(set.into_values().collect())
}

use cprm::gen::{generate, Options};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// Copy the dashboard fixtures into a scratch directory, filling in the registry's generation id.
fn stage(name: &str, generation: &str) -> PathBuf {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dst = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{n}"));
    let src = fixtures().join("dashboards");
    for entry in [
        "manifest.json",
        "internal/srv.json",
        "public/srv.json",
        "internal/cld-0.json",
        "public/cld-0.json",
        "internal/overview.json",
    ] {
        let t = fs::read_to_string(src.join(entry)).unwrap();
        let p = dst.join(entry);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, t.replace("@GENERATION@", generation)).unwrap();
    }
    dst
}

fn run() -> (String, BTreeMap<String, String>) {
    let reg = fs::read_to_string(fixtures().join("registry.json")).unwrap();
    let gen = cprm::gen::generation(reg.as_bytes());
    let dir = stage("ok", &gen);
    let files = generate(
        &reg,
        &dir,
        &Options {
            target_suffix: "nb.corbet.ch",
        },
    )
    .unwrap();
    (gen, files)
}

#[test]
fn alert_counts_per_device() {
    let (_, f) = run();
    let a = &f["rules/alerts.yml"];
    assert_eq!(a.matches("  - alert: ").count(), 41);
    assert_eq!(a.matches("alert: DeviceHeartbeatLate").count(), 3); // srv: two checks; archlxc: one
    assert_eq!(a.matches("alert: DeviceDown").count(), 12); // 5 node devices (srv, fra-0..2, vultr) + 7 cld probes
    assert!(!a.contains("elitebook") && !a.contains("e2-micro") && !a.contains("fra-3"));
    assert!(a.contains("host_name: \"cld-3\""));
}

#[test]
fn recording_is_deduplicated() {
    let (_, f) = run();
    assert_eq!(
        f["rules/recording.yml"]
            .matches("  - record: corbet:tile:value")
            .count(),
        4
    );
}

#[test]
fn allowlist_reads_parsed_selectors() {
    let (gen, f) = run();
    let v: serde_json::Value = serde_json::from_str(&f["allowlist.json"]).unwrap();
    assert_eq!(v["generation"], gen.as_str());
    let m: Vec<&str> = v["metrics"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    for want in [
        "up",
        "probe_success",
        "node_memory_MemAvailable_bytes",
        "nixdeploy_receiver_recorded_timestamp_seconds",
        "corbet_heartbeat_last_success_timestamp_seconds",
        "apiserver_request_duration_seconds_bucket",
    ] {
        assert!(m.contains(&want), "{want} missing");
    }
    assert!(!m.contains(&"corbet:tile:value"));
    assert_eq!(
        v["le_keep"]["apiserver_request_duration_seconds_bucket"],
        "(?:0.5|1)"
    );
    // no nameless selector is left: every heartbeat names its metric
    assert!(v["selectors"].as_array().map_or(true, |s| s.is_empty()), "{}", v["selectors"]);
}

#[test]
fn heartbeat_rules_are_deadline_and_absent() {
    let (_, f) = run();
    let a = &f["rules/alerts.yml"];
    let sel = "corbet_heartbeat_last_success_timestamp_seconds{check=\\\"znapzend-zfs\\\"}";
    assert!(
        a.contains(&format!("(time() - {sel} > 86400) or absent({sel})")),
        "{a}"
    );
    assert!(a.contains("5400"));
}

#[test]
fn heartbeat_matchers_without_a_metric_name_are_refused() {
    let r = std::fs::read_to_string(fixtures().join("registry.json")).unwrap();
    let bad = r.replace(
        "__name__=\\\"corbet_heartbeat_last_success_timestamp_seconds\\\",check=\\\"watch-alive\\\"",
        "job=\\\"watch-alive\\\"",
    );
    assert_ne!(r, bad);
    let e = cprm::registry::parse(&bad).unwrap_err();
    assert!(e.contains("must name the metric"), "{e}");
}

/// Every selector in every generated rule expression names its metric: a bare `{job="x"}` also matches the
/// ALERTS series of the rules themselves (the self-masking of the old DeviceHeartbeatLate).
#[test]
fn no_generated_selector_lacks_a_metric_name() {
    let (_, f) = run();
    let mut seen = 0;
    for (path, text) in &f {
        if !path.starts_with("rules/") {
            continue;
        }
        for line in text.lines() {
            let Some(expr) = line.trim_start().strip_prefix("expr:").or_else(|| line.trim_start().strip_prefix("- expr:")) else { continue };
            let b = expr.as_bytes();
            for (i, c) in b.iter().enumerate() {
                if *c != b'{' {
                    continue;
                }
                seen += 1;
                let named = i > 0 && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_' || b[i - 1] == b':');
                let in_name = expr[i + 1..].trim_start().starts_with("__name__");
                assert!(named || in_name, "selector without a metric name in {path}: {line}");
            }
        }
    }
    assert!(seen > 20, "the scan saw only {seen} selectors");
}

#[test]
fn exporters_and_targets() {
    let (_, f) = run();
    let v: serde_json::Value = serde_json::from_str(&f["exporters.json"]).unwrap();
    let c = &v["classes"]["host"]["node_exporter"];
    assert_eq!(c["disable_defaults"], true);
    assert!(c["collectors"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x == "pressure"));
    assert!(v["classes"]["cld"].as_object().unwrap().is_empty());
    let t: serde_json::Value = serde_json::from_str(&f["targets/bb-seaweedfs.json"]).unwrap();
    assert_eq!(t.as_array().unwrap().len(), 7);
    assert_eq!(t[0]["labels"]["host_name"], "cld-0");
    assert_eq!(t[0]["labels"]["site"], "hel.pmd");
    assert!(f.contains_key("targets/obs-node.json"));
    let m: serde_json::Value = serde_json::from_str(&f["manifest.json"]).unwrap();
    assert_eq!(m["schema"], "corbet.obs.prometheus/1");
    assert!(m["files"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x == "rules/alerts.yml"));
}

#[test]
fn deterministic() {
    assert_eq!(run().1, run().1);
}

#[test]
fn generation_mismatch_is_an_error() {
    let reg = fs::read_to_string(fixtures().join("registry.json")).unwrap();
    let dir = stage("stale", "deadbeef");
    let e = generate(&reg, &dir, &Options { target_suffix: "x" }).unwrap_err();
    assert!(e.contains("another registry"), "{e}");
}

#[test]
fn rule_files_pass_promtool_when_available() {
    if std::process::Command::new("promtool")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("promtool not on PATH; skipped (see scripts/check.sh)");
        return;
    }
    let (_, f) = run();
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("promtool");
    fs::create_dir_all(&dir).unwrap();
    for n in ["rules/alerts.yml", "rules/recording.yml", "rules/attention.yml"] {
        let p = dir.join(n.replace('/', "-"));
        fs::write(&p, &f[n]).unwrap();
        let o = std::process::Command::new("promtool")
            .args(["check", "rules"])
            .arg(&p)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{n}: {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
    }
}

#[test]
fn absence_is_covered() {
    let (_, f) = run();
    let a = &f["rules/alerts.yml"];
    assert!(a.contains(r#"(up{job=\"node-fra\",node=\"brh-fra-k8s-0\"} == 0) or absent(up{job=\"node-fra\",node=\"brh-fra-k8s-0\"})"#));
    assert!(a.contains("absent_over_time(probe_success{job=\\\"bb-seaweedfs\\\",instance=~"));
}

#[test]
fn probe_target_and_conflict() {
    let reg = fs::read_to_string(fixtures().join("registry.json")).unwrap().replace(
        r#""readings": { "probe": "job=\"bb-seaweedfs\",instance=~\".*cld-0.*\"" }"#,
        r#""readings": { "probe": "job=\"bb-seaweedfs\",instance=~\".*cld-0.*\"", "probe_target": "10.0.0.1:9000" }"#,
    );
    let gen = cprm::gen::generation(reg.as_bytes());
    let dir = stage("pt", &gen);
    let f = generate(
        &reg,
        &dir,
        &Options {
            target_suffix: "x.y",
        },
    )
    .unwrap();
    assert!(f["targets/bb-seaweedfs.json"].contains("10.0.0.1:9000"));
    assert!(f["targets/bb-seaweedfs.json"].contains("cld-1.x.y"));
    // same (screen, tile), different expression, in two internal files: an error
    let dup = std::fs::read_to_string(dir.join("internal/srv.json"))
        .unwrap()
        .replace("\"uid\":\"srv\"", "\"uid\":\"srv2\"")
        .replace("* 100)\"", "* 99)\"");
    fs::write(dir.join("internal/srv2.json"), dup).unwrap();
    let e = generate(&reg, &dir, &Options { target_suffix: "x" }).unwrap_err();
    assert!(e.contains("two different expressions"), "{e}");
    fs::remove_file(dir.join("internal/srv2.json")).unwrap();
}

#[test]
fn attention_rules_shape() {
    let (gen, f) = run();
    let a = &f["rules/attention.yml"];
    assert!(a.starts_with(&format!("# generation: {gen}\n")));
    // 5 node devices (srv, fra-0..2, vultr) x 5 rules; probe-only devices (cld) and uncollected devices get none
    assert_eq!(a.matches("  - alert: DeviceAttention\n").count(), 25);
    assert_eq!(a.matches("subsystem: \"cpu\"").count(), 5);
    assert_eq!(a.matches("subsystem: \"disk-io\"").count(), 5);
    assert_eq!(a.matches("subsystem: \"disk-space\"").count(), 5);
    assert!(!a.contains("severity"), "attention rules must never page");
    assert!(!a.contains("cld-"));
    assert!(a.contains("kind: \"attention\"") && a.contains("device: \"srv\""));
    // the alert rules do not mention attention, so alerts.yml is unchanged by the new file
    assert!(!f["rules/alerts.yml"].contains("ttention"));
    assert!(f["manifest.json"].contains("rules/attention.yml"));
}

#[test]
fn attention_fires_before_the_alert_and_on_a_fast_rise() {
    if std::process::Command::new("promtool").arg("--version").output().is_err() {
        eprintln!("promtool not on PATH; skipped");
        return;
    }
    let (_, f) = run();
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("attention");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("attention.yml"), &f["rules/attention.yml"]).unwrap();
    let sel = r#"job="node-exporter",cluster="srv""#;
    // memory used: A steady 75 percent (above 72, below the 90 alert); B steady 50; C climbing 3 points a minute
    // (only the srv matcher is used, so the three cases run as three instances of the one device via the instance label)
    let series = |inst: &str, a: &str| {
        format!(
            "  - series: 'node_memory_MemTotal_bytes{{{sel},instance=\"{inst}\"}}'\n    values: '100x40'\n  - series: 'node_memory_MemAvailable_bytes{{{sel},instance=\"{inst}\"}}'\n    values: '{a}'\n"
        )
    };
    let t = format!(
        "rule_files: [attention.yml]\nevaluation_interval: 30s\ntests:\n- interval: 30s\n  input_series:\n{}{}{}  alert_rule_test:\n  - eval_time: 6m\n    alertname: DeviceAttention\n    exp_alerts:\n    - exp_labels: {{kind: attention, device: srv, host_name: srv, site: home, subsystem: memory, reason: used, job: node-exporter, cluster: srv, instance: hi}}\n      exp_annotations: {{summary: 'srv: Memory use is heading for the 90 percent alert'}}\n    - exp_labels: {{kind: attention, device: srv, host_name: srv, site: home, subsystem: memory, reason: used, job: node-exporter, cluster: srv, instance: rise}}\n      exp_annotations: {{summary: 'srv: Memory use is heading for the 90 percent alert'}}\n",
        series("hi", "25x40"),
        series("lo", "50x40"),
        // available falls 1.5 per 30 s: at 6 minutes used is 68 (below the 72 level) but the line reaches 98 within 10 minutes,
        // so only the fast-change branch fires
        series("rise", "50-1.5x40")
    );
    fs::write(dir.join("t.yml"), t).unwrap();
    let o = std::process::Command::new("promtool")
        .args(["test", "rules"])
        .arg(dir.join("t.yml"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
}

#[test]
fn cpu_busy_counts_the_cpus() {
    // 2026-11-16: the busy share must not average over a `cpu` label that may be absent (srv sends counters summed over its CPUs) and must not
    // sum the non-idle modes (Frankfurt and cld keep only idle and iowait); it is 1 - idle / number of CPUs.
    let e = cprm::alerts::cpu_busy("job=\"x\"");
    assert!(!e.contains("avg without (cpu)"), "{e}");
    assert!(!e.contains("mode!=\"idle\""), "{e}");
    assert!(e.contains("count without (cpu, mode) (node_cpu_seconds_total{job=\"x\",mode=\"idle\"})"), "{e}");
    assert!(e.starts_with("(1 - sum without (cpu, mode) (rate(node_cpu_seconds_total{job=\"x\",mode=\"idle\"}[2m]))"), "{e}");
}

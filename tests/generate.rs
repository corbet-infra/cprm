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
            rule_files: &[],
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
    assert!(
        v["selectors"].as_array().is_none_or(|s| s.is_empty()),
        "{}",
        v["selectors"]
    );
}

#[test]
fn heartbeat_rules_read_the_whole_deadline_window() {
    let (_, f) = run();
    let a = &f["rules/alerts.yml"];
    let sel = "corbet_heartbeat_last_success_timestamp_seconds{check=\\\"znapzend-zfs\\\"}";
    assert!(
        a.contains(&format!(
            "(time() - max(last_over_time({sel}[86400s])) > 86400) or absent_over_time({sel}[86400s])"
        )),
        "{a}"
    );
    assert!(a.contains("[5400s])) > 5400"));
    // an instant `absent()` went empty after 5 minutes of transport gap and paged every heartbeat at once
    assert!(!a.contains("or absent(corbet_heartbeat"), "{a}");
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
            let Some(expr) = line
                .trim_start()
                .strip_prefix("expr:")
                .or_else(|| line.trim_start().strip_prefix("- expr:"))
            else {
                continue;
            };
            let b = expr.as_bytes();
            for (i, c) in b.iter().enumerate() {
                if *c != b'{' {
                    continue;
                }
                seen += 1;
                let named = i > 0
                    && (b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_' || b[i - 1] == b':');
                let in_name = expr[i + 1..].trim_start().starts_with("__name__");
                assert!(
                    named || in_name,
                    "selector without a metric name in {path}: {line}"
                );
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
    let e = generate(
        &reg,
        &dir,
        &Options {
            target_suffix: "x",
            rule_files: &[],
        },
    )
    .unwrap_err();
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
    for n in [
        "rules/alerts.yml",
        "rules/recording.yml",
        "rules/attention.yml",
    ] {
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
        // promtool's lint (a warning, exit 0): rules of one group with the same name and labels. srv's heartbeat rules differ by their
        // static `check` label, so two late heartbeats are two alerts in Alertmanager, not one.
        let out = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(!out.contains("duplicate"), "{n}: {out}");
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
            rule_files: &[],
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
    let e = generate(
        &reg,
        &dir,
        &Options {
            target_suffix: "x",
            rule_files: &[],
        },
    )
    .unwrap_err();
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
    if std::process::Command::new("promtool")
        .arg("--version")
        .output()
        .is_err()
    {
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
    assert!(
        o.status.success(),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn cpu_busy_counts_the_cpus() {
    // 2026-11-16: the busy share must not average over a `cpu` label that may be absent (srv sends counters summed over its CPUs) and must not
    // sum the non-idle modes (Frankfurt and cld keep only idle and iowait); it is 1 - idle / number of CPUs.
    let e = cprm::alerts::cpu_busy("job=\"x\"");
    assert!(!e.contains("avg without (cpu)"), "{e}");
    assert!(!e.contains("mode!=\"idle\""), "{e}");
    assert!(
        e.contains("count without (cpu, mode) (node_cpu_seconds_total{job=\"x\",mode=\"idle\"})"),
        "{e}"
    );
    assert!(e.starts_with("(1 - sum without (cpu, mode) (rate(node_cpu_seconds_total{job=\"x\",mode=\"idle\"}[2m]))"), "{e}");
}

fn promtool() -> bool {
    std::process::Command::new("promtool")
        .arg("--version")
        .output()
        .is_ok()
}

/// Write the named generated rule files and one promtool unit test file next to them, run `promtool test rules`.
fn promtool_test(name: &str, f: &BTreeMap<String, String>, rules: &[&str], tests: &str) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    fs::create_dir_all(&dir).unwrap();
    let mut files = Vec::new();
    for r in rules {
        let n = r.replace('/', "-");
        fs::write(dir.join(&n), &f[*r]).unwrap();
        files.push(n);
    }
    let t = format!(
        "rule_files: [{}]\nevaluation_interval: 1m\ntests:\n{tests}",
        files.join(", ")
    );
    fs::write(dir.join("t.yml"), t).unwrap();
    let o = std::process::Command::new("promtool")
        .args(["test", "rules"])
        .arg(dir.join("t.yml"))
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{name}: {}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

/// Finding 2 (2026-11-16): a transport gap is not a late heartbeat; a heartbeat whose value stops moving is; a heartbeat that never arrives is.
#[test]
fn heartbeat_survives_a_transport_gap_and_still_catches_late_and_missing() {
    if !promtool() {
        eprintln!("promtool not on PATH; skipped");
        return;
    }
    let (_, f) = run();
    let hb = |check: &str, values: &str| {
        format!("  - series: 'corbet_heartbeat_last_success_timestamp_seconds{{check=\"{check}\"}}'\n    values: '{values}'\n")
    };
    let lbl = "check: watch-alive, host_name: srv, site: home, severity: critical, screen: srv";
    let archlxc =
        "host: archlxc, host_name: archlxc, site: home, severity: warning, screen: archlxc";
    let tests = format!(
        "- interval: 1m\n  input_series:\n{}{}  alert_rule_test:\n  - eval_time: 25m\n    alertname: DeviceHeartbeatLate\n    exp_alerts:\n    - exp_labels: {{{archlxc}}}\n      exp_annotations: {{summary: 'archlxc: No heartbeat (host=\"archlxc\") within the deadline of 900 s'}}\n\
- interval: 1m\n  input_series:\n{}{}  alert_rule_test:\n  - eval_time: 100m\n    alertname: DeviceHeartbeatLate\n    exp_alerts:\n    - exp_labels: {{{lbl}}}\n      exp_annotations: {{summary: 'srv: No heartbeat (check=\"watch-alive\") within the deadline of 5400 s'}}\n    - exp_labels: {{{archlxc}}}\n      exp_annotations: {{summary: 'archlxc: No heartbeat (host=\"archlxc\") within the deadline of 900 s'}}\n",
        // both of srv's heartbeats succeed every minute, then nothing ARRIVES for 20 minutes (the relay, not the sender): no alert for srv
        hb("watch-alive", "0+60x10 _x20 1860+60x10"),
        hb("znapzend-zfs", "0+60x10 _x20 1860+60x10"),
        // watch-alive keeps arriving but stops succeeding (its value stays at 0): late once time() - 0 > 5400 (90 min) and `for` 5m passed
        hb("watch-alive", "0x120"),
        hb("znapzend-zfs", "0+60x120"),
    );
    // archlxc's heartbeat never arrives in either test: absent over its whole deadline, so it fires in both
    promtool_test("heartbeat", &f, &["rules/alerts.yml"], &tests);
}

/// Review 2026-11-16 (finding 1): a heartbeat whose sender is relabelled leaves its old series in the deadline window, stuck at its last
/// success; the rule takes the newest last success over all series, so the orphan does not page while the new series is on time.
#[test]
fn heartbeat_ignores_an_orphaned_series_after_a_relabel() {
    if !promtool() {
        eprintln!("promtool not on PATH; skipped");
        return;
    }
    let (_, f) = run();
    let s = |labels: &str, values: &str| {
        format!("  - series: 'corbet_heartbeat_last_success_timestamp_seconds{{{labels}}}'\n    values: '{values}'\n")
    };
    let archlxc =
        "host: archlxc, host_name: archlxc, site: home, severity: warning, screen: archlxc";
    let tests = format!(
        "- interval: 1m\n  input_series:\n{}{}{}  alert_rule_test:\n  - eval_time: 100m\n    alertname: DeviceHeartbeatLate\n    exp_alerts:\n    - exp_labels: {{{archlxc}}}\n      exp_annotations: {{summary: 'archlxc: No heartbeat (host=\"archlxc\") within the deadline of 900 s'}}\n",
        // old label set: last success at 0, the series ends at 30m (the edge relabels it)
        s("check=\"watch-alive\",instance=\"old\"", "0x30"),
        // new label set from 31m: the same last success, then a success every minute from 40m
        s("check=\"watch-alive\",instance=\"new\"", "_x31 0x8 2400+60x80"),
        s("check=\"znapzend-zfs\"", "0+60x120"),
    );
    // at 100m the orphan (value 0) is 6000 s old, beyond watch-alive's 5400 s, and still inside the window; only archlxc (never sent) fires
    promtool_test("heartbeat-relabel", &f, &["rules/alerts.yml"], &tests);
}

/// Finding 5: DeviceDiskFull fires where `node_filesystem_readonly` is not collected (Frankfurt, cld) and still skips read-only filesystems
/// where it is.
#[test]
fn disk_full_needs_no_readonly_series_and_skips_read_only_filesystems() {
    if !promtool() {
        eprintln!("promtool not on PATH; skipped");
        return;
    }
    let (_, f) = run();
    let fs = |m: &str, mp: &str, avail: u32, ro: Option<u32>| {
        let l = format!("{m},fstype=\"ext4\",mountpoint=\"{mp}\"");
        let mut s = format!(
            "  - series: 'node_filesystem_avail_bytes{{{l}}}'\n    values: '{avail}x40'\n  - series: 'node_filesystem_size_bytes{{{l}}}'\n    values: '100x40'\n"
        );
        if let Some(r) = ro {
            s += &format!("  - series: 'node_filesystem_readonly{{{l}}}'\n    values: '{r}x40'\n");
        }
        s
    };
    let fra = r#"job="node-fra",node="brh-fra-k8s-0""#;
    let srv = r#"job="node-exporter",cluster="srv""#;
    let tests = format!(
        "- interval: 1m\n  input_series:\n{}{}{}  alert_rule_test:\n  - eval_time: 35m\n    alertname: DeviceDiskFull\n    exp_alerts:\n\
    \x20   - exp_labels: {{fstype: ext4, job: node-fra, mountpoint: /, node: brh-fra-k8s-0, host_name: fra-0, site: fra.brh, severity: critical, screen: fra-0}}\n      exp_annotations: {{summary: 'fra-0: A filesystem has less than 5 percent space left'}}\n\
    \x20   - exp_labels: {{fstype: ext4, job: node-exporter, cluster: srv, mountpoint: /rw, host_name: srv, site: home, severity: critical, screen: srv}}\n      exp_annotations: {{summary: 'srv: A filesystem has less than 5 percent space left'}}\n",
        fs(fra, "/", 4, None),
        fs(srv, "/rw", 1, Some(0)),
        fs(srv, "/ro", 1, Some(1)),
    );
    promtool_test("diskfull", &f, &["rules/alerts.yml"], &tests);
}

/// Finding 6: transmit errors alone draw attention, and two interfaces in trouble at once give one alert, not a duplicate label set.
#[test]
fn network_attention_sees_transmit_errors_on_several_interfaces() {
    if !promtool() {
        eprintln!("promtool not on PATH; skipped");
        return;
    }
    let (_, f) = run();
    let m = r#"job="node-fra",node="brh-fra-k8s-0""#;
    let mut series = String::new();
    for dev in ["eth0", "eth1"] {
        for (k, v) in [
            ("receive_packets", "0+1000x40"),
            ("receive_errs", "0x40"),
            ("transmit_packets", "0+1000x40"),
            ("transmit_errs", "0+20x40"),
        ] {
            series += &format!(
                "  - series: 'node_network_{k}_total{{{m},device=\"{dev}\"}}'\n    values: '{v}'\n"
            );
        }
    }
    let tests = format!(
        "- interval: 30s\n  input_series:\n{series}  alert_rule_test:\n  - eval_time: 10m\n    alertname: DeviceAttention\n    exp_alerts:\n\
    \x20   - exp_labels: {{kind: attention, device: fra-0, host_name: fra-0, site: fra.brh, subsystem: network, reason: errors, job: node-fra, node: brh-fra-k8s-0}}\n      exp_annotations: {{summary: 'fra-0: Packet error ratio is within 80 percent of the 1 percent alert'}}\n"
    );
    promtool_test("netattention", &f, &["rules/attention.yml"], &tests);
}

/// Finding 14: the bounds come from the registry's `thresholds`, the one table cgrf colours the tiles with.
#[test]
fn thresholds_come_from_the_registry() {
    let reg = fs::read_to_string(fixtures().join("registry.json")).unwrap();
    let r = cprm::registry::parse(&reg).unwrap();
    assert_eq!(r.thresholds.cpu_busy_pct, 90.0);
    let other = reg
        .replace("\"cpu_busy_pct\": 90", "\"cpu_busy_pct\": 80")
        .replace("\"disk_free_pct\": 5", "\"disk_free_pct\": 10");
    assert_ne!(other, reg);
    let gen = cprm::gen::generation(other.as_bytes());
    let f = generate(
        &other,
        &stage("thr", &gen),
        &Options {
            target_suffix: "x",
            rule_files: &[],
        },
    )
    .unwrap();
    let a = &f["rules/alerts.yml"];
    assert!(
        a.contains(") * 100 > 80\"") && a.contains("CPU busy share above 80 percent"),
        "{a}"
    );
    assert!(
        a.contains("* 100 < 10) unless (node_filesystem_readonly{"),
        "{a}"
    );
    let at = &f["rules/attention.yml"];
    assert!(
        at.contains(") * 100) > 64 or (predict_linear(")
            && at.contains(") < 12.5 or (predict_linear("),
        "{at}"
    );
    // missing table, unknown key, out of range: refused (never a silent default)
    let start = reg.find("  \"thresholds\"").unwrap();
    let end = start + reg[start..].find('\n').unwrap() + 1;
    let none = format!("{}{}", &reg[..start], &reg[end..]);
    assert!(cprm::registry::parse(&none)
        .unwrap_err()
        .contains("thresholds"));
    let typo = reg.replace("\"io_pressure_pct\"", "\"io_pressure\"");
    assert!(cprm::registry::parse(&typo)
        .unwrap_err()
        .contains("unknown key `io_pressure`"));
    let bad = reg.replace("\"attention_share\": 0.8", "\"attention_share\": 1");
    assert!(cprm::registry::parse(&bad).is_err());
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/prometheus")
}

/// The whole output for the fixture without `--rules-file`, byte for byte (regenerate with UPDATE_GOLDEN=1). Against e461f40 the only
/// difference is the new `job_keep` key of allowlist.json: the attention rules' reads were a subset of the alerts' already.
#[test]
fn golden_without_rule_files() {
    let (_, out) = run();
    let dir = golden_dir();
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        for (p, c) in &out {
            let f = dir.join(p);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, c).unwrap();
        }
    }
    for (p, c) in &out {
        let want = fs::read_to_string(dir.join(p))
            .unwrap_or_else(|_| panic!("missing golden {p}; run with UPDATE_GOLDEN=1"));
        assert_eq!(&want, c, "golden mismatch: {p}");
    }
    fn count(d: &Path) -> usize {
        fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().path())
            .map(|p| if p.is_dir() { count(&p) } else { 1 })
            .sum()
    }
    assert_eq!(count(&dir), out.len(), "stale golden files");
}

fn run_with_rules(rules: &[(String, String)]) -> BTreeMap<String, String> {
    let reg = fs::read_to_string(fixtures().join("registry.json")).unwrap();
    let gen = cprm::gen::generation(reg.as_bytes());
    generate(
        &reg,
        &stage("rules", &gen),
        &Options {
            target_suffix: "nb.corbet.ch",
            rule_files: rules,
        },
    )
    .unwrap()
}

/// `--rules-file`: the box's other rule files (generic, domain, ported) join the allow-list and every exporter class; what they
/// record is not a raw series; job-scoped reads keep only their jobs.
#[test]
fn rule_files_join_the_allowlist_and_every_class() {
    let text = fs::read_to_string(fixtures().join("rules.json")).unwrap();
    let f = run_with_rules(&[("rules.json".into(), text)]);
    let a: serde_json::Value = serde_json::from_str(&f["allowlist.json"]).unwrap();
    let m: Vec<&str> = a["metrics"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x.as_str())
        .collect();
    for want in [
        "apiserver_request_total",
        "apiserver_request_sli_duration_seconds_bucket",
        "drbd_device_state",
        "node_vmstat_oom_kill",
    ] {
        assert!(m.contains(&want), "{want} missing");
    }
    assert!(
        !m.contains(&"apiserver_errors_rate"),
        "recorded in the same file"
    );
    assert!(!m.iter().any(|x| x.contains(':')));
    assert_eq!(a["job_keep"]["apiserver_request_total"], "apiserver");
    assert_eq!(a["job_keep"]["drbd_device_state"], "(?:drbd-.*)");
    // read without a job by HostOomKill: every job
    assert!(
        a["job_keep"].get("node_vmstat_oom_kill").is_none(),
        "{}",
        a["job_keep"]
    );
    assert_eq!(a["job_keep"]["up"], "node-exporter|node-fra|obs-node");
    assert_eq!(
        a["le_keep"]["apiserver_request_sli_duration_seconds_bucket"],
        "(?:1|5)"
    );
    assert_eq!(a["selectors"], serde_json::json!(["{job=\"watch-alive\"}"]));
    // every class, even one whose own rules read no node exporter (cld is probe-only in the fixture)
    let e: serde_json::Value = serde_json::from_str(&f["exporters.json"]).unwrap();
    for (class, v) in e["classes"].as_object().unwrap() {
        let cols = v["node_exporter"]["collectors"]
            .as_array()
            .unwrap_or_else(|| panic!("{class}: no node_exporter"));
        assert!(cols.iter().any(|c| c == "vmstat"), "{class}: {cols:?}");
    }
    // the rule files change nothing but the allow-list and the exporter settings
    let (_, plain) = run();
    for (p, c) in &plain {
        if p != "allowlist.json" && p != "exporters.json" {
            assert_eq!(&f[p], c, "{p}");
        }
    }
    // a broken file names itself
    let reg = fs::read_to_string(fixtures().join("registry.json")).unwrap();
    let gen = cprm::gen::generation(reg.as_bytes());
    let bad = [(
        "bad.json".to_string(),
        r#"{"groups":[{"name":"g","rules":[{"alert":"X"}]}]}"#.to_string(),
    )];
    let err = generate(
        &reg,
        &stage("bad", &gen),
        &Options {
            target_suffix: "x",
            rule_files: &bad,
        },
    )
    .unwrap_err();
    assert!(err.contains("bad.json: group g, rule X"), "{err}");
    let other = [("registry.json".to_string(), r#"{"schema":"x"}"#.to_string())];
    let err = generate(
        &reg,
        &stage("bad", &gen),
        &Options {
            target_suffix: "x",
            rule_files: &other,
        },
    )
    .unwrap_err();
    assert!(err.contains("registry.json: no groups[]"), "{err}");
    // an empty rule file (`{}`) adds nothing
    assert_eq!(run_with_rules(&[("empty.json".into(), "{}".into())]), plain);
}

/// Review 2026-11-16, finding 9: only bounds the rules and the tiles can both print; the same checks as cgrf's.
#[test]
fn thresholds_must_be_printable_and_inside_their_ranges() {
    let reg = fs::read_to_string(fixtures().join("registry.json")).unwrap();
    let with = |k: &str, from: &str, to: &str| {
        reg.replace(&format!("\"{k}\": {from}"), &format!("\"{k}\": {to}"))
    };
    for (k, from, to) in [
        ("cpu_busy_pct", "90", "100"),
        ("memory_used_pct", "90", "0"),
        ("disk_free_pct", "5", "100"),
        ("io_pressure_pct", "40", "-1"),
        ("net_error_ratio", "0.01", "1"),
        ("attention_share", "0.8", "1"),
        ("disk_free_pct", "5", "0.00001"),
        ("cpu_busy_pct", "90", "89.123456"),
        // free-space attention level 5 / 0.04 = 125 percent: always in attention
        ("attention_share", "0.8", "0.04"),
    ] {
        let r = with(k, from, to);
        assert_ne!(r, reg, "{k}");
        assert!(cprm::registry::parse(&r).is_err(), "{k} = {to} accepted");
    }
    for (k, from, to) in [
        ("cpu_busy_pct", "90", "89.1234"),
        ("attention_share", "0.8", "0.85"),
        ("net_error_ratio", "0.01", "0.0005"),
    ] {
        assert!(
            cprm::registry::parse(&with(k, from, to)).is_ok(),
            "{k} = {to} refused"
        );
    }
}

/// Re-check 2026-11-16: derived levels are printed at eight decimals, as cgrf rounds its steps. net_error_ratio 0.001 with
/// attention_share 0.75 printed "> 0.0008" while the tile turned yellow at 0.075 percent (0.00075).
#[test]
fn derived_levels_keep_eight_decimals() {
    let reg = fs::read_to_string(fixtures().join("registry.json"))
        .unwrap()
        .replace("\"net_error_ratio\": 0.01", "\"net_error_ratio\": 0.001")
        .replace("\"attention_share\": 0.8", "\"attention_share\": 0.75");
    let gen = cprm::gen::generation(reg.as_bytes());
    let f = generate(
        &reg,
        &stage("eight", &gen),
        &Options {
            target_suffix: "x",
            rule_files: &[],
        },
    )
    .unwrap();
    let at = &f["rules/attention.yml"];
    assert!(
        at.contains("[2m])) > 0.00075 or max without (device)"),
        "{at}"
    );
    assert!(!at.contains("0.0008"), "{at}");
    // free space: 5 / 0.75, cgrf's yellow step is 100 - 6.66666667 = 93.33333333 used
    assert!(at.contains(") < 6.66666667 or (predict_linear("), "{at}");
    assert!(
        f["rules/alerts.yml"].contains(" > 0.001 or "),
        "the bound itself is unchanged"
    );
}

/// Review 2026-11-16, finding 3: vmalert's own rule files are YAML (`/etc/vmalert-main/rules.yml` is `%YAML 1.1\n--- {}`).
#[test]
fn rule_files_may_be_yaml() {
    let json = run_with_rules(&[(
        "rules.json".into(),
        fs::read_to_string(fixtures().join("rules.json")).unwrap(),
    )]);
    let yaml = run_with_rules(&[(
        "rules.yaml".into(),
        fs::read_to_string(fixtures().join("rules.yaml")).unwrap(),
    )]);
    assert_eq!(json, yaml);
    let (_, plain) = run();
    for empty in ["%YAML 1.1\n--- {}\n", "", "# nothing\n", "groups: []\n"] {
        assert_eq!(
            run_with_rules(&[("rules.yml".into(), empty.into())]),
            plain,
            "{empty:?}"
        );
    }
    let reg = fs::read_to_string(fixtures().join("registry.json")).unwrap();
    let gen = cprm::gen::generation(reg.as_bytes());
    for (bad, want) in [
        ("groups: [\n", "bad.yml: neither JSON"),
        ("--- {}\n--- {}\n", "bad.yml: 2 YAML documents"),
        (
            "groups:\n- name: g\n  rules:\n  - alert: X\n",
            "bad.yml: group g, rule X: no string expr",
        ),
    ] {
        let f = [("bad.yml".to_string(), bad.to_string())];
        let e = generate(
            &reg,
            &stage("bady", &gen),
            &Options {
                target_suffix: "x",
                rule_files: &f,
            },
        )
        .unwrap_err();
        assert!(e.contains(want), "{bad:?}: {e}");
    }
}

#[test]
fn cli_takes_several_rule_files() {
    let reg = fixtures().join("registry.json");
    let gen = cprm::gen::generation(&fs::read(&reg).unwrap());
    let dash = stage("cli", &gen);
    let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli-out");
    let _ = fs::create_dir_all(&out);
    let extra = Path::new(env!("CARGO_TARGET_TMPDIR")).join("extra-rules.json");
    fs::write(
        &extra,
        r#"{"groups":[{"name":"x","rules":[{"alert":"Y","expr":"cnpg_up{job=\"cnpg\"} == 0"}]}]}"#,
    )
    .unwrap();
    let arg = |p: &Path| p.display().to_string();
    let argv: Vec<String> = [
        "cprm",
        "--registry",
        &arg(&reg),
        "--dashboards",
        &arg(&dash),
        "--out",
        &arg(&out),
        "--rules-file",
        &arg(&fixtures().join("rules.json")),
        "--rules-file",
        &arg(&extra),
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(cprm::cli(&argv), std::process::ExitCode::SUCCESS);
    let a = fs::read_to_string(out.join("prometheus/allowlist.json")).unwrap();
    assert!(
        a.contains("\"drbd_device_state\"") && a.contains("\"cnpg_up\": \"cnpg\""),
        "{a}"
    );
}

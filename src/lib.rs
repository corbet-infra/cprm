#![forbid(unsafe_code)]
//! cprm: writes every file the Prometheus-compatible engine reads. See README.md.

pub mod alerts;
pub mod allow;
pub mod attention;
pub mod dashboards;
pub mod exporters;
pub mod gen;
pub mod obsgen;
pub mod registry;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: cprm --registry <registry.json> --dashboards <cgrf out dir> --out <dir> [--target-suffix <dns suffix>] [--rules-file <rules.json>]...\n       cprm obs-gen <obs-gen arguments>";

/// Write the whole output into a fresh directory next to the target, then switch `<out>/prometheus` (a symlink)
/// to it with one atomic rename; the previous generation directory is removed afterwards. Nothing stale remains.
fn publish(out: &Path, files: &std::collections::BTreeMap<String, String>) -> Result<(), String> {
    let e = |p: &Path, x: std::io::Error| format!("{}: {x}", p.display());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir_name = format!("prometheus.{nanos}");
    let dir = out.join(&dir_name);
    for (k, text) in files {
        if k != "manifest.json" {
            write_atomic(&dir.join(k), text).map_err(|x| e(&dir.join(k), x))?;
        }
    }
    write_atomic(&dir.join("manifest.json"), &files["manifest.json"]).map_err(|x| e(&dir, x))?;
    let link = out.join("prometheus");
    let old = match fs::symlink_metadata(&link) {
        Ok(m) if m.file_type().is_symlink() => fs::read_link(&link).ok().map(|t| out.join(t)),
        Ok(_) => {
            // A real directory from an older cprm: move it aside once, then it is swapped like any other.
            let aside = out.join(format!("prometheus.old.{nanos}"));
            fs::rename(&link, &aside).map_err(|x| e(&link, x))?;
            Some(aside)
        }
        Err(_) => None,
    };
    let tmp = out.join(format!("prometheus.link.{nanos}"));
    std::os::unix::fs::symlink(&dir_name, &tmp).map_err(|x| e(&tmp, x))?;
    fs::rename(&tmp, &link).map_err(|x| e(&link, x))?;
    if let Some(o) = old {
        let ours = o.parent() == Some(out)
            && o.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("prometheus."));
        if ours && o != dir {
            let _ = fs::remove_dir_all(&o);
        }
    }
    Ok(())
}

fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let tmp = path.with_extension("tmp-cprm");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)
}

pub fn cli(argv: &[String]) -> ExitCode {
    if argv.get(1).map(String::as_str) == Some("--version") {
        println!("cprm {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    if argv.get(1).map(String::as_str) == Some("obs-gen") {
        let mut rest = vec!["obs-gen".to_string()];
        rest.extend_from_slice(&argv[2..]);
        return obsgen::run(&rest);
    }
    let (mut reg, mut dash, mut out) = (None, None, None);
    let mut suffix = "nb.corbet.ch".to_string();
    let mut rule_files: Vec<(String, String)> = Vec::new();
    let mut i = 1;
    while i < argv.len() {
        let slot = match argv[i].as_str() {
            "--registry" => &mut reg,
            "--dashboards" => &mut dash,
            "--out" => &mut out,
            "--rules-file" => {
                i += 1;
                let Some(p) = argv.get(i) else {
                    eprintln!("{USAGE}");
                    return ExitCode::from(2);
                };
                match fs::read_to_string(p) {
                    Ok(t) => rule_files.push((p.clone(), t)),
                    Err(e) => {
                        eprintln!("cprm: {p}: {e}");
                        return ExitCode::from(1);
                    }
                }
                i += 1;
                continue;
            }
            "--target-suffix" => {
                i += 1;
                match argv.get(i) {
                    Some(v) => suffix = v.clone(),
                    None => {
                        eprintln!("{USAGE}");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
                continue;
            }
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        };
        i += 1;
        match argv.get(i) {
            Some(v) => *slot = Some(PathBuf::from(v)),
            None => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }
    let (Some(reg), Some(dash), Some(out)) = (reg, dash, out) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let text = match fs::read_to_string(&reg) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cprm: {}: {e}", reg.display());
            return ExitCode::from(1);
        }
    };
    let files = match gen::generate(
        &text,
        &dash,
        &gen::Options {
            target_suffix: &suffix,
            rule_files: &rule_files,
        },
    ) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("cprm: {e}");
            return ExitCode::from(1);
        }
    };
    match publish(&out, &files) {
        Ok(()) => {}
        Err(e) => {
            eprintln!("cprm: {e}");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

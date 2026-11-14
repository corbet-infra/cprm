#![forbid(unsafe_code)]
//! cprm: writes every file the Prometheus-compatible engine reads. See README.md.

pub mod alerts;
pub mod allow;
pub mod dashboards;
pub mod exporters;
pub mod gen;
pub mod obsgen;
pub mod registry;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: cprm --registry <registry.json> --dashboards <cgrf out dir> --out <dir> [--target-suffix <dns suffix>]\n       cprm obs-gen <obs-gen arguments>";

fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p)?;
    }
    let tmp = path.with_extension("tmp-cprm");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)
}

pub fn cli(argv: &[String]) -> ExitCode {
    if argv.get(1).map(String::as_str) == Some("obs-gen") {
        let mut rest = vec!["obs-gen".to_string()];
        rest.extend_from_slice(&argv[2..]);
        return obsgen::run(&rest);
    }
    let (mut reg, mut dash, mut out) = (None, None, None);
    let mut suffix = "nb.corbet.ch".to_string();
    let mut i = 1;
    while i < argv.len() {
        let slot = match argv[i].as_str() {
            "--registry" => &mut reg,
            "--dashboards" => &mut dash,
            "--out" => &mut out,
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
        },
    ) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("cprm: {e}");
            return ExitCode::from(1);
        }
    };
    // The manifest goes last so a half-written run never looks complete.
    let mut order: Vec<_> = files
        .keys()
        .filter(|k| *k != "manifest.json")
        .cloned()
        .collect();
    order.push("manifest.json".into());
    for k in order {
        if let Err(e) = write_atomic(&out.join("prometheus").join(&k), &files[&k]) {
            eprintln!("cprm: {k}: {e}");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

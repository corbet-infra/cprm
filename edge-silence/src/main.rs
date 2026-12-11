//! edge-silence: create a time-bounded Alertmanager silence for one hostname.
//!
//! Posts a fixed-shape silence (exactly the three edge alerts for one host)
//! to Alertmanager on the observability host through `ssh`. The only
//! external program ever spawned is `ssh`, with a fixed argv; all user input
//! travels in the JSON body written to its stdin.

#![forbid(unsafe_code)]

use std::env;
use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::json;
use time::{Duration, OffsetDateTime};

/// A placeholder that fails closed: the deployment sets `EDGE_SILENCE_SSH` to the user and address of the observability host (and, when its host key is
/// pinned under another name, `EDGE_SILENCE_SSH_HOSTKEY_ALIAS`).
const DEFAULT_TARGET: &str = "root@observability-host";
const REMOTE_COMMAND: &str = "curl -sf -X POST -H 'Content-Type: application/json' --data-binary @- http://127.0.0.1:9093/api/v2/silences";
const ALERTNAME_VALUE: &str = "EdgeAppDown|PublicProbeDown|CertificateExpiresSoon";
/// The alerts a planned Frankfurt node window (deploy, k3s restart, reboot with its handover) trips. One list for every node round; DrbdResyncStuck and DrbdVerifyFailed stay live.
const NODE_ALERTS: &[&str] = &[
    "FrankfurtAPIServerDown",
    "FrankfurtKubeletDown",
    "FrankfurtNodeNotReady",
    "FrankfurtNodeMetricsMissing",
    "JuiceFSStagingHigh",
    "FrankfurtPoolFillHigh",
    "CnpgWalArchiveFailing",
    "CnpgWalBacklog",
    "CnpgExporterDown",
    "CnpgReplicaLagging",
    "CnpgReplicaNotStreaming",
    "CnpgNoSinglePrimary",
    "MariadbNotReady",
    "MariadbNoWritablePrimary",
    "DrbdNotConnected",
    "DrbdQuorumLost",
    "DrbdDiskNotUpToDate",
    "DrbdNoPrimary",
];
const MAX_MINUTES: i64 = 60;
const DEFAULT_REASON: &str = "planned interruption";
const EXIT_USAGE: i32 = 2;
const EXIT_TRANSPORT: i32 = 1;

fn usage_error(msg: String) -> (i32, String) {
    (EXIT_USAGE, format!("edge-silence: {msg}\n"))
}

/// A hostname ending in `.corbet.ch` with at least one label before it.
/// Labels are lowercase letters, digits and hyphens; no label starts or
/// ends with a hyphen. The error echoes only the offending token.
fn validate_host(raw: &str) -> Result<&str, (i32, String)> {
    let bad = |raw: &str| {
        usage_error(format!(
            "invalid hostname {raw:?}: must be one or more labels of lowercase letters, digits and hyphens ending in .corbet.ch"
        ))
    };
    if raw.is_empty() || raw.len() > 253 {
        return Err(bad(raw));
    }
    if !raw.ends_with(".corbet.ch") {
        return Err(bad(raw));
    }
    let prefix_len = raw.len() - ".corbet.ch".len();
    if prefix_len == 0 {
        return Err(bad(raw));
    }
    for label in raw.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(bad(raw));
        }
        let ok_chars = label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok_chars || label.starts_with('-') || label.ends_with('-') {
            return Err(bad(raw));
        }
    }
    Ok(raw)
}

/// An integer number of minutes from 1 to 60. Every refusal names the maximum.
fn parse_minutes(raw: &str) -> Result<i64, (i32, String)> {
    match raw.parse::<i64>() {
        Ok(n) if (1..=MAX_MINUTES).contains(&n) => Ok(n),
        _ => Err(usage_error(format!(
            "invalid minutes {raw:?}: must be an integer from 1 to 60 (maximum is 60)"
        ))),
    }
}

/// 1 to 64 chars of `[A-Za-z0-9_.-]`.
fn validate_creator(raw: &str) -> Result<&str, (i32, String)> {
    let ok = !raw.is_empty()
        && raw.len() <= 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-');
    if ok {
        Ok(raw)
    } else {
        Err(usage_error(format!(
            "invalid creator {raw:?}: must be 1 to 64 characters of A-Z a-z 0-9 _ . -"
        )))
    }
}

/// 1 to 200 printable ASCII characters (no control characters).
fn validate_reason(raw: &str) -> Result<&str, (i32, String)> {
    let ok = !raw.is_empty() && raw.len() <= 200 && raw.bytes().all(|b| (0x20..=0x7e).contains(&b));
    if ok {
        Ok(raw)
    } else {
        Err(usage_error(
            "invalid reason: must be 1 to 200 printable ASCII characters".to_string(),
        ))
    }
}

/// `[A-Za-z0-9_.@:-]+` (the colon for an IPv6 literal), no leading `-`.
fn resolve_target(env_target: Option<&str>) -> Result<String, (i32, String)> {
    let target = env_target.unwrap_or(DEFAULT_TARGET);
    let ok = !target.is_empty()
        && !target.starts_with('-')
        && target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b'-' | b':'));
    if ok {
        Ok(target.to_string())
    } else {
        Err(usage_error(format!(
            "invalid ssh target '{target}': must match [A-Za-z0-9_.@:-]+ and not start with -"
        )))
    }
}

struct Options {
    host: String,
    minutes: i64,
    creator: String,
    reason: String,
    dry_run: bool,
}

fn parse_args(argv: &[String], default_creator: &str) -> Result<Options, (i32, String)> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut reason: Option<&str> = None;
    let mut creator: Option<&str> = None;
    let mut dry_run = false;
    let mut i = 1;
    while i < argv.len() {
        let arg = argv[i].as_str();
        match arg {
            "--dry-run" => dry_run = true,
            "--reason" => {
                i += 1;
                match argv.get(i) {
                    Some(v) if !v.starts_with('-') => reason = Some(v.as_str()),
                    _ => {
                        return Err(usage_error(
                            "missing value for --reason (use --reason=TEXT for a value starting with '-')".to_string(),
                        ));
                    }
                }
            }
            "--creator" => {
                i += 1;
                match argv.get(i) {
                    Some(v) if !v.starts_with('-') => creator = Some(v.as_str()),
                    _ => {
                        return Err(usage_error(
                            "missing value for --creator (use --creator=NAME for a value starting with '-')".to_string(),
                        ));
                    }
                }
            }
            _ if arg.starts_with("--reason=") => reason = Some(&arg["--reason=".len()..]),
            _ if arg.starts_with("--creator=") => creator = Some(&arg["--creator=".len()..]),
            "--" => {
                for rest in &argv[i + 1..] {
                    positionals.push(rest.as_str());
                }
                break;
            }
            _ if arg.starts_with('-') => {
                return Err(usage_error(format!("unknown option {arg:?}")));
            }
            _ => positionals.push(arg),
        }
        i += 1;
    }
    if positionals.len() != 2 {
        return Err(usage_error(
            "usage: edge-silence <hostname> <minutes> [--reason TEXT] [--creator NAME] [--dry-run]"
                .to_string(),
        ));
    }
    let host = validate_host(positionals[0])?.to_string();
    let minutes = parse_minutes(positionals[1])?;
    let creator = validate_creator(creator.unwrap_or(default_creator))?.to_string();
    let reason = validate_reason(reason.unwrap_or(DEFAULT_REASON))?.to_string();
    Ok(Options {
        host,
        minutes,
        creator,
        reason,
        dry_run,
    })
}

/// RFC 3339 UTC with a `Z` suffix, second precision.
fn format_rfc3339_z(dt: OffsetDateTime) -> String {
    let (year, month, day) = dt.to_calendar_date();
    let (hour, minute, second) = dt.to_hms();
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z",
        month = u8::from(month),
    )
}

fn escape_host(host: &str) -> String {
    host.replace('.', "\\.")
}

fn build_body(
    host: &str,
    minutes: i64,
    creator: &str,
    reason: &str,
    now: OffsetDateTime,
) -> serde_json::Value {
    let esc = escape_host(host);
    let instance = format!("https://{esc}/.*|{esc}:443");
    json!({
        "matchers": [
            {"name": "alertname", "value": ALERTNAME_VALUE, "isRegex": true},
            {"name": "instance", "value": instance, "isRegex": true}
        ],
        "startsAt": format_rfc3339_z(now),
        "endsAt": format_rfc3339_z(now + Duration::minutes(minutes)),
        "createdBy": creator,
        "comment": format!("edge-silence by {creator}: {reason}")
    })
}

/// A caller may set `EDGE_SILENCE_SSH_JUMP`, which becomes `-J <jump>` (unset: a direct connection). `EDGE_SILENCE_SSH_HOSTKEY_ALIAS` becomes
/// `-o HostKeyAlias=<alias>`. Both are validated to a conservative charset and absent in tests, so the argv is unchanged there.
fn jump_options() -> Vec<String> {
    let ok = |s: &str, extra: &[u8]| {
        !s.is_empty()
            && !s.starts_with('-')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
    };
    let mut out = Vec::new();
    if let Ok(j) = env::var("EDGE_SILENCE_SSH_JUMP") {
        if ok(&j, b"_.@-:") {
            out.push("-J".to_string());
            out.push(j);
        }
    }
    if let Ok(a) = env::var("EDGE_SILENCE_SSH_HOSTKEY_ALIAS") {
        if ok(&a, b"_.-") {
            out.push("-o".to_string());
            out.push(format!("HostKeyAlias={a}"));
        }
    }
    out
}

fn ssh_argv(target: &str) -> Vec<String> {
    ssh_argv_cmd(target, REMOTE_COMMAND)
}

struct SpawnOutput {
    /// `None` when killed by a signal.
    code: Option<i32>,
    stdout: Vec<u8>,
}

/// How the silence reaches Alertmanager. Tests inject a fake; production
/// spawns `ssh` with a fixed argv and the JSON on stdin.
trait Runner {
    fn run(
        &mut self,
        program: &str,
        argv: &[String],
        stdin_data: &str,
    ) -> std::io::Result<SpawnOutput>;
}

struct SshRunner;

/// Pauses before the 2nd, 3rd and 4th try. The observability host's sshd throttles bursts of new connections (ssh exits 255 before it
/// ran anything: ten rapid calls failed, calls 3 s apart worked), so a refused connection is simply tried again.
const RETRY_DELAYS_SECS: [u64; 3] = [3, 6, 10];

/// One attempt per delay plus the first. Only a failed CONNECTION is retried (ssh's own exit status 255, or an I/O error before any
/// answer): the remote command ran zero times then, so a retry can never create a second silence. Any other exit status is final.
fn run_with_retry(
    delays: &[std::time::Duration],
    sleep: &mut dyn FnMut(std::time::Duration),
    attempt: &mut dyn FnMut() -> std::io::Result<SpawnOutput>,
) -> std::io::Result<SpawnOutput> {
    let mut tries = 0;
    loop {
        let result = attempt();
        let connection_failed = match &result {
            Ok(out) => out.code == Some(255),
            Err(_) => true,
        };
        if !connection_failed || tries >= delays.len() {
            return result;
        }
        sleep(delays[tries]);
        tries += 1;
    }
}

impl SshRunner {
    fn run_once(program: &str, argv: &[String], stdin_data: &str) -> std::io::Result<SpawnOutput> {
        let mut child = Command::new(program)
            .args(argv)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(stdin_data.as_bytes())?;
        }
        let output = child.wait_with_output()?;
        Ok(SpawnOutput {
            code: output.status.code(),
            stdout: output.stdout,
        })
    }
}

impl Runner for SshRunner {
    fn run(
        &mut self,
        program: &str,
        argv: &[String],
        stdin_data: &str,
    ) -> std::io::Result<SpawnOutput> {
        let delays: Vec<std::time::Duration> = RETRY_DELAYS_SECS
            .iter()
            .map(|s| std::time::Duration::from_secs(*s))
            .collect();
        run_with_retry(&delays, &mut std::thread::sleep, &mut || {
            Self::run_once(program, argv, stdin_data)
        })
    }
}

/// Injectable clock so tests pin `startsAt`/`endsAt`.
trait Clock {
    fn now(&self) -> OffsetDateTime;
}

struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// First 200 bytes of a response, lossy, for error messages.
fn snippet(bytes: &[u8]) -> String {
    let end = bytes.len().min(200);
    format!("{:?}", String::from_utf8_lossy(&bytes[..end]))
}

#[allow(clippy::too_many_arguments)]
const COMMENT_PREFIX: &str = "edge-silence by ";

/// A silence ID as Alertmanager issues them: 1 to 64 characters of [A-Za-z0-9-].
fn valid_silence_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn ssh_argv_cmd(target: &str, remote: &str) -> Vec<String> {
    let mut argv = vec![
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "ConnectTimeout=10".to_string(),
    ];
    argv.extend(jump_options());
    argv.push(target.to_string());
    argv.push(remote.to_string());
    argv
}

/// `edge-silence expire <id>`: ends a silence early, but only one this tool created
/// (its comment starts with "edge-silence by ") and that is still active. The ID is
/// validated to [A-Za-z0-9-], so the fixed remote command cannot be changed by it.
fn expire(
    args: &[String],
    env_target: Option<&str>,
    runner: &mut dyn Runner,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    if args.len() != 1 || !valid_silence_id(&args[0]) {
        let _ = writeln!(stderr, "edge-silence: usage: edge-silence expire <silence-id> (1 to 64 characters of A-Z a-z 0-9 -)");
        return EXIT_USAGE;
    }
    let id = args[0].as_str();
    let target = match resolve_target(env_target) {
        Ok(t) => t,
        Err((code, msg)) => {
            let _ = stderr.write_all(msg.as_bytes());
            return code;
        }
    };
    let get = format!("curl -sf http://127.0.0.1:9093/api/v2/silence/{id}");
    let out = match runner.run("ssh", &ssh_argv_cmd(&target, &get), "") {
        Ok(o) => o,
        Err(e) => {
            let _ = writeln!(stderr, "edge-silence: ssh to {target} failed to start: {e}");
            return EXIT_TRANSPORT;
        }
    };
    if out.code != Some(0) {
        let _ = writeln!(
            stderr,
            "edge-silence: silence {id} could not be read (ssh exit {:?}); nothing expired",
            out.code
        );
        return EXIT_TRANSPORT;
    }
    let parsed: Option<serde_json::Value> = serde_json::from_slice(&out.stdout).ok();
    let comment_ok = parsed
        .as_ref()
        .and_then(|v| {
            v.get("comment")?
                .as_str()
                .map(|c| c.starts_with(COMMENT_PREFIX))
        })
        .unwrap_or(false);
    let active = parsed
        .as_ref()
        .and_then(|v| {
            v.get("status")?
                .get("state")?
                .as_str()
                .map(|st| st == "active")
        })
        .unwrap_or(false);
    if !comment_ok {
        let _ = writeln!(stderr, "edge-silence: refused: silence {id} was not created by edge-silence (its comment does not start with {COMMENT_PREFIX:?})");
        return EXIT_USAGE;
    }
    if !active {
        let _ = writeln!(
            stderr,
            "edge-silence: silence {id} is not active (already expired); nothing to do"
        );
        return EXIT_USAGE;
    }
    let del = format!("curl -sf -X DELETE http://127.0.0.1:9093/api/v2/silence/{id}");
    match runner.run("ssh", &ssh_argv_cmd(&target, &del), "") {
        Ok(o) if o.code == Some(0) => {
            let _ = writeln!(stdout, "expired {id}");
            0
        }
        Ok(o) => {
            let _ = writeln!(
                stderr,
                "edge-silence: expiring {id} failed (ssh exit {:?})",
                o.code
            );
            EXIT_TRANSPORT
        }
        Err(e) => {
            let _ = writeln!(stderr, "edge-silence: ssh to {target} failed to start: {e}");
            EXIT_TRANSPORT
        }
    }
}

fn execute(
    argv: &[String],
    default_creator: &str,
    env_target: Option<&str>,
    clock: &dyn Clock,
    runner: &mut dyn Runner,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    if argv.get(1).map(String::as_str) == Some("--version") {
        let _ = writeln!(stdout, "edge-silence {}", env!("CARGO_PKG_VERSION"));
        return 0;
    }
    if argv.get(1).map(String::as_str) == Some("fra-node") {
        return fra_node(
            &argv[2..],
            default_creator,
            env_target,
            clock,
            runner,
            stdout,
            stderr,
        );
    }
    if argv.get(1).map(String::as_str) == Some("expire") {
        return expire(&argv[2..], env_target, runner, stdout, stderr);
    }
    let opts = match parse_args(argv, default_creator) {
        Ok(opts) => opts,
        Err((code, msg)) => {
            let _ = stderr.write_all(msg.as_bytes());
            return code;
        }
    };
    let target = match resolve_target(env_target) {
        Ok(target) => target,
        Err((code, msg)) => {
            let _ = stderr.write_all(msg.as_bytes());
            return code;
        }
    };
    let now = clock.now();
    let body = build_body(&opts.host, opts.minutes, &opts.creator, &opts.reason, now);
    post_silence(
        &body,
        &opts.host,
        opts.minutes,
        now,
        &target,
        opts.dry_run,
        runner,
        stdout,
        stderr,
    )
}

/// `edge-silence fra-node <minutes> [--reason TEXT] [--creator NAME] [--dry-run]`: one silence for the fixed NODE_ALERTS list, for the whole cluster.
fn fra_node(
    args: &[String],
    default_creator: &str,
    env_target: Option<&str>,
    clock: &dyn Clock,
    runner: &mut dyn Runner,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let mut fail = |(code, msg): (i32, String)| {
        let _ = stderr.write_all(msg.as_bytes());
        code
    };
    let mut positionals: Vec<&str> = Vec::new();
    let (mut reason, mut creator, mut dry_run) = (None, None, false);
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--dry-run" => dry_run = true,
            "--reason" | "--creator" => {
                i += 1;
                match args.get(i) {
                    Some(v) if !v.starts_with('-') => {
                        if a == "--reason" {
                            reason = Some(v.as_str());
                        } else {
                            creator = Some(v.as_str());
                        }
                    }
                    _ => return fail(usage_error(format!("missing value for {a}"))),
                }
            }
            _ if a.starts_with('-') => return fail(usage_error(format!("unknown option {a:?}"))),
            _ => positionals.push(a),
        }
        i += 1;
    }
    if positionals.len() != 1 {
        return fail(usage_error(
            "usage: edge-silence fra-node <minutes> [--reason TEXT] [--creator NAME] [--dry-run]"
                .to_string(),
        ));
    }
    let checked = parse_minutes(positionals[0])
        .and_then(|m| {
            Ok((
                m,
                validate_creator(creator.unwrap_or(default_creator))?.to_string(),
                validate_reason(reason.unwrap_or(DEFAULT_REASON))?.to_string(),
            ))
        })
        .and_then(|(m, c, r)| Ok((m, c, r, resolve_target(env_target)?)));
    let (minutes, creator, reason, target) = match checked {
        Ok(v) => v,
        Err(e) => return fail(e),
    };
    let now = clock.now();
    let body = json!({
        "matchers": [{"name": "alertname", "value": NODE_ALERTS.join("|"), "isRegex": true}],
        "startsAt": format_rfc3339_z(now),
        "endsAt": format_rfc3339_z(now + Duration::minutes(minutes)),
        "createdBy": creator,
        "comment": format!("edge-silence by {creator}: fra-node window: {reason}")
    });
    post_silence(
        &body, "fra-node", minutes, now, &target, dry_run, runner, stdout, stderr,
    )
}

#[allow(clippy::too_many_arguments)]
fn post_silence(
    body: &serde_json::Value,
    label: &str,
    minutes: i64,
    now: OffsetDateTime,
    target: &str,
    dry_run: bool,
    runner: &mut dyn Runner,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let body_text = serde_json::to_string(body).unwrap_or_else(|_| "{}".to_string());
    if dry_run {
        let _ = writeln!(stdout, "{body_text}");
        return 0;
    }
    let argv_ssh = ssh_argv(target);
    let spawned = runner.run("ssh", &argv_ssh, &body_text);
    let out = match spawned {
        Ok(out) => out,
        Err(e) => {
            let _ = writeln!(stderr, "edge-silence: ssh to {target} failed to start: {e}");
            return EXIT_TRANSPORT;
        }
    };
    let status_text = match out.code {
        Some(code) => format!("exit status {code}"),
        None => "killed by signal".to_string(),
    };
    let ok_exit = out.code == Some(0);
    let silence_id = if ok_exit {
        serde_json::from_slice::<serde_json::Value>(&out.stdout)
            .ok()
            .and_then(|v| v.get("silenceID")?.as_str().map(String::from))
            .filter(|id| {
                !id.is_empty()
                    && id.len() <= 64
                    && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    } else {
        None
    };
    match silence_id {
        Some(id) => {
            let ends_at = format_rfc3339_z(now + Duration::minutes(minutes));
            let _ = writeln!(stdout, "silence {id} {} until {ends_at}", label);
            0
        }
        None => {
            // Never print the request body: only the exit status and a
            // bounded slice of the response.
            let _ = writeln!(
                stderr,
                "edge-silence: alertmanager silence request failed (ssh {status_text}): {}",
                snippet(&out.stdout)
            );
            EXIT_TRANSPORT
        }
    }
}

fn main() {
    let mut argv: Vec<String> = Vec::new();
    for a in env::args_os() {
        match a.into_string() {
            Ok(a) => argv.push(a),
            Err(_) => {
                eprintln!("edge-silence: an argument is not valid UTF-8");
                std::process::exit(EXIT_USAGE);
            }
        }
    }
    let default_creator = env::var("USER").unwrap_or_else(|_| "unknown".to_string());
    let env_target = env::var("EDGE_SILENCE_SSH").ok();
    let clock = SystemClock;
    let mut runner = SshRunner;
    let code = execute(
        &argv,
        &default_creator,
        env_target.as_deref(),
        &clock,
        &mut runner,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    );
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedClock(OffsetDateTime);

    impl Clock for FixedClock {
        fn now(&self) -> OffsetDateTime {
            self.0
        }
    }

    fn fixed_clock() -> FixedClock {
        // 2026-01-01T00:00:00Z
        FixedClock(OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap())
    }

    struct FakeRunner {
        calls: Vec<(String, Vec<String>, String)>,
        code: Option<i32>,
        stdout: Vec<u8>,
    }

    impl FakeRunner {
        fn ok(body: &str) -> Self {
            FakeRunner {
                calls: Vec::new(),
                code: Some(0),
                stdout: body.as_bytes().to_vec(),
            }
        }
    }

    impl Runner for FakeRunner {
        fn run(
            &mut self,
            program: &str,
            argv: &[String],
            stdin_data: &str,
        ) -> std::io::Result<SpawnOutput> {
            self.calls
                .push((program.to_string(), argv.to_vec(), stdin_data.to_string()));
            Ok(SpawnOutput {
                code: self.code,
                stdout: self.stdout.clone(),
            })
        }
    }

    fn argv_of(parts: &[&str]) -> Vec<String> {
        std::iter::once("edge-silence")
            .chain(parts.iter().copied())
            .map(String::from)
            .collect()
    }

    fn run_case(
        parts: &[&str],
        creator: &str,
        target: Option<&str>,
        runner: &mut dyn Runner,
    ) -> (i32, String, String) {
        let argv = argv_of(parts);
        let clock = fixed_clock();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = execute(&argv, creator, target, &clock, runner, &mut out, &mut err);
        (
            code,
            String::from_utf8_lossy(&out).into_owned(),
            String::from_utf8_lossy(&err).into_owned(),
        )
    }

    #[test]
    fn version_prints_the_crate_version_and_contacts_nothing() {
        let mut runner = FakeRunner::ok("");
        let (code, out, err) = run_case(&["--version"], "tester", None, &mut runner);
        assert_eq!(code, 0);
        assert_eq!(out, format!("edge-silence {}\n", env!("CARGO_PKG_VERSION")));
        assert_eq!(err, "");
        assert!(runner.calls.is_empty());
    }

    #[test]
    fn valid_hosts_accepted() {
        for host in [
            "time.corbet.ch",
            "a-b.c-d.corbet.ch",
            "x1.corbet.ch",
            "a.b.c.corbet.ch",
            "0-0.corbet.ch",
        ] {
            assert!(validate_host(host).is_ok(), "{host}");
        }
    }

    #[test]
    fn invalid_hosts_refused() {
        let long_label = format!("{}.corbet.ch", "a".repeat(64));
        let long_name = format!("{}.corbet.ch", "a".repeat(250));
        assert!(long_name.len() > 253);
        let cases = vec![
            "*.corbet.ch".to_string(),
            ".*".to_string(),
            "a.corbet.ch|b.corbet.ch".to_string(),
            "TIME.corbet.ch".to_string(),
            "time.corbet.ch.".to_string(),
            "-x.corbet.ch".to_string(),
            "corbet.ch".to_string(),
            "time.example.com".to_string(),
            "https://time.corbet.ch/".to_string(),
            "time.corbet.ch:443".to_string(),
            " time.corbet.ch".to_string(),
            "time.corbet.ch ".to_string(),
            String::new(),
            "a..corbet.ch".to_string(),
            ".corbet.ch".to_string(),
            "x-.corbet.ch".to_string(),
            "a_b.corbet.ch".to_string(),
            "1.2.3.4".to_string(),
            "time..corbet.ch".to_string(),
            long_label,
            long_name,
            "Time.corbet.ch".to_string(),
            "a/b.corbet.ch".to_string(),
        ];
        assert!(cases.len() >= 15);
        for host in cases {
            let err = validate_host(&host).expect_err(&format!("{host} must be refused"));
            assert_eq!(err.0, 2, "{host}");
        }
    }

    #[test]
    fn host_error_echoes_only_the_token() {
        let evil = "a.corbet.ch|b.corbet.ch";
        let (_, msg) = validate_host(evil).unwrap_err();
        assert!(msg.contains(evil));
    }

    #[test]
    fn minutes_validation() {
        assert_eq!(parse_minutes("1").unwrap(), 1);
        assert_eq!(parse_minutes("60").unwrap(), 60);
        for bad in ["0", "61", "-5", "abc", "1e2", "", " 5", "60 ", "+-3"] {
            let err = parse_minutes(bad).expect_err(&format!("{bad} must be refused"));
            assert_eq!(err.0, 2, "{bad}");
            assert!(
                err.1.contains("maximum is 60"),
                "minutes error must name the maximum: {bad}"
            );
        }
    }

    #[test]
    fn silence_json_shape() {
        let clock = fixed_clock();
        let body = build_body(
            "time.corbet.ch",
            30,
            "ops",
            "planned interruption",
            clock.now(),
        );
        let matchers = body.get("matchers").unwrap().as_array().unwrap();
        assert_eq!(matchers.len(), 2);
        assert_eq!(matchers[0].get("name").unwrap(), "alertname");
        assert_eq!(matchers[0].get("value").unwrap(), ALERTNAME_VALUE);
        assert_eq!(matchers[0].get("isRegex").unwrap(), true);
        assert_eq!(matchers[1].get("name").unwrap(), "instance");
        assert_eq!(
            matchers[1].get("value").unwrap(),
            "https://time\\.corbet\\.ch/.*|time\\.corbet\\.ch:443"
        );
        assert_eq!(matchers[1].get("isRegex").unwrap(), true);
        assert_eq!(body.get("createdBy").unwrap(), "ops");
        assert_eq!(
            body.get("comment").unwrap(),
            "edge-silence by ops: planned interruption"
        );
        assert_eq!(body.get("startsAt").unwrap(), "2026-01-01T00:00:00Z");
        assert_eq!(body.get("endsAt").unwrap(), "2026-01-01T00:30:00Z");
        // endsAt - startsAt equals the requested minutes.
        let start = body.get("startsAt").unwrap().as_str().unwrap();
        let end = body.get("endsAt").unwrap().as_str().unwrap();
        assert!(start.ends_with('Z') && end.ends_with('Z'));
        let to_epoch = |s: &str| -> i64 {
            let d: Vec<i64> = s[0..19]
                .split(['-', 'T', ':'])
                .map(|p| p.parse::<i64>().unwrap())
                .collect();
            let (y, mo, da, h, mi, sec) = (d[0], d[1], d[2], d[3], d[4], d[5]);
            let mut y = y;
            let m = if mo <= 2 { mo + 12 } else { mo };
            if mo <= 2 {
                y -= 1;
            }
            let era = y.div_euclid(400);
            let yoe = y - era * 400;
            let doy = (153 * (m - 3) + 2) / 5 + da - 1;
            let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
            (era * 146_097 + doe - 719_468) * 86_400 + h * 3600 + mi * 60 + sec
        };
        assert_eq!(to_epoch(end) - to_epoch(start), 30 * 60);
    }

    #[test]
    fn success_output_and_ssh_transport() {
        let mut fake = FakeRunner::ok(r#"{"silenceID":"abc123"}"#);
        let (code, out, _) = run_case(&["time.corbet.ch", "30"], "ops", None, &mut fake);
        assert_eq!(code, 0);
        assert_eq!(
            out,
            "silence abc123 time.corbet.ch until 2026-01-01T00:30:00Z\n"
        );
        assert_eq!(fake.calls.len(), 1);
        let (program, argv, stdin) = &fake.calls[0];
        assert_eq!(program, "ssh");
        assert_eq!(
            *argv,
            [
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                DEFAULT_TARGET,
                REMOTE_COMMAND,
            ]
            .map(String::from)
        );
        // The JSON travels only on stdin, never in the argv.
        let sent: serde_json::Value = serde_json::from_str(stdin).unwrap();
        assert_eq!(sent.get("createdBy").unwrap(), "ops");
        for arg in argv {
            assert!(!arg.contains("time.corbet.ch"), "host must not be in argv");
        }
    }

    #[test]
    fn ssh_target_default_and_override() {
        let mut fake = FakeRunner::ok(r#"{"silenceID":"x"}"#);
        let (code, _, _) = run_case(&["time.corbet.ch", "5"], "ops", None, &mut fake);
        assert_eq!(code, 0);
        assert!(fake.calls[0].1.contains(&DEFAULT_TARGET.to_string()));

        let mut fake = FakeRunner::ok(r#"{"silenceID":"x"}"#);
        let (code, _, _) = run_case(
            &["time.corbet.ch", "5"],
            "ops",
            Some("obs@10.0.0.1"),
            &mut fake,
        );
        assert_eq!(code, 0);
        assert!(fake.calls[0].1.contains(&"obs@10.0.0.1".to_string()));

        for bad in ["-oEvil", "a b", "a;b", "a$(x)", "", "host!"] {
            let mut fake = FakeRunner::ok(r#"{"silenceID":"x"}"#);
            let (code, _, _) = run_case(&["time.corbet.ch", "5"], "ops", Some(bad), &mut fake);
            assert_eq!(code, 2, "{bad}");
            assert!(fake.calls.is_empty(), "{bad} must send nothing");
        }
    }

    #[test]
    fn creator_and_reason_validation() {
        assert!(validate_creator("ops").is_ok());
        assert!(validate_creator("aB0_.-").is_ok());
        for bad in ["", &"a".repeat(65), "a b", "a/b", "x!y", "caf\u{e9}"] {
            assert!(validate_creator(bad).is_err(), "{bad}");
        }
        assert!(validate_reason("planned interruption").is_ok());
        for bad in ["", &"a".repeat(201), "caf\u{e9}", "a\nb", "a\tb", "a\x1bb"] {
            assert!(validate_reason(bad).is_err(), "{bad:?}");
        }
        // End to end: defaults and custom values.
        let mut fake = FakeRunner::ok(r#"{"silenceID":"x"}"#);
        let (code, _, _) = run_case(&["time.corbet.ch", "5"], "unknown", None, &mut fake);
        assert_eq!(code, 0);
        let sent: serde_json::Value = serde_json::from_str(&fake.calls[0].2).unwrap();
        assert_eq!(sent.get("createdBy").unwrap(), "unknown");
        assert_eq!(
            sent.get("comment").unwrap(),
            "edge-silence by unknown: planned interruption"
        );

        let mut fake = FakeRunner::ok(r#"{"silenceID":"x"}"#);
        let (code, _, _) = run_case(
            &[
                "time.corbet.ch",
                "5",
                "--reason",
                "kernel move",
                "--creator",
                "ci-bot",
            ],
            "ignored",
            None,
            &mut fake,
        );
        assert_eq!(code, 0);
        let sent: serde_json::Value = serde_json::from_str(&fake.calls[0].2).unwrap();
        assert_eq!(sent.get("createdBy").unwrap(), "ci-bot");
        assert_eq!(
            sent.get("comment").unwrap(),
            "edge-silence by ci-bot: kernel move"
        );

        // Invalid creator/reason from the CLI refuse with exit 2 and send nothing.
        let mut fake = FakeRunner::ok(r#"{"silenceID":"x"}"#);
        let (code, _, _) = run_case(
            &["time.corbet.ch", "5", "--creator", "a b"],
            "ops",
            None,
            &mut fake,
        );
        assert_eq!(code, 2);
        assert!(fake.calls.is_empty());
        let mut fake = FakeRunner::ok(r#"{"silenceID":"x"}"#);
        let (code, _, _) = run_case(
            &["time.corbet.ch", "5", "--reason", ""],
            "ops",
            None,
            &mut fake,
        );
        assert_eq!(code, 2);
        assert!(fake.calls.is_empty());
    }

    #[test]
    fn dry_run_sends_nothing() {
        let mut fake = FakeRunner::ok(r#"{"silenceID":"x"}"#);
        let (code, out, _) = run_case(
            &["time.corbet.ch", "10", "--dry-run"],
            "ops",
            None,
            &mut fake,
        );
        assert_eq!(code, 0);
        assert!(fake.calls.is_empty());
        let sent: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(sent.get("createdBy").unwrap(), "ops");
        assert_eq!(sent.get("matchers").unwrap().as_array().unwrap().len(), 2);
    }

    #[test]
    fn unknown_options_and_extra_positionals_refused() {
        for parts in [
            vec!["time.corbet.ch", "5", "--bogus"],
            vec!["time.corbet.ch", "5", "-x"],
            vec!["time.corbet.ch", "5", "extra"],
            vec!["time.corbet.ch"],
            vec!["time.corbet.ch", "5", "--reason"],
            vec!["time.corbet.ch", "5", "--creator"],
            Vec::<&str>::new(),
        ] {
            let mut fake = FakeRunner::ok(r#"{"silenceID":"x"}"#);
            let (code, _, _) = run_case(&parts, "ops", None, &mut fake);
            assert_eq!(code, 2, "{parts:?}");
            assert!(fake.calls.is_empty(), "{parts:?} must send nothing");
        }
    }

    #[test]
    fn error_response_is_exit_1_without_panic() {
        let mut fake = FakeRunner::ok(r#"{"status":"error"}"#);
        let (code, out, err) = run_case(&["time.corbet.ch", "5"], "ops", None, &mut fake);
        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert!(err.contains("exit status 0"));

        let mut fake = FakeRunner {
            calls: Vec::new(),
            code: Some(7),
            stdout: b"curl: (7) failed".to_vec(),
        };
        let (code, _, err) = run_case(&["time.corbet.ch", "5"], "ops", None, &mut fake);
        assert_eq!(code, 1);
        assert!(err.contains("exit status 7"));
        assert!(err.contains("curl: (7) failed"));

        // Long responses are bounded to 200 bytes.
        let mut fake = FakeRunner {
            calls: Vec::new(),
            code: Some(1),
            stdout: vec![b'A'; 500],
        };
        let (code, _, err) = run_case(&["time.corbet.ch", "5"], "ops", None, &mut fake);
        assert_eq!(code, 1);
        let body_after_colon = err.split_once(": ").unwrap().1;
        assert!(body_after_colon.trim_end().len() <= 200 + 64);
        assert!(err.matches('A').count() <= 200);
    }

    #[test]
    fn error_path_never_leaks_request_body() {
        let mut fake = FakeRunner::ok("not json at all");
        let (code, _, err) = run_case(
            &["time.corbet.ch", "5", "--reason", "secret-reason-xyz"],
            "ops",
            None,
            &mut fake,
        );
        assert_eq!(code, 1);
        assert!(!err.contains("secret-reason-xyz"));
    }

    #[test]
    fn flag_value_cannot_swallow_a_flag_and_equals_forms_work() {
        let mut fake = FakeRunner::ok(r#"{"silenceID":"x"}"#);
        let (code, _, err) = run_case(
            &["time.corbet.ch", "5", "--reason", "--dry-run"],
            "ops",
            None,
            &mut fake,
        );
        assert_eq!(code, 2, "{err}");
        assert!(fake.calls.is_empty());
        let mut fake = FakeRunner::ok(r#"{"silenceID":"x"}"#);
        let (code, _, err) = run_case(
            &["time.corbet.ch", "5", "--creator", "--dry-run"],
            "ops",
            None,
            &mut fake,
        );
        assert_eq!(code, 2, "{err}");
        let mut fake = FakeRunner::ok(r#"{"silenceID":"x"}"#);
        let (code, out, _) = run_case(
            &[
                "time.corbet.ch",
                "5",
                "--reason=-leading dash",
                "--creator=ci-bot-2",
                "--dry-run",
            ],
            "ops",
            None,
            &mut fake,
        );
        assert_eq!(code, 0);
        assert!(
            out.contains("edge-silence by ci-bot-2: -leading dash"),
            "{out}"
        );
        assert!(fake.calls.is_empty());
    }

    #[test]
    fn echoed_tokens_are_debug_quoted() {
        let mut fake = FakeRunner::ok(r#"{"silenceID":"x"}"#);
        let (code, _, err) = run_case(&["bad\u{1b}[31m.corbet.ch", "5"], "ops", None, &mut fake);
        assert_eq!(code, 2);
        assert!(!err.contains('\u{1b}'), "{err:?}");
        let (code, _, err) = run_case(
            &["time.corbet.ch", "5\nx"],
            "ops",
            None,
            &mut FakeRunner::ok("{}"),
        );
        assert_eq!(code, 2);
        assert!(!err.contains("5\nx"), "{err:?}");
    }

    #[test]
    fn silence_id_with_odd_characters_is_an_error() {
        let mut fake = FakeRunner::ok("{\"silenceID\":\"a\\nb\\u001b[31m\"}");
        let (code, out, err) = run_case(&["time.corbet.ch", "5"], "ops", None, &mut fake);
        assert_eq!(code, 1);
        assert!(out.is_empty(), "{out:?}");
        assert!(!err.contains('\u{1b}'), "{err:?}");
    }

    #[test]
    fn remote_snippet_on_error_is_debug_quoted() {
        let mut fake = FakeRunner::ok("not json \u{1b}[31m evil\nline");
        let (code, _, err) = run_case(&["time.corbet.ch", "5"], "ops", None, &mut fake);
        assert_eq!(code, 1);
        assert!(!err.contains('\u{1b}'), "{err:?}");
        assert!(!err.contains("evil\nline"), "{err:?}");
    }

    struct SeqRunner {
        calls: Vec<(String, Vec<String>, String)>,
        outs: Vec<(Option<i32>, String)>,
    }

    impl Runner for SeqRunner {
        fn run(
            &mut self,
            program: &str,
            argv: &[String],
            stdin_data: &str,
        ) -> std::io::Result<SpawnOutput> {
            self.calls
                .push((program.to_string(), argv.to_vec(), stdin_data.to_string()));
            let (code, body) = if self.outs.is_empty() {
                (Some(0), String::new())
            } else {
                self.outs.remove(0)
            };
            Ok(SpawnOutput {
                code,
                stdout: body.into_bytes(),
            })
        }
    }

    #[test]
    fn expire_ends_only_an_active_silence_made_by_this_tool() {
        let mut r = SeqRunner {
            calls: vec![],
            outs: vec![
                (Some(0), r#"{"id":"abc-123","comment":"edge-silence by ci-bot: planned","status":{"state":"active"}}"#.to_string()),
                (Some(0), String::new()),
            ],
        };
        let (code, out, err) = run_case(&["expire", "abc-123"], "ops", None, &mut r);
        assert_eq!(code, 0, "{err}");
        assert_eq!(out.trim(), "expired abc-123");
        assert_eq!(r.calls.len(), 2);
        assert!(r.calls[0]
            .1
            .last()
            .unwrap()
            .ends_with("/api/v2/silence/abc-123"));
        assert!(r.calls[1].1.last().unwrap().contains("-X DELETE"));
        assert!(r.calls[1]
            .1
            .last()
            .unwrap()
            .ends_with("/api/v2/silence/abc-123"));
    }

    #[test]
    fn expire_refuses_a_silence_made_by_someone_else() {
        let mut r = SeqRunner {
            calls: vec![],
            outs: vec![(
                Some(0),
                r#"{"id":"abc-123","comment":"DR1 planned round","status":{"state":"active"}}"#
                    .to_string(),
            )],
        };
        let (code, _, err) = run_case(&["expire", "abc-123"], "ops", None, &mut r);
        assert_eq!(code, 2, "{err}");
        assert_eq!(r.calls.len(), 1, "no DELETE may follow a refusal");
        let mut r = SeqRunner {
            calls: vec![],
            outs: vec![(
                Some(0),
                r#"{"id":"x","status":{"state":"active"}}"#.to_string(),
            )],
        };
        let (code, _, _) = run_case(&["expire", "x"], "ops", None, &mut r);
        assert_eq!(code, 2);
        assert_eq!(r.calls.len(), 1);
    }

    #[test]
    fn expire_refuses_an_inactive_silence_and_bad_ids() {
        let mut r = SeqRunner {
            calls: vec![],
            outs: vec![(
                Some(0),
                r#"{"id":"x","comment":"edge-silence by a: b","status":{"state":"expired"}}"#
                    .to_string(),
            )],
        };
        let (code, _, _) = run_case(&["expire", "x"], "ops", None, &mut r);
        assert_eq!(code, 2);
        assert_eq!(r.calls.len(), 1);
        for bad in [
            "",
            "a b",
            "a;b",
            "a/b",
            "$(x)",
            "a|b",
            "-x'",
            &"a".repeat(65),
        ] {
            let mut r = SeqRunner {
                calls: vec![],
                outs: vec![],
            };
            let (code, _, _) = run_case(&["expire", bad], "ops", None, &mut r);
            assert_eq!(code, 2, "{bad:?}");
            assert!(r.calls.is_empty(), "{bad:?} must not reach ssh");
        }
        let mut r = SeqRunner {
            calls: vec![],
            outs: vec![],
        };
        let (code, _, _) = run_case(&["expire"], "ops", None, &mut r);
        assert_eq!(code, 2);
        let (code, _, _) = run_case(&["expire", "a", "b"], "ops", None, &mut r);
        assert_eq!(code, 2);
        assert!(r.calls.is_empty());
    }

    #[test]
    fn expire_transport_failure_is_exit_1_and_expires_nothing() {
        let mut r = SeqRunner {
            calls: vec![],
            outs: vec![(Some(255), String::new())],
        };
        let (code, _, _) = run_case(&["expire", "abc"], "ops", None, &mut r);
        assert_eq!(code, 1);
        assert_eq!(r.calls.len(), 1);
    }

    #[test]
    fn fra_node_silence_is_the_fixed_alert_list() {
        let mut fake = FakeRunner::ok(r#"{"silenceID":"abc-1"}"#);
        let (code, out, _) = run_case(
            &["fra-node", "30", "--reason", "node 02 deploy"],
            "ops",
            None,
            &mut fake,
        );
        assert_eq!(code, 0);
        assert!(out.starts_with("silence abc-1 fra-node until "));
        let sent: serde_json::Value = serde_json::from_str(&fake.calls[0].2).unwrap();
        let matchers = sent.get("matchers").unwrap().as_array().unwrap();
        assert_eq!(matchers.len(), 1);
        assert_eq!(matchers[0].get("name").unwrap(), "alertname");
        assert_eq!(matchers[0].get("isRegex").unwrap(), true);
        let value = matchers[0].get("value").unwrap().as_str().unwrap();
        for name in [
            "FrankfurtAPIServerDown",
            "FrankfurtKubeletDown",
            "FrankfurtNodeNotReady",
            "DrbdNoPrimary",
            "CnpgNoSinglePrimary",
        ] {
            assert!(value.split('|').any(|a| a == name), "{name} missing");
        }
        for name in ["DrbdResyncStuck", "DrbdVerifyFailed"] {
            assert!(
                !value.split('|').any(|a| a == name),
                "{name} must stay live"
            );
        }
        // an `expire` of its own silence is accepted by the comment prefix
        assert!(sent
            .get("comment")
            .unwrap()
            .as_str()
            .unwrap()
            .starts_with(COMMENT_PREFIX));
    }

    #[test]
    fn fra_node_refuses_long_windows_and_odd_input() {
        for parts in [
            vec!["fra-node", "61"],
            vec!["fra-node"],
            vec!["fra-node", "30", "extra"],
            vec!["fra-node", "30", "--bogus"],
        ] {
            let mut fake = FakeRunner::ok(r#"{"silenceID":"x"}"#);
            let (code, _, _) = run_case(&parts, "ops", None, &mut fake);
            assert_eq!(code, EXIT_USAGE, "{parts:?}");
            assert!(fake.calls.is_empty());
        }
    }

    fn out(code: Option<i32>) -> std::io::Result<SpawnOutput> {
        Ok(SpawnOutput {
            code,
            stdout: Vec::new(),
        })
    }

    #[test]
    fn retry_connection_failures_with_backoff_then_succeed() {
        let delays = [
            std::time::Duration::from_secs(3),
            std::time::Duration::from_secs(6),
            std::time::Duration::from_secs(10),
        ];
        let mut slept = Vec::new();
        let mut seq = vec![out(Some(255)), out(Some(255)), out(Some(0))].into_iter();
        let r = run_with_retry(&delays, &mut |d| slept.push(d.as_secs()), &mut || {
            seq.next().unwrap()
        })
        .unwrap();
        assert_eq!(r.code, Some(0));
        assert_eq!(slept, vec![3, 6]);
    }

    #[test]
    fn retry_gives_up_after_four_tries_and_keeps_the_last_result() {
        let delays = [
            std::time::Duration::from_secs(3),
            std::time::Duration::from_secs(6),
            std::time::Duration::from_secs(10),
        ];
        let (mut slept, mut calls) = (Vec::new(), 0);
        let r = run_with_retry(&delays, &mut |d| slept.push(d.as_secs()), &mut || {
            calls += 1;
            out(Some(255))
        })
        .unwrap();
        assert_eq!(r.code, Some(255));
        assert_eq!(calls, 4);
        assert_eq!(slept, vec![3, 6, 10]);
    }

    #[test]
    fn retry_never_repeats_a_command_that_ran() {
        let delays = [std::time::Duration::from_secs(3)];
        for code in [Some(0), Some(1), Some(22), None] {
            let mut calls = 0;
            let r = run_with_retry(&delays, &mut |_| panic!("must not sleep"), &mut || {
                calls += 1;
                out(code)
            })
            .unwrap();
            assert_eq!(r.code, code);
            assert_eq!(calls, 1, "exit {code:?} is final");
        }
        // an I/O error (the connection died) is retried
        let mut n = 0;
        let r = run_with_retry(&delays, &mut |_| {}, &mut || {
            n += 1;
            if n == 1 {
                Err(std::io::Error::other("broken pipe"))
            } else {
                out(Some(0))
            }
        })
        .unwrap();
        assert_eq!((r.code, n), (Some(0), 2));
    }
}

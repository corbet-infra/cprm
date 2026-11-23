//! Allow-list: every raw metric name the generated rules read, found by parsing PromQL
//! (not by scanning text), plus the histogram `le` values kept per `_bucket` metric (as obs-gen does) and,
//! the same way, the `job` values kept per metric.

use promql_parser::label::{MatchOp, Matcher};
use promql_parser::parser::{self, Expr, VectorSelector};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default, Clone)]
pub struct Allow {
    pub metrics: BTreeSet<String>,
    /// selectors without a metric name (`{job="watch-alive"}`), rendered as `{matchers}`
    pub selectors: BTreeSet<String>,
    pub le_keep: BTreeMap<String, String>,
    /// metric -> the `job` values (a regex alternation) when EVERY selector reading the metric names its job
    pub job_keep: BTreeMap<String, String>,
}

/// One selector's read: the metric, and the `le` and `job` pieces it names (None: that selector has no such matcher).
/// A piece is the value of an `=` matcher, or `(?:re)` for an `=~` matcher.
#[derive(Debug, Clone)]
pub struct Read {
    pub name: String,
    le: Option<Vec<String>>,
    job: Option<Vec<String>>,
}

#[derive(Default)]
struct Walk {
    sels: Vec<Read>,
    nameless: Vec<String>,
}

fn quote(v: &str) -> String {
    format!("{:?}", v)
}

fn render_matcher(m: &Matcher) -> String {
    let op = match &m.op {
        MatchOp::Equal => "=",
        MatchOp::NotEqual => "!=",
        MatchOp::Re(_) => "=~",
        MatchOp::NotRe(_) => "!~",
    };
    format!("{}{}{}", m.name, op, quote(&m.value))
}

/// The value of an `=` or `=~` matcher as a piece of a regex alternation; other operators name nothing.
fn piece(m: &Matcher, slot: &mut Option<Vec<String>>) {
    match &m.op {
        MatchOp::Equal => slot.get_or_insert_with(Vec::new).push(m.value.clone()),
        MatchOp::Re(_) => slot
            .get_or_insert_with(Vec::new)
            .push(format!("(?:{})", m.value)),
        _ => {}
    }
}

fn selector(vs: &VectorSelector, w: &mut Walk) {
    let mut name = vs.name.clone();
    let (mut le, mut job) = (None, None);
    for m in &vs.matchers.matchers {
        if m.name == "__name__" && matches!(m.op, MatchOp::Equal) && name.is_none() {
            name = Some(m.value.clone());
        }
        match m.name.as_str() {
            "le" => piece(m, &mut le),
            "job" => piece(m, &mut job),
            _ => {}
        }
    }
    match name {
        Some(name) => w.sels.push(Read { name, le, job }),
        None => {
            let inner: Vec<String> = vs.matchers.matchers.iter().map(render_matcher).collect();
            w.nameless.push(format!("{{{}}}", inner.join(",")));
        }
    }
}

fn walk(e: &Expr, w: &mut Walk) {
    match e {
        Expr::Aggregate(a) => {
            walk(&a.expr, w);
            if let Some(p) = &a.param {
                walk(p, w);
            }
        }
        Expr::Unary(u) => walk(&u.expr, w),
        Expr::Binary(b) => {
            walk(&b.lhs, w);
            walk(&b.rhs, w);
        }
        Expr::Paren(p) => walk(&p.expr, w),
        Expr::Subquery(s) => walk(&s.expr, w),
        Expr::VectorSelector(v) => selector(v, w),
        Expr::MatrixSelector(m) => selector(&m.vs, w),
        Expr::Call(c) => c.args.args.iter().for_each(|a| walk(a, w)),
        _ => {}
    }
}

/// Add one expression's reads.
pub fn add(allow: &mut Allow, acc: &mut Vec<Read>, expr: &str) -> Result<(), String> {
    let ast = parser::parse(expr).map_err(|e| format!("cannot parse PromQL {expr:?}: {e}"))?;
    let mut w = Walk::default();
    walk(&ast, &mut w);
    allow.selectors.extend(w.nameless);
    for r in w.sels {
        // Series the engine itself writes (ALERTS, recorded names with a colon) are not raw series to forward.
        if matches!(r.name.as_str(), "ALERTS" | "ALERTS_FOR_STATE") || r.name.contains(':') {
            continue;
        }
        allow.metrics.insert(r.name.clone());
        acc.push(r);
    }
    Ok(())
}

/// The kept values per metric: a metric keeps only the listed values when EVERY selector reading it names some;
/// one selector without the matcher needs all of them (and the metric gets no entry).
fn keep<'a>(
    reads: impl Iterator<Item = (&'a str, &'a Option<Vec<String>>)>,
) -> BTreeMap<String, String> {
    let mut per: BTreeMap<&str, Option<BTreeSet<&str>>> = BTreeMap::new();
    for (n, v) in reads {
        let slot = per.entry(n).or_insert_with(|| Some(BTreeSet::new()));
        match (slot.as_mut(), v) {
            (Some(set), Some(v)) => set.extend(v.iter().map(String::as_str)),
            _ => *slot = None,
        }
    }
    per.into_iter()
        .filter_map(|(n, set)| {
            let set = set.filter(|s| !s.is_empty())?;
            Some((n.to_string(), set.into_iter().collect::<Vec<_>>().join("|")))
        })
        .collect()
}

/// Finish: derive `le_keep` (`_bucket` metrics, the `le` label) and `job_keep` (every metric, the `job` label). A job-scoped
/// rule set keeps a metric only from the jobs it reads: `apiserver_request_total{job="apiserver"}` (srv) must not keep the
/// same name from Frankfurt's apiserver job, which no rule reads.
pub fn finish(mut allow: Allow, acc: Vec<Read>) -> Allow {
    allow.le_keep = keep(
        acc.iter()
            .filter(|r| r.name.ends_with("_bucket"))
            .map(|r| (r.name.as_str(), &r.le)),
    );
    allow.job_keep = keep(acc.iter().map(|r| (r.name.as_str(), &r.job)));
    allow
}

pub fn of_exprs<'a>(exprs: impl IntoIterator<Item = &'a str>) -> Result<Allow, String> {
    let mut a = Allow::default();
    let mut acc = Vec::new();
    for e in exprs {
        add(&mut a, &mut acc, e)?;
    }
    Ok(finish(a, acc))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_selectors_and_le() {
        let a = of_exprs([
            r#"sum(rate(http_request_duration_seconds_bucket{le=~"0.5|1",code="200"}[5m])) / on() group_left count(up{job="x"})"#,
            r#"http_request_duration_seconds_bucket{le="2"}"#,
            r#"absent_over_time({__name__="hb_seconds",host="a"}[10m]) or ALERTS{alertstate="firing"} or corbet:tile:value"#,
            r#"count({job="watch-alive"})"#,
        ])
        .unwrap();
        let m: Vec<_> = a.metrics.iter().map(String::as_str).collect();
        assert_eq!(
            m,
            ["hb_seconds", "http_request_duration_seconds_bucket", "up"]
        );
        assert_eq!(
            a.le_keep["http_request_duration_seconds_bucket"],
            "(?:0.5|1)|2"
        );
        assert_eq!(a.selectors.iter().next().unwrap(), r#"{job="watch-alive"}"#);
    }

    #[test]
    fn job_keep_when_every_selector_names_a_job() {
        let a = of_exprs([
            r#"rate(apiserver_request_total{job="apiserver",code=~"5.."}[5m])"#,
            r#"apiserver_request_total{job=~"kube-.*"}"#,
            r#"up{job="a"} or up"#,
            r#"node_load1{job!="x"}"#,
            r#"x_bucket{le="1",job="j"}"#,
        ])
        .unwrap();
        assert_eq!(
            a.job_keep["apiserver_request_total"],
            "(?:kube-.*)|apiserver"
        );
        assert_eq!(a.job_keep["x_bucket"], "j");
        assert!(
            !a.job_keep.contains_key("up"),
            "one selector without job reads every job"
        );
        assert!(
            !a.job_keep.contains_key("node_load1"),
            "a negative matcher names no job"
        );
        assert_eq!(a.le_keep["x_bucket"], "1");
    }

    #[test]
    fn one_selector_without_le_keeps_all_buckets() {
        let a = of_exprs([r#"x_bucket{le="1"}"#, "rate(x_bucket[5m])"]).unwrap();
        assert!(a.le_keep.is_empty());
    }

    #[test]
    fn bad_promql_is_an_error() {
        assert!(of_exprs(["sum("]).is_err());
    }
}

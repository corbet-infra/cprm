//! Allow-list: every raw metric name the generated rules read, found by parsing PromQL
//! (not by scanning text), plus the histogram `le` values kept per `_bucket` metric (as obs-gen does).

use promql_parser::label::{MatchOp, Matcher};
use promql_parser::parser::{self, Expr, VectorSelector};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default, Clone)]
pub struct Allow {
    pub metrics: BTreeSet<String>,
    /// selectors without a metric name (`{job="watch-alive"}`), rendered as `{matchers}`
    pub selectors: BTreeSet<String>,
    pub le_keep: BTreeMap<String, String>,
}

#[derive(Default)]
struct Walk {
    /// metric -> one entry per selector: the `le` pieces, or None when that selector has no `le` matcher
    sels: Vec<(String, Option<Vec<String>>)>,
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

fn selector(vs: &VectorSelector, w: &mut Walk) {
    let mut name = vs.name.clone();
    let mut le: Option<Vec<String>> = None;
    for m in &vs.matchers.matchers {
        if m.name == "__name__" && matches!(m.op, MatchOp::Equal) && name.is_none() {
            name = Some(m.value.clone());
        }
        if m.name == "le" {
            match &m.op {
                MatchOp::Equal => le.get_or_insert_with(Vec::new).push(m.value.clone()),
                MatchOp::Re(_) => le
                    .get_or_insert_with(Vec::new)
                    .push(format!("(?:{})", m.value)),
                _ => {}
            }
        }
    }
    match name {
        Some(n) => w.sels.push((n, le)),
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

/// Add one expression's reads. `produced` are recorded names that are not raw series.
pub fn add(
    allow: &mut Allow,
    acc: &mut Vec<(String, Option<Vec<String>>)>,
    expr: &str,
) -> Result<(), String> {
    let ast = parser::parse(expr).map_err(|e| format!("cannot parse PromQL {expr:?}: {e}"))?;
    let mut w = Walk::default();
    walk(&ast, &mut w);
    allow.selectors.extend(w.nameless);
    for (n, le) in w.sels {
        // Series the engine itself writes (ALERTS, recorded names with a colon) are not raw series to forward.
        if matches!(n.as_str(), "ALERTS" | "ALERTS_FOR_STATE") || n.contains(':') {
            continue;
        }
        allow.metrics.insert(n.clone());
        acc.push((n, le));
    }
    Ok(())
}

/// Finish: derive `le_keep`. A bucket metric keeps only the listed `le` values when EVERY selector reading it
/// names some; one selector without `le` needs all buckets.
pub fn finish(mut allow: Allow, acc: Vec<(String, Option<Vec<String>>)>) -> Allow {
    let mut per: BTreeMap<String, Option<BTreeSet<String>>> = BTreeMap::new();
    for (n, le) in acc {
        if !n.ends_with("_bucket") {
            continue;
        }
        let slot = per.entry(n).or_insert_with(|| Some(BTreeSet::new()));
        match (slot.as_mut(), le) {
            (Some(set), Some(v)) => set.extend(v),
            _ => *slot = None,
        }
    }
    for (n, set) in per {
        if let Some(set) = set {
            if !set.is_empty() {
                allow
                    .le_keep
                    .insert(n, set.into_iter().collect::<Vec<_>>().join("|"));
            }
        }
    }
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
    fn one_selector_without_le_keeps_all_buckets() {
        let a = of_exprs([r#"x_bucket{le="1"}"#, "rate(x_bucket[5m])"]).unwrap();
        assert!(a.le_keep.is_empty());
    }

    #[test]
    fn bad_promql_is_an_error() {
        assert!(of_exprs(["sum("]).is_err());
    }
}

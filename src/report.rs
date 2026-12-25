//! Report di sicurezza in HTML (si apre in qualsiasi browser e si può stampare o salvare in PDF).

use crate::model::{Category, Finding, Severity, score};
use crate::tr;
use crate::util::os_description;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// Nasconde parte di email e numeri di telefono nei titoli (il report può essere condiviso).
fn mask(s: &str) -> String {
    s.split(' ')
        .map(|w| {
            if let Some((user, domain)) = w.split_once('@') {
                let keep: String = user.chars().take(2).collect();
                format!("{keep}***@{domain}")
            } else if w.starts_with('+') && w.len() > 7 && w[1..].chars().all(|c| c.is_ascii_digit()) {
                format!("{}*****{}", &w[..4], &w[w.len() - 2..])
            } else {
                w.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn file_name() -> String {
    format!("boxsentry-report-{}.html", chrono::Local::now().format("%Y-%m-%d"))
}

pub fn html(findings: &[&Finding]) -> String {
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
    let host = crate::util::run("hostname", &[]).map(|s| s.trim().to_string()).unwrap_or_default();
    let sc = score(findings);
    let grade_class = if sc >= 85 { "ok" } else if sc >= 60 { "warning" } else { "critical" };
    let grade = if sc >= 85 { tr!("report.grade.good") } else if sc >= 60 { tr!("report.grade.fair") } else { tr!("report.grade.poor") };
    let count = |s: Severity| findings.iter().filter(|f| f.severity == s).count();
    let lang = crate::i18n::current();

    let mut body = String::new();
    // Prima le cose da sistemare, poi il resto, sezione per sezione.
    let todo: Vec<&&Finding> = findings.iter().filter(|f| f.severity >= Severity::Warning).collect();
    body.push_str(&format!("<h2>{}</h2>", esc(&tr!("report.todo"))));
    if todo.is_empty() {
        body.push_str(&format!("<p class=\"good\">{}</p>", esc(&tr!("report.nothing"))));
    } else {
        body.push_str("<ol class=\"todo\">");
        for f in &todo {
            body.push_str(&format!(
                "<li><span class=\"badge {}\">{}</span> <b>{}</b> <span class=\"muted\">· {}</span></li>",
                f.severity.css(),
                esc(&f.severity.label()),
                esc(&mask(&f.title)),
                esc(&f.category.label())
            ));
        }
        body.push_str("</ol>");
    }

    for cat in Category::ALL {
        let mut list: Vec<&&Finding> = findings.iter().filter(|f| f.category == cat).collect();
        if list.is_empty() {
            continue;
        }
        list.sort_by_key(|f| std::cmp::Reverse(f.severity));
        body.push_str(&format!("<h2>{}</h2>", esc(&cat.label())));
        for f in list {
            body.push_str(&format!(
                "<div class=\"finding {}\"><div class=\"head\"><span class=\"badge {}\">{}</span> {}</div>",
                f.severity.css(),
                f.severity.css(),
                esc(&f.severity.label()),
                esc(&mask(&f.title))
            ));
            if !f.detail.is_empty() {
                body.push_str(&format!("<p class=\"detail\">{}</p>", esc(&f.detail)));
            }
            if !f.advice.is_empty() {
                body.push_str(&format!("<p class=\"fix\">{}</p><ul>", esc(&tr!("common.how_to_fix"))));
                for a in &f.advice {
                    body.push_str(&format!("<li>{}</li>", esc(a)));
                }
                body.push_str("</ul>");
            }
            body.push_str("</div>");
        }
    }

    format!(
        r##"<!DOCTYPE html>
<html lang="{lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
  :root {{ --ok:#2ea043; --info:#3884ff; --warning:#e68c14; --critical:#da3633; --muted:#6b7280; }}
  * {{ box-sizing: border-box; }}
  body {{ font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Ubuntu, sans-serif; color:#1f2328; max-width: 920px; margin: 0 auto; padding: 32px 24px; }}
  header {{ display:flex; align-items:center; gap:16px; border-bottom:2px solid #e5e7eb; padding-bottom:16px; }}
  header svg {{ width:56px; height:56px; flex:none; }}
  h1 {{ margin:0; font-size:26px; }}
  h2 {{ margin-top:32px; font-size:20px; border-bottom:1px solid #e5e7eb; padding-bottom:4px; }}
  .meta {{ color:var(--muted); font-size:13px; }}
  .summary {{ display:grid; grid-template-columns: 180px repeat(4, 1fr); gap:12px; margin-top:20px; }}
  .card {{ border:1px solid #e5e7eb; border-radius:10px; padding:12px; text-align:center; }}
  .card .n {{ font-size:28px; font-weight:700; }}
  .score .n {{ font-size:40px; }}
  .ok {{ color:var(--ok); }} .info {{ color:var(--info); }} .warning {{ color:var(--warning); }} .critical {{ color:var(--critical); }}
  .badge {{ display:inline-block; color:#fff; font-size:11px; font-weight:700; border-radius:4px; padding:1px 7px; vertical-align:2px; }}
  .badge.ok {{ background:var(--ok); }} .badge.info {{ background:var(--info); }} .badge.warning {{ background:var(--warning); }} .badge.critical {{ background:var(--critical); }}
  .finding {{ border-left:4px solid #e5e7eb; padding:6px 12px; margin:12px 0; break-inside: avoid; }}
  .finding.ok {{ border-color:var(--ok); }} .finding.info {{ border-color:var(--info); }} .finding.warning {{ border-color:var(--warning); }} .finding.critical {{ border-color:var(--critical); }}
  .finding .head {{ font-weight:600; color:#1f2328; }}
  .detail {{ white-space: pre-wrap; margin:6px 0; color:#374151; }}
  .fix {{ font-weight:600; margin:6px 0 2px; color:#1f2328; }}
  ul {{ margin:2px 0 6px; color:#1f2328; }}
  .todo li {{ margin:4px 0; }}
  .muted {{ color:var(--muted); font-weight:400; }}
  .good {{ color:var(--ok); font-weight:600; }}
  footer {{ margin-top:40px; border-top:1px solid #e5e7eb; padding-top:12px; color:var(--muted); font-size:12px; }}
  @media print {{ body {{ padding:0; }} a {{ color:inherit; }} }}
  @media (max-width: 640px) {{ .summary {{ grid-template-columns: 1fr 1fr; }} }}
</style>
</head>
<body>
<header>
  <svg viewBox="0 0 256 256" aria-hidden="true"><path d="M28 92 H228 V196 A24 24 0 0 1 204 220 H52 A24 24 0 0 1 28 196 Z" fill="#ff8a1f"/><rect x="12" y="34" width="232" height="60" rx="20" fill="#c2410c"/><rect x="107" y="34" width="42" height="60" fill="#ffd2a1"/><path d="M128 108 L170 122 V150 C170 178 152 196 128 205 C104 196 86 178 86 150 V122 Z" fill="#0d1117"/><polyline points="109,153 123,167 148,140" fill="none" stroke="#ff8a1f" stroke-width="12" stroke-linecap="round" stroke-linejoin="round"/></svg>
  <div>
    <h1>{title}</h1>
    <div class="meta">{date_label}: {now} · {host_label}: {host} · {os}</div>
  </div>
</header>
<section class="summary">
  <div class="card score"><div class="n {grade_class}">{sc}</div><div>{score_label}<br><b class="{grade_class}">{grade}</b></div></div>
  <div class="card"><div class="n critical">{c}</div><div>{lc}</div></div>
  <div class="card"><div class="n warning">{w}</div><div>{lw}</div></div>
  <div class="card"><div class="n info">{i}</div><div>{li}</div></div>
  <div class="card"><div class="n ok">{o}</div><div>{lo}</div></div>
</section>
{body}
<footer>{footer} · BoxSentry {version} · <a href="https://github.com/marcogiannini/boxsentry">github.com/marcogiannini/boxsentry</a> · <a href="https://www.marcosbox.com">www.marcosbox.com</a> · <a href="mailto:info@marcosbox.com">info@marcosbox.com</a></footer>
</body>
</html>
"##,
        title = esc(&tr!("report.title")),
        date_label = esc(&tr!("report.date")),
        host_label = esc(&tr!("report.computer")),
        host = esc(&host),
        os = esc(&os_description()),
        score_label = esc(&tr!("report.score")),
        grade = esc(&grade),
        c = count(Severity::Critical),
        w = count(Severity::Warning),
        i = count(Severity::Info),
        o = count(Severity::Ok),
        lc = esc(&Severity::Critical.label()),
        lw = esc(&Severity::Warning.label()),
        li = esc(&Severity::Info.label()),
        lo = esc(&Severity::Ok.label()),
        footer = esc(&tr!("report.footer")),
        version = env!("CARGO_PKG_VERSION"),
    )
}

/// Versione testuale per il terminale (`boxsentry --cli`).
pub fn text(findings: &[&Finding]) -> String {
    let mut out = format!("{} — {}: {}/100\n\n", tr!("report.title"), tr!("report.score"), score(findings));
    for f in findings {
        out.push_str(&format!("[{}] {} — {}\n", f.severity.label(), f.category.label(), f.title));
        for line in f.detail.lines() {
            out.push_str(&format!("    {line}\n"));
        }
        for a in &f.advice {
            out.push_str(&format!("    → {a}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn masking() {
        assert_eq!(mask("mario.rossi@gmail.com compare in 3 data breach"), "ma***@gmail.com compare in 3 data breach");
        assert_eq!(mask("+393331234567 compare"), "+393*****67 compare");
        assert_eq!(mask("<b>"), "<b>");
    }
    #[test]
    fn escaping() {
        assert_eq!(esc("<script>&\""), "&lt;script&gt;&amp;&quot;");
    }
}

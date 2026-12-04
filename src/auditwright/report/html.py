"""Self-contained HTML report: a security-operations style dashboard.

* No JavaScript and no external requests. Interactivity (theme switch, severity
  filters, expandable findings) is pure CSS.
* A strict Content-Security-Policy allows only the inline stylesheet, by hash.
  No inline style attributes are used, so nothing needs 'unsafe-inline';
  charts are SVG with presentation attributes.
* Every value that came from a scanned project is HTML-escaped.
"""

from __future__ import annotations

import base64
import hashlib
import math
from collections import Counter
from html import escape

from ..model import CATEGORIES, RANK, SEVERITIES, Finding, Report, score

OWASP_TOP10 = [
    ("A01", "Broken Access Control"), ("A02", "Cryptographic Failures"), ("A03", "Injection"),
    ("A04", "Insecure Design"), ("A05", "Security Misconfiguration"), ("A06", "Vulnerable Components"),
    ("A07", "Authentication Failures"), ("A08", "Integrity Failures"), ("A09", "Logging Failures"),
    ("A10", "Server-Side Request Forgery"),
]  # fmt: skip
OWASP_LLM = [
    ("LLM01", "Prompt Injection"), ("LLM02", "Sensitive Info Disclosure"), ("LLM03", "Supply Chain"),
    ("LLM04", "Data and Model Poisoning"), ("LLM05", "Improper Output Handling"), ("LLM06", "Excessive Agency"),
    ("LLM07", "System Prompt Leakage"), ("LLM08", "Vector Weaknesses"), ("LLM09", "Misinformation"),
    ("LLM10", "Unbounded Consumption"),
]  # fmt: skip
SURFACES = [
    ("code", "Code"), ("secrets", "Secrets"), ("deps", "Dependencies"), ("supply-chain", "Supply chain"),
    ("config", "Config and IaC"), ("ai", "AI and LLM"), ("unicode", "Hidden text"), ("crypto", "Cryptography"),
    ("pentest", "Live target"),
    ("network", "Network"),
]  # fmt: skip
THREAT = {
    "critical": ("CRITICAL", "Exploitable weaknesses present. Act now."),
    "high": ("HIGH", "Serious weaknesses need prompt fixes."),
    "medium": ("ELEVATED", "Moderate risk. Schedule fixes."),
    "low": ("GUARDED", "Minor issues only."),
    "info": ("CLEAR", "No actionable weaknesses found."),
}

CSS = """
:root{--bg:#070b12;--bg2:#0b111c;--panel:#0f1724;--panel2:#131d2d;--line:#1f2b3d;--fg:#dbe6f3;--muted:#7f8ea3;
--cyan:#22d3ee;--violet:#a78bfa;--green:#34d399;--critical:#ff3d71;--high:#ff6b6b;--medium:#fbbf24;--low:#60a5fa;--info:#94a3b8;
--glow:0 0 0 1px rgba(34,211,238,.12),0 10px 30px -12px rgba(34,211,238,.25)}
#theme:checked~.app{--bg:#f4f7fb;--bg2:#eaf0f7;--panel:#ffffff;--panel2:#f6f9fc;--line:#dbe3ee;--fg:#0f1b2b;--muted:#5b6b80;
--cyan:#0891b2;--violet:#6d28d9;--green:#059669;--critical:#be123c;--high:#dc2626;--medium:#b45309;--low:#2563eb;--info:#64748b;
--glow:0 1px 2px rgba(15,27,43,.06),0 8px 24px -14px rgba(15,27,43,.25)}
*{box-sizing:border-box}html,body{margin:0}body{background:#070b12}
#theme,.flt{position:absolute;opacity:0;pointer-events:none}
.app{min-height:100vh;overflow-x:hidden;background:var(--bg);color:var(--fg);font:14px/1.55 Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;
background-image:linear-gradient(rgba(34,211,238,.035) 1px,transparent 1px),linear-gradient(90deg,rgba(34,211,238,.035) 1px,transparent 1px);background-size:32px 32px}
.wrap{max-width:1240px;margin:0 auto;padding:22px 22px 70px}
.mono,code,pre{font-family:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.top{display:flex;flex-wrap:wrap;align-items:center;gap:10px 14px;justify-content:space-between;border-bottom:1px solid var(--line);padding-bottom:14px}
.brand{display:flex;align-items:center;gap:10px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;font-size:13px}
.brand svg{flex:none}.brand b{color:var(--cyan)}.meta{color:var(--muted);font-size:12px;text-align:right}
.toggle{cursor:pointer;border:1px solid var(--line);border-radius:999px;padding:4px 12px;font-size:12px;color:var(--muted);user-select:none;background:var(--panel)}
.toggle:hover{color:var(--fg);border-color:var(--cyan)}
nav{display:flex;flex-wrap:wrap;gap:6px;margin:14px 0 4px}nav a{color:var(--muted);text-decoration:none;font-size:12px;letter-spacing:.04em;
text-transform:uppercase;border:1px solid var(--line);border-radius:8px;padding:4px 10px;background:var(--panel)}nav a:hover{color:var(--cyan);border-color:var(--cyan)}
h2{font-size:13px;letter-spacing:.14em;text-transform:uppercase;color:var(--muted);margin:30px 0 12px;display:flex;align-items:center;gap:10px}
h2::before{content:"";width:8px;height:8px;border-radius:2px;background:var(--cyan);box-shadow:0 0 12px var(--cyan)}
h3{margin:0 0 10px;font-size:14px}.panel{background:linear-gradient(180deg,var(--panel),var(--panel2));border:1px solid var(--line);border-radius:14px;padding:16px 18px;box-shadow:var(--glow)}
.grid{display:grid;gap:14px}.grid>*,.heat>*{min-width:0}.hero{grid-template-columns:300px 1fr}.g2{grid-template-columns:repeat(auto-fit,minmax(min(340px,100%),1fr))}
.g5{grid-template-columns:repeat(5,minmax(0,1fr))}.g3{grid-template-columns:repeat(auto-fit,minmax(min(190px,100%),1fr))}
@media (max-width:860px){.hero{grid-template-columns:minmax(0,1fr)}.g5{grid-template-columns:repeat(2,minmax(0,1fr))}}
.gauge{display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center}
.gauge .ring-bg{stroke:var(--line)}.gauge .ring{stroke-linecap:round}
.gA .ring,.gB .ring{stroke:var(--green)}.gC .ring{stroke:var(--medium)}.gD .ring,.gF .ring{stroke:var(--critical)}
.gauge .grade{font-size:40px;font-weight:800;fill:var(--fg)}.gauge .sub{font-size:9px;fill:var(--muted);letter-spacing:.08em}
.threat{border-radius:12px;padding:12px 14px;margin-bottom:12px;border:1px solid var(--line);display:flex;align-items:center;gap:12px}
.threat .lvl{font-weight:800;letter-spacing:.16em;font-size:13px;padding:3px 10px;border-radius:6px}
.t-critical .lvl{background:var(--critical);color:#fff;box-shadow:0 0 18px var(--critical);animation:pulse 2s infinite}.t-high .lvl{background:var(--high);color:#fff}
.t-medium .lvl{background:var(--medium);color:#111}.t-low .lvl{background:var(--low);color:#fff}.t-info .lvl{background:var(--green);color:#062}
@keyframes pulse{50%{box-shadow:0 0 4px var(--critical)}}
.kpi{border-radius:12px;padding:12px 14px;background:var(--panel);border:1px solid var(--line);position:relative;overflow:hidden}
.kpi::after{content:"";position:absolute;inset:auto 0 0 0;height:3px}.kpi .n{font-size:30px;font-weight:800;line-height:1.1}.kpi .l{color:var(--muted);font-size:11px;letter-spacing:.12em;text-transform:uppercase}
.k-critical .n{color:var(--critical)}.k-critical::after{background:var(--critical);box-shadow:0 0 14px var(--critical)}.k-high .n{color:var(--high)}.k-high::after{background:var(--high)}
.k-medium .n{color:var(--medium)}.k-medium::after{background:var(--medium)}.k-low .n{color:var(--low)}.k-low::after{background:var(--low)}.k-info .n{color:var(--info)}.k-info::after{background:var(--info)}
.sevbar{margin-top:12px}.sevbar rect.critical,.bars rect.critical{fill:var(--critical)}.sevbar rect.high,.bars rect.high{fill:var(--high)}
.sevbar rect.medium,.bars rect.medium{fill:var(--medium)}.sevbar rect.low,.bars rect.low{fill:var(--low)}.sevbar rect.info,.bars rect.info{fill:var(--info)}
.sevbar rect.track,.bars rect.track{fill:var(--line)}.bars rect.ok{fill:var(--green)}.bars rect.bad{fill:var(--critical)}.bars rect.cy{fill:var(--cyan)}
.surface{display:flex;align-items:center;gap:10px;padding:10px 12px;border:1px solid var(--line);border-radius:10px;background:var(--panel)}
.led{width:10px;height:10px;border-radius:50%;flex:none}.led.critical{background:var(--critical);box-shadow:0 0 10px var(--critical)}.led.high{background:var(--high);box-shadow:0 0 8px var(--high)}
.led.medium{background:var(--medium)}.led.low{background:var(--low)}.led.ok{background:var(--green);box-shadow:0 0 8px var(--green)}.led.off{background:var(--line)}
.surface .c{margin-left:auto;font-weight:700}.surface .s{color:var(--muted);font-size:12px}
.heat{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:8px}.cell{border-radius:10px;padding:9px 10px;border:1px solid var(--line);min-height:70px}
.cell .id{font-size:11px;letter-spacing:.1em;color:var(--muted)}.cell .nm{font-size:11.5px;font-weight:600;line-height:1.25;margin:2px 0 4px;overflow-wrap:break-word;hyphens:auto}.cell .ct{font-weight:800;font-size:18px}
.h0{background:var(--panel)}.h0 .ct{color:var(--muted)}.h1{background:rgba(96,165,250,.12);border-color:rgba(96,165,250,.35)}.h2{background:rgba(251,191,36,.14);border-color:rgba(251,191,36,.4)}
.h3{background:rgba(255,107,107,.16);border-color:rgba(255,107,107,.45)}.h4{background:rgba(255,61,113,.24);border-color:var(--critical);box-shadow:0 0 16px -4px var(--critical)}
@media (max-width:860px){.heat{grid-template-columns:repeat(2,minmax(0,1fr))}}
.fix li{margin:0 0 8px;list-style:none;display:flex;gap:10px;align-items:flex-start}.fix ol{padding:0;margin:0}
.sev{display:inline-block;flex:none;white-space:nowrap;min-width:74px;text-align:center;padding:1px 8px;border-radius:6px;font-size:11px;font-weight:800;letter-spacing:.08em;text-transform:uppercase}
.sev.critical{background:var(--critical);color:#fff}.sev.high{background:var(--high);color:#fff}.sev.medium{background:var(--medium);color:#111}.sev.low{background:var(--low);color:#fff}.sev.info{background:var(--info);color:#fff}
.loc{color:var(--muted);font-size:12px;word-break:break-all}.chip{display:inline-block;border:1px solid var(--line);border-radius:6px;padding:0 7px;font-size:11px;color:var(--muted);margin:2px 4px 0 0}
.filters{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:12px}.filters label{cursor:pointer;border:1px solid var(--line);border-radius:8px;padding:5px 12px;font-size:12px;background:var(--panel);color:var(--muted);user-select:none}
#fa:checked~.filters .la,#fc:checked~.filters .lc,#fh:checked~.filters .lh,#fm:checked~.filters .lm,#fl:checked~.filters .ll{color:var(--fg);border-color:var(--cyan);box-shadow:0 0 0 1px var(--cyan) inset}
#fc:checked~.list .f:not(.critical){display:none}#fh:checked~.list .f:not(.critical):not(.high){display:none}
#fm:checked~.list .f.low,#fm:checked~.list .f.info{display:none}#fl:checked~.list .f.info{display:none}
#fc:checked~.list .cat:not(.has-critical),#fh:checked~.list .cat:not(.has-high){display:none}
.cat{margin-bottom:14px}.cat>h3{display:flex;gap:8px;align-items:center}.cat>h3 span{color:var(--muted);font-weight:500}
details.f{border:1px solid var(--line);border-left:4px solid var(--info);border-radius:10px;margin:0 0 8px;background:var(--panel);overflow:hidden}
details.f.critical{border-left-color:var(--critical)}details.f.high{border-left-color:var(--high)}details.f.medium{border-left-color:var(--medium)}details.f.low{border-left-color:var(--low)}
details.f>summary{cursor:pointer;list-style:none;display:flex;gap:12px;align-items:baseline;padding:10px 12px}details.f>summary::-webkit-details-marker{display:none}
details.f>summary:hover{background:var(--panel2)}details.f[open]>summary{border-bottom:1px solid var(--line)}
.fb{padding:10px 14px 12px}.term{background:#05080e;color:#c9fbe9;border:1px solid var(--line);border-radius:8px;padding:0;margin:8px 0;overflow:hidden}
.term .bar{display:flex;gap:6px;padding:6px 10px;background:#0b1220;border-bottom:1px solid #1a2333}.term .bar i{width:9px;height:9px;border-radius:50%;background:#334155}
.term .bar span{margin-left:8px;color:#7f8ea3;font-size:11px}.term pre{margin:0;padding:10px 12px;white-space:pre-wrap;word-break:break-word;font-size:12.5px}
.term .ln{color:#4b5b72;user-select:none;margin-right:12px}.fixbox{border:1px dashed var(--green);border-radius:8px;padding:8px 10px;margin-top:8px}
.fixbox b{color:var(--green);letter-spacing:.08em;font-size:11px;text-transform:uppercase;margin-right:6px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:11px;text-transform:uppercase;letter-spacing:.1em;color:var(--muted);font-weight:600}.ok{color:var(--green)}.bad{color:var(--critical)}.muted{color:var(--muted)}
.big{font-size:26px;font-weight:800}footer{margin-top:44px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:14px}
.gauge svg{width:min(190px,60vw);height:auto}.meta .mono{word-break:break-all}
details.f>summary>span{min-width:0;overflow-wrap:anywhere}
@media (max-width:600px){.wrap{padding:14px 12px 50px}.top{flex-direction:column;align-items:flex-start}.meta{text-align:left}
.toggle{align-self:flex-start}nav a{padding:3px 8px;font-size:11px}h2{margin-top:22px}.panel{padding:12px 13px;border-radius:12px}
.kpi .n{font-size:24px}.g5{grid-template-columns:repeat(3,minmax(0,1fr))}.heat{grid-template-columns:repeat(2,minmax(0,1fr))}
details.f>summary{flex-wrap:wrap;gap:6px 10px}.sev{min-width:0}.threat{flex-direction:column;align-items:flex-start}.threat>span{min-width:0;overflow-wrap:anywhere}.fix li>span{min-width:0;overflow-wrap:anywhere}
table{display:block;overflow-x:auto;white-space:nowrap}td .loc,td.loc{white-space:normal}.big{font-size:22px}.term pre{font-size:11.5px}}
.attack{border:1px solid rgba(255,61,113,.45);background:rgba(255,61,113,.07);border-radius:8px;padding:8px 10px;margin-top:8px}
.attack b{color:var(--critical);letter-spacing:.08em;font-size:11px;text-transform:uppercase;margin-right:6px}
.chains{display:grid;gap:14px}.chain{border:1px solid var(--line);border-left:4px solid var(--critical);border-radius:12px;padding:14px 16px;
background:linear-gradient(90deg,rgba(255,61,113,.10),transparent 40%),var(--panel)}.chain.high{border-left-color:var(--high)}
.chain h3{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.chain p{margin:6px 0 10px;color:var(--muted)}
.path{display:flex;flex-wrap:wrap;align-items:stretch;gap:8px}.step{flex:1 1 200px;min-width:0;border:1px solid var(--line);border-radius:10px;padding:8px 10px;background:var(--bg2)}
.step .k{font-size:10px;letter-spacing:.14em;color:var(--muted);text-transform:uppercase}.step .t{font-weight:700;margin:2px 0}.step .loc{overflow-wrap:anywhere}
.arrow{align-self:center;color:var(--critical);font-weight:800;font-size:18px}
@media (max-width:600px){.arrow{transform:rotate(90deg);width:100%;text-align:center}}
@media print{.toggle,nav,.filters{display:none}details.f{break-inside:avoid}details.f>.fb{display:block}.app{background:#fff}}
"""


def _e(v: object) -> str:
    return escape(str(v), quote=True)


def _sev(s: str) -> str:
    return f'<span class="sev {_e(s)}">{_e(s)}</span>'


def _hbar(parts: list[tuple[str, float]], total: float, height: int = 12) -> str:
    """Horizontal stacked bar as SVG (no inline styles, so the strict CSP holds)."""
    x = 0.0
    rects = [f'<rect class="track" x="0" y="0" width="1000" height="{height}" rx="{height // 2}"/>']
    for cls, value in parts:
        if value <= 0 or total <= 0:
            continue
        w = max(4.0, value / total * 1000)
        rects.append(f'<rect class="{_e(cls)}" x="{x:.1f}" y="0" width="{w:.1f}" height="{height}"/>')
        x += w
    return f'<svg class="bars" viewBox="0 0 1000 {height}" preserveAspectRatio="none" width="100%" height="{height}" role="img">{"".join(rects)}</svg>'


def _gauge(value: int, grade: str) -> str:
    c = 2 * math.pi * 52
    filled = c * value / 100
    return (
        f'<svg class="g{_e(grade)}" viewBox="0 0 120 120" width="190" height="190" role="img" aria-label="risk score {value} of 100">'
        f'<circle class="ring-bg" cx="60" cy="60" r="52" fill="none" stroke-width="10"/>'
        f'<circle class="ring" cx="60" cy="60" r="52" fill="none" stroke-width="10" transform="rotate(-90 60 60)" stroke-dasharray="{filled:.1f} {c:.1f}"/>'
        f'<text class="grade" x="60" y="62" text-anchor="middle">{_e(grade)}</text>'
        f'<text class="sub" x="60" y="80" text-anchor="middle">{value} / 100</text></svg>'
    )


def _heat(count: int, worst: str | None) -> str:
    if not count:
        return "h0"
    return {"critical": "h4", "high": "h3", "medium": "h2"}.get(worst or "", "h1")


def _snippet(f: Finding) -> str:
    where = f"{f.file}:{f.line}" if f.line else (f.file or "evidence")
    ln = f'<span class="ln">{f.line}</span>' if f.line else ""
    return (
        f'<div class="term"><div class="bar"><i></i><i></i><i></i><span class="mono">{_e(where)}</span></div>'
        f"<pre>{ln}{_e(f.snippet)}</pre></div>"
    )


def _label(f: Finding) -> str:
    """Summary line: the title, plus the package and advisory for dependency findings."""
    x = f.extra if isinstance(f.extra, dict) else {}
    if x.get("package"):
        adv = x.get("cve") or x.get("advisory") or ""
        return f'<b>{_e(x["package"])}</b> <span class="mono">{_e(x.get("version", ""))}</span> <span class="muted">{_e(adv)}</span>'
    return f"<b>{_e(f.title)}</b>"


def render(report: Report, title: str = "Security Assessment") -> str:  # noqa: C901 - one linear page
    counts = report.counts()
    sc = score(report)
    worst = next((s for s in reversed(SEVERITIES) if counts[s] and s != "info"), "info")
    css_hash = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
    by_cat = report.by_category()
    out: list[str] = []
    a = out.append

    a('<!doctype html><html lang="en"><head><meta charset="utf-8">')
    a(
        f"<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'sha256-{css_hash}'; img-src data:; base-uri 'none'; form-action 'none'\">"
    )
    a(
        '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><meta name="color-scheme" content="dark light">'
    )
    a(f"<title>{_e(title)} | {_e(report.target)}</title><style>{CSS}</style></head><body>")
    a('<input type="checkbox" id="theme"><div class="app"><div class="wrap">')

    # header
    a('<div class="top"><div class="brand"><svg width="30" height="30" viewBox="0 0 32 32" aria-hidden="true">'
      '<path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7z" fill="none" stroke="currentColor" stroke-width="2"/>'
      '<path d="m10 16 4 4 8-9" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"/></svg>'
      f'<span><b>Auditwright</b> &middot; {_e(title)}</span></div>'
      f'<div class="meta"><div class="mono">{_e(report.target)}</div><div>{_e(report.finished or report.started)} &middot; v{_e(report.tool_version)}</div></div>'
      '<label class="toggle" for="theme">Light / dark</label></div>')  # fmt: skip
    a('<nav><a href="#overview">Overview</a><a href="#paths">Attack paths</a><a href="#surface">Attack surface</a><a href="#standards">Standards</a><a href="#findings">Findings</a>'
      '<a href="#deps">Dependencies</a><a href="#crypto">Crypto</a><a href="#tests">Tests</a><a href="#web">Live target</a><a href="#network">Network</a><a href="#project">Project</a></nav>')  # fmt: skip

    # overview
    lvl, desc = THREAT[worst]
    a('<h2 id="overview">Threat overview</h2><div class="grid hero">')
    a(f'<div class="panel gauge">{_gauge(sc["score"], sc["grade"])}<div class="muted">Risk grade</div></div><div>')
    a(f'<div class="threat panel t-{_e(worst)}"><span class="lvl">{lvl}</span><span>{_e(desc)} '
      f'<span class="muted">{len(report.findings)} findings across {len(by_cat)} areas &middot; {report.suppressed} suppressed &middot; {report.baseline_matched} in baseline</span></span></div>')  # fmt: skip
    a(
        '<div class="grid g5">'
        + "".join(
            f'<div class="kpi k-{s}"><div class="n">{counts[s]}</div><div class="l">{s}</div></div>'
            for s in reversed(SEVERITIES)
        )
        + "</div>"
    )
    a('<div class="sevbar">' + _hbar([(s, counts[s]) for s in reversed(SEVERITIES)], sum(counts.values())) + "</div>")
    top = [f for f in report.sorted_findings() if RANK[f.severity] >= RANK["high"]][:6]
    a('<div class="panel fix"><h3>Fix first</h3>')
    if top:
        a(
            "<ol>"
            + "".join(
                f'<li>{_sev(f.severity)}<span>{_label(f)}<div class="loc mono">{_e(f.file)}{":" + str(f.line) if f.line else ""}</div></span></li>'
                for f in top
            )
            + "</ol>"
        )
    else:
        a('<p class="ok">No high or critical findings.</p>')
    a("</div></div></div>")
    if report.errors:
        a(
            '<div class="panel"><h3 class="bad">Incomplete checks</h3><ul>'
            + "".join(f"<li>{_e(e)}</li>" for e in report.errors)
            + "</ul></div>"
        )

    # attack paths
    chains = [f for f in report.findings if f.category == "chain"]
    if chains:
        a(f'<h2 id="paths">Attack paths ({len(chains)})</h2><div class="chains">')
        for ch in chains:
            a(f'<div class="chain {_e(ch.severity)}"><h3>{_sev(ch.severity)}{_e(ch.title)}</h3>')
            a(f'<p>{_e(ch.message.split(" Path: ")[0])}</p><div class="path">')
            steps = ch.extra.get("steps", []) if isinstance(ch.extra, dict) else []
            for i, st in enumerate(steps):
                if i:
                    a('<span class="arrow" aria-hidden="true">&rarr;</span>')
                loc = f"{st.get('file', '')}:{st.get('line')}" if st.get("line") else st.get("file", "")
                a(f'<div class="step"><div class="k">{("Entry point" if i == 0 else "Impact" if i == len(steps) - 1 else "Escalation")}</div><div class="t">{_e(st.get("title", ""))}</div>'
                  f'<div class="loc mono">{_e(loc)}</div></div>')  # fmt: skip
            a("</div></div>")
        a("</div>")

    # attack surface
    a('<h2 id="surface">Attack surface</h2><div class="grid g3">')
    ran = set(report.analyzers)
    for key, label in SURFACES:
        items = by_cat.get(key, [])
        analyzer = {"supply-chain": "deps", "ai": "code"}.get(key, key)
        if items:
            w = max(items, key=lambda f: RANK[f.severity]).severity
            led = w if w in ("critical", "high", "medium", "low") else "low"
            status = f"worst: {w}"
        elif analyzer in ran or (key == "supply-chain" and "config" in ran):
            led, status = "ok", "no findings"
        else:
            led, status = "off", "not scanned"
        a(
            f'<div class="surface"><span class="led {led}"></span><div><div>{_e(label)}</div><div class="s">{_e(status)}</div></div><span class="c">{len(items)}</span></div>'
        )
    a("</div>")

    # standards heatmaps
    a('<h2 id="standards">Standards coverage</h2><div class="grid g2">')
    for heading, catalog in (
        ("OWASP Top 10 (2021)", OWASP_TOP10),
        ("OWASP Top 10 for LLM Applications (2025)", OWASP_LLM),
    ):
        a(f'<div class="panel"><h3>{_e(heading)}</h3><div class="heat">')
        for code, name in catalog:
            hits = [f for f in report.findings if f.owasp.startswith(code + ":")]
            w = max((f.severity for f in hits), key=lambda s: RANK[s], default=None)
            a(
                f'<div class="cell {_heat(len(hits), w)}"><div class="id mono">{code}</div><div class="nm">{_e(name)}</div><div class="ct">{len(hits)}</div></div>'
            )
        a("</div></div>")
    a("</div>")
    cwe = Counter(f.cwe for f in report.findings if f.cwe).most_common(10)
    if cwe:
        mx = cwe[0][1]
        a('<div class="panel"><h3>Top weaknesses (CWE)</h3><table><tbody>')
        for k, v in cwe:
            a(f'<tr><td class="mono">{_e(k)}</td><td>{_hbar([("cy", v)], mx, 8)}</td><td>{v}</td></tr>')
        a("</tbody></table></div>")

    # findings
    a(f'<h2 id="findings">Findings ({len(report.findings)})</h2>')
    if not report.findings:
        a('<div class="panel ok">No findings. Nothing to fix.</div>')
    else:
        a('<input class="flt" type="radio" name="flt" id="fa" checked><input class="flt" type="radio" name="flt" id="fc">'
          '<input class="flt" type="radio" name="flt" id="fh"><input class="flt" type="radio" name="flt" id="fm"><input class="flt" type="radio" name="flt" id="fl">'
          f'<div class="filters"><label class="la" for="fa">All {len(report.findings)}</label><label class="lc" for="fc">Critical {counts["critical"]}</label>'
          f'<label class="lh" for="fh">High and above {counts["critical"] + counts["high"]}</label><label class="lm" for="fm">Medium and above</label>'
          '<label class="ll" for="fl">Hide info</label></div><div class="list">')  # fmt: skip
        for cat, items in by_cat.items():
            sevs = {f.severity for f in items}
            flags = " ".join(f"has-{s}" for s in sevs) + (" has-high" if "critical" in sevs else "")
            a(f'<div class="cat {flags}"><h3>{_e(CATEGORIES.get(cat, cat))} <span>{len(items)}</span></h3>')
            for f in items[:2000]:
                loc = f"{f.file}:{f.line}" if f.line else f.file
                a(
                    f'<details class="f {_e(f.severity)}"><summary>{_sev(f.severity)}<span>{_label(f)} <span class="loc mono">{_e(loc)}</span></span></summary><div class="fb">'
                )
                a(f"<div>{_e(f.message)}</div>")
                if f.snippet:
                    a(_snippet(f))
                a(
                    "<div>"
                    + "".join(
                        f'<span class="chip mono">{_e(t)}</span>'
                        for t in (f.rule_id, f.cwe, f.owasp, f"confidence {f.confidence}")
                        if t
                    )
                    + "</div>"
                )
                attack = f.extra.get("attack") if isinstance(f.extra, dict) else None
                if attack:
                    a(f'<div class="attack"><b>How an attacker uses this</b>{_e(attack)}</div>')
                if f.fix:
                    a(f'<div class="fixbox"><b>Fix</b>{_e(f.fix)}</div>')
                url = f.extra.get("url") if isinstance(f.extra, dict) else None
                if url and str(url).startswith("https://"):
                    a(f'<div class="loc mono">advisory: {_e(url)}</div>')
                a("</div></details>")
            if len(items) > 2000:
                a(f'<p class="muted">{len(items) - 2000} more in the JSON report.</p>')
            a("</div>")
        a("</div>")

    # dependencies
    a(f'<h2 id="deps">Dependencies ({len(report.dependencies)})</h2>')
    if report.dependencies:
        vulnerable = [d for d in report.dependencies if d.get("vulns")]
        eco = Counter(d["ecosystem"] for d in report.dependencies)
        a('<div class="grid g2"><div class="panel"><h3>Inventory</h3>')
        a(
            f'<div class="big">{len(report.dependencies)}</div><div class="muted">packages resolved from lockfiles and manifests</div>'
        )
        a(
            _hbar(
                [("bad", len(vulnerable)), ("ok", len(report.dependencies) - len(vulnerable))],
                len(report.dependencies),
                10,
            )
        )
        a(
            f'<p><span class="bad">{len(vulnerable)} vulnerable</span> &middot; '
            + " ".join(f'<span class="chip">{_e(k)} {v}</span>' for k, v in eco.most_common())
            + "</p></div>"
        )
        sev_dep = Counter(v["severity"] for d in vulnerable for v in d["vulns"])
        a(
            '<div class="panel"><h3>Advisories by severity</h3>'
            + _hbar([(s, sev_dep[s]) for s in reversed(SEVERITIES)], sum(sev_dep.values()) or 1, 10)
        )
        a("<p>" + " ".join(f"{_sev(s)} {sev_dep[s]}" for s in reversed(SEVERITIES) if sev_dep[s]) + "</p></div></div>")
        if vulnerable:
            a(
                '<div class="panel"><table><thead><tr><th>Package</th><th>Version</th><th>Advisories</th><th>Fixed in</th></tr></thead><tbody>'
            )
            for d in sorted(vulnerable, key=lambda d: -max(RANK[v["severity"]] for v in d["vulns"]))[:500]:
                adv = " ".join(f'{_sev(v["severity"])} <span class="mono">{_e(v["id"])}</span>' for v in d["vulns"][:6])
                fixed = ", ".join(sorted({x for v in d["vulns"] for x in v.get("fixed", [])}))
                a(
                    f'<tr><td><b>{_e(d["name"])}</b><div class="loc">{_e(d["ecosystem"])} &middot; {_e(d["file"])}</div></td><td class="mono">{_e(d["version"])}</td><td>{adv}</td><td class="mono">{_e(fixed or "none yet")}</td></tr>'
                )
            a("</tbody></table></div>")
    else:
        a('<div class="panel muted">No lockfiles or pinned manifests found.</div>')

    # crypto
    a('<h2 id="crypto">Cryptography and post-quantum readiness</h2>')
    inv = report.crypto_inventory
    if inv:
        vuln = sum(1 for c in inv if c["quantum_vulnerable"])
        pq = sum(1 for c in inv if c["family"].startswith("Post-quantum"))
        a('<div class="grid g2"><div class="panel"><h3>Quantum exposure</h3>')
        a(
            f'<div class="big">{vuln}</div><div class="muted">files using public-key algorithms that a quantum computer breaks (Shor)</div>'
        )
        a(_hbar([("bad", vuln), ("ok", pq), ("cy", len(inv) - vuln - pq)], len(inv), 10))
        a(
            f'<p class="muted">{pq} post-quantum, {len(inv) - vuln - pq} symmetric. Migrate key exchange to ML-KEM (FIPS 203), signatures to ML-DSA / SLH-DSA (FIPS 204/205).</p></div>'
        )
        a('<div class="panel"><table><thead><tr><th>Family</th><th>Quantum-safe</th><th>Where</th></tr></thead><tbody>')
        for c in inv[:200]:
            safe = '<span class="bad">no</span>' if c["quantum_vulnerable"] else '<span class="ok">yes</span>'
            a(
                f'<tr><td>{_e(c["family"])}<div class="loc">{_e(c["use"])}</div></td><td>{safe}</td><td class="loc mono">{_e(c["file"])}:{_e(",".join(map(str, c["lines"][:5])))}</td></tr>'
            )
        a("</tbody></table></div></div>")
    else:
        a('<div class="panel muted">No cryptographic primitives detected in source.</div>')

    # tests
    a('<h2 id="tests">Tests</h2>')
    if report.test_runs:
        a('<div class="grid g2">')
        for run in report.test_runs:
            c = run.counts()
            total = sum(c.values()) or 1
            ok = run.exit_code == 0 and not c["failed"] and not c["error"]
            cov = f" &middot; coverage {run.coverage:.1f}%" if run.coverage is not None else ""
            a(
                f'<div class="panel"><h3>{_e(run.framework)} <span class="{"ok" if ok else "bad"}">{"PASS" if ok else "FAIL"}</span></h3>'
            )
            a(_hbar([("ok", c["passed"]), ("bad", c["failed"] + c["error"]), ("info", c["skipped"])], total, 10))
            a(
                f"<p>{c['passed']} passed &middot; {c['failed']} failed &middot; {c['error']} errors &middot; {c['skipped']} skipped &middot; {run.duration:.1f}s{cov}</p>"
            )
            if run.error:
                a(f'<p class="bad">{_e(run.error)}</p>')
            for t in [t for t in run.cases if t.status in ("failed", "error")][:25]:
                a(
                    f'<details class="f high"><summary>{_sev("failed")}<span class="mono">{_e(t.classname)}::{_e(t.name)}</span></summary><div class="fb"><div class="term"><pre>{_e(t.message[:800])}</pre></div></div></details>'
                )
            a(f'<div class="loc mono">$ {_e(" ".join(run.command))}</div></div>')
        a("</div>")
    else:
        a(
            '<div class="panel muted">Tests were not run. Use <code>auditwright test</code> or <code>auditwright full --run-tests</code>.</div>'
        )

    # live target
    a('<h2 id="web">Live target</h2>')
    if report.pentest:
        a(
            '<div class="panel"><table><tbody>'
            + "".join(f'<tr><th>{_e(k)}</th><td class="mono">{_e(v)}</td></tr>' for k, v in report.pentest.items())
            + "</tbody></table></div>"
        )
    else:
        a(
            '<div class="panel muted">No live target tested. Use <code>auditwright pentest https://your-site --i-am-authorized</code>.</div>'
        )

    # network
    net = report.network
    if net:
        host_ids = {h["host"] for h in net.get("hosts", [])}
        a(f'<h2 id="network">Network ({_e(net.get("live_hosts", 0))} live hosts)</h2>')
        kpis = (("scanned_hosts", "hosts scanned"), ("live_hosts", "live hosts"), ("open_ports", "open ports"),
                ("ports_checked", "ports per host"), ("duration_s", "seconds"))  # fmt: skip
        a(
            '<div class="grid g5">'
            + "".join(
                f'<div class="kpi k-info"><div class="n">{_e(net.get(k, 0))}</div><div class="l">{lbl}</div></div>'
                for k, lbl in kpis
            )
            + "</div>"
        )
        by_host: dict[str, list[Finding]] = {}
        for f in report.findings:
            hid = f.file.split("://")[-1].split(":")[0].rstrip("/")
            if hid in host_ids:
                by_host.setdefault(hid, []).append(f)
        a('<div class="grid g2">')
        for h in net.get("hosts", []):
            hf = by_host.get(h["host"], [])
            worst = max((f.severity for f in hf), key=lambda s: RANK[s], default=None)
            led = worst if worst in ("critical", "high", "medium", "low") else "ok"
            a(
                f'<div class="panel"><h3><span class="led {led}"></span> <span class="mono">{_e(h["host"])}</span> <span class="muted">{len(h["services"])} open</span></h3><table><tbody>'
            )
            for svc in h["services"]:
                a(
                    f'<tr><td class="mono">{_e(svc["port"])}</td><td>{_e(svc["service"])}</td><td class="loc">{_e(svc.get("banner", ""))}</td></tr>'
                )
            a("</tbody></table>")
            for f in sorted(hf, key=lambda x: -RANK[x.severity])[:8]:
                a(f'<div>{_sev(f.severity)} {_e(f.title)} <span class="loc mono">{_e(f.file)}</span></div>')
            a("</div>")
        a("</div>")

    # project
    pinv = report.inventory
    a('<h2 id="project">Project profile</h2><div class="grid g2"><div class="panel"><h3>Languages</h3><table><tbody>')
    langs = list((pinv.get("languages") or {}).items())[:12]
    mx = max((v["lines"] for _, v in langs), default=1) or 1
    for lang, v in langs:
        a(
            f'<tr><td>{_e(lang)}</td><td>{_hbar([("cy", v["lines"])], mx, 8)}</td><td class="mono">{v["lines"]:,}</td></tr>'
        )
    a('</tbody></table></div><div class="panel"><h3>Stack and controls</h3><table><tbody>')
    for label, key in (("Frameworks", "frameworks"), ("AI SDKs", "ai_sdks"), ("Tests", "test_frameworks"), ("CI", "ci"),
                       ("Containers", "containers"), ("Infrastructure", "iac")):  # fmt: skip
        a(f"<tr><th>{label}</th><td>{_e(', '.join(pinv.get(key) or []) or '-')}</td></tr>")
    for k, v in (pinv.get("controls") or {}).items():
        if isinstance(v, list):
            a(f'<tr><th>{_e(k.replace("_", " "))}</th><td class="mono">{_e(", ".join(v) or "none")}</td></tr>')
        else:
            state = '<span class="ok">present</span>' if v else '<span class="bad">missing</span>'
            a(f"<tr><th>{_e(k.replace('_', ' '))}</th><td>{state}</td></tr>")
    a(
        f'<tr><th>Files scanned</th><td class="mono">{_e(pinv.get("files_scanned", 0))}</td></tr></tbody></table></div></div>'
    )

    for note in report.notes:
        a(f'<div class="panel muted">{_e(note)}</div>')
    a('<footer>Static analysis reads source, configuration, lockfiles and optionally git history without running project code. '
      'Python is analysed on its syntax tree with taint tracking; other languages with line rules. Advisories come from OSV.dev. '
      'Automated analysis finds many but not all weaknesses and can report false positives: a clean report is not proof of security. '
      f'Generated by Auditwright {_e(report.tool_version)}.</footer>')  # fmt: skip
    a("</div></div></body></html>")
    return "".join(out)

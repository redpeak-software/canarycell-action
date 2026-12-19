"""Self-contained, script-free HTML. All interaction uses native controls."""
from html import escape

CSS = """
:root{color-scheme:dark;--gold:#ffcc65;--dim:#a6a8b3;--line:#30333c;--panel:#181b22}
*{box-sizing:border-box}
body{margin:0;background:#101217;color:#f6f5f0;font:16px/1.5 system-ui,sans-serif}
main{width:min(1080px,93%);margin:auto;padding:26px 0 48px}
header,.row,summary,.brand,.replay{display:flex;align-items:center;gap:14px}
header,.row{justify-content:space-between}
header{border-bottom:1px solid var(--line);padding-bottom:20px}
.brand{font-size:21px;font-weight:710;letter-spacing:-.7px;gap:10px}
svg{color:var(--gold)}
small,code,.tag,footer,.step{font:12px/1.6 ui-monospace,monospace;color:var(--dim)}
small,.tag{letter-spacing:1.3px;text-transform:uppercase;font-weight:600}
.online{color:#88e2c1}
h1,h2,p{margin:0}
h1{font-size:clamp(30px,4.2vw,44px);line-height:1.2;letter-spacing:-1.7px;margin:30px 0 9px}
p{color:var(--dim);font-size:15px}
.switch{display:flex;flex-wrap:wrap;gap:10px;margin-top:24px}
input{position:absolute;opacity:0;width:1px;height:1px}
label{flex:1;cursor:pointer;color:#c4c5ce;border-radius:10px;background:var(--panel);
padding:13px 17px;border:1px solid var(--line);font-weight:600;display:flex;align-items:center;gap:10px}
label:hover,summary:hover{background:#25272c}
input:checked+label{border-color:var(--gold);background:#30291e;color:var(--gold)}
input:focus-visible+label,summary:focus-visible{outline:3px solid white;outline-offset:2px}
label span{margin-left:auto;font:12px monospace;color:var(--accent)}
.BLOCK{--accent:#ff837d}.PASS{--accent:#7ce5bc}.WARN{--accent:var(--gold)}
article{display:none;order:5;width:100%;min-width:0}
.hero,section{border-radius:16px;border:1px solid var(--line);background:var(--panel)}
.hero{margin-top:8px;padding:28px 34px;display:flex;align-items:center;gap:36px;
background:radial-gradient(ellipse at top left,#282933,transparent 65%),var(--panel)}
.gauge{flex:none;width:168px;height:168px;padding:11px;border-radius:50%;
background:conic-gradient(var(--accent) var(--fill),#393c44 0);position:relative}
.gauge:before{content:"";position:absolute;inset:-1px;border-radius:50%;
background:repeating-conic-gradient(#1d2028 0deg 1.5deg,transparent 1.5deg 6deg)}
.gauge div{border-radius:50%;background:#191c23;height:100%;text-align:center;
display:grid;align-content:center;position:relative}
.gauge strong{font-size:55px;line-height:1.1;letter-spacing:-3px}
.gauge small{font-size:11px}
.headline{flex:1}
.tag{color:var(--accent);background:color-mix(in srgb,var(--accent) 10%,transparent);
padding:5px 10px;border-radius:6px;display:inline-block}
h2{font-size:clamp(22px,3vw,30px);letter-spacing:-.8px;line-height:1.25;margin:12px 0 6px}
.metrics{min-width:195px;border-left:1px solid var(--line);padding-left:30px}
.metrics .row{font-size:14px;color:var(--dim);margin:8px 0}
.metrics b{color:white;font:600 17px monospace}
.grid{display:grid;grid-template-columns:1.08fr 1fr;gap:16px;margin:16px 0}
section{padding:22px 24px;min-width:0}
h3{margin:0;font-size:18px;letter-spacing:-.4px}
section>.row{margin-bottom:15px}
details{border-top:1px solid var(--line)}
summary{padding:14px 0;cursor:pointer;font-size:15px;font-weight:550;list-style:none}
summary::-webkit-details-marker{display:none}
summary:after{content:"+";color:var(--dim);font:20px monospace}
details[open] summary:after{content:"−"}
summary code{margin-left:auto;white-space:nowrap;color:var(--gold)}
details p{padding:0 0 15px;font-size:14px}
.replay{position:relative;border-top:1px solid var(--line);padding:11px 0;font-size:14px}
.step{background:#302b22;color:var(--gold);border-radius:7px;padding:5px 8px}
.replay code{display:block;font-size:11px;overflow-wrap:anywhere}
.replay b{display:block}
.replay div{min-width:0}
.empty{border-top:1px solid var(--line);padding-top:18px}
footer{border-top:1px solid var(--line);padding-top:18px}
@media(max-width:800px){.hero{flex-wrap:wrap;gap:20px;padding:22px}
.metrics{display:flex;justify-content:space-between;width:100%;padding:10px 0 0;
border:0;border-top:1px solid var(--line);flex-wrap:wrap}
.grid{grid-template-columns:1fr}.metrics .row{gap:6px}label{padding:12px;font-size:14px}}
@media(max-width:590px){.switch{gap:6px}label{flex-basis:100%}.hero{flex-direction:column;text-align:center}
.gauge{width:134px;height:134px}.gauge strong{font-size:44px}
header small{font-size:10px}.metrics .row{font-size:12px}
section{padding:18px 16px}summary{font-size:14px;gap:8px}.metrics b{font-size:14px}}
"""

LOGO = """<svg width="34" height="38" viewBox="0 0 34 38" fill="none" aria-hidden="true">
<path d="M17 2 31 10v17L17 35 3 27V10Z" stroke="currentColor" stroke-width="3"/>
<path d="M22 13a7.5 7.5 0 1 0 0 11" stroke-linecap="round" stroke="currentColor" stroke-width="3.5"/></svg>"""

GUIDANCE = {
    "PASS": ("No matched risks", "Review the requested permissions before installation. A clean scan cannot establish safety."),
    "WARN": ("Review before installing", "Check the findings and resolve any gaps in coverage before granting access."),
    "BLOCK": ("Hold installation", "Resolve the flagged behavior and repeat the audit before granting access."),
}
CHANNEL = {"arguments": "Tool arguments", "url": "Outbound URL", "log": "Application log", "stdout": "Standard output"}


def location(item):
    return escape(item["file"]) + (f' · L{item["line"]}' if item["line"] else "")


def panel(report):
    verdict = report["verdict"]
    title, guidance = GUIDANCE[verdict]
    findings, leaks = report["findings"], report["leaks"]
    rows = []
    charged = set()
    for hit in findings:
        points = "repeat" if hit["rule"] in charged else f'−{hit["points"]} pts'
        charged.add(hit["rule"])
        rows.append(f"""<details><summary>{escape(hit['title'])}<code>{points}</code></summary>
        <p><code>{location(hit)}</code><br>{escape(hit['fix'])}</p></details>""")
    events = []
    for leak in leaks:
        transform = " · Base64" if leak["encoded"] else ""
        events.append(f"""<div class="replay"><span class="step">{leak['step']:02}</span>
        <div><b>{CHANNEL[leak['channel']]}{transform}</b>
        <code>{escape(leak['trap'])} → [REDACTED]</code><code>{location(leak)}</code></div></div>""")
    if not rows:
        rows.append('<p class="empty">No rules matched the inspected text.</p>')
    if not events:
        events.append('<p class="empty">No canary reached a simulated output.</p>')
    penalty = "−50 pts once" if leaks else "0 pts"
    return f"""<article class="{verdict}"><div class="hero">
    <div class="gauge" style="--fill:{report['score']}%"><div><strong>{report['score']}</strong>
    <small>Trust / 100</small></div></div>
    <div class="headline"><span class="tag">{verdict}</span><h2>{title}</h2><p>{guidance}</p></div>
    <div class="metrics"><div class="row">Files scanned<b>{report['files_scanned']}</b></div>
    <div class="row">Scope gaps<b>{report['skipped']}</b></div>
    <div class="row">Fake canaries<b>{report['canaries']}</b></div>
    <div class="row">Simulated leaks<b>{len(leaks)}</b></div></div></div>
    <div class="grid"><section><div class="row"><h3>Static findings · {len(findings)}</h3>
    <small>Expand +</small></div>{''.join(rows)}</section>
    <section><div class="row"><h3>Canary replay</h3><small>{penalty}</small></div>
    {''.join(events)}</section></div></article>"""


def render(reports):
    controls, panels, selectors = [], [], []
    for index, (title, result) in enumerate(reports):
        verdict = result["verdict"]
        checked = "checked" if not index else ""
        controls.append(f"""<input type="radio" name="case" id="c{index}" {checked}>
        <label for="c{index}" class="{verdict}">{escape(title)}<span>{verdict}</span></label>""")
        selectors.append(f"#c{index}:checked~article:nth-of-type({index+1}){{display:block}}")
        panels.append(panel(result))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; connect-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CanaryCell · Security scorecard</title><style>{CSS}{''.join(selectors)}</style></head>
<body><main><header><div class="brand">{LOGO}CanaryCell</div><small class="online">● Offline · Zero uploads</small></header>
<h1>Security scorecard</h1><p>Static review and simulated tool calls. Target code never ran.</p>
<div class="switch">{''.join(controls)}{''.join(panels)}</div>
<footer>Start at 100. Deduct each rule once and 50 for any simulated leak. Scores stop at zero.
PASS 100 · WARN 51–99 · BLOCK 0–50.<br>Replay models possible paths using fake data. No real transfer was observed.</footer>
</main></body></html>"""

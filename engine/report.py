"""
Case-file reports from a trace + its analysis: a self-contained HTML page
and (if reportlab is installed) a PDF with the same content.
"""

import datetime
import html

LEVEL_COLORS = {"critical": "#b91c1c", "high": "#dc2626", "medium": "#d97706", "low": "#2563eb", "none": "#6b7280"}


def _e(s):
    return html.escape("" if s is None else str(s))


def _rows(items, cols):
    out = []
    for it in items:
        out.append("<tr>" + "".join("<td>%s</td>" % c(it) for c in cols) + "</tr>")
    return "\n".join(out)


def _flatten_paths(nodes, depth=0):
    out = []
    for n in nodes:
        out.append((depth, n))
        out += _flatten_paths(n.get("children", []), depth + 1)
    return out


def html_report(trace):
    a = trace["analysis"]
    m = trace["meta"]
    env = trace.get("env") or {}
    sc = a["score"]
    color = LEVEL_COLORS.get(sc["level"], "#374151")
    checks = [c for c in a["checks"] if c.get("kind") and c["kind"] != "resolver"]
    parts = []
    parts.append("""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>ShellTrace report: %s</title>
<style>
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#111827;max-width:1000px;margin:32px auto;padding:0 24px;line-height:1.5}
h1{font-size:24px;margin:0} h2{font-size:17px;margin:28px 0 8px;border-bottom:1px solid #e5e7eb;padding-bottom:4px}
.meta{color:#4b5563;font-size:13px} .score{display:inline-block;padding:6px 14px;border-radius:8px;color:#fff;font-weight:700;background:%s}
table{border-collapse:collapse;width:100%%;font-size:13px} td,th{border-bottom:1px solid #e5e7eb;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#f9fafb} code,pre{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px} pre{background:#f3f4f6;padding:12px;border-radius:6px;overflow-x:auto;white-space:pre-wrap}
.muted{color:#6b7280} .tag{display:inline-block;background:#eef2ff;color:#3730a3;border-radius:4px;padding:0 6px;font-size:12px}
</style></head><body>""" % (_e(m.get("sample")), color))
    parts.append("<h1>ShellTrace report: %s</h1>" % _e(m.get("sample")))
    parts.append('<p class="meta">SHA-256 <code>%s</code> · %s bytes · input: %s · emulated on %s (%s) · %s steps · generated %s</p>' % (
        _e(m.get("sha256")), _e(m.get("size")), _e(m.get("input")), _e(m.get("os_label")), _e(m.get("preset")),
        len(trace["steps"]), datetime.datetime.now().strftime("%Y-%m-%d %H:%M")))
    parts.append('<p><span class="score">Risk %s/10 · %s</span></p>' % (sc["value"], sc["level"].upper()))
    parts.append("<h2>Summary</h2><p>%s</p>" % _e(a["summary"]))
    parts.append("<h2>Score breakdown</h2><p class='muted'>%s</p><table><tr><th>Finding</th><th>ATT&amp;CK</th><th>Points</th></tr>%s</table>" % (
        _e(sc["explanation"]), _rows(sc["breakdown"], [lambda p: _e(p["name"]), lambda p: _e(p.get("attack") or "-"),
                                                        lambda p: _e(p["points"])])))
    attr = a.get("attribution") or []
    if attr:
        parts.append("<h2>Family attribution</h2><table><tr><th>Family</th><th>Confidence</th><th>Evidence</th></tr>%s</table>" % _rows(
            attr, [lambda m: "<span class='tag'>%s</span> %s" % (_e(m["kind"]), _e(m["family"])),
                   lambda m: "%s (%.2f)" % (_e(m["label"]), m["confidence"]),
                   lambda m: _e("; ".join(m["evidence"]))]))
    parts.append("<h2>Behaviours (MITRE ATT&amp;CK)</h2><table><tr><th>Technique</th><th>Tactic</th><th>What happened</th><th>Evidence (steps)</th></tr>%s</table>" % _rows(
        a["findings"], [lambda f: "<span class='tag'>%s</span> %s" % (_e(f.get("attack") or "-"), _e(f["name"])),
                        lambda f: _e(f.get("tactic")), lambda f: _e(f["detail"]),
                        lambda f: _e(", ".join(str(x) for x in f["evidence"][:8]))]))
    if checks:
        parts.append("<h2>Environment checks and what they gate</h2><table><tr><th>Step</th><th>Check</th><th>Value came from</th><th>Condition / what flips it</th></tr>%s</table>" % _rows(
            checks, [lambda c: _e(c["step"]), lambda c: _e(c["label"]),
                     lambda c: _e("; ".join(o["text"] for o in c.get("origins", [])[:3])),
                     lambda c: _e(" | ".join(x for x in ((c.get("solve") or {}).get("holds"),
                                                         (c.get("solve") or {}).get("flip")) if x))]))
    if a.get("paths"):
        rows = []
        for depth, n in _flatten_paths(a["paths"]):
            rows.append("<tr><td>%s%s</td><td>%s</td><td>%s</td></tr>" % (
                "&nbsp;&nbsp;&nbsp;&nbsp;" * depth + ("↳ " if depth else ""), _e(n["label"]),
                _e(n["outcome_short"]), _e(", ".join(n.get("new_effects") or []) or "-")))
        parts.append("<h2>Path explorer (checks forced the other way)</h2><table><tr><th>Forced</th><th>Then</th><th>New effects</th></tr>%s</table>" % "".join(rows))
    if a.get("loops"):
        parts.append("<h2>Loops</h2><table><tr><th>Site</th><th>What</th><th>Iterations</th></tr>%s</table>" % _rows(
            a["loops"], [lambda l: "<code>%s</code>" % _e(l["site"]), lambda l: _e(l["label"]), lambda l: _e(l["iterations"])]))
    parts.append("<h2>Indicators</h2><table><tr><th>Type</th><th>Value</th><th>Source</th></tr>%s</table>" % _rows(
        a["iocs"], [lambda i: _e(i["type"]), lambda i: "<code>%s</code>" % _e(i["value"]), lambda i: _e(i["source"])]))
    dec = a.get("strings", {}).get("decoded", [])
    if dec:
        parts.append("<h2>Strings that only exist after decoding</h2><pre>%s</pre>" % _e("\n".join(d["string"] for d in dec[:60])))
    end = []
    for p in env.get("processes", []):
        end.append("process: %s" % (p.get("command_line") or p.get("application")))
    for f in env.get("files_written", []):
        end.append("file: %s (%d bytes, sha256 %s)" % (f["path"], f["size"], f["sha256"]))
    for r in env.get("registry_written", []):
        end.append("registry: %s %s" % (r["key"], r["values"]))
    for n in env.get("network", []):
        end.append("network: %s, %d bytes sent" % (n.get("remote") or n.get("bound"), n.get("sent_bytes", 0)))
    for i in env.get("injections", []):
        end.append("injection: %s %s" % (i["action"], i.get("target") or i.get("address")))
    parts.append("<h2>End state</h2><pre>%s</pre>" % _e("\n".join(end) or "no persistent changes"))
    if trace.get("stages") and len(trace["stages"]) > 1:
        parts.append("<h2>Stages</h2><table><tr><th>#</th><th>Kind</th><th>Entered at step</th><th>Address</th><th>Size</th><th>SHA-256</th></tr>%s</table>" % _rows(
            trace["stages"], [lambda s: _e(s["n"]), lambda s: _e(s["kind"]), lambda s: _e(s["step"]),
                              lambda s: _e(s["address"]), lambda s: _e(s["size"]), lambda s: "<code>%s</code>" % _e(s["sha256"])]))
    apis = [s for s in trace["steps"] if s.get("api") and s["api"].get("kind") == "api"]
    parts.append("<h2>API timeline</h2><table><tr><th>Step</th><th>Call</th><th>Result</th></tr>%s</table>" % "".join(
        "<tr><td>%d</td><td><code>%s</code></td><td>%s</td></tr>" % (trace["steps"].index(s), _e(s["text"][:160]), _e(s["api"].get("detail")))
        for s in apis[:150]))
    if a.get("yara"):
        parts.append("<h2>YARA draft</h2><pre>%s</pre>" % _e(a["yara"]))
    if a.get("sigma"):
        parts.append("<h2>Sigma drafts</h2><pre>%s</pre>" % _e("\n---\n".join(a["sigma"])))
    c = a["confidence"]
    parts.append("<h2>How much of this is emulated vs faked</h2><p>%s steps are marked low-confidence.</p><pre>%s</pre>" % (
        c["low_confidence_steps"], _e("\n".join("%s: %d steps" % kv for kv in c["reasons"].items()) or
                                      "nothing in this run depended on unmodeled APIs")))
    if c.get("unmodeled_apis"):
        parts.append("<p class='muted'>APIs not modeled (returned defaults): %s</p>" % _e(", ".join(
            "%s ×%d" % kv for kv in c["unmodeled_apis"].items())))
    parts.append("<p class='muted'>Generated by ShellTrace. Emulation results; verify before acting on them.</p></body></html>")
    return "\n".join(parts)


def write_html(trace, path):
    with open(path, "w", encoding="utf-8") as f:
        f.write(html_report(trace))
    return path


def write_pdf(trace, path):
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib import colors
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Preformatted
    except ImportError:
        raise RuntimeError("PDF output needs reportlab (pip install reportlab); the HTML report has the same content")
    a = trace["analysis"]
    m = trace["meta"]
    ss = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=ss["BodyText"], fontSize=8.5, leading=11)
    mono = ParagraphStyle("mono", parent=ss["Code"], fontSize=7.5, leading=9)
    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=36, rightMargin=36, topMargin=36, bottomMargin=36,
                            title="ShellTrace report: %s" % m.get("sample"))
    story = []
    P = lambda t, st=small: Paragraph(_e(t), st)
    story.append(Paragraph("ShellTrace report: %s" % _e(m.get("sample")), ss["Title"]))
    story.append(P("SHA-256 %s · %s bytes · %s · %s (%s) · %d steps" % (m.get("sha256"), m.get("size"), m.get("input"),
                                                                       m.get("os_label"), m.get("preset"), len(trace["steps"]))))
    story.append(Spacer(1, 6))
    sc = a["score"]
    story.append(Paragraph("<b>Risk %s/10 (%s)</b>" % (sc["value"], sc["level"].upper()), ss["Heading2"]))
    story.append(P(a["summary"], ss["BodyText"]))

    def table(head, rows, widths):
        data = [[P(h) for h in head]] + [[P(c) for c in r] for r in rows]
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f4f6")),
                               ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d1d5db")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return t
    story.append(Paragraph("Behaviours (MITRE ATT&amp;CK)", ss["Heading2"]))
    story.append(table(["Technique", "What happened", "Points"],
                       [["%s %s" % (f.get("attack") or "-", f["name"]), f["detail"], str(f["weight"])] for f in a["findings"]],
                       [150, 320, 50]))
    checks = [c for c in a["checks"] if c.get("kind") and c["kind"] != "resolver"]
    if checks:
        story.append(Paragraph("Environment checks", ss["Heading2"]))
        story.append(table(["Step", "Check", "Condition / flip"],
                           [[str(c["step"]), c["label"], " | ".join(x for x in ((c.get("solve") or {}).get("holds"),
                                                                              (c.get("solve") or {}).get("flip")) if x)]
                            for c in checks], [40, 180, 300]))
    if a.get("paths"):
        story.append(Paragraph("Path explorer", ss["Heading2"]))
        story.append(table(["Forced", "Then", "New effects"],
                           [[("  " * d) + n["label"], n["outcome_short"], ", ".join(n.get("new_effects") or []) or "-"]
                            for d, n in _flatten_paths(a["paths"])], [190, 190, 140]))
    story.append(Paragraph("Indicators", ss["Heading2"]))
    story.append(table(["Type", "Value"], [[i["type"], i["value"]] for i in a["iocs"][:80]], [110, 410]))
    if a.get("yara"):
        story.append(Paragraph("YARA draft", ss["Heading2"]))
        story.append(Preformatted(a["yara"], mono))
    if a.get("sigma"):
        story.append(Paragraph("Sigma drafts", ss["Heading2"]))
        story.append(Preformatted("\n---\n".join(a["sigma"]), mono))
    doc.build(story)
    return path

"""
One self-contained HTML file: the ShellTrace viewer with a trace inside.
Open it in any browser, no server needed; good for sharing a case.

    python3 -m engine.export_html web/trace.json -o case.html
"""
import argparse
import json
import os

WEB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")


def build(trace):
    def read(n):
        with open(os.path.join(WEB, n), encoding="utf-8") as f:
            return f.read()
    html = read("index.html")
    css = read("style.css")
    data = json.dumps(trace, separators=(",", ":")).replace("</", "<\\/")
    html = html.replace('<link rel="stylesheet" href="style.css">', "<style>\n" + css + "\n</style>")
    js = "<script>window.EMBEDDED_TRACE = " + data + ";</script>\n<script>\n" + read("app.js").replace("</script", "<\\/script") + \
         "\n</script>\n<script>\n" + read("features.js").replace("</script", "<\\/script") + "\n</script>"
    html = html.replace('<script src="app.js"></script>\n<script src="features.js"></script>', js)
    title = "ShellTrace: %s" % (trace.get("meta", {}).get("sample") or "trace")
    return html.replace("<title>ShellTrace: shellcode emulator and timeline debugger</title>", "<title>%s</title>" % title)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Export a trace as a single self-contained HTML viewer.")
    ap.add_argument("trace")
    ap.add_argument("-o", "--out", default=None)
    a = ap.parse_args(argv)
    from .run import read_trace
    o = read_trace(a.trace)
    if o.get("format") == "shelltrace-session":
        o = o["trace"]
    out = a.out or os.path.splitext(a.trace)[0] + ".html"
    with open(out, "w", encoding="utf-8") as f:
        f.write(build(o))
    print("wrote %s (%d KB)" % (out, os.path.getsize(out) // 1024))
    return out


if __name__ == "__main__":
    main()

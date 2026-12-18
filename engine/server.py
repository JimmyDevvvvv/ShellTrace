"""
ShellTrace local server: the web UI plus a live emulator behind it.

    python3 -m engine.server                 # http://127.0.0.1:8765
    python3 -m engine.server --port 9000 --sessions ./sessions

Static mode (just opening web/index.html or a trace exported with
engine.export_html) still works; the server adds what needs the emulator:
upload and run, exact memory at any step (hex view with diffs), forks
(patch-and-rerun / force a branch), replay on another OS/profile with a
behaviour diff, the sample library, and reports.

Binds to 127.0.0.1 only unless --host is given. There is no
authentication: do not expose it on a shared network.
"""

import argparse
import base64
import json
import mimetypes
import os
import secrets
import threading
import time
import traceback
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

from .run import build, parse_patch
from .plugins import load_plugins
from .team import COOKIE

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, "web")
SAMPLES = os.path.join(ROOT, "samples")
SNAP_EVERY = 4000
MAX_UPLOAD = 20 * 1024 * 1024


class Session(object):
    def __init__(self, sid, data, name, opts, patches=(), parent=None, fork_step=None):
        self.id = sid
        self.data = data
        self.name = name
        self.opts = dict(opts)
        self.patches = list(patches)
        self.parent = parent
        self.fork_step = fork_step
        self.lock = threading.Lock()
        self.trace = None
        self.factory = None
        self.snaps = {}

    def run(self, explore=True):
        o = self.opts
        self.trace, self.factory, _ = build(
            self.data, name=self.name, fmt=o.get("format", "auto"), os_name=o.get("os", "win10"),
            preset=o.get("preset", "workstation"), overrides=o.get("overrides") or None,
            max_steps=o.get("max_steps", 300000), entry=o.get("entry"), stream=o.get("stream"),
            patches=self.patches, explore=explore and not self.patches, backend=o.get("backend", "auto"),
            explore_depth=o.get("explore_depth", 3), explore_forks=o.get("explore_forks", 12))
        self.trace["session"] = {"id": self.id, "parent": self.parent, "fork_step": self.fork_step,
                                 "patches": [{"step": s, **p} for s, p in self.patches]}
        return self.trace

    def runner_at(self, n):
        """A runner whose state is 'before step n' (n steps executed).
        Patches at steps < n are replayed; snapshots every SNAP_EVERY steps
        (taken before that step's patches) make later seeks cheap."""
        if self.factory is None:
            self.run(explore=False)
        n = max(0, min(n, len(self.trace["steps"])))
        keys = [k for k in self.snaps if k <= n]
        base = self.snaps[max(keys)].clone(light=True) if keys else self.factory()
        pending = sorted(((st, p) for st, p in self.patches if len(base.steps) <= st < n), key=lambda x: x[0])
        while len(base.steps) < n and not base.done:
            k = len(base.steps)
            while pending and pending[0][0] == k:
                _, p = pending.pop(0)
                if p.get("force_branch"):
                    base.force_other_branch()
                else:
                    base.apply_patch(p)
            if len(base.steps) >= n or base.done:
                break
            k = len(base.steps)
            target = min(n, (k // SNAP_EVERY + 1) * SNAP_EVERY, pending[0][0] if pending else n)
            base.seek(target)
            k2 = len(base.steps)
            if k2 == k:
                break
            if k2 % SNAP_EVERY == 0 and k2 < n and k2 not in self.snaps:
                self.snaps[k2] = base.clone(light=True)
        return base


class Store(object):
    def __init__(self, folder):
        self.dir = folder
        os.makedirs(folder, exist_ok=True)
        self.sessions = {}
        self.lock = threading.Lock()

    def new(self, data, name, opts, patches=(), parent=None, fork_step=None):
        sid = secrets.token_hex(6)
        s = Session(sid, data, name, opts, patches, parent, fork_step)
        s.run(explore=opts.get("explore", True))
        with self.lock:
            self.sessions[sid] = s
        self._persist(s)
        return s

    def _persist(self, s):
        with open(os.path.join(self.dir, s.id + ".bin"), "wb") as f:
            f.write(s.data)
        with open(os.path.join(self.dir, s.id + ".meta.json"), "w") as f:
            json.dump({"name": s.name, "opts": s.opts, "patches": s.patches, "parent": s.parent,
                       "fork_step": s.fork_step, "created": time.time()}, f)
        from .run import write_trace
        write_trace(s.trace, os.path.join(self.dir, s.id + ".trace.json.gz"))

    def get(self, sid):
        if not sid or not all(c in "0123456789abcdef" for c in sid):
            raise KeyError("bad session id")
        with self.lock:
            if sid in self.sessions:
                return self.sessions[sid]
        meta_p = os.path.join(self.dir, sid + ".meta.json")
        if not os.path.exists(meta_p):
            raise KeyError("no such session")
        with open(meta_p) as f:
            meta = json.load(f)
        with open(os.path.join(self.dir, sid + ".bin"), "rb") as f:
            data = f.read()
        s = Session(sid, data, meta["name"], meta["opts"], [tuple(p) for p in meta["patches"]],
                    meta.get("parent"), meta.get("fork_step"))
        from .run import read_trace
        s.trace = read_trace(os.path.join(self.dir, sid + ".trace.json.gz"))
        with self.lock:
            self.sessions[sid] = s
        return s

    def list(self):
        out = []
        for fn in sorted(os.listdir(self.dir)):
            if fn.endswith(".meta.json"):
                with open(os.path.join(self.dir, fn)) as f:
                    m = json.load(f)
                out.append({"id": fn[:-10], "name": m["name"], "opts": m["opts"], "parent": m.get("parent"),
                            "fork_step": m.get("fork_step"), "created": m.get("created")})
        out.sort(key=lambda x: -(x["created"] or 0))
        return out


def hexdump_region(runner, addr, length):
    """Bytes at [addr, addr+length); None where nothing is mapped."""
    from .x86.memory import MemFault
    mem = runner.mem
    out = []
    a = addr
    end = addr + length
    while a < end:
        chunk = min(end - a, 0x1000 - (a & 0xFFF))
        try:
            data = mem.read(a, chunk)
            out.extend(data)
        except MemFault:
            out.extend([None] * chunk)
        a += chunk
    return out


class Handler(BaseHTTPRequestHandler):
    store = None
    users = None          # engine.team.Users or None (no auth)
    comments = None       # engine.team.Comments
    server_version = "ShellTrace"

    # ---- auth
    def _cookie_token(self):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                return v
        return None

    def _identity(self):
        """(name, role). Without --auth everyone is a local admin."""
        if self.users is None:
            return ("local", "admin")
        tok = self._cookie_token() or (self.headers.get("Authorization", "")[7:]
                                       if self.headers.get("Authorization", "").startswith("Bearer ") else None)
        name = self.users.check(tok) if tok else None
        return (name, self.users.role(name)) if name else (None, None)

    def _require(self, role):
        from .team import ROLES
        name, have = self._identity()
        if have is None:
            self._err(401, "sign in required")
            return None
        if ROLES[have] < ROLES[role]:
            self._err(403, "this needs the %s role (you are %s)" % (role, have))
            return None
        return name

    def log_message(self, fmt, *args):
        if os.environ.get("SHELLTRACE_VERBOSE"):
            BaseHTTPRequestHandler.log_message(self, fmt, *args)

    # ---- helpers
    def _send(self, code, body, ctype="application/json", headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, separators=(",", ":")).encode()
        elif isinstance(body, str):
            body = body.encode()
        if len(body) > 256 * 1024 and "gzip" in (self.headers.get("Accept-Encoding") or ""):
            import gzip as _gz
            body = _gz.compress(body, 5)
            headers = dict(headers or {}, **{"Content-Encoding": "gzip"})
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _err(self, code, msg):
        self._send(code, {"error": msg})

    def _json_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_UPLOAD * 2:
            raise ValueError("request too large")
        raw = self.rfile.read(n) if n else b"{}"
        return json.loads(raw.decode() or "{}")

    # ---- routing
    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        try:
            if u.path.startswith("/api/"):
                return self._api_get(u.path[5:], q)
            return self._static(u.path)
        except KeyError as e:
            self._err(404, str(e).strip("'"))
        except Exception as e:
            traceback.print_exc()
            self._err(500, "%s: %s" % (type(e).__name__, e))

    def do_POST(self):
        u = urlparse(self.path)
        ep = u.path[5:] if u.path.startswith("/api/") else ""
        try:
            body = self._json_body()
            if ep == "login":
                return self._login(body)
            if ep == "logout":
                return self._send(200, {"ok": True}, headers={"Set-Cookie": "%s=; Max-Age=0; Path=/" %
                                                              COOKIE})
            if self.users is not None and self.headers.get("X-ShellTrace") != "1":
                return self._err(403, "missing X-ShellTrace header (CSRF guard)")
            need = "analyst" if ep not in ("rule_import", "rule_delete") else "admin"
            if self._require(need) is None:
                return
            return self._api_post(ep, body)
        except KeyError as e:
            self._err(404, str(e).strip("'"))
        except ValueError as e:
            self._err(400, str(e))
        except Exception as e:
            traceback.print_exc()
            self._err(500, "%s: %s" % (type(e).__name__, e))

    def _login(self, b):
        if self.users is None:
            return self._err(400, "this server has no accounts (started without --auth)")
        role = self.users.verify(b.get("user", ""), b.get("password", ""))
        if not role:
            return self._err(401, "wrong user name or password")
        tok = self.users.issue(b["user"])
        self._send(200, {"user": b["user"], "role": role},
                   headers={"Set-Cookie": "%s=%s; HttpOnly; SameSite=Strict; Path=/" %
                            (COOKIE, tok)})

    def _static(self, path):
        if path in ("", "/"):
            path = "/index.html"
        full = os.path.normpath(os.path.join(WEB, path.lstrip("/")))
        if not full.startswith(WEB + os.sep) or not os.path.isfile(full):
            return self._err(404, "not found")
        with open(full, "rb") as f:
            data = f.read()
        self._send(200, data, mimetypes.guess_type(full)[0] or "application/octet-stream")

    def _api_get(self, ep, q):
        st = self.store
        if ep == "health":
            return self._send(200, {"ok": True, "server": True, "auth": self.users is not None})
        if ep == "me":
            name, role = self._identity()
            return self._send(200, {"user": name, "role": role, "auth": self.users is not None})
        if self.users is not None and self._require("viewer") is None:
            return
        if ep == "comments":
            return self._send(200, self.comments.list(q.get("session")))
        if ep == "samples":
            names = sorted(n for n in os.listdir(SAMPLES) if n.endswith(".bin"))
            return self._send(200, names)
        if ep == "sessions":
            return self._send(200, st.list())
        if ep == "trace":
            return self._send(200, st.get(q.get("session")).trace)
        if ep == "mem":
            s = st.get(q.get("session"))
            step = int(q.get("step", "0"))
            addr = int(q.get("addr", "0"), 0)
            length = max(16, min(int(q.get("len", "256")), 4096))
            with s.lock:
                r = s.runner_at(step)
                before = hexdump_region(r, addr, length)
                executed = False
                if not r.done:
                    r.step_once()
                    executed = True
                after = hexdump_region(r, addr, length)
                regs = r.regs_now()
            changed = [i for i, (x, y) in enumerate(zip(before, after)) if x != y]
            return self._send(200, {"addr": "0x%08X" % addr, "len": length, "step": step, "before": before,
                                    "after": after, "changed": changed, "executed": executed, "regs_after": regs,
                                    "region": _region_name(r, addr)})
        if ep == "regions":
            s = st.get(q.get("session"))
            with s.lock:
                r = s.runner_at(int(q.get("step", "0")))
                return self._send(200, _regions(r))
        if ep == "report":
            s = st.get(q.get("session"))
            fmt = q.get("fmt", "html")
            return self._report(s, fmt)
        if ep == "library":
            from .library import Library
            lib = Library(os.environ.get("SHELLTRACE_LIBRARY"))
            if q.get("q"):
                return self._send(200, lib.search(q["q"]))
            if q.get("similar"):
                return self._send(200, lib.similar(st.get(q["similar"]).trace))
            from .library import public
            return self._send(200, [public(e) for e in sorted(lib.entries.values(), key=lambda e: -(e["score"] or 0))])
        if ep == "library/trace":
            from .library import Library
            lib = Library(os.environ.get("SHELLTRACE_LIBRARY"))
            return self._send(200, lib.get_trace(q["key"]))
        return self._err(404, "unknown endpoint")

    def _report(self, s, fmt):
        from . import report
        t = s.trace
        base = (t["meta"].get("sample") or "sample").replace('"', "")
        if fmt == "html":
            return self._send(200, report.html_report(t), "text/html; charset=utf-8")
        if fmt == "pdf":
            import tempfile
            with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tf:
                p = tf.name
            report.write_pdf(t, p)
            with open(p, "rb") as f:
                data = f.read()
            os.remove(p)
            return self._send(200, data, "application/pdf",
                              {"Content-Disposition": 'attachment; filename="%s.report.pdf"' % base})
        if fmt == "yara":
            return self._send(200, t["analysis"]["yara"] or "", "text/plain; charset=utf-8",
                              {"Content-Disposition": 'attachment; filename="%s.yar"' % base})
        if fmt == "sigma":
            return self._send(200, "\n---\n".join(t["analysis"]["sigma"]), "text/plain; charset=utf-8",
                              {"Content-Disposition": 'attachment; filename="%s.sigma.yml"' % base})
        if fmt == "ida":
            from .analysis.ida import annotations
            return self._send(200, annotations(t), "application/json",
                              {"Content-Disposition": 'attachment; filename="%s.ida.json"' % base})
        if fmt == "triage":
            from .triage import build_prompt
            return self._send(200, build_prompt(t), "text/plain; charset=utf-8")
        if fmt == "trace":
            return self._send(200, t, "application/json",
                              {"Content-Disposition": 'attachment; filename="%s.trace.json"' % base})
        return self._err(400, "unknown format")

    def _api_post(self, ep, b):
        st = self.store
        if ep == "run":
            if b.get("sample"):
                name = os.path.basename(b["sample"])
                p = os.path.join(SAMPLES, name)
                if not os.path.isfile(p):
                    raise KeyError("no such sample")
                with open(p, "rb") as f:
                    data = f.read()
            else:
                data = base64.b64decode(b.get("data_b64") or "")
                name = os.path.basename(b.get("name") or "upload.bin")
            if not data:
                raise ValueError("empty sample")
            if len(data) > MAX_UPLOAD:
                raise ValueError("sample larger than 20 MB")
            opts = {k: b[k] for k in ("format", "os", "preset", "overrides", "max_steps", "entry", "stream", "explore", "backend")
                    if b.get(k) is not None}
            s = st.new(data, name, opts)
            return self._send(200, s.trace)
        if ep == "fork":
            parent = st.get(b.get("session"))
            step = int(b["step"])
            if b.get("force"):
                p = {"force_branch": True}
            elif b.get("spec"):
                _, p = parse_patch("%d:%s" % (step, b["spec"]))
            else:
                p = {k: v for k, v in b.get("patch", {}).items()}
                if "mem" in p and isinstance(p["mem"], str):
                    p["mem"] = int(p["mem"], 0)
                if "value" in p and isinstance(p["value"], str):
                    p["value"] = int(p["value"], 0)
                if "eip" in p and isinstance(p["eip"], str):
                    p["eip"] = int(p["eip"], 0)
            opts = dict(parent.opts)
            if b.get("profile"):
                opts.update({k: v for k, v in b["profile"].items() if k in ("os", "preset")})
            s = st.new(parent.data, parent.name, opts, parent.patches + [(step, p)], parent=parent.id, fork_step=step)
            from .diff import diff
            s.trace["fork_diff"] = diff(parent.trace, s.trace, "parent", "fork")
            return self._send(200, s.trace)
        if ep == "replay":
            parent = st.get(b.get("session"))
            opts = dict(parent.opts)
            opts.update({k: v for k, v in b.items() if k in ("os", "preset", "overrides")})
            opts["explore"] = b.get("explore", False)
            s = st.new(parent.data, parent.name, opts, parent.patches, parent=parent.id)
            from .diff import diff
            s.trace["fork_diff"] = diff(parent.trace, s.trace, "%s/%s" % (parent.opts.get("os", "win10"),
                                                                           parent.opts.get("preset", "workstation")),
                                        "%s/%s" % (opts.get("os", "win10"), opts.get("preset", "workstation")))
            return self._send(200, s.trace)
        if ep == "diff":
            from .diff import diff
            a, c = st.get(b["a"]), st.get(b["b"])
            return self._send(200, diff(a.trace, c.trace, a.name, c.name))
        if ep == "reanalyze":
            parent = st.get(b.get("session"))
            opts = dict(parent.opts)
            opts["explore"] = True
            for k in ("explore_depth", "explore_forks"):
                if b.get(k):
                    opts[k] = int(b[k])
            s2 = st.new(parent.data, parent.name, opts, parent.patches, parent=parent.id)
            return self._send(200, s2.trace)
        if ep == "comment":
            name, _ = self._identity()
            c = self.comments.add(b["session"], name or "local", b["step"], b["text"], b.get("kind", "note"))
            return self._send(200, c)
        if ep == "comment/delete":
            name, role = self._identity()
            n = self.comments.delete(b["session"], b["id"], name or "local", role == "admin")
            return self._send(200, {"deleted": n})
        if ep == "library/add":
            from .library import Library
            s = st.get(b.get("session"))
            e = Library(os.environ.get("SHELLTRACE_LIBRARY")).add(s.trace, b.get("tags") or [])
            return self._send(200, {"key": e["key"]})
        return self._err(404, "unknown endpoint")


def _region_name(r, addr):
    try:
        d = r.env.describe_address(addr)
        if d:
            return d
    except Exception:
        pass
    reg = r.mem.region_at(addr)
    if reg is None:
        return "unmapped"
    return "%s (0x%08X, %d bytes)" % (getattr(reg, "name", "region"), reg.base, reg.size)


def _regions(r):
    out = []
    for a in getattr(r.env, "allocations", []):
        out.append({"base": "0x%08X" % a["base"], "size": a["size"], "source": a["source"],
                    "executed": a.get("executed", False)})
    return out


def serve(host="127.0.0.1", port=8765, sessions="sessions", plugins=(), auth=None):
    from .team import Users, Comments
    load_plugins(list(plugins))

    class H(Handler):
        pass
    H.store = Store(os.path.abspath(sessions))
    H.comments = Comments(os.path.join(os.path.abspath(sessions), "comments"))
    H.users = Users(auth) if auth else None
    httpd = ThreadingHTTPServer((host, port), H)
    httpd.shelltrace_authed = auth is not None
    return httpd


def main(argv=None):
    ap = argparse.ArgumentParser(description="ShellTrace local server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--sessions", default=os.path.join(ROOT, "sessions"))
    ap.add_argument("--plugin", action="append", default=[])
    ap.add_argument("--auth", default=None, metavar="USERS.JSON",
                    help="require login; manage accounts with python3 -m engine.team USERS.JSON add ...")
    a = ap.parse_args(argv)
    if a.auth and not os.path.exists(a.auth):
        print("no such users file: %s (create one with: python3 -m engine.team %s add <name> --role admin)"
              % (a.auth, a.auth))
        return
    httpd = serve(a.host, a.port, a.sessions, a.plugin, auth=a.auth)
    print("ShellTrace on http://%s:%d  (Ctrl+C to stop)" % (a.host, a.port))
    if a.auth:
        print("accounts enabled from %s; run it behind TLS (e.g. a reverse proxy) on a shared host." % a.auth)
    elif a.host != "127.0.0.1":
        print("WARNING: no --auth and bound to %s: anyone who can reach this port has full access." % a.host)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

"""
REST API for embedding ShellTrace in a pipeline (SOAR, CAPE-style sandboxes,
a detection CI). Submit a sample, poll the job, fetch the result.

    python3 -m engine.restapi --host 127.0.0.1 --port 8808 --token SECRET --workers 2

Endpoints (JSON; Authorization: Bearer <token> when --token is set):

    GET  /healthz                      -> {"status":"ok","version":...,"queue":N}
    POST /v1/analyze                    submit a sample; body is the raw bytes,
         ?name=&arch=&os=&preset=&explore=0|1&max_steps=
                                        -> 202 {"job":"<id>","status":"queued"}
    GET  /v1/jobs/<id>                  -> {"status":"queued|running|done|error", ...}
                                           done includes the Result summary
    GET  /v1/jobs/<id>/trace           -> the full trace JSON (done jobs)
    GET  /v1/jobs                       -> recent jobs (newest first)

Analysis runs in a bounded worker pool so one big sample does not block the
rest. This is a service for trusted, authenticated callers inside a
pipeline, not a hardened public endpoint; put TLS and network controls in
front of it, and remember every sample is attacker-controlled input.
"""

import argparse
import hmac
import json
import os
import queue
import threading
import time
import uuid
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

from . import __version__

MAX_BODY = 64 * 1024 * 1024


class Jobs(object):
    def __init__(self, workers=2, keep=200):
        self.q = queue.Queue()
        self.jobs = {}
        self.order = []
        self.keep = keep
        self.lock = threading.Lock()
        self.threads = [threading.Thread(target=self._worker, daemon=True) for _ in range(max(1, workers))]
        for t in self.threads:
            t.start()

    def submit(self, data, opts):
        jid = uuid.uuid4().hex[:16]
        rec = {"job": jid, "status": "queued", "submitted": time.time(), "name": opts.get("name"),
               "bytes": len(data)}
        with self.lock:
            self.jobs[jid] = rec
            self.order.append(jid)
            while len(self.order) > self.keep:
                old = self.order.pop(0)
                self.jobs.pop(old, None)
        self.q.put((jid, data, opts))
        return jid

    def get(self, jid):
        with self.lock:
            return self.jobs.get(jid)

    def recent(self, n=50):
        with self.lock:
            return [dict({k: v for k, v in self.jobs[j].items() if k != "trace"}) for j in self.order[-n:][::-1]]

    def depth(self):
        return self.q.qsize()

    def _worker(self):
        from .run import build
        while True:
            jid, data, opts = self.q.get()
            rec = self.get(jid)
            if rec is None:
                continue
            rec["status"], rec["started"] = "running", time.time()
            try:
                trace = build(data, name=opts.get("name", "sample.bin"), fmt=opts.get("fmt", "auto"),
                              arch=opts.get("arch", "auto"), os_name=opts.get("os", "win10"),
                              preset=opts.get("preset", "workstation"),
                              explore=opts.get("explore", False), max_steps=opts.get("max_steps", 300000))[0]
                from . import Result
                r = Result(trace)
                rec.update(r.to_dict())
                rec["trace"] = trace
                rec["status"] = "done"
            except Exception as e:
                rec["status"], rec["error"] = "error", "%s: %s" % (type(e).__name__, e)
            rec["finished"] = time.time()
            self.q.task_done()


class Handler(BaseHTTPRequestHandler):
    jobs = None
    token = None

    def log_message(self, fmt, *a):
        pass

    def _authed(self):
        if not self.token:
            return True
        got = self.headers.get("Authorization", "")
        if got.startswith("Bearer "):
            return hmac.compare_digest(got[7:], self.token)
        return False

    def _send(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/healthz":
            return self._send(200, {"status": "ok", "version": __version__, "queue": self.jobs.depth()})
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        if u.path == "/v1/jobs":
            return self._send(200, {"jobs": self.jobs.recent()})
        parts = u.path.strip("/").split("/")
        if len(parts) >= 3 and parts[0] == "v1" and parts[1] == "jobs":
            rec = self.jobs.get(parts[2])
            if rec is None:
                return self._send(404, {"error": "no such job"})
            if len(parts) == 4 and parts[3] == "trace":
                if rec["status"] != "done":
                    return self._send(409, {"error": "job not done", "status": rec["status"]})
                return self._send(200, rec["trace"])
            return self._send(200, {k: v for k, v in rec.items() if k != "trace"})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        if u.path != "/v1/analyze":
            return self._send(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length", 0))
        if n <= 0 or n > MAX_BODY:
            return self._send(413, {"error": "body must be 1..%d bytes" % MAX_BODY})
        data = self.rfile.read(n)
        q = parse_qs(u.query)
        opts = {"name": q.get("name", ["sample.bin"])[0], "arch": q.get("arch", ["auto"])[0],
                "os": q.get("os", ["win10"])[0], "preset": q.get("preset", ["workstation"])[0],
                "fmt": q.get("format", ["auto"])[0], "explore": q.get("explore", ["0"])[0] in ("1", "true"),
                "max_steps": int(q.get("max_steps", ["300000"])[0])}
        jid = self.jobs.submit(data, opts)
        return self._send(202, {"job": jid, "status": "queued", "poll": "/v1/jobs/" + jid})


def make_server(host, port, token=None, workers=2):
    H = type("H", (Handler,), {"jobs": Jobs(workers=workers), "token": token})
    return ThreadingHTTPServer((host, port), H), H


def main(argv=None):
    ap = argparse.ArgumentParser(description="ShellTrace REST API")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8808)
    ap.add_argument("--token", default=os.environ.get("SHELLTRACE_TOKEN"),
                    help="bearer token required on every call (default: $SHELLTRACE_TOKEN; none = open on localhost)")
    ap.add_argument("--workers", type=int, default=2)
    a = ap.parse_args(argv)
    httpd, _ = make_server(a.host, a.port, token=a.token, workers=a.workers)
    print("ShellTrace REST API on http://%s:%d (%d workers, auth %s)" % (
        a.host, a.port, a.workers, "on" if a.token else "OFF - localhost only"))
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

"""
ShellTrace: a Windows shellcode emulator and triage tool.

Library use (the same engine the CLI drives):

    import engine as shelltrace

    result = shelltrace.analyze_bytes(open("sample.bin", "rb").read())
    print(result.score, result.level)
    for f in result.findings:
        print(f["name"], f["attack"])
    for m in result.attribution:
        print(m["family"], m["confidence"])

    # or straight from a file, with the full trace:
    result = shelltrace.analyze_file("sample.bin", arch="x64")
    trace = result.trace

`analyze_bytes` / `analyze_file` are thin wrappers over engine.run.build; the
Result object exposes the common fields without digging through the trace
dict. For injected-payload following, path exploration and reports, call
engine.run.build / engine.run.main directly.
"""

__version__ = "0.3.0"

__all__ = ["__version__", "analyze_bytes", "analyze_file", "Result", "Runner", "build"]


class Result(object):
    """A friendly view over a ShellTrace trace + analysis."""

    def __init__(self, trace):
        self.trace = trace
        self.analysis = trace.get("analysis") or {}
        self.meta = trace.get("meta", {})
        self.env = trace.get("env") or {}

    @property
    def sha256(self):
        return self.meta.get("sha256")

    @property
    def arch(self):
        return self.meta.get("arch")

    @property
    def score(self):
        return self.analysis.get("score", {}).get("value")

    @property
    def level(self):
        return self.analysis.get("score", {}).get("level")

    @property
    def findings(self):
        return self.analysis.get("findings", [])

    @property
    def techniques(self):
        return self.analysis.get("techniques", [])

    @property
    def attribution(self):
        return self.analysis.get("attribution", [])

    @property
    def iocs(self):
        return self.analysis.get("iocs", {})

    @property
    def summary(self):
        return self.analysis.get("summary")

    @property
    def stop(self):
        return self.trace.get("stop")

    @property
    def trust(self):
        return self.trace.get("trust", {})

    def to_dict(self):
        return {"sha256": self.sha256, "arch": self.arch, "score": self.score, "level": self.level,
                "summary": self.summary, "techniques": self.techniques,
                "findings": [{"id": f["id"], "name": f["name"], "attack": f.get("attack")} for f in self.findings],
                "attribution": self.attribution, "iocs": self.iocs, "stop": self.stop,
                "trust_grade": self.trust.get("grade")}

    def __repr__(self):
        return "<shelltrace.Result %s risk=%s/%s %s>" % (
            (self.sha256 or "?")[:12], self.score, 10, self.level)


def analyze_bytes(data, name="sample.bin", fmt="auto", arch="auto", os_name="win10", preset="workstation",
                  explore=False, analysis=True, max_steps=300000, **kw):
    """Emulate and analyse raw bytes. Returns a Result. explore=False by
    default so one call is cheap; pass explore=True for the path explorer."""
    from .run import build
    trace, _factory, _runner = build(data, name=name, fmt=fmt, arch=arch, os_name=os_name, preset=preset,
                                     explore=explore, analysis=analysis, max_steps=max_steps, **kw)
    return Result(trace)


def analyze_file(path, **kw):
    """Emulate and analyse a file (shellcode, PE, Office doc, pcap)."""
    import os
    with open(path, "rb") as f:
        data = f.read()
    kw.setdefault("name", os.path.basename(path))
    return analyze_bytes(data, **kw)


def __getattr__(name):
    # lazy re-exports so `import engine` stays cheap
    if name in ("Runner", "build"):
        from . import run
        return getattr(run, name) if name == "build" else run.Runner
    raise AttributeError(name)

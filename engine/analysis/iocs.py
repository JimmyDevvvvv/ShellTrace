"""
Indicators of compromise: from API arguments, the fake machine's end
state, and strings that only exist in memory after the sample decoded them.
"""

import re

URL_RE = re.compile(r"\bhttps?://[^\s\"'<>\x00]{3,200}", re.I)
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|"
                       r"online|site|club|me|co|uk|de|tk|cc|pw|su|onion|live|app|dev|cloud|shop)\b", re.I)
REG_RE = re.compile(r"\b(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|SOFTWARE\\|Software\\)[\\\w .{}-]{4,200}", re.I)
PATH_RE = re.compile(r"\b[A-Za-z]:\\[^\s\"'<>|*?\x00]{3,200}|%[A-Za-z]+%\\[^\s\"'<>|*?\x00]{2,200}")
PIPE_RE = re.compile(r"\\\\\.\\pipe\\[\w.-]{2,100}", re.I)
UA_RE = re.compile(r"Mozilla/\d\.\d[^\x00\"]{5,200}")
CMD_RE = re.compile(r"(?i)\b(?:cmd(?:\.exe)?\s+/[ck]|powershell(?:\.exe)?\b|rundll32|regsvr32|mshta|certutil|bitsadmin)[^\x00]{0,200}")

BENIGN_DOMAINS = {"microsoft.com", "windows.com"}


def _add(out, seen, typ, value, source, step=None):
    if not value:
        return
    value = str(value).strip()
    key = (typ, value.lower())
    if key in seen:
        return
    seen.add(key)
    item = {"type": typ, "value": value, "source": source}
    if step is not None:
        item["step"] = step
    out.append(item)


def scan_text(out, seen, text, source, step=None):
    for m in URL_RE.findall(text):
        _add(out, seen, "url", m, source, step)
    for m in IP_RE.findall(text):
        if m.split(":")[0] not in ("0.0.0.0", "127.0.0.1"):
            _add(out, seen, "ip" if ":" not in m else "ip_port", m, source, step)
    for m in DOMAIN_RE.findall(text):
        if m.lower() not in BENIGN_DOMAINS and not re.fullmatch(r"[\d.]+", m):
            _add(out, seen, "domain", m, source, step)
    for m in REG_RE.findall(text):
        _add(out, seen, "registry_key", m, source, step)
    for m in PIPE_RE.findall(text):
        _add(out, seen, "named_pipe", m, source, step)
    for m in UA_RE.findall(text):
        _add(out, seen, "user_agent", m, source, step)
    for m in CMD_RE.findall(text):
        _add(out, seen, "command_line", m, source, step)
    for m in PATH_RE.findall(text):
        _add(out, seen, "file_path", m, source, step)


def extract(ix, env, strings=None):
    out = []
    seen = set()
    for i in ix.api_steps:
        a = ix.steps[i]["api"]
        for io in a.get("iocs", []) or []:
            _add(out, seen, io["type"], io["value"], a["api"], i)
    if env:
        for p in env.get("processes", []):
            _add(out, seen, "command_line", p.get("command_line") or p.get("application"), "process", p.get("step"))
        for f in env.get("files_written", []):
            _add(out, seen, "file_path", f["path"], "file written")
            _add(out, seen, "sha256", f["sha256"], "file written: " + f["path"])
        for r in env.get("registry_written", []):
            for name, val in r["values"].items():
                _add(out, seen, "registry_value", "%s\\%s = %s" % (r["key"], name, val), "registry written")
        for n in env.get("network", []):
            if n.get("remote"):
                _add(out, seen, "ip_port", n["remote"], "socket")
            if n.get("sent"):
                scan_text(out, seen, n["sent"], "network data sent")
        for m in env.get("mutexes", []):
            _add(out, seen, "mutex", m, "mutex")
        for inj in env.get("injections", []):
            if inj.get("sha256"):
                _add(out, seen, "injected_payload_sha256", inj["sha256"], "injection into %s" % inj.get("target"))
    if strings:
        for s in strings.get("decoded", []):
            scan_text(out, seen, s["string"], "decoded string in %s" % s["region"])
    return out

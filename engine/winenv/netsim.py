"""
Simulated network: what the fake Internet answers.

Nothing leaves the machine. The sample's DNS lookups, TCP connections and
HTTP requests are answered from a scenario, so a stager can be fed its next
stage and followed further instead of dead-ending on an empty socket.

Scenario (JSON file passed with --net, or a dict in the profile):

{
  "dns":    {"c2.example.com": "198.51.100.7", "*": "203.0.113.10", "blocked.example": null},
  "tcp":    [{"host": "*", "port": 4444, "frame": "len32", "data_file": "stage.bin"}],
  "accept": [{"port": 4444, "client": "198.51.100.9:50000", "data_hex": "..."}],
  "http":   [{"url": "^https?://c2\\\\.example\\\\.com/.*", "status": 200, "body_file": "stage.bin",
              "headers": {"Content-Type": "application/octet-stream"}}],
  "pcap":   "capture.pcap",          # replay server->client data of recorded flows
  "default": {"dns": "sinkhole", "tcp": "close", "http_status": 404}
}

Data can be given as data_hex / data_b64 / data_file / data_text (and the
same with body_ for HTTP). "frame": "len32" prepends a 4-byte little-endian
length (the Metasploit stager protocol). Relative file paths resolve
against the scenario file's folder.
"""

import base64
import fnmatch
import hashlib
import json
import os
import re


def _fake_ip(name):
    h = hashlib.sha256(name.lower().encode()).digest()
    return "10.%d.%d.%d" % (h[0], h[1], max(h[2], 1))


class NetSim(object):
    def __init__(self, cfg=None, legacy_recv=b"", base_dir="."):
        cfg = dict(cfg or {})
        self.cfg = cfg
        self.base_dir = cfg.get("_base_dir", base_dir)
        self.legacy = legacy_recv or b""
        self.default = dict({"dns": "sinkhole", "tcp": "close", "http_status": 200 if legacy_recv else 404},
                            **cfg.get("default", {}))
        self.dns = cfg.get("dns", {})
        self.tcp_rules = list(cfg.get("tcp", []))
        self.accept_rules = list(cfg.get("accept", []))
        self.http_rules = list(cfg.get("http", []))
        self.log = []
        self.used = set()
        if cfg.get("pcap"):
            self._load_pcap(cfg["pcap"])

    # -- loading -------------------------------------------------------

    def _path(self, p):
        return p if os.path.isabs(p) else os.path.join(self.base_dir, p)

    def _data(self, rule, prefix="data"):
        if rule.get(prefix + "_hex") is not None:
            d = bytes.fromhex(re.sub(r"\s+", "", rule[prefix + "_hex"]))
        elif rule.get(prefix + "_b64") is not None:
            d = base64.b64decode(rule[prefix + "_b64"])
        elif rule.get(prefix + "_file") is not None:
            with open(self._path(rule[prefix + "_file"]), "rb") as f:
                d = f.read()
        elif rule.get(prefix + "_text") is not None:
            d = rule[prefix + "_text"].encode("latin-1")
        elif rule.get("_bytes") is not None:
            d = rule["_bytes"]
        else:
            d = b""
        if rule.get("frame") == "len32":
            d = len(d).to_bytes(4, "little") + d
        elif rule.get("frame") == "msf_rc4":
            # Metasploit rc4 stagers: length XORed with a dword, stage RC4-encrypted
            xk = int.from_bytes(rule.get("xor_key", "XORK").encode("latin-1")[:4], "little")
            d = (len(d) ^ xk).to_bytes(4, "little") + rc4(rule.get("rc4_key", "RC4KeyMetasploit").encode("latin-1"), d)
        return d

    def _load_pcap(self, path):
        from ..inputs import pcap_streams
        with open(self._path(path), "rb") as f:
            streams = pcap_streams(f.read())
        for s in streams:
            ip, port = s["src"].rsplit(":", 1)
            port = int(port)
            data = s["data"]
            if data.startswith(b"HTTP/1."):
                head, _, body = data.partition(b"\r\n\r\n")
                status = int(head.split()[1]) if len(head.split()) > 1 else 200
                self.http_rules.append({"url": ".*", "host_ip": ip, "port": port, "status": status,
                                        "_bytes": body, "from_pcap": True})
            elif port < 49152:            # looks like a server side
                self.tcp_rules.append({"host": ip, "port": port, "_bytes": data, "from_pcap": True,
                                       "fallback_port_only": True})

    # -- DNS -----------------------------------------------------------

    def resolve(self, name):
        n = (name or "").lower().rstrip(".")
        for pat, ip in self.dns.items():
            if pat != "*" and fnmatch.fnmatch(n, pat.lower()):
                self.log.append({"kind": "dns", "name": n, "answer": ip, "rule": pat})
                return ip
        if "*" in self.dns:
            ip = self.dns["*"]
        elif self.default["dns"] == "nxdomain":
            ip = None
        else:
            ip = _fake_ip(n)
        self.log.append({"kind": "dns", "name": n, "answer": ip, "rule": "*" if "*" in self.dns else "default"})
        return ip

    # -- TCP -----------------------------------------------------------

    def tcp(self, ip, port, host=None):
        """Bytes the server sends after the sample connects to ip:port."""
        best = None
        for k, r in enumerate(self.tcp_rules):
            hp = str(r.get("host", "*"))
            pp = r.get("port", "*")
            if pp != "*" and int(pp) != port:
                continue
            if hp == "*" or fnmatch.fnmatch(ip, hp) or (host and fnmatch.fnmatch(host.lower(), hp.lower())):
                best = (k, r)
                break
            if r.get("fallback_port_only") and best is None:
                best = (k, r)
        if best is not None:
            k, r = best
            data = self._data(r)
            self.used.add(("tcp", k))
            self.log.append({"kind": "tcp", "to": "%s:%d" % (ip, port), "served": len(data), "rule": k})
            return data
        self.log.append({"kind": "tcp", "to": "%s:%d" % (ip, port), "served": len(self.legacy), "rule": None})
        return bytes(self.legacy)

    def accept(self, port):
        for k, r in enumerate(self.accept_rules):
            if r.get("port", "*") in ("*", port):
                self.used.add(("accept", k))
                data = self._data(r)
                client = r.get("client", "203.0.113.50:51123")
                self.log.append({"kind": "accept", "port": port, "client": client, "served": len(data), "rule": k})
                return client, data
        self.log.append({"kind": "accept", "port": port, "client": "203.0.113.50:51123", "served": len(self.legacy)})
        return "203.0.113.50:51123", bytes(self.legacy)

    # -- HTTP ----------------------------------------------------------

    def http(self, method, url, host_ip=None):
        """Returns (status, headers, body)."""
        for k, r in enumerate(self.http_rules):
            if r.get("method") and r["method"].upper() != (method or "GET").upper():
                continue
            if r.get("from_pcap"):
                m = urlport(url)
                if host_ip != r.get("host_ip") and m != r.get("port"):
                    continue
            elif not re.search(r.get("url", ".*"), url or ""):
                continue
            body = self._data(r, "body")
            self.used.add(("http", k))
            status = int(r.get("status", 200))
            self.log.append({"kind": "http", "method": method, "url": url, "status": status,
                             "served": len(body), "rule": k})
            return status, r.get("headers", {}), body
        status = int(self.default["http_status"])
        body = bytes(self.legacy) if status == 200 else b""
        self.log.append({"kind": "http", "method": method, "url": url, "status": status, "served": len(body),
                         "rule": None})
        return status, {}, body

    def summary(self):
        return {"log": self.log[:200], "rules": {"tcp": len(self.tcp_rules), "accept": len(self.accept_rules),
                                                  "http": len(self.http_rules), "dns": len(self.dns)}}


def rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = bytearray()
    for b in data:
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(b ^ S[(S[i] + S[j]) & 0xFF])
    return bytes(out)


def urlport(url):
    m = re.match(r"^(\w+)://[^/:]+(?::(\d+))?", url or "")
    if not m:
        return None
    if m.group(2):
        return int(m.group(2))
    return 443 if m.group(1).lower() == "https" else 80


def load_scenario(path_or_dict):
    if path_or_dict is None:
        return None
    if isinstance(path_or_dict, dict):
        return path_or_dict
    with open(path_or_dict) as f:
        cfg = json.load(f)
    cfg["_base_dir"] = os.path.dirname(os.path.abspath(path_or_dict))
    return cfg

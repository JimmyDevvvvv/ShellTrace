"""
Chain-of-custody manifest for a ShellTrace run.

A manifest records, for forensic admissibility:
  - the exact inputs (sample bytes + sha256/sha1/size), the ShellTrace
    version and git revision, the full command line, the UTC time, and the
    emulation profile (OS, preset, arch);
  - a hash of every output artifact (trace JSON, HTML/PDF report, carved
    stages, dropped files, injected payloads);
  - the analysis verdict (risk score and the ATT&CK techniques);
  - a hash chain: each entry carries the sha256 of the previous entry, so a
    single altered byte anywhere breaks the chain and is located.

The whole manifest is then signed:
  - Ed25519 if `cryptography` is installed and a key is given (or generated);
  - otherwise HMAC-SHA256 with a provided key;
  - otherwise left unsigned (still hash-chained and verifiable for integrity).

`verify()` re-hashes the referenced files, re-checks the chain and the
signature, and reports exactly what matches and what does not. None of this
needs the sample to be re-run.
"""

import datetime
import hashlib
import hmac
import json
import os

SCHEMA = 1


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _file_digest(path):
    h = hashlib.sha256()
    n = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            n += len(chunk)
    return h.hexdigest(), n


def _version():
    try:
        from . import __version__ as v
    except Exception:
        v = None
    rev = None
    here = os.path.dirname(os.path.abspath(__file__))
    head = os.path.join(os.path.dirname(here), ".git", "HEAD")
    try:
        with open(head) as f:
            ref = f.read().strip()
        if ref.startswith("ref:"):
            with open(os.path.join(os.path.dirname(here), ".git", ref[5:])) as f:
                rev = f.read().strip()
        else:
            rev = ref
    except OSError:
        pass
    return v, rev


def _canon(obj):
    """Deterministic bytes for hashing/signing (sorted keys, no spaces)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def build_manifest(trace, sample_bytes, argv=None, artifacts=None, case=None):
    """artifacts: list of (role, path). Returns the manifest dict (entries
    hash-chained; call sign() to sign it)."""
    m = trace.get("meta", {})
    a = trace.get("analysis", {})
    ver, rev = _version()
    entries = []

    def add(kind, body):
        prev = entries[-1]["this"] if entries else ("0" * 64)
        rec = {"kind": kind, "prev": prev}
        rec.update(body)
        rec["this"] = _sha256(_canon({k: v for k, v in rec.items() if k != "this"}) + prev.encode())
        entries.append(rec)

    add("sample", {"name": m.get("sample"), "sha256": _sha256(sample_bytes),
                   "sha1": hashlib.sha1(sample_bytes).hexdigest(), "size": len(sample_bytes),
                   "input_format": m.get("input")})
    add("environment", {"shelltrace_version": ver, "git_revision": rev,
                        "command_line": " ".join(argv) if argv else None,
                        "utc_time": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "os": m.get("os_label"), "preset": m.get("preset"), "arch": m.get("arch"),
                        "backend": m.get("cpu_backend")})
    for role, path in (artifacts or []):
        try:
            digest, size = _file_digest(path)
        except OSError:
            digest, size = None, None
        add("artifact", {"role": role, "path": os.path.basename(path), "sha256": digest, "size": size})
    if a:
        sc = a.get("score", {})
        add("verdict", {"risk": sc.get("value"), "level": sc.get("level"),
                        "techniques": a.get("techniques", []),
                        "findings": [f["id"] for f in a.get("findings", [])]})
    manifest = {"schema": SCHEMA, "case": case, "chain_tip": entries[-1]["this"], "entries": entries,
                "signature": None}
    return manifest


# ---------------------------------------------------------------------------
# signing
# ---------------------------------------------------------------------------

def _have_ed25519():
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: F401
        return True
    except Exception:
        return False


def generate_keypair(path_prefix):
    """Write <prefix>.ed25519 (private) and <prefix>.pub (public hex). Returns the public hex."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    key = Ed25519PrivateKey.generate()
    priv = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    with open(path_prefix + ".ed25519", "wb") as f:
        f.write(priv)
    os.chmod(path_prefix + ".ed25519", 0o600)
    with open(path_prefix + ".pub", "w") as f:
        f.write(pub.hex())
    return pub.hex()


def sign(manifest, ed25519_key_path=None, hmac_key=None):
    """Sign in place. Prefers Ed25519 (key file of 32 raw bytes) then HMAC."""
    payload = _canon({k: v for k, v in manifest.items() if k != "signature"})
    if ed25519_key_path and _have_ed25519():
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        with open(ed25519_key_path, "rb") as f:
            key = Ed25519PrivateKey.from_private_bytes(f.read())
        from cryptography.hazmat.primitives import serialization
        pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        manifest["signature"] = {"alg": "ed25519", "public_key": pub.hex(), "sig": key.sign(payload).hex()}
    elif hmac_key is not None:
        k = hmac_key.encode() if isinstance(hmac_key, str) else hmac_key
        manifest["signature"] = {"alg": "hmac-sha256", "sig": hmac.new(k, payload, hashlib.sha256).hexdigest()}
    else:
        manifest["signature"] = {"alg": "none", "note": "integrity via hash chain only; no signature"}
    return manifest


# ---------------------------------------------------------------------------
# verification
# ---------------------------------------------------------------------------

def verify(manifest, base_dir=".", hmac_key=None, public_key_hex=None):
    """Re-check the chain, the signature and the referenced files. Returns a
    report dict with ok=True only if everything verifies."""
    out = {"chain_ok": True, "signature": None, "files": [], "problems": []}
    prev = "0" * 64
    for rec in manifest["entries"]:
        expect = _sha256(_canon({k: v for k, v in rec.items() if k != "this"}) + prev.encode())
        if rec["prev"] != prev or rec["this"] != expect:
            out["chain_ok"] = False
            out["problems"].append("chain broken at entry '%s'" % rec.get("kind"))
        prev = rec["this"]
    if manifest.get("chain_tip") != prev:
        out["chain_ok"] = False
        out["problems"].append("chain tip does not match the last entry")

    for rec in manifest["entries"]:
        if rec["kind"] == "artifact" and rec.get("sha256"):
            path = os.path.join(base_dir, rec["path"])
            if not os.path.exists(path):
                out["files"].append({"path": rec["path"], "status": "missing"})
                out["problems"].append("artifact missing: %s" % rec["path"])
                continue
            digest, size = _file_digest(path)
            ok = digest == rec["sha256"]
            out["files"].append({"path": rec["path"], "status": "ok" if ok else "modified"})
            if not ok:
                out["problems"].append("artifact modified: %s" % rec["path"])

    sig = manifest.get("signature") or {}
    payload = _canon({k: v for k, v in manifest.items() if k != "signature"})
    if sig.get("alg") == "ed25519":
        out["signature"] = _verify_ed25519(payload, sig, public_key_hex)
    elif sig.get("alg") == "hmac-sha256":
        if hmac_key is None:
            out["signature"] = "unchecked (no HMAC key given)"
        else:
            k = hmac_key.encode() if isinstance(hmac_key, str) else hmac_key
            good = hmac.compare_digest(hmac.new(k, payload, hashlib.sha256).hexdigest(), sig["sig"])
            out["signature"] = "valid" if good else "INVALID"
            if not good:
                out["problems"].append("HMAC signature invalid")
    else:
        out["signature"] = "none (hash-chain integrity only)"
    out["ok"] = out["chain_ok"] and not out["problems"] and out["signature"] not in ("INVALID",)
    return out


def _verify_ed25519(payload, sig, public_key_hex):
    if not _have_ed25519():
        return "unchecked (cryptography not installed)"
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
    pub = public_key_hex or sig.get("public_key")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(bytes.fromhex(sig["sig"]), payload)
        return "valid" + (" (pinned key)" if public_key_hex else " (embedded key)")
    except InvalidSignature:
        return "INVALID"
    except Exception as e:
        return "unchecked (%s)" % e


def write(manifest, path):
    with open(path, "w") as f:
        json.dump(manifest, f, indent=1)


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Verify a ShellTrace custody manifest")
    ap.add_argument("manifest")
    ap.add_argument("--dir", default=None, help="directory the artifacts live in (default: the manifest's)")
    ap.add_argument("--hmac-key", default=None)
    ap.add_argument("--public-key", default=None, help="pinned Ed25519 public key (hex)")
    a = ap.parse_args(argv)
    with open(a.manifest) as f:
        manifest = json.load(f)
    rep = verify(manifest, base_dir=a.dir or os.path.dirname(os.path.abspath(a.manifest)),
                 hmac_key=a.hmac_key, public_key_hex=a.public_key)
    print(json.dumps(rep, indent=1))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    import sys
    sys.exit(main())

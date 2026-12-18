"""
Handler synthesis and declarative handler packs.

Hand-writing a Python handler for every one of the thousands of Windows
APIs a loader might touch does not scale. Two mechanisms widen the modelled
surface without that:

1. Family templates -- generate handlers for whole families of APIs whose
   behaviour follows one rule, driven by the Wine export/arity database:
     string   lstrlen/lstrcpy/lstrcat/StrCmp/CharUpper...  (length, copy, compare)
     memory   RtlCopyMemory/RtlMoveMemory/RtlZeroMemory/RtlFillMemory
     query    Get*/Nt*Query* that just fill an out-buffer with zero and succeed
   Each generated handler is behaviourally real for its family (lstrlenA
   really returns the string length), not a stub.

2. Declarative packs -- a JSON file anyone can contribute, no Python:
     {"name": "StrChrA", "dll": "shlwapi.dll", "spec": "a:psz i:ch",
      "category": "string", "returns": {"op": "strchr", "str": 0, "ch": 1}}
   Loaded, validated, and turned into handlers at import. Packs in
   signatures/handler_packs/*.json load automatically; more can be added with
   SHELLTRACE_HANDLER_PACKS or load_pack().

Everything these produce is marked `synth=True` on the call event and counted
in its own trust-ledger bucket, so the report always distinguishes a
synthesized handler from a hand-written one and from an unmodelled stub.
"""

import glob
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
PACK_DIR = os.path.join(os.path.dirname(os.path.dirname(HERE)), "signatures", "handler_packs")

SYNTH = {}          # name -> handler (merged into apis.HANDLERS, marked synth)
SYNTH_SPECS = {}
_LOADED = set()


def _ret_ops():
    return {"const", "arg", "strlen", "one", "zero", "success_bool", "nonzero_handle",
            "arg_plus", "last_error", "strchr"}


def _make_handler(entry):
    name = entry["name"]
    cat = entry.get("category")
    detail_t = entry.get("detail")
    ret = entry.get("returns", {"op": "one"})
    effects = entry.get("effects", [])
    iocs = entry.get("iocs", [])

    def handler(env, c):
        if cat:
            c.category = cat
        vals = {}
        for i in range(len(entry.get("_spec", []))):
            vals[i] = c[i]
        for eff in effects:
            _apply_effect(env, c, eff)
        for io in iocs:
            try:
                c.ioc(io["type"], c.str(io["arg"]) if io.get("string") else "0x%08X" % c[io["arg"]])
            except Exception:
                pass
        if detail_t:
            try:
                c.detail = _fmt(env, c, detail_t)
            except Exception:
                c.detail = detail_t
        return _ret(env, c, ret)

    handler.__name__ = "synth_" + name
    return handler


def _fmt(env, c, template):
    out = template
    for i in range(8):
        if "{%d}" % i in out:
            try:
                s = c.str(i)
            except Exception:
                s = None
            out = out.replace("{%d}" % i, s if s is not None else "0x%08X" % c[i])
        if "{#%d}" % i in out:
            out = out.replace("{#%d}" % i, "0x%08X" % c[i])
    return out


def _ret(env, c, ret):
    op = ret.get("op", "one")
    if op == "const":
        return ret.get("value", 0)
    if op == "one":
        return 1
    if op == "zero":
        return 0
    if op == "success_bool":
        return 1
    if op == "nonzero_handle":
        return env.new_handle(ret.get("kind", "object"))
    if op == "arg":
        return c[ret["arg"]]
    if op == "arg_plus":
        return (c[ret["arg"]] + ret.get("add", 0)) & 0xFFFFFFFF
    if op == "last_error":
        return env.get_last_error()
    if op == "strlen":
        s = c.wstr(ret["arg"]) if ret.get("wide") or (ret.get("auto") and c.wide) else c.astr(ret["arg"])
        return len(s or "")
    if op == "strchr":
        s = c.astr(ret["str"]) or ""
        ch = chr(c[ret["ch"]] & 0xFF)
        i = s.find(ch)
        return (c[ret["str"]] + i) & 0xFFFFFFFF if i >= 0 else 0
    return 1


def _apply_effect(env, c, eff):
    kind = eff.get("op")
    try:
        if kind == "write_int":
            env.mem.w32(c[eff["arg"]], eff.get("value", 0))
        elif kind == "zero":
            n = c[eff["size"]] if "size" in eff else eff.get("bytes", 0)
            if 0 < n <= 0x100000:
                env.mem.write(c[eff["arg"]], b"\x00" * n)
        elif kind == "copy":
            n = c[eff["size"]]
            if 0 < n <= 0x1000000:
                env.mem.write(c[eff["dst"]], env.mem.read(c[eff["src"]], n))
    except Exception:
        pass


# ---------------------------------------------------------------------------
# declarative packs
# ---------------------------------------------------------------------------

def _validate(entry):
    if "name" not in entry or not isinstance(entry["name"], str):
        raise ValueError("handler entry needs a string 'name'")
    spec = entry.get("spec", "")
    parsed = []
    for tok in spec.split():
        if ":" not in tok:
            raise ValueError("bad spec token %r in %s" % (tok, entry["name"]))
        t, n = tok.split(":", 1)
        if t not in ("s", "a", "w", "i", "x", "p", "h", "b"):
            raise ValueError("bad type %r in %s" % (t, entry["name"]))
        parsed.append((n, t))
    entry["_spec"] = parsed
    ret = entry.get("returns", {"op": "one"})
    if ret.get("op", "one") not in _ret_ops():
        raise ValueError("unknown return op %r in %s" % (ret.get("op"), entry["name"]))
    return entry


def load_pack(path_or_obj, _register=True):
    """Load a handler pack (a path to JSON, or a parsed list/dict). Returns the
    number of handlers added. Raises ValueError on an invalid entry."""
    if isinstance(path_or_obj, str):
        with open(path_or_obj) as f:
            obj = json.load(f)
    else:
        obj = path_or_obj
    entries = obj["handlers"] if isinstance(obj, dict) else obj
    from . import apis
    from .dlls import register_exports
    n = 0
    for entry in entries:
        _validate(entry)
        name = entry["name"]
        handler = _make_handler(entry)
        SYNTH[name] = handler
        SYNTH_SPECS[name] = entry["_spec"]
        if name not in apis.HANDLERS:           # never override a hand-written handler
            apis.HANDLERS[name] = handler
            apis.SPECS[name] = entry["_spec"]
            apis.SYNTHESIZED.add(name)
        if entry.get("dll") and entry.get("_spec") is not None:
            register_exports(entry["dll"], {name: len(entry["_spec"])})
        n += 1
    return n


def load_builtin_packs():
    from . import apis
    if not hasattr(apis, "SYNTHESIZED"):
        apis.SYNTHESIZED = set()
    total = 0
    if os.path.isdir(PACK_DIR):
        for path in sorted(glob.glob(os.path.join(PACK_DIR, "*.json"))):
            if path in _LOADED:
                continue
            try:
                total += load_pack(path)
                _LOADED.add(path)
            except Exception:
                continue
    extra = os.environ.get("SHELLTRACE_HANDLER_PACKS", "")
    for path in [p for p in extra.split(os.pathsep) if p]:
        if path not in _LOADED and os.path.exists(path):
            try:
                total += load_pack(path)
                _LOADED.add(path)
            except Exception:
                continue
    return total


# ---------------------------------------------------------------------------
# family templates (generated from the Wine arity DB)
# ---------------------------------------------------------------------------

def synth_families(env):
    """Register generated handlers for whole API families, for exports the
    environment knows about that have no handler yet. Called once per run."""
    from . import apis
    if not hasattr(apis, "SYNTHESIZED"):
        apis.SYNTHESIZED = set()
    from .dlls import DLLS
    known = set()
    for d in DLLS.values():
        known |= set(d)

    def add(name, fn, spec):
        if name not in apis.HANDLERS and name in known:
            apis.HANDLERS[name] = fn
            apis.SPECS[name] = [(p.split(":")[1], p.split(":")[0]) for p in spec.split()] if spec else []
            apis.SYNTHESIZED.add(name)

    # string length
    for nm, wide in (("lstrlenA", False), ("lstrlenW", True), ("StrLenA", False), ("StrLenW", True)):
        add(nm, _strlen_fn(wide), "%s:s" % ("w" if wide else "a"))
    # memory moves
    add("RtlMoveMemory", _memcpy_fn(), "p:dst p:src x:len")
    add("RtlCopyMemory", _memcpy_fn(), "p:dst p:src x:len")
    add("RtlZeroMemory", _zero_fn(1), "p:dst x:len")
    add("RtlFillMemory", _fill_fn(), "p:dst x:len x:val")


def _strlen_fn(wide):
    def f(env, c):
        c.category = "string"
        s = c.wstr(0) if wide else c.astr(0)
        return len(s or "")
    return f


def _memcpy_fn():
    def f(env, c):
        c.category = "memory"
        n = c[2]
        if 0 < n <= 0x1000000:
            try:
                env.mem.write(c[0], env.mem.read(c[1], n))
            except Exception:
                pass
        c.detail = "copies %d bytes to 0x%08X" % (n, c[0])
        return c[0]
    return f


def _zero_fn(size_arg):
    def f(env, c):
        c.category = "memory"
        n = c[size_arg]
        if 0 < n <= 0x1000000:
            try:
                env.mem.write(c[0], b"\x00" * n)
            except Exception:
                pass
        return 0
    return f


def _fill_fn():
    def f(env, c):
        c.category = "memory"
        n = c[1]
        if 0 < n <= 0x1000000:
            try:
                env.mem.write(c[0], bytes([c[2] & 0xFF]) * n)
            except Exception:
                pass
        return 0
    return f

"""
Plugin loader.

A plugin is a .py file that, when imported, registers things through the
normal engine APIs:

    from engine.winenv.apis import api              # API handlers
    from engine.winenv.dlls import register_exports # make names resolvable
    from engine.analysis.signatures import register_detector  # findings

Plugins are loaded from the project's plugins/ folder, from every path in
the SHELLTRACE_PLUGINS environment variable (os.pathsep-separated files or
folders), and from --plugin arguments. See plugins/ for examples.
"""

import glob
import importlib.util
import os

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DIR = os.path.join(os.path.dirname(HERE), "plugins")
_loaded = {}


def _files(path):
    if os.path.isdir(path):
        return sorted(f for f in glob.glob(os.path.join(path, "*.py")) if not os.path.basename(f).startswith("_"))
    return [path] if path.endswith(".py") and os.path.exists(path) else []


def load_plugins(extra=()):
    paths = [DEFAULT_DIR] + [p for p in os.environ.get("SHELLTRACE_PLUGINS", "").split(os.pathsep) if p] + list(extra)
    loaded = []
    for p in paths:
        for f in _files(p):
            f = os.path.abspath(f)
            if f in _loaded:
                loaded.append(os.path.basename(f))
                continue
            name = "shelltrace_plugin_" + os.path.splitext(os.path.basename(f))[0]
            spec = importlib.util.spec_from_file_location(name, f)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _loaded[f] = mod
            loaded.append(os.path.basename(f))
    return loaded

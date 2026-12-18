"""
Multi-analyst support for the ShellTrace server: user accounts with roles,
password login with signed session cookies, and shared step comments.

Enabled with --auth <users.json>. Without it the server stays single-user
on localhost (and says so). The users file is created/edited with the CLI:

    python3 -m engine.team users.json add alice --role admin
    python3 -m engine.team users.json add bob            # role analyst
    python3 -m engine.team users.json passwd alice
    python3 -m engine.team users.json list

Roles:
    viewer   read sessions, library, reports, comments
    analyst  + run / upload / fork / replay / diff / comment / add to library
    admin    + manage the signature ruleset and users

Passwords are stored as PBKDF2-HMAC-SHA256 (200k iterations). Cookies are
HMAC-signed with a server secret kept in the users file. This is ordinary
team access control, not a hardened public service; run it behind TLS.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import time

ROLES = {"viewer": 0, "analyst": 1, "admin": 2}
ITERS = 200_000
COOKIE = "shelltrace_session"


def _h(pw, salt):
    return hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, ITERS)


class Users(object):
    def __init__(self, path):
        self.path = path
        self.data = {"secret": base64.b64encode(secrets.token_bytes(32)).decode(), "users": {}}
        if path and os.path.exists(path):
            with open(path) as f:
                self.data = json.load(f)
        self.secret = base64.b64decode(self.data["secret"])

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.data, f, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def add(self, name, password, role="analyst"):
        if role not in ROLES:
            raise ValueError("role must be one of %s" % ", ".join(ROLES))
        salt = secrets.token_bytes(16)
        self.data["users"][name] = {"salt": base64.b64encode(salt).decode(),
                                    "hash": base64.b64encode(_h(password, salt)).decode(),
                                    "role": role, "created": time.time()}
        self.save()

    def verify(self, name, password):
        u = self.data["users"].get(name)
        if not u:
            return None
        salt = base64.b64decode(u["salt"])
        if hmac.compare_digest(_h(password, salt), base64.b64decode(u["hash"])):
            return u["role"]
        return None

    def role(self, name):
        u = self.data["users"].get(name)
        return u["role"] if u else None

    # -- signed cookie tokens -----------------------------------------

    def issue(self, name, ttl=12 * 3600):
        body = "%s|%d" % (name, int(time.time()) + ttl)
        mac = hmac.new(self.secret, body.encode(), hashlib.sha256).hexdigest()[:32]
        return base64.urlsafe_b64encode(("%s|%s" % (body, mac)).encode()).decode()

    def check(self, token):
        try:
            raw = base64.urlsafe_b64decode(token.encode()).decode()
            name, exp, mac = raw.rsplit("|", 2)
            body = "%s|%s" % (name, exp)
        except Exception:
            return None
        good = hmac.new(self.secret, body.encode(), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(mac, good):
            return None
        if int(exp) < time.time():
            return None
        if name not in self.data["users"]:
            return None
        return name


class Comments(object):
    """Per-session step comments, shared between analysts. One JSON file per session."""

    def __init__(self, folder):
        self.folder = folder
        os.makedirs(folder, exist_ok=True)

    def _path(self, sid):
        if not sid or not all(c in "0123456789abcdef" for c in sid):
            raise KeyError("bad session id")
        return os.path.join(self.folder, sid + ".comments.json")

    def list(self, sid):
        p = self._path(sid)
        if not os.path.exists(p):
            return []
        with open(p) as f:
            return json.load(f)

    def add(self, sid, author, step, text, kind="note"):
        p = self._path(sid)
        items = self.list(sid)
        items.append({"id": secrets.token_hex(4), "author": author, "step": int(step),
                      "text": str(text)[:4000], "kind": kind, "at": time.time()})
        with open(p, "w") as f:
            json.dump(items, f)
        return items[-1]

    def delete(self, sid, cid, author, is_admin):
        items = self.list(sid)
        keep = [c for c in items if not (c["id"] == cid and (is_admin or c["author"] == author))]
        with open(self._path(sid), "w") as f:
            json.dump(keep, f)
        return len(items) - len(keep)


def main(argv=None):
    import argparse
    import getpass
    ap = argparse.ArgumentParser(description="Manage ShellTrace server users")
    ap.add_argument("file")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("add")
    p.add_argument("name")
    p.add_argument("--role", default="analyst", choices=list(ROLES))
    p.add_argument("--password", default=None)
    p = sub.add_parser("passwd")
    p.add_argument("name")
    sub.add_parser("list")
    p = sub.add_parser("role")
    p.add_argument("name")
    p.add_argument("role", choices=list(ROLES))
    p = sub.add_parser("remove")
    p.add_argument("name")
    a = ap.parse_args(argv)
    u = Users(a.file)
    if not os.path.exists(a.file):
        u.save()
    if a.cmd == "add":
        pw = a.password or getpass.getpass("password for %s: " % a.name)
        u.add(a.name, pw, a.role)
        print("added %s (%s)" % (a.name, a.role))
    elif a.cmd == "passwd":
        pw = getpass.getpass("new password for %s: " % a.name)
        role = u.role(a.name) or "analyst"
        u.add(a.name, pw, role)
        print("password updated")
    elif a.cmd == "role":
        if a.name not in u.data["users"]:
            print("no such user")
            return
        u.data["users"][a.name]["role"] = a.role
        u.save()
        print("%s is now %s" % (a.name, a.role))
    elif a.cmd == "remove":
        u.data["users"].pop(a.name, None)
        u.save()
        print("removed")
    else:
        for n, d in sorted(u.data["users"].items()):
            print("%-20s %s" % (n, d["role"]))


if __name__ == "__main__":
    main()

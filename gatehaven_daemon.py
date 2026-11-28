#!/usr/bin/env python3
"""GateHaven daemon - the single owner of all GateHaven state.

One daemon per machine (guarded by a PID lock) holds, in SQLite:
  * policy rules (auto / ask / blocked, argument rules, budgets, profiles)
  * tool pins (anti tool-poisoning hashes) and quarantines
  * the human approval queue (single-use execution claims, TTL)
  * the hash-chained audit journal (this daemon is the ONLY writer)

Gateways and the CLI talk to it over a local IPC socket (Unix socket on
POSIX, loopback TCP on Windows) authenticated by a per-start token stored
in a 0600 file inside a 0700 runtime directory. The daemon also serves
the local approval web page on 127.0.0.1 (URL token + per-action nonce).

Python standard library only. No third-party dependencies.
"""
import hashlib
import json
import os
import re
import secrets
import signal
import socket
import socketserver
import sqlite3
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCHEMA_VERSION = 1
DEFAULT_TTL = 900  # 15 minutes
AUDIT_GENESIS = "gatehaven-genesis"

# --------------------------------------------------------------------------
# Paths & small helpers
# --------------------------------------------------------------------------

def state_home():
    env = os.environ.get("GATEHAVEN_HOME")
    if env:
        return os.path.abspath(os.path.expanduser(env))
    if sys.platform == "darwin":
        base = os.path.expanduser("~/Library/Application Support")
    elif os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~\\AppData\\Local")
    else:
        base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    return os.path.join(base, "gatehaven")


def runtime_dir():
    d = os.path.join(state_home(), "run")
    os.makedirs(d, mode=0o700, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def db_path():
    return os.path.join(state_home(), "gatehaven.db")


def registry_path():
    return os.path.join(state_home(), "servers.json")


def atomic_write(path, data, mode=None):
    tmp = path + ".tmp-%d" % os.getpid()
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(data)
    if mode is not None:
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
    os.replace(tmp, path)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# --------------------------------------------------------------------------
# Secret redaction (audit safety)
# --------------------------------------------------------------------------

_SECRET_KEY = re.compile(r"(token|password|passwd|secret|api[_-]?key|authorization|auth)", re.I)
_SECRET_VAL = [
    re.compile(r"sk-[A-Za-z0-9_\-]{8,}"),
    re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}"),  # JWT
    re.compile(r"(?i)bearer\s+[A-Za-z0-9_\-\.]{8,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"(?i)(password|passwd|token|secret|api[_-]?key)\s*[=:]\s*\S+"),
]


def redact(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if _SECRET_KEY.search(str(k)):
                out[k] = "***"
            else:
                out[k] = redact(v)
        return out
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        s = obj
        for pat in _SECRET_VAL:
            if pat.groups:
                s = pat.sub(lambda m: m.group(1) + "=***", s)
            else:
                s = pat.sub("***", s)
        return s
    return obj


def args_summary(args, sensitive=False):
    if sensitive:
        return {"sha256": hashlib.sha256(canonical(args).encode("utf-8")).hexdigest(),
                "note": "sensitive tool: arguments recorded as hash only"}
    return redact(args)


# --------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------

def connect_db():
    os.makedirs(state_home(), exist_ok=True)
    conn = sqlite3.connect(db_path(), timeout=10, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def init_db(conn):
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
    CREATE TABLE IF NOT EXISTS policy_rules(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        profile TEXT NOT NULL DEFAULT '',
        pattern TEXT NOT NULL,
        action TEXT NOT NULL,
        arg_rules TEXT NOT NULL DEFAULT '[]',
        sensitive INTEGER NOT NULL DEFAULT 0,
        idempotent_read INTEGER NOT NULL DEFAULT 0,
        UNIQUE(profile, pattern));
    CREATE TABLE IF NOT EXISTS server_policy(
        server TEXT NOT NULL, profile TEXT NOT NULL DEFAULT '',
        daily_cap INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(server, profile));
    CREATE TABLE IF NOT EXISTS budgets(
        server TEXT NOT NULL, day TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(server, day));
    CREATE TABLE IF NOT EXISTS pins(
        server TEXT NOT NULL, tool_public TEXT NOT NULL,
        tool_orig TEXT NOT NULL, desc_hash TEXT NOT NULL, schema_hash TEXT NOT NULL,
        full_desc TEXT NOT NULL DEFAULT '', schema_json TEXT NOT NULL DEFAULT '{}',
        state TEXT NOT NULL DEFAULT 'ok',
        pend_desc_hash TEXT, pend_schema_hash TEXT, pend_desc TEXT, pend_schema TEXT,
        pend_orig TEXT,
        PRIMARY KEY(server, tool_public));
    CREATE TABLE IF NOT EXISTS approvals(
        id TEXT PRIMARY KEY, session_id TEXT NOT NULL,
        server TEXT NOT NULL, tool_public TEXT NOT NULL, tool_orig TEXT NOT NULL,
        args_json TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
        created_wall REAL NOT NULL, created_mono REAL NOT NULL, ttl INTEGER NOT NULL,
        exec_token TEXT, result_json TEXT, web_nonce TEXT NOT NULL,
        decided_by TEXT, note TEXT);
    CREATE TABLE IF NOT EXISTS audit(
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
        session TEXT NOT NULL DEFAULT '', server TEXT NOT NULL DEFAULT '',
        tool TEXT NOT NULL DEFAULT '', event TEXT NOT NULL DEFAULT '',
        args_summary TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT '',
        duration_ms INTEGER NOT NULL DEFAULT 0,
        prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
    """)
    conn.execute("INSERT OR IGNORE INTO meta(key,value) VALUES('schema',?)",
                 (str(SCHEMA_VERSION),))
    if conn.execute("SELECT COUNT(*) c FROM policy_rules").fetchone()["c"] == 0:
        seed_policy(conn)
    conn.commit()


READ_VERBS = ("get", "list", "read", "fetch", "search", "describe", "status",
              "echo", "calc", "show", "view", "find", "check", "validate",
              "verify", "navigator", "rules", "approvals", "runs", "schedule")
WRITE_VERBS = ("delete", "remove", "pay", "send", "create", "write", "update",
               "post", "approve", "install", "job", "act", "pack", "forge",
               "mirror", "postmortem")
BLOCK_VERBS = ("drop", "exec", "shell", "eval", "destroy", "wipe")


def suggest_action(tool_name, annotations=None):
    """Heuristic classification suggestion for `gatehaven test`."""
    low = tool_name.lower()
    if annotations and annotations.get("readOnlyHint") is True:
        return "auto"
    tail = low.split("__")[-1].replace("-", "_")
    for v in BLOCK_VERBS:
        if tail.startswith(v):
            return "blocked"
    for v in WRITE_VERBS:
        if tail.startswith(v):
            return "ask"
    for v in READ_VERBS:
        if tail.startswith(v):
            return "auto"
    return "ask"


def seed_policy(conn):
    """Built-in default policy: safe by default, our own products pre-mapped."""
    auto = [
        "demo__echo", "demo__calc", "demo__read_file", "demo__big_output",
        "demo__fail_tool", "demo__ping_me", "demo__progress_tool",
        "demo__env_probe", "demo__odd_name", "demo__crash",
        "demopage__echo", "demopage__calc", "demopage__read_file",
        "demopage__big_output", "demopage__fail_tool", "demopage__ping_me",
        "demopage__progress_tool", "demopage__env_probe", "demopage__odd_name",
        "demopage__crash",
        "clivane__verify", "clivane__registry", "clivane__list",
        "denevane__status", "denevane__rules", "denevane__approvals",
        "denevane__runs", "denevane__schedule",
        "riskritual__list", "riskritual__verify", "riskritual__navigator",
        "skillvane__list", "skillvane__read", "skillvane__selftest",
        "designvane__list", "designvane__validate", "designvane__selftest",
    ]
    ask = [
        "demo__ask_tool", "demopage__ask_tool",
        "clivane__forge", "clivane__mirror",
        "denevane__job",
        "riskritual__postmortem", "riskritual__approve_proposal",
        "skillvane__pack", "designvane__install",
    ]
    blocked = ["demo__blocked_tool", "demopage__blocked_tool"]
    read_jail = json.dumps([{"field": "path", "kind": "path_allow",
                             "dirs": ["{cwd}", "{home}"]}])
    rows = []
    for p in auto:
        rows.append(("", p, "auto", "[]", 0, 1))
    for p in ask:
        rows.append(("", p, "ask", "[]", 0, 0))
    for p in blocked:
        rows.append(("", p, "blocked", "[]", 0, 0))
    rows.append(("", "demo__read_file", "auto", read_jail, 0, 1))
    rows.append(("", "demopage__read_file", "auto", read_jail, 0, 1))
    for r in rows:
        conn.execute(
            "INSERT OR REPLACE INTO policy_rules(profile,pattern,action,arg_rules,"
            "sensitive,idempotent_read) VALUES(?,?,?,?,?,?)", r)


# --------------------------------------------------------------------------
# Policy evaluation
# --------------------------------------------------------------------------

def _pattern_match(pattern, name):
    if pattern.endswith("*"):
        return name.startswith(pattern[:-1])
    return pattern == name  # B19: exact, case-sensitive


def eval_policy(conn, server, tool_public, args, profile, cwd_hint):
    """Deterministic classification. Returns dict with action + metadata."""
    rows = conn.execute("SELECT * FROM policy_rules WHERE profile IN ('',?)",
                        (profile,)).fetchall()
    best = None
    for r in rows:
        if _pattern_match(r["pattern"], tool_public):
            score = (len(r["pattern"]), 1 if r["profile"] == profile and profile else 0)
            if best is None or score > best[0]:
                best = (score, r)
    if best is None:
        action, arg_rules, sensitive, idem = "ask", [], 0, 0
        reason = "no policy rule: default ask (safe by default)"
        rule_pattern = None
    else:
        r = best[1]
        action = r["action"]
        arg_rules = json.loads(r["arg_rules"] or "[]")
        sensitive = bool(r["sensitive"])
        idem = bool(r["idempotent_read"])
        reason = "rule %r -> %s" % (r["pattern"], action)
        rule_pattern = r["pattern"]
    # Argument rules are evaluated BEFORE anything is forwarded (11.2).
    for rule in arg_rules:
        field = rule.get("field", "")
        val = args.get(field) if isinstance(args, dict) else None
        if val is None:
            continue
        if rule.get("kind") == "path_allow":
            raw = str(val)
            cand = raw if os.path.isabs(raw) else os.path.join(cwd_hint or ".", raw)
            resolved = os.path.realpath(cand)
            allowed = []
            for d in rule.get("dirs", []):
                d = d.replace("{cwd}", cwd_hint or "").replace("{home}", state_home())
                allowed.append(os.path.realpath(d))
            if not any(resolved == a or resolved.startswith(a + os.sep) for a in allowed):
                return {"action": "blocked", "reason": "path %r escapes allowed dirs" % raw,
                        "sensitive": sensitive, "idempotent_read": idem,
                        "rule": rule_pattern, "resolved_args": None}
            new_args = dict(args)
            new_args[field] = resolved  # B13: what was checked is what is used
            args = new_args
        elif rule.get("kind") == "deny_regex":
            if re.search(rule.get("pattern", ""), str(val)):
                return {"action": "blocked",
                        "reason": "argument %r matches deny pattern" % field,
                        "sensitive": sensitive, "idempotent_read": idem,
                        "rule": rule_pattern, "resolved_args": None}
    # Daily budget: exceeding the cap downgrades auto -> ask (11.6, B20).
    sp = conn.execute("SELECT daily_cap FROM server_policy WHERE server=? AND "
                      "profile IN ('',?) ORDER BY profile DESC", (server, profile)).fetchone()
    cap = sp["daily_cap"] if sp else 0
    if cap and action == "auto":
        day = time.strftime("%Y-%m-%d")
        b = conn.execute("SELECT count FROM budgets WHERE server=? AND day=?",
                         (server, day)).fetchone()
        if b and b["count"] >= cap:
            action = "ask"
            reason += "; daily budget %d reached -> downgraded to ask" % cap
    return {"action": action, "reason": reason, "sensitive": sensitive,
            "idempotent_read": idem, "rule": rule_pattern, "resolved_args": args}


# --------------------------------------------------------------------------
# Audit (hash chain; daemon is the only writer - B8)
# --------------------------------------------------------------------------

_audit_lock = threading.Lock()


def audit_append(conn, session, server, tool, event, args, status, duration_ms=0,
                 sensitive=False):
    summary = args_summary(args, sensitive) if args is not None else ""
    summary_s = canonical(summary) if summary != "" else ""
    with _audit_lock:
        last = conn.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["hash"] if last else AUDIT_GENESIS
        entry = {"ts": time.time(), "session": session, "server": server,
                 "tool": tool, "event": event, "args": summary_s,
                 "status": status, "duration_ms": int(duration_ms), "prev": prev}
        h = hashlib.sha256(canonical(entry).encode("utf-8")).hexdigest()
        conn.execute(
            "INSERT INTO audit(ts,session,server,tool,event,args_summary,status,"
            "duration_ms,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (entry["ts"], session, server, tool, event, summary_s, status,
             int(duration_ms), prev, h))
        conn.commit()
    return h


def audit_verify(conn):
    prev = AUDIT_GENESIS
    n = 0
    for r in conn.execute("SELECT * FROM audit ORDER BY id ASC"):
        entry = {"ts": r["ts"], "session": r["session"], "server": r["server"],
                 "tool": r["tool"], "event": r["event"], "args": r["args_summary"],
                 "status": r["status"], "duration_ms": r["duration_ms"], "prev": prev}
        h = hashlib.sha256(canonical(entry).encode("utf-8")).hexdigest()
        if h != r["hash"] or r["prev_hash"] != prev:
            return {"ok": False, "checked": n, "broken_at": r["id"]}
        prev = h
        n += 1
    return {"ok": True, "checked": n}


# --------------------------------------------------------------------------
# Approvals (single-use claim - B9; TTL - B12)
# --------------------------------------------------------------------------

def _approval_expired(row):
    now_w = time.time()
    now_m = time.monotonic()
    return now_m > row["created_mono"] + row["ttl"] or \
        now_w > row["created_wall"] + row["ttl"] + 5


def _approval_public(row):
    return {"id": row["id"], "session_id": row["session_id"], "server": row["server"],
            "tool": row["tool_public"], "args": redact(json.loads(row["args_json"])),
            "status": row["status"],
            "age_seconds": round(time.time() - row["created_wall"], 1),
            "ttl": row["ttl"], "note": row["note"]}


def approval_create(conn, session_id, server, tool_public, tool_orig, args, ttl=DEFAULT_TTL):
    aid = "ap_" + secrets.token_hex(6)
    conn.execute(
        "INSERT INTO approvals(id,session_id,server,tool_public,tool_orig,args_json,"
        "status,created_wall,created_mono,ttl,web_nonce) "
        "VALUES(?,?,?,?,?,?,'pending',?,?,?,?)",
        (aid, session_id, server, tool_public, tool_orig, canonical(args),
         time.time(), time.monotonic(), int(ttl), secrets.token_hex(8)))
    conn.commit()
    return aid


def approval_get(conn, aid):
    row = conn.execute("SELECT * FROM approvals WHERE id=?", (aid,)).fetchone()
    if row is None:
        return None
    if row["status"] in ("pending", "approved", "claimed") and _approval_expired(row):
        conn.execute("UPDATE approvals SET status='expired' WHERE id=?", (aid,))
        conn.commit()
        row = conn.execute("SELECT * FROM approvals WHERE id=?", (aid,)).fetchone()
    return row


def approval_decide(conn, aid, decision, always=False, decided_by="cli"):
    row = approval_get(conn, aid)
    if row is None:
        return {"ok": False, "error": "no such approval"}
    if row["status"] != "pending":
        return {"ok": False, "error": "approval is %s" % row["status"]}
    if decision == "approve":
        conn.execute("UPDATE approvals SET status='approved', decided_by=? WHERE id=?",
                     (decided_by, aid))
        if always:
            conn.execute(
                "INSERT OR REPLACE INTO policy_rules(profile,pattern,action,arg_rules,"
                "sensitive,idempotent_read) VALUES('',?, 'auto','[]',0,0)",
                (row["tool_public"],))
        conn.commit()
        return {"ok": True, "status": "approved", "promoted": bool(always)}
    conn.execute("UPDATE approvals SET status='rejected', decided_by=? WHERE id=?",
                 (decided_by, aid))
    conn.commit()
    return {"ok": True, "status": "rejected"}


def approval_claim(conn, aid, session_id):
    """Atomic single-use claim (BEGIN IMMEDIATE). Never executes twice."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute("SELECT * FROM approvals WHERE id=?", (aid,)).fetchone()
        if row is None:
            conn.execute("COMMIT")
            return {"ok": False, "error": "no such approval"}
        if row["session_id"] != session_id:
            conn.execute("COMMIT")
            return {"ok": False, "error": "approval belongs to another session"}
        status = row["status"]
        if status in ("pending", "approved", "claimed") and _approval_expired(row):
            conn.execute("UPDATE approvals SET status='expired' WHERE id=?", (aid,))
            conn.execute("COMMIT")
            return {"ok": False, "status": "expired"}
        if status == "executed":
            conn.execute("COMMIT")
            return {"ok": False, "status": "executed",
                    "result": json.loads(row["result_json"] or "null")}
        if status == "claimed":
            conn.execute("COMMIT")
            return {"ok": False, "status": "claimed"}
        if status != "approved":
            conn.execute("COMMIT")
            return {"ok": False, "status": status}
        token = secrets.token_hex(16)
        conn.execute("UPDATE approvals SET status='claimed', exec_token=? WHERE id=?",
                     (token, aid))
        conn.execute("COMMIT")
        return {"ok": True, "exec_token": token,
                "args": json.loads(row["args_json"]),
                "server": row["server"], "tool_orig": row["tool_orig"],
                "tool_public": row["tool_public"]}
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise


def approval_complete(conn, aid, exec_token, result):
    conn.execute("BEGIN IMMEDIATE")
    row = conn.execute("SELECT * FROM approvals WHERE id=?", (aid,)).fetchone()
    if row is None or row["status"] != "claimed" or row["exec_token"] != exec_token:
        conn.execute("COMMIT")
        return {"ok": False, "error": "claim mismatch"}
    conn.execute("UPDATE approvals SET status='executed', result_json=? WHERE id=?",
                 (canonical(result), aid))
    conn.execute("COMMIT")
    return {"ok": True}


# --------------------------------------------------------------------------
# Pins (anti tool-poisoning)
# --------------------------------------------------------------------------

def _hash(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def pins_sync(conn, server, tools):
    """tools: [{orig, public, desc, schema}]. Returns {public: ok|quarantined}."""
    existing = {r["tool_public"]: r for r in
                conn.execute("SELECT * FROM pins WHERE server=?", (server,))}
    out = {}
    if not existing:
        for t in tools:
            conn.execute(
                "INSERT INTO pins(server,tool_public,tool_orig,desc_hash,schema_hash,"
                "full_desc,schema_json,state) VALUES(?,?,?,?,?,?,?,'ok')",
                (server, t["public"], t["orig"], _hash(t.get("desc", "")),
                 _hash(canonical(t.get("schema", {}))), t.get("desc", ""),
                 canonical(t.get("schema", {}))))
            out[t["public"]] = "ok"
        conn.commit()
        return out
    seen = set()
    for t in tools:
        seen.add(t["public"])
        dh, sh = _hash(t.get("desc", "")), _hash(canonical(t.get("schema", {})))
        row = existing.get(t["public"])
        if row is None:
            conn.execute(
                "INSERT INTO pins(server,tool_public,tool_orig,desc_hash,schema_hash,"
                "full_desc,schema_json,state,pend_desc_hash,pend_schema_hash,pend_desc,"
                "pend_schema,pend_orig) VALUES(?,?,?,?,?,?,?,'changed',?,?,?,?,?)",
                (server, t["public"], t["orig"], "", "", "", "{}", dh, sh,
                 t.get("desc", ""), canonical(t.get("schema", {})), t["orig"]))
            out[t["public"]] = "quarantined"
        elif row["state"] == "changed":
            out[t["public"]] = "quarantined"
        elif dh != row["desc_hash"] or sh != row["schema_hash"] or \
                t["orig"] != row["tool_orig"]:
            conn.execute(
                "UPDATE pins SET state='changed', pend_desc_hash=?, pend_schema_hash=?,"
                "pend_desc=?, pend_schema=?, pend_orig=? WHERE server=? AND tool_public=?",
                (dh, sh, t.get("desc", ""), canonical(t.get("schema", {})),
                 t["orig"], server, t["public"]))
            out[t["public"]] = "quarantined"
        else:
            out[t["public"]] = "ok"
    for pub, row in existing.items():
        if pub not in seen and row["state"] == "ok":
            conn.execute(
                "UPDATE pins SET state='changed', pend_orig=NULL WHERE server=? AND "
                "tool_public=?", (server, pub))
    conn.commit()
    return out


def pins_quarantined(conn, server=None):
    q = "SELECT server, tool_public FROM pins WHERE state='changed'"
    args = ()
    if server:
        q += " AND server=?"
        args = (server,)
    return [dict(r) for r in conn.execute(q, args)]


def pins_approve(conn, server):
    rows = conn.execute("SELECT * FROM pins WHERE server=? AND state='changed'",
                        (server,)).fetchall()
    n = 0
    for r in rows:
        if r["pend_orig"] is None and r["desc_hash"]:
            conn.execute("DELETE FROM pins WHERE server=? AND tool_public=?",
                         (server, r["tool_public"]))
        elif r["desc_hash"] == "" and r["pend_desc_hash"]:
            conn.execute(
                "UPDATE pins SET tool_orig=?, desc_hash=?, schema_hash=?, full_desc=?,"
                " schema_json=?, state='ok', pend_desc_hash=NULL, pend_schema_hash=NULL,"
                " pend_desc=NULL, pend_schema=NULL, pend_orig=NULL WHERE server=? AND "
                "tool_public=?",
                (r["pend_orig"], r["pend_desc_hash"], r["pend_schema_hash"],
                 r["pend_desc"] or "", r["pend_schema"] or "{}", server, r["tool_public"]))
        else:
            conn.execute(
                "UPDATE pins SET tool_orig=COALESCE(pend_orig,tool_orig),"
                " desc_hash=COALESCE(pend_desc_hash,desc_hash),"
                " schema_hash=COALESCE(pend_schema_hash,schema_hash),"
                " full_desc=COALESCE(pend_desc,full_desc),"
                " schema_json=COALESCE(pend_schema,schema_json), state='ok',"
                " pend_desc_hash=NULL, pend_schema_hash=NULL, pend_desc=NULL,"
                " pend_schema=NULL, pend_orig=NULL WHERE server=? AND tool_public=?",
                (server, r["tool_public"]))
        n += 1
    conn.commit()
    return n


def pins_describe(conn, tool_public):
    r = conn.execute("SELECT * FROM pins WHERE tool_public=?", (tool_public,)).fetchone()
    if r is None:
        return None
    return {"name": r["tool_public"], "server": r["server"], "orig": r["tool_orig"],
            "description": r["full_desc"], "schema": json.loads(r["schema_json"]),
            "state": r["state"]}


# --------------------------------------------------------------------------
# IPC server
# --------------------------------------------------------------------------

class DaemonCore:
    def __init__(self):
        self.conn = connect_db()
        init_db(self.conn)
        self.lock = threading.Lock()

    def handle(self, req):
        op = req.get("op", "")
        c = self.conn
        with self.lock:
            if op == "ping":
                return {"ok": True, "pid": os.getpid()}
            if op == "policy_eval":
                return {"ok": True, **eval_policy(
                    c, req["server"], req["tool"], req.get("args") or {},
                    req.get("profile", ""), req.get("cwd_hint", ""))}
            if op == "budget_consume":
                day = time.strftime("%Y-%m-%d")
                c.execute("INSERT INTO budgets(server,day,count) VALUES(?,?,1) "
                          "ON CONFLICT(server,day) DO UPDATE SET count=count+1",
                          (req["server"], day))
                c.commit()
                row = c.execute("SELECT count FROM budgets WHERE server=? AND day=?",
                                (req["server"], day)).fetchone()
                return {"ok": True, "count": row["count"]}
            if op == "budget_count":
                day = time.strftime("%Y-%m-%d")
                row = c.execute("SELECT count FROM budgets WHERE server=? AND day=?",
                                (req["server"], day)).fetchone()
                return {"ok": True, "count": row["count"] if row else 0}
            if op == "approval_create":
                aid = approval_create(c, req["session"], req["server"], req["tool"],
                                      req["tool_orig"], req.get("args") or {},
                                      req.get("ttl", DEFAULT_TTL))
                return {"ok": True, "id": aid}
            if op == "approval_status":
                row = approval_get(c, req["id"])
                if row is None:
                    return {"ok": False, "error": "no such approval"}
                if row["session_id"] != req.get("session", ""):
                    return {"ok": False, "error": "approval belongs to another session"}
                out = _approval_public(row)
                if row["status"] == "executed":
                    out["result"] = json.loads(row["result_json"] or "null")
                return {"ok": True, **out}
            if op == "approval_list":
                rows = c.execute("SELECT * FROM approvals WHERE status='pending' "
                                 "ORDER BY created_wall").fetchall()
                return {"ok": True, "approvals": [_approval_public(r) for r in rows
                                                  if not _approval_expired(r)]}
            if op == "approval_decide":
                return approval_decide(c, req["id"], req["decision"],
                                       req.get("always", False),
                                       req.get("by", "cli"))
            if op == "approval_claim":
                return approval_claim(c, req["id"], req.get("session", ""))
            if op == "approval_complete":
                return approval_complete(c, req["id"], req["exec_token"],
                                         req.get("result"))
            if op == "pins_sync":
                return {"ok": True, "status": pins_sync(c, req["server"], req["tools"])}
            if op == "pins_quarantined":
                return {"ok": True, "quarantined": pins_quarantined(c, req.get("server"))}
            if op == "pins_approve":
                return {"ok": True, "approved": pins_approve(c, req["server"])}
            if op == "pins_describe":
                d = pins_describe(c, req["tool"])
                return {"ok": True, "tool": d} if d else {"ok": False,
                                                          "error": "unknown tool"}
            if op == "audit_append":
                h = audit_append(c, req.get("session", ""), req.get("server", ""),
                                 req.get("tool", ""), req.get("event", ""),
                                 req.get("args"), req.get("status", ""),
                                 req.get("duration_ms", 0),
                                 req.get("sensitive", False))
                return {"ok": True, "hash": h}
            if op == "audit_verify":
                return {"ok": True, **audit_verify(c)}
            if op == "audit_export":
                rows = c.execute("SELECT * FROM audit ORDER BY id ASC").fetchall()
                return {"ok": True, "entries": [dict(r) for r in rows]}
            if op == "policy_set":
                c.execute("INSERT OR REPLACE INTO policy_rules(profile,pattern,action,"
                          "arg_rules,sensitive,idempotent_read) VALUES(?,?,?,?,?,?)",
                          (req.get("profile", ""), req["pattern"], req["action"],
                           canonical(req.get("arg_rules", [])),
                           1 if req.get("sensitive") else 0,
                           1 if req.get("idempotent_read") else 0))
                c.commit()
                return {"ok": True}
            if op == "policy_list":
                rows = c.execute("SELECT profile,pattern,action,arg_rules,sensitive,"
                                 "idempotent_read FROM policy_rules ORDER BY pattern").fetchall()
                return {"ok": True, "rules": [dict(r) for r in rows]}
            if op == "server_cap_set":
                c.execute("INSERT OR REPLACE INTO server_policy(server,profile,"
                          "daily_cap) VALUES(?,?,?)",
                          (req["server"], req.get("profile", ""), int(req["cap"])))
                c.commit()
                return {"ok": True}
            if op == "stats":
                top = [dict(r) for r in c.execute(
                    "SELECT tool, COUNT(*) n FROM audit WHERE event='tool_call' "
                    "GROUP BY tool ORDER BY n DESC LIMIT 10")]
                errs = [dict(r) for r in c.execute(
                    "SELECT server, COUNT(*) total, SUM(CASE WHEN status LIKE 'error%' "
                    "THEN 1 ELSE 0 END) errors FROM audit WHERE event='tool_call' "
                    "GROUP BY server")]
                pend = c.execute("SELECT COUNT(*) n FROM approvals WHERE "
                                 "status='pending'").fetchone()["n"]
                total = c.execute("SELECT COUNT(*) n FROM audit").fetchone()["n"]
                return {"ok": True, "top_tools": top, "servers": errs,
                        "pending_approvals": pend, "audit_entries": total,
                        "quarantined": pins_quarantined(c)}
            if op == "shutdown":
                threading.Thread(target=self._shutdown, daemon=True).start()
                return {"ok": True}
        return {"ok": False, "error": "unknown op %r" % op}

    def _shutdown(self):
        time.sleep(0.2)
        os.kill(os.getpid(), signal.SIGTERM)


class _IPCHandler(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            try:
                req = json.loads(line.decode("utf-8"))
            except Exception:
                self.wfile.write(b'{"ok":false,"error":"bad json"}\n')
                continue
            if req.get("token") != self.server.ipc_token:
                self.wfile.write(b'{"ok":false,"error":"bad token"}\n')
                continue
            try:
                resp = self.server.core.handle(req)
            except Exception as e:  # daemon must never die on one bad request
                resp = {"ok": False, "error": "daemon error: %s" % e}
            self.wfile.write((canonical(resp) + "\n").encode("utf-8"))


def _make_ipc_server(core, token):
    if os.name == "nt":  # B22: loopback TCP fallback on Windows
        class S(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True
        srv = S(("127.0.0.1", 0), _IPCHandler)
        port = srv.server_address[1]
        atomic_write(os.path.join(runtime_dir(), "ipc.json"),
                     canonical({"kind": "tcp", "port": port}), 0o600)
    else:
        path = os.path.join(runtime_dir(), "daemon.sock")
        if os.path.exists(path):
            os.unlink(path)

        class S(socketserver.ThreadingUnixStreamServer):
            daemon_threads = True
        srv = S(path, _IPCHandler)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        atomic_write(os.path.join(runtime_dir(), "ipc.json"),
                     canonical({"kind": "unix", "path": path}), 0o600)
    srv.core = core
    srv.ipc_token = token
    return srv


# --------------------------------------------------------------------------
# Approval web page (127.0.0.1, URL token + per-action nonce)
# --------------------------------------------------------------------------

def _web_handler(core, web_token):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _ok_page(self):
            rows = core.conn.execute(
                "SELECT * FROM approvals WHERE status='pending' ORDER BY created_wall"
            ).fetchall()
            rows = [r for r in rows if not _approval_expired(r)]
            quar = pins_quarantined(core.conn)
            parts = ["<html><head><title>GateHaven approvals</title></head><body>",
                     "<h1>GateHaven - pending approvals</h1>"]
            if not rows:
                parts.append("<p>No pending approvals.</p>")
            for r in rows:
                pub = _approval_public(r)
                parts.append(
                    "<div><b>%s</b> %s (server %s, age %ss)<br><code>%s</code>"
                    "<form method='post' action='/decide'>"
                    "<input type='hidden' name='t' value='%s'>"
                    "<input type='hidden' name='id' value='%s'>"
                    "<input type='hidden' name='nonce' value='%s'>"
                    "<button name='decision' value='approve'>Approve</button>"
                    "<button name='decision' value='approve_always'>Approve always</button>"
                    "<button name='decision' value='reject'>Reject</button>"
                    "</form></div><hr>" % (
                        pub["id"], pub["tool"], pub["server"], pub["age_seconds"],
                        json.dumps(pub["args"])[:400], web_token, r["id"],
                        r["web_nonce"]))
            if quar:
                parts.append("<h2>Quarantined tools (pin changes)</h2>")
                for q in quar:
                    parts.append("<p>%s / %s</p>" % (q["server"], q["tool_public"]))
            parts.append("</body></html>")
            return "".join(parts)

        def do_GET(self):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            if q.get("t", [""])[0] != web_token:
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"forbidden")
                return
            body = self._ok_page().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            form = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8"))
            if form.get("t", [""])[0] != web_token:
                self.send_response(403)
                self.end_headers()
                return
            aid = form.get("id", [""])[0]
            nonce = form.get("nonce", [""])[0]
            row = core.conn.execute("SELECT * FROM approvals WHERE id=?",
                                    (aid,)).fetchone()
            if row is None or row["web_nonce"] != nonce:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b"bad nonce")
                return
            dec = form.get("decision", [""])[0]
            with core.lock:
                if dec == "reject":
                    approval_decide(core.conn, aid, "reject", decided_by="web")
                elif dec == "approve_always":
                    approval_decide(core.conn, aid, "approve", always=True,
                                    decided_by="web")
                else:
                    approval_decide(core.conn, aid, "approve", decided_by="web")
            self.send_response(303)
            self.send_header("Location", "/?t=" + web_token)
            self.end_headers()

    return H


def serve():
    run = runtime_dir()
    lock_path = os.path.join(run, "daemon.lock")
    if os.path.exists(lock_path):
        try:
            pid = int(open(lock_path).read().strip() or 0)
        except Exception:
            pid = 0
        alive = False
        if pid:
            try:
                os.kill(pid, 0)
                alive = True
            except OSError:
                alive = False
        if alive:
            print("gatehaven daemon already running (pid %d)" % pid, file=sys.stderr)
            return 1
        # B10: stale lock from a dead daemon - clean up and continue.
        for f in ("daemon.lock", "daemon.sock", "ipc.json", "token", "web.json"):
            p = os.path.join(run, f)
            if os.path.exists(p):
                os.unlink(p)
    atomic_write(lock_path, str(os.getpid()), 0o600)
    token = secrets.token_hex(32)
    web_token = secrets.token_hex(16)
    core = DaemonCore()
    ipc = _make_ipc_server(core, token)
    # Token is written LAST: its presence is the readiness signal clients
    # poll for, and by then the IPC socket file already exists.
    atomic_write(os.path.join(run, "token"), token, 0o600)
    web = ThreadingHTTPServer(("127.0.0.1", 0), _web_handler(core, web_token))
    port = web.server_address[1]
    atomic_write(os.path.join(run, "web.json"),
                 canonical({"port": port, "token": web_token,
                            "url": "http://127.0.0.1:%d/?t=%s" % (port, web_token)}),
                 0o600)
    audit_append(core.conn, "", "", "", "daemon_start", None, "ok")
    print("gatehaven daemon up (pid %d) web %s" %
          (os.getpid(), "http://127.0.0.1:%d/" % port), file=sys.stderr)

    def cleanup(*_a):
        try:
            ipc.shutdown()
        except Exception:
            pass
        try:
            web.shutdown()
        except Exception:
            pass
        for f in ("daemon.lock", "daemon.sock", "ipc.json", "token", "web.json"):
            p = os.path.join(run, f)
            if os.path.exists(p):
                try:
                    os.unlink(p)
                except OSError:
                    pass
        os._exit(0)

    signal.signal(signal.SIGTERM, cleanup)
    signal.signal(signal.SIGINT, cleanup)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    try:
        ipc.serve_forever()
    finally:
        cleanup()
    return 0


# --------------------------------------------------------------------------
# IPC client (used by gatehaven.py)
# --------------------------------------------------------------------------

class DaemonClient:
    def __init__(self):
        run = runtime_dir()
        self.token = open(os.path.join(run, "token")).read().strip()
        info = json.loads(open(os.path.join(run, "ipc.json")).read())
        self.info = info

    def call(self, op, **kw):
        req = {"token": self.token, "op": op}
        req.update(kw)
        if self.info.get("kind") == "tcp":
            s = socket.create_connection(("127.0.0.1", self.info["port"]), timeout=30)
        else:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(30)
            s.connect(self.info["path"])
        f = s.makefile("rwb")
        f.write((canonical(req) + "\n").encode("utf-8"))
        f.flush()
        line = f.readline()
        s.close()
        if not line:
            raise RuntimeError("daemon closed connection")
        return json.loads(line.decode("utf-8"))


def daemon_running():
    run = runtime_dir()
    lock = os.path.join(run, "daemon.lock")
    if not os.path.exists(lock):
        return False
    try:
        pid = int(open(lock).read().strip() or 0)
        os.kill(pid, 0)
        return os.path.exists(os.path.join(run, "token")) and \
            os.path.exists(os.path.join(run, "ipc.json"))
    except Exception:
        return False


def ensure_daemon():
    if daemon_running():
        return DaemonClient()
    import subprocess
    run = runtime_dir()
    log = open(os.path.join(state_home(), "daemon.log"), "ab")
    subprocess.Popen([sys.executable, os.path.abspath(__file__), "serve"],
                     stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                     start_new_session=True, cwd=state_home())
    for _ in range(100):
        if daemon_running():
            return DaemonClient()
        time.sleep(0.1)
    raise RuntimeError("gatehaven daemon did not start; see daemon.log")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "serve":
        sys.exit(serve())
    print("usage: gatehaven_daemon.py serve", file=sys.stderr)
    sys.exit(2)

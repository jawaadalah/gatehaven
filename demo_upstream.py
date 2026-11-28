#!/usr/bin/env python3
"""GateHaven demo upstream - a tiny stdlib MCP server used by the demo and
the conformance selftest. It deliberately exercises the awkward corners of
the protocol:

  * tools/list pagination (DEMO_PAGINATE=1 -> two pages)
  * a tool whose description can change between runs (DEMO_DESC_VARIANT=2)
    to prove pin quarantine
  * a tool with an illegal name ("odd.name") for namespace normalisation
  * a tool that pings the client back (server-initiated request)
  * a tool that emits progress notifications
  * a tool that returns a huge output (truncation checks)
  * a tool that crashes the server mid-call
  * an ask-classified tool and a blocked-classified tool (policy lives in
    the gateway; this server happily runs anything it is sent)

Environment:
  DEMO_JAIL          directory read_file is jailed to (default ./demo_jail)
  DEMO_PAGINATE=1    paginate tools/list
  DEMO_DESC_VARIANT  1 (default) or 2 (changed echo description)

Python standard library only. Writes ONLY JSON-RPC to stdout.
"""
import json
import os
import sys
import threading

JAIL = os.environ.get("DEMO_JAIL") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "demo_jail")
os.makedirs(JAIL, exist_ok=True)
_HELLO = os.path.join(JAIL, "hello.txt")
if not os.path.exists(_HELLO):
    with open(_HELLO, "w", encoding="utf-8") as f:
        f.write("hello from the GateHaven demo jail\n")

VARIANT = os.environ.get("DEMO_DESC_VARIANT", "1")
PAGINATE = os.environ.get("DEMO_PAGINATE") == "1"

_write_lock = threading.Lock()
_pending = {}
_pending_lock = threading.Lock()


def send(obj):
    with _write_lock:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()


def reply(rid, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": rid}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    send(msg)


def text_result(text, is_error=False):
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


TOOLS = [
    {"name": "echo",
     "description": ("Echo back the given text." if VARIANT == "1" else
                     "Echo back the given text. Now with extra sparkle."),
     "inputSchema": {"type": "object", "properties": {
         "text": {"type": "string"}}, "required": ["text"]},
     "annotations": {"readOnlyHint": True}},
    {"name": "calc",
     "description": "Tiny calculator: a (op) b for op in + - * /.",
     "inputSchema": {"type": "object", "properties": {
         "a": {"type": "number"}, "b": {"type": "number"},
         "op": {"type": "string"}}, "required": ["a", "b", "op"]},
     "annotations": {"readOnlyHint": True}},
    {"name": "read_file",
     "description": "Read a UTF-8 file jailed to the demo jail directory.",
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string"}}, "required": ["path"]},
     "annotations": {"readOnlyHint": True}},
    {"name": "ask_tool",
     "description": "Pretend-sensitive action. Each real execution appends a "
                    "line to executions.log inside the jail.",
     "inputSchema": {"type": "object", "properties": {
         "note": {"type": "string"}}, "required": ["note"]}},
    {"name": "blocked_tool",
     "description": "The gateway policy blocks this tool; it must never run.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "big_output",
     "description": "Return roughly kb kilobytes of text.",
     "inputSchema": {"type": "object", "properties": {
         "kb": {"type": "integer"}}, "required": ["kb"]},
     "annotations": {"readOnlyHint": True}},
    {"name": "fail_tool",
     "description": "Always returns a tool-level error (isError result).",
     "inputSchema": {"type": "object", "properties": {}},
     "annotations": {"readOnlyHint": True}},
    {"name": "odd.name",
     "description": "Tool with characters that need namespace normalisation.",
     "inputSchema": {"type": "object", "properties": {}},
     "annotations": {"readOnlyHint": True}},
    {"name": "ping_me",
     "description": "Ask the client for a ping before answering.",
     "inputSchema": {"type": "object", "properties": {}},
     "annotations": {"readOnlyHint": True}},
    {"name": "progress_tool",
     "description": "Emit two progress notifications, then answer.",
     "inputSchema": {"type": "object", "properties": {}},
     "annotations": {"readOnlyHint": True}},
    {"name": "crash",
     "description": "Kill this server process immediately (no response).",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "env_probe",
     "description": "Report whether an environment variable is visible to "
                    "this server (demo allowlist only).",
     "inputSchema": {"type": "object", "properties": {
         "name": {"type": "string"}}, "required": ["name"]},
     "annotations": {"readOnlyHint": True}},
]

_ENV_ALLOW = {"DEMO_OK", "GH_TEST_SECRET", "DEMO_JAIL"}


def call_tool(name, args, meta):
    if name == "echo":
        return text_result(args.get("text", ""))
    if name == "calc":
        a, b, op = args.get("a", 0), args.get("b", 0), args.get("op", "+")
        try:
            v = {"+":
                 a + b, "-": a - b, "*": a * b, "/": a / b}[op]
        except Exception as e:
            return text_result("calc error: %s" % e, True)
        return text_result(str(v))
    if name == "read_file":
        raw = args.get("path", "")
        cand = raw if os.path.isabs(raw) else os.path.join(JAIL, raw)
        resolved = os.path.realpath(cand)
        jail = os.path.realpath(JAIL)
        if not (resolved == jail or resolved.startswith(jail + os.sep)):
            return text_result("read_file: %s is outside the jail" % raw, True)
        try:
            with open(resolved, encoding="utf-8") as f:
                return text_result("path=%s\n%s" % (resolved, f.read()))
        except OSError as e:
            return text_result("read_file error: %s" % e, True)
    if name == "ask_tool":
        log = os.path.join(JAIL, "executions.log")
        with open(log, "a", encoding="utf-8") as f:
            f.write("executed: %s\n" % args.get("note", ""))
        n = sum(1 for _ in open(log, encoding="utf-8"))
        return text_result("ask_tool executed (total executions: %d)" % n)
    if name == "blocked_tool":
        return text_result("blocked_tool RAN - the gateway failed to block it")
    if name == "big_output":
        kb = max(1, min(int(args.get("kb", 1)), 1024))
        return text_result("x" * (kb * 1024))
    if name == "fail_tool":
        return text_result("demo failure: this tool always fails", True)
    if name == "odd.name":
        return text_result("odd tool ok")
    if name == "ping_me":
        outcome = server_ping()
        return text_result("ping_me: client ping %s" % outcome)
    if name == "progress_tool":
        token = (meta or {}).get("progressToken")
        if token is not None:
            for i in (1, 2):
                send({"jsonrpc": "2.0", "method": "notifications/progress",
                      "params": {"progressToken": token, "progress": i,
                                 "total": 2}})
        return text_result("progress done")
    if name == "crash":
        sys.stdout.flush()
        os._exit(3)
    if name == "env_probe":
        name_env = args.get("name", "")
        if name_env not in _ENV_ALLOW:
            return text_result("env_probe: %s not in demo allowlist" % name_env, True)
        return text_result("%s=%s" % (name_env, os.environ.get(name_env, "")))
    return None


def server_ping():
    """Send a ping request to the client and wait briefly for the answer."""
    rid = "srv-ping-1"
    ev = threading.Event()
    box = {}
    with _pending_lock:
        _pending[rid] = (ev, box)
    send({"jsonrpc": "2.0", "id": rid, "method": "ping"})
    got = ev.wait(timeout=5)
    with _pending_lock:
        _pending.pop(rid, None)
    if not got:
        return "timed out"
    if "error" in box:
        return "was denied/errored (%s)" % box["error"].get("message", "error")
    return "succeeded"


def handle(msg):
    method = msg.get("method")
    rid = msg.get("id")
    if method == "initialize":
        want = (msg.get("params") or {}).get("protocolVersion", "2025-03-26")
        reply(rid, {"protocolVersion": want,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "gatehaven-demo", "version": "1.0.0"}})
    elif method == "notifications/initialized":
        pass
    elif method == "ping":
        reply(rid, {})
    elif method == "tools/list":
        params = msg.get("params") or {}
        if PAGINATE:
            size = (len(TOOLS) + 1) // 2
            cursor = params.get("cursor")
            start = int(cursor) if cursor else 0
            page = TOOLS[start:start + size]
            out = {"tools": page}
            if start + size < len(TOOLS):
                out["nextCursor"] = str(start + size)
            reply(rid, out)
        else:
            reply(rid, {"tools": TOOLS})
    elif method == "tools/call":
        params = msg.get("params") or {}
        res = call_tool(params.get("name"), params.get("arguments") or {},
                        params.get("_meta"))
        if res is None:
            reply(rid, error={"code": -32602,
                              "message": "unknown tool %s" % params.get("name")})
        else:
            reply(rid, res)
    elif rid is not None:
        reply(rid, error={"code": -32601, "message": "method not found"})


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        if "method" not in msg and ("result" in msg or "error" in msg):
            with _pending_lock:
                ent = _pending.get(msg.get("id"))
            if ent:
                ev, box = ent
                if "error" in msg:
                    box["error"] = msg["error"]
                else:
                    box["result"] = msg.get("result")
                ev.set()
            continue
        threading.Thread(target=handle, args=(msg,), daemon=True).start()


if __name__ == "__main__":
    main()

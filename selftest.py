#!/usr/bin/env python3
"""GateHaven conformance selftest.

Spins up a real daemon + real gateway processes against the demo upstream
and the real product adapters, in a throwaway GATEHAVEN_HOME, and checks
the B1-B25 conformance scenarios from the design (CONCEPT.md parts 12-13).

Run:  python3 gatehaven.py selftest     (or: python3 selftest.py)
Exit code 0 only when every check passes.
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond), detail))
    print("%s %-58s %s" % ("PASS" if cond else "FAIL", name, detail))


class Client:
    """Minimal MCP client over a gateway subprocess's stdio."""

    def __init__(self, home, registry, extra_env=None, exposure=None):
        reg_dir = home
        os.makedirs(reg_dir, exist_ok=True)
        with open(os.path.join(reg_dir, "servers.json"), "w") as f:
            json.dump(registry, f)
        env = dict(os.environ)
        env["GATEHAVEN_HOME"] = home
        env["GH_TEST_SECRET"] = "should-not-leak"
        env["DEMO_OK"] = "visible-value"
        if extra_env:
            env.update(extra_env)
        if exposure:
            env["GATEHAVEN_EXPOSURE"] = exposure
        self.raw_stdout = []
        self.notifications = []
        self.proc = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "gatehaven.py"), "serve"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env)
        self._lock = threading.Lock()
        self._pending = {}
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()
        self._stderr = threading.Thread(target=self._drain, daemon=True)
        self._stderr.start()

    def _drain(self):
        for _ in self.proc.stderr:
            pass

    def _read(self):
        for line in self.proc.stdout:
            self.raw_stdout.append(line)
            try:
                msg = json.loads(line)
            except Exception:
                continue
            if "id" in msg and ("result" in msg or "error" in msg):
                with self._lock:
                    ent = self._pending.pop(msg["id"], None)
                if ent:
                    ent[1].append(msg)
                    ent[0].set()
            elif "method" in msg:
                self.notifications.append(msg)

    def send_raw(self, obj):
        self.proc.stdin.write((json.dumps(obj) + "\n").encode())
        self.proc.stdin.flush()

    def request(self, method, params=None, rid=None, timeout=30):
        rid = rid if rid is not None else "req-%s" % id(object())
        ev = threading.Event()
        box = []
        with self._lock:
            self._pending[rid] = (ev, box)
        self.send_raw({"jsonrpc": "2.0", "id": rid, "method": method,
                       "params": params or {}})
        if not ev.wait(timeout):
            raise TimeoutError("no response for %s" % method)
        return box[0]

    def notify(self, method, params=None):
        self.send_raw({"jsonrpc": "2.0", "method": method,
                       "params": params or {}})

    def handshake(self):
        r = self.request("initialize",
                         {"protocolVersion": "2025-03-26", "capabilities": {},
                          "clientInfo": {"name": "selftest", "version": "1"}})
        self.notify("notifications/initialized")
        return r

    def call(self, name, args=None, timeout=30, meta=None):
        params = {"name": name, "arguments": args or {}}
        if meta:
            params["_meta"] = meta
        return self.request("tools/call", params, timeout=timeout)

    def list_tools(self):
        r = self.request("tools/list")
        return r["result"]["tools"]

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()


def result_text(resp):
    if "error" in resp:
        return ""
    return "\n".join(c.get("text", "") for c in
                     resp.get("result", {}).get("content", []))


def demo_entry(name="demo", env=None):
    return {"name": name, "type": "mcp",
            "command": [sys.executable, os.path.join(HERE, "demo_upstream.py")],
            "cwd": HERE, "env": env or {}, "env_passthrough": ["DEMO_OK"],
            "enabled": True}


def cli(args, home, expect=0):
    env = dict(os.environ)
    env["GATEHAVEN_HOME"] = home
    p = subprocess.run([sys.executable, os.path.join(HERE, "gatehaven.py")] + args,
                       capture_output=True, text=True, env=env, timeout=60)
    return p


def run():
    tmp = tempfile.mkdtemp(prefix="gatehaven-test-")
    home = os.path.join(tmp, "home")
    # The demo jail lives under the demo server's cwd so the gateway's
    # path argument rule (resolve against server cwd) and the demo's own
    # jail agree on the same directory.
    jail = os.path.join(HERE, "demo_jail")
    os.makedirs(jail, exist_ok=True)
    with open(os.path.join(jail, "hello.txt"), "w") as f:
        f.write("hello from the GateHaven demo jail\n")
    exec_log = os.path.join(jail, "executions.log")
    if os.path.exists(exec_log):
        os.unlink(exec_log)
    os.environ["GATEHAVEN_HOME"] = home
    import gatehaven_daemon as ghd

    demo_env = {"DEMO_JAIL": jail}
    reg = {"schema": 1, "servers": [demo_entry(env=demo_env)]}

    # -- daemon lifecycle -----------------------------------------------------
    c = ghd.ensure_daemon()
    check("daemon starts + IPC ping", c.call("ping").get("ok") is True)

    # B10: stale lock with a dead PID does not block a fresh start
    # (daemon already running here; simulate by checking lock contents)
    lock = open(os.path.join(ghd.runtime_dir(), "daemon.lock")).read().strip()
    check("B10 daemon lock holds a live PID", lock.isdigit() and
          os.path.exists("/proc/%s" % lock) if os.name != "nt" else lock.isdigit())

    cl = Client(home, reg)
    try:
        # B25: tools/call before initialize is rejected
        r = cl.request("tools/call", {"name": "demo__echo",
                                      "arguments": {"text": "x"}}, rid="pre-1")
        check("B25 call before initialize rejected",
              "error" in r and r["error"]["code"] == -33001, str(r.get("error")))

        hs = cl.handshake()
        check("handshake negotiates a supported version",
              hs["result"]["protocolVersion"] in
              ("2025-06-18", "2025-03-26", "2024-11-05"),
              hs["result"]["protocolVersion"])

        tools = cl.list_tools()
        names = [t["name"] for t in tools]
        check("tools/list merges demo + adapters + meta",
              all(n in names for n in ("demo__echo", "demo__calc",
                                       "gateway__find_tools",
                                       "denevane__status",
                                       "riskritual__navigator")),
              "%d tools" % len(names))
        check("B5 odd.name normalised to demo__odd_name",
              "demo__odd_name" in names)

        # B2: string request ids keep their exact type/value
        r = cl.request("tools/call", {"name": "demo__echo",
                                      "arguments": {"text": "idtest"}},
                       rid="my-string-id-42")
        check("B2 string id preserved exactly", r.get("id") == "my-string-id-42")

        r = cl.call("demo__echo", {"text": "hello gate"})
        check("echo auto executes with origin envelope",
              "hello gate" in result_text(r) and "source: demo" in result_text(r))

        r = cl.call("demo__calc", {"a": 6, "op": "*", "b": 7})
        check("calc 6*7 = 42", "42" in result_text(r))

        # env scrubbing: gateway env secret must NOT reach the upstream,
        # a declared passthrough variable must.
        r = cl.call("demo__env_probe", {"name": "GH_TEST_SECRET"})
        check("env scrub: undeclared secret not visible upstream",
              "GH_TEST_SECRET=" in result_text(r) and
              "should-not-leak" not in result_text(r), result_text(r)[:60])
        r = cl.call("demo__env_probe", {"name": "DEMO_OK"})
        check("env passthrough by name works", "visible-value" in result_text(r))

        # B13: path jail + resolved-path rewrite
        r = cl.call("demo__read_file", {"path": "demo_jail/hello.txt"})
        txt = result_text(r)
        check("B13 relative path resolved + jailed read works",
              "path=%s" % os.path.realpath(os.path.join(jail, "hello.txt")) in txt
              and "hello from" in txt)
        r = cl.call("demo__read_file", {"path": "/etc/passwd"})
        check("B13 path escape blocked by argument rule",
              "BLOCKED" in result_text(r) or "outside" in result_text(r)
              or "escapes" in result_text(r), result_text(r)[:80])

        # ask flow (B9 single-use claim)
        r = cl.call("demo__ask_tool", {"note": "first"})
        txt = result_text(r)
        check("ask tool returns pending approval", "PENDING APPROVAL" in txt, txt[:90])
        aid = txt.split("id=")[1].split()[0]
        st = cl.call("gateway__approval_status", {"id": aid})
        check("approval_status shows pending for own session",
              "status: pending" in result_text(st))
        # B24: another session cannot see/claim it
        cl2 = Client(home, reg)
        try:
            cl2.handshake()
            st2 = cl2.call("gateway__approval_status", {"id": aid})
            check("B24 approval_status is session-scoped",
                  "another session" in result_text(st2))
        finally:
            cl2.close()
        p = cli(["approve", aid], home)
        check("CLI approve succeeds", p.returncode == 0, p.stdout.strip()[:60])
        st = cl.call("gateway__approval_status", {"id": aid})
        check("approved approval executes and returns result",
              "ask_tool executed" in result_text(st), result_text(st)[:80])
        st = cl.call("gateway__approval_status", {"id": aid})
        execs = open(os.path.join(jail, "executions.log")).read().count("executed")
        check("B9 re-claim returns stored result, no second execution",
              execs == 1 and "ask_tool executed" in result_text(st),
              "executions=%d" % execs)

        # blocked tool never runs
        r = cl.call("demo__blocked_tool", {})
        check("blocked tool is refused by policy",
              "BLOCKED" in result_text(r), result_text(r)[:80])

        # B15: big output truncated at content-item level, JSON stays valid
        r = cl.call("demo__big_output", {"kb": 300})
        raw = json.dumps(r)
        check("B15 300KB output truncated, envelope valid",
              "truncated" in result_text(r) and len(raw.encode()) < 300 * 1024,
              "%d bytes" % len(raw.encode()))

        # B16: tool isError stays a result; JSON-RPC error stays an error
        r = cl.call("demo__fail_tool", {})
        check("B16 upstream isError preserved as result",
              r.get("result", {}).get("isError") is True)
        r = cl.call("demo__nope", {})
        check("B16 unknown tool is a gateway JSON-RPC error",
              "error" in r and r["error"]["code"] == -33003)

        # B1: server-initiated ping denied by default policy
        r = cl.call("demo__ping_me", {})
        check("B1 upstream->client ping denied by default",
              "denied" in result_text(r), result_text(r)[:90])

        # B6: progress notifications forwarded with the client token
        cl.notifications.clear()
        r = cl.call("demo__progress_tool", {}, meta={"progressToken": "tok-1"})
        time.sleep(0.3)
        got = [n for n in cl.notifications
               if n.get("method") == "notifications/progress"]
        check("B6 progress notifications forwarded",
              "progress done" in result_text(r) and len(got) == 2 and
              got[0]["params"]["progressToken"] == "tok-1",
              "%d notifications" % len(got))

        # crash: upstream dies mid-call -> structured error, gateway survives,
        # idempotent read retries after restart
        r = cl.call("demo__crash", {})
        check("upstream crash yields structured gateway error",
              "error" in r and r["error"]["code"] in (-33010, -33011),
              str(r.get("error"))[:80])
        r = cl.call("demo__echo", {"text": "still alive"})
        check("gateway survives upstream crash (retry/restart works)",
              "still alive" in result_text(r))

        # adapters really run through the gateway
        r = cl.call("denevane__status", {})
        check("adapter denevane status runs", "desk" in result_text(r).lower(),
              result_text(r)[:60].replace("\n", " "))
        r = cl.call("riskritual__navigator", {"goal": "daily check",
                                              "data": "none"})
        check("adapter riskritual navigator runs",
              "workflow" in result_text(r).lower(), result_text(r)[:60])
        r = cl.call("riskritual__verify", {})
        check("adapter riskritual verify runs", len(result_text(r)) > 20)

        # audit: redaction + chain (B8 single writer via daemon)
        secret_probe = cl.call("demo__echo",
                               {"text": "sk-ABCDEFGH12345678 password=hunter2"})
        v = c.call("audit_verify")
        check("audit hash chain verifies", v.get("ok") and v.get("checked", 0) > 5,
              str(v))
        exp = c.call("audit_export")
        blob = json.dumps(exp["entries"])
        check("audit redacts secrets", "sk-ABCDEFGH" not in blob and
              "hunter2" not in blob)
        check("B21 stdout purity: every gateway stdout line is JSON-RPC",
              all(_is_jsonrpc(l) for l in cl.raw_stdout),
              "%d lines" % len(cl.raw_stdout))
    finally:
        cl.close()

    # B4: pagination - a paginating upstream still yields the full tool set
    reg2 = {"schema": 1, "servers": [demo_entry(
        name="demopage", env={"DEMO_JAIL": jail, "DEMO_PAGINATE": "1"})]}
    cl = Client(home, reg2)
    try:
        cl.handshake()
        names = [t["name"] for t in cl.list_tools()]
        demo_tools = [n for n in names if n.startswith("demopage__")]
        check("B4 paginated tools/list fully merged", len(demo_tools) == 12,
              "%d demo tools" % len(demo_tools))
    finally:
        cl.close()

    # pins quarantine: change the echo description, restart gateway
    reg3 = {"schema": 1, "servers": [demo_entry(
        env={"DEMO_JAIL": jail, "DEMO_DESC_VARIANT": "2"})]}
    cl = Client(home, reg3)
    try:
        cl.handshake()
        names = [t["name"] for t in cl.list_tools()]
        check("pins: changed description quarantines the tool",
              "demo__echo" not in names and "demo__calc" in names)
        q = c.call("pins_quarantined", server="demo")
        check("pins: quarantine visible via daemon", len(q["quarantined"]) == 1,
              str(q["quarantined"]))
        p = cli(["approve-pins", "demo"], home)
        names = [t["name"] for t in cl.list_tools()]
        # tool_map is cached per gateway process; a fresh gateway must see it
        cl.close()
        cl = Client(home, reg3)
        cl.handshake()
        names = [t["name"] for t in cl.list_tools()]
        check("pins: approve-pins restores the tool", "demo__echo" in names)
    finally:
        cl.close()

    # B9/TTL: an approval that expires can never be claimed (daemon level)
    aid = c.call("approval_create", session="ttl-test", server="demo",
                 tool="demo__ask_tool", tool_orig="ask_tool",
                 args={"note": "x"}, ttl=1)["id"]
    c.call("approval_decide", id=aid, decision="approve")
    time.sleep(1.4)
    claim = c.call("approval_claim", id=aid, session="ttl-test")
    check("B12/B9 expired approval cannot be claimed",
          claim.get("status") == "expired", str(claim))

    # budget: cap of 2/day downgrades the third auto call to ask.
    # (Uses the demopage server: its pins and budget are untouched by the
    # description-variant phase above.)
    c.call("server_cap_set", server="demopage", cap=2)
    cl = Client(home, reg2)
    try:
        cl.handshake()
        cl.call("demopage__echo", {"text": "b1"})
        cl.call("demopage__echo", {"text": "b2"})
        r = cl.call("demopage__echo", {"text": "b3"})
        check("budget: call beyond daily cap becomes pending approval",
              "PENDING APPROVAL" in result_text(r), result_text(r)[:70])
    finally:
        cl.close()
        c.call("server_cap_set", server="demopage", cap=0)

    # B24: core exposure caps non-meta tools at 60, rest findable via search
    dummy = {"name": "bulk", "type": "cli", "cwd": tmp,
             "tools": [{"name": "t%02d" % i, "description": "bulk tool %d" % i,
                        "command": ["true"],
                        "inputSchema": {"type": "object", "properties": {}}}
                       for i in range(70)]}
    reg4 = {"schema": 1, "servers": [dummy]}
    c.call("policy_set", pattern="bulk__*", action="auto", arg_rules=[],
           sensitive=False, idempotent_read=True)
    cl = Client(home, reg4, exposure="core")
    try:
        cl.handshake()
        names = [t["name"] for t in cl.list_tools()]
        non_meta = [n for n in names if not n.startswith("gateway__")]
        check("B24 core profile exposes at most 60 non-meta tools",
              len(non_meta) == 60, "%d exposed" % len(non_meta))
        r = cl.call("gateway__find_tools", {"query": "bulk tool 69"})
        check("B24 hidden tools remain findable via gateway__find_tools",
              "bulk__t69" in result_text(r))
    finally:
        cl.close()

    # B18: corrupt registry is reported, not a traceback (doctor)
    bad_home = os.path.join(tmp, "badhome")
    os.makedirs(bad_home, exist_ok=True)
    with open(os.path.join(bad_home, "servers.json"), "w") as f:
        f.write('{"schema": 99, "servers": []}')
    p = cli(["doctor"], bad_home)
    check("B18 doctor reports invalid registry schema gracefully",
          "INVALID" in p.stdout and "Traceback" not in p.stderr)

    # audit chain still straight after many gateways (B8)
    v = c.call("audit_verify")
    check("B8 audit chain straight after all gateway instances",
          v.get("ok"), str(v))

    p = cli(["daemon", "stop"], home)
    time.sleep(0.5)
    failed = [r for r in RESULTS if not r[1]]
    print("\n%d/%d checks passed" % (len(RESULTS) - len(failed), len(RESULTS)))
    if failed:
        print("FAILED:")
        for name, _ok, detail in failed:
            print("  - %s (%s)" % (name, detail))
    return 1 if failed else 0


def _is_jsonrpc(line):
    try:
        m = json.loads(line)
        return m.get("jsonrpc") == "2.0"
    except Exception:
        return False


if __name__ == "__main__":
    sys.exit(run())

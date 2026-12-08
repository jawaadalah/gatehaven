<div align="center">
  <img src="assets/logo.png" alt="GateHaven logo" width="180">
  <h1>GateHaven</h1>
  <p><strong>GateHaven — every MCP tool behind one safe gate.</strong></p>
  <p>
    <img src="https://img.shields.io/badge/version-1.0.0-0A2A54?style=for-the-badge&labelColor=2563EB" alt="version">
    <img src="https://img.shields.io/badge/python-3.9+-0A2A54?style=for-the-badge&labelColor=2563EB" alt="python">
    <img src="https://img.shields.io/badge/dependencies-0-0A2A54?style=for-the-badge&labelColor=2563EB" alt="dependencies">
    <img src="https://img.shields.io/badge/selftest-43%2F43-0A2A54?style=for-the-badge&labelColor=2563EB" alt="selftest">
    <img src="https://img.shields.io/badge/license-Apache--2.0-0A2A54?style=for-the-badge&labelColor=2563EB" alt="license">
  </p>
</div>

One local MCP server that merges **every** tool source you have — any
stdio MCP servers, your own CLI tools, and (built in) the clivane,
denevane, riskritual, skillvane and designvane toolkits — behind a
single endpoint, and puts a **deterministic policy gate**
(`auto` / `ask` / `blocked`), human approvals, tool-pin quarantine and a
**hash-chained audit journal** in front of all of them. Plain MCP has
none of that. GateHaven is one Python program, standard library only,
zero dependencies, no API key, everything local.

## Quickstart

```bash
git clone https://github.com/jawaadalah/gatehaven.git
cd gatehaven

python3 gatehaven.py doctor          # see your machine's state
python3 gatehaven.py daemon start    # state daemon (approvals, audit)
python3 gatehaven.py serve           # the gateway itself (stdio MCP)

python3 gatehaven.py selftest        # 43/43 conformance checks
```

Point your MCP client at the gateway (Claude Desktop / Claude Code /
Cursor — see `examples/claude_desktop_config.example.json`), or print a
snippet: `python3 gatehaven.py install --client claude`.

Already have MCP servers configured? Migrate in one step:

```bash
python3 gatehaven.py init --config ~/.config/Claude/claude_desktop_config.json
```

`init` moves your servers into the GateHaven registry, rewrites the
client config to point at GateHaven only (original backed up), and —
importantly — converts inline env secrets to env-by-name, parking the
values in a `0600` `.env` and reporting what it found.

## How it works

```
MCP client ──stdio JSON-RPC──> GATEWAY ──┬─> upstream MCP servers (registry)
                                         ├─> built-in product adapters
                                         └─> generic CLI tools (registry)
        all state (policy, pins, approvals, audit) ──> DAEMON (SQLite)
```

- **Namespaced merging** — every tool appears as `server__tool`;
  paginated upstream lists are fully consumed; odd tool names are
  normalised, with the mapping recorded.
- **Policy before everything** — each call is classified *before* it is
  forwarded: `auto` runs, `ask` becomes a pending approval (the agent
  gets an id instantly, never hangs), `blocked` never runs. Argument
  rules can jail paths (the gateway rewrites the argument to the
  resolved absolute path it checked) and deny dangerous argument
  patterns. Daily per-server budgets downgrade `auto` to `ask` when
  spent.
- **Approvals that cannot double-execute** — approving (CLI, or the
  daemon's local web page with a one-time URL token + per-action nonce)
  lets the owning session claim the call with an atomic single-use
  token in SQLite. Poll again and you get the stored result, not a
  second execution. Approvals expire (15 min TTL). "Approve always"
  promotes that one tool to `auto`, on the record.
- **Anti tool-poisoning pins** — the first time GateHaven sees a
  server, it pins a hash of every tool's description + schema. If a
  server later changes, adds or removes a tool, the affected tools are
  **quarantined** out of the combined list until you run
  `gatehaven approve-pins <server>`.
- **Audit you can verify** — the daemon is the only writer; every entry
  carries the hash of the previous one. `gatehaven audit verify`
  detects any tampering. Secrets in arguments are redacted before
  recording (hash-only for tools marked sensitive).
- **Least-privilege spawns** — upstreams get a scrubbed environment
  (only the variables you name, plus PATH/HOME/LANG), a locked working
  directory, their own process group, lazy start, bounded restarts and
  a 60 s watchdog timeout. Retries happen only for tools declared
  idempotent reads.
- **Stdout is sacred** — in `serve` mode, stdout carries JSON-RPC and
  nothing else; the selftest scans it line by line.

New servers are **safe by default**: until you classify their tools
(everything starts as `ask`), nothing runs unattended. Get suggestions
with `gatehaven test <server>` — it dry-handshakes the server and
proposes a classification per tool for your review.

## Threat model (honest)

| Attack | Mitigation | Residual risk |
|---|---|---|
| Malicious/compromised upstream server | Default-ask policy, least-privilege spawn, full audit | A tool you set to `auto` can still act; review with `test` |
| Tool poisoning / rug-pull (description changes) | Pin hashes + quarantine + `approve-pins` | A change you approve is trusted from then on |
| Prompt injection via tool output | Untrusted-origin envelope, 256 KB content-level truncation, 280-char descriptions in lists | The client model still reads the output; the envelope is a marker, not a filter |
| Local web approval page abuse | One-time URL token, per-action nonce, 127.0.0.1 only | A local process running as you can read the 0600 token file |
| Secret leakage | Env-by-name registry, redaction, hash-only mode for sensitive tools | Secrets inside tool *results* are the upstream's responsibility |
| Audit tampering | Hash-chained journal, daemon as sole writer, `audit verify` | An attacker who owns your account can delete the whole journal |
| Runaway agent | Daily budgets, blocked is unblockable, TTL'd approvals | Budgets are per calendar day, not per hour |
| Upstream network abuse | Policy + audit (see below) | **GateHaven cannot block an upstream's network access from the Python stdlib** — it is not a network sandbox |

Platform notes: on Windows, process groups and `rlimit` are approximate
and the daemon IPC falls back to loopback TCP + token; `doctor` reports
exactly what is degraded on your machine instead of failing silently.

## Commands

`serve` · `daemon start|stop|status` · `approvals` · `approve <id> [--always]`
· `reject <id>` · `approve-pins <server>` · `audit verify|export` ·
`stats` · `doctor` · `test <server> [--write-policy]` ·
`policy-import <file>` · `init --config <path>` · `install` · `selftest`

State lives in `~/.local/state/gatehaven` (override with
`GATEHAVEN_HOME`); profiles via `GATEHAVEN_PROFILE`; exposure profile
`GATEHAVEN_EXPOSURE=core` caps the listed tools at 60 (the rest stay
reachable through `gateway__find_tools`).

## Layout

- `gatehaven.py` — the gateway, adapters and CLI
- `gatehaven_daemon.py` — the state daemon (SQLite, IPC, approval page)
- `demo_upstream.py` — a demo MCP server that exercises the awkward
  protocol corners (pagination, changing descriptions, server pings…)
- `selftest.py` — the conformance suite (43 checks)
- `examples/` — registry + client config examples
- `DEMO.md` — a real run, with numbers

## License

Apache-2.0. Educational/defensive tooling: GateHaven gates tool calls;
it does not make the tools themselves safe.

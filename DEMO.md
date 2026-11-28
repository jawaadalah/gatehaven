# GateHaven — live demo transcript

Everything below was produced by actually running GateHaven on this
machine (daemon + gateway + demo upstream + the real product adapters),
not by mocking. Reproduce it with `python3 gatehaven.py selftest`
(43/43 conformance checks) and by pointing any MCP client at
`python3 gatehaven.py serve` with the default registry.

## Combined tool surface (one endpoint)

```
TOOLS total: 34   per source: {gateway: 3, demo: 12, denevane: 6,
                               designvane: 4, riskritual: 5, skillvane: 4}
```

The clivane adapter reports itself **absent** on this machine (the
clivane package is not installed here) — GateHaven fails soft and
`doctor` says so; nothing is faked. The moment the package exists, its
tools join the same list with no code change.

## Step by step

| Step | Result |
|---|---|
| Daemon start | `ping: {'ok': True}` — single state owner up |
| Client handshake | protocol `2025-03-26` negotiated |
| `demo__echo` (auto) | `halo dari demo`, wrapped in the origin/untrusted envelope |
| `demo__calc` 6×7 (auto) | `42` |
| `demo__ask_tool` (ask) | `PENDING APPROVAL id=ap_fc9845d19086` — nothing executed |
| `gatehaven approve ap_…` (CLI) | rc 0 |
| `gateway__approval_status` | `ask_tool executed (total executions: 1)` |
| Poll again | stored result returned; **executions on disk: 1** (single-use claim) |
| `demo__blocked_tool` | `BLOCKED by policy: rule 'demo__blocked_tool' -> blocked` — never reached the server |
| `riskritual__navigator` | real workflow recommendation JSON from the riskritual repo |
| `denevane__job morning-brief` (ask) | approved via CLI, then: `job morning-brief: verified (2 events, 1 overdue)` |
| Demo server changes `echo` description (variant 2) | `demo__echo` **quarantined** (absent from list, `demo__calc` unaffected); daemon reports exactly that one tool |
| `gatehaven approve-pins demo` | `demo__echo` restored |
| `audit verify` | `{'checked': 10, 'ok': True}` — hash chain straight |
| `stats` | 10 audit entries; per-server calls demo=5, denevane=2, riskritual=1; 0 errors; 0 pending |

## Benchmark — combined `tools/list`

Fresh gateway process per row; "cold" includes lazy-starting every
upstream and fetching every page of its tool list.

| Upstreams | Combined tools | Cold | Warm (cached) |
|---|---|---|---|
| 1 | 34 | 147 ms | 0 ms |
| 5 | 82 | 277 ms | 1 ms |
| 10 | 142 | 443 ms | 1 ms |

## Conformance

`python3 gatehaven.py selftest` → **43/43 checks passed**, covering the
design requirements B1–B25: pre-initialize rejection, string-id fidelity,
pagination merge, pin quarantine + restore, single-use approval claims,
TTL expiry, session-scoped approval status, path-jail argument rules with
resolved-path rewrite, content-level truncation of a 300 KB result,
secret redaction in the audit journal, stdout purity (every line of
gateway stdout parses as JSON-RPC), environment scrubbing, upstream
crash → structured error + idempotent-read retry, budget downgrade to
ask, and the 60-tool core exposure cap.

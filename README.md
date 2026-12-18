<div align="center">

<img src="web/public/logo.svg" width="88" alt="Hermite logo" />

# Hermite

**Autonomous penetration testing that keeps its receipts.**

Self-hosted, LLM-driven, multi-agent offensive security. A planner explores,
workers run real tools, and every finding stays bound to the assets and HTTP
traffic that prove it.

[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-6b34db)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/saalick/Hermite?color=6b34db)](go.mod)
[![Self-hosted](https://img.shields.io/badge/deploy-self--hosted-6b34db)](#quick-start)

[Quick start](#quick-start) · [How it works](#how-it-works) · [Features](#features) · [Configuration](#configuration) · [Architecture](#architecture) · [Security](SECURITY.md) · [Install guide](INSTALL.md)

</div>

---

## What is Hermite?

Hermite is a self-hosted penetration-testing platform driven by large language
models. It is **not a chat wrapper around a scanner**. A planner decomposes a
goal into concrete intents, worker agents execute those intents with real tools,
and the results are written back into **two linked graphs** — one for *what you
know about the target*, one for *how the test is progressing*.

Every finding can carry the exact request and response that justify it, and every
autonomous action passes through scope rules, human-in-the-loop approvals and
budgets before it touches a target. The whole thing ships as **one Go binary with
the web UI embedded**, backed by PostgreSQL and the LLM endpoint of your choice.

- **It explores, it doesn't chat.** Goal decomposition → intent dispatch → worker
  execution → write-back form a closed loop that keeps advancing until the goal is
  proven or exhausted.
- **Two graphs, one audit trail.** A shared *asset graph* records what exists; a
  per-task *exploration graph* records what was tried, what it produced, and why.
  Anchors link the two.
- **Findings with evidence.** A recording MITM proxy captures real traffic;
  findings, proof quotes and retests are tied to the precise request/response, and
  a replay-verification gate blocks a finding from being confirmed until its
  evidence has actually been replayed.
- **Autonomy with brakes.** Human approvals, argv-prefix command rules, scope and
  deny gates, token/turn budgets, a target-noise governor, and prompt-injection
  framing on all tool output.
- **Self-hosted and model-agnostic.** Bring your own Anthropic / OpenAI-compatible
  endpoint, Amazon Bedrock, or a local Ollama. Your data and your keys stay on your
  infrastructure.

> **Use Hermite only against systems you own or are explicitly authorized to
> test.** See [Permitted use](#license--authorized-use).

---

## Quick start

Requirements: Docker + Docker Compose, and an LLM endpoint (an Anthropic/OpenAI
API key, or a local Ollama).

```bash
git clone https://github.com/saalick/Hermite.git
cd Hermite

cp .env.example .env            # set POSTGRES_PASSWORD, HERMITE_RUNNER_TOKEN
                                # (and optionally an LLM key)

docker compose build hermite hermite-runner
docker compose --profile build-only build hermite-worker hermite-egress-proxy
docker compose up -d            # starts PostgreSQL, the panel, and the runner
```

`hermite-worker` and `hermite-egress-proxy` are **build-only** images: the runner
instantiates them per task from the Docker socket. A plain `docker compose up -d`
does not build them, so the first task of a fresh install would otherwise fail with
`No such image: hermite-egress-proxy:local`.

Open **http://localhost:8787**. On first visit, `/setup` asks for the one-time
setup token printed at startup:

```bash
docker compose logs hermite | grep "Setup token"
```

> **Docker Desktop (macOS / Windows):** add the overlay so agent isolation holds —
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d`.
> Without it the `hermite` container fails its isolation self-test.

Prefer a one-line installer, prebuilt binaries, release archives, or building the
single binary from source? See **[INSTALL.md](INSTALL.md)**.

---

## How it works

### Dual-graph architecture

Hermite keeps two graphs instead of one chat log:

- **Asset graph** — the shared, cross-task model of *what exists*: companies,
  domains, hosts, services, and the scope that bounds them.
- **Exploration graph** — a per-task record of *what was attempted*: intents,
  the facts and findings they produced, and the edges that explain why one step
  led to the next.

*Anchors* link an exploration node to the assets it concerns, so coverage and
provenance are always answerable: which assets were touched, by which intent,
with what result.

### The engine loop

```
goals ──▶ planner ──▶ intents ──▶ workers ──▶ write-back ──▶ planner (next round)
  │                                   │
  └── goal decomposition + scope      └── real tools (Bash, HTTP, scanners, browser)
```

The **planner** is the sole generator of intents. **Workers** execute them
concurrently with real tools, each behind the approval gate and egress scope.
Results flow back into the graphs, the planner re-plans, and the loop continues
until goals are proven or budgets run out. A **main agent** lets a human steer
mid-run.

### Evidence, not transcripts

A recording MITM proxy captures the real request/response for every HTTP action.
When a worker reports a finding it can bind the proof traffic to it; proof quotes
are checked verbatim against the captured body, and a **replay verification gate**
keeps a finding from being marked *confirmed* until one of its evidence requests
has been re-sent through the governed replay path. Findings are classified with a
canonical **VRT** (Vulnerability Rating Taxonomy) class and carry a realistic
severity ceiling for their class.

### Autonomy with brakes

- **Scope & deny gates** — every target a tool would reach is checked against the
  task's egress scope; out-of-scope hosts are refused or require approval.
- **Command rules** — argv-prefix allow/deny/ask rules on shell commands, decoded
  past quoting and wrappers, fail closed.
- **Human-in-the-loop** — approval gates for sensitive actions and a live chat to
  take over (CAPTCHA, 2FA, login).
- **Budgets & noise governor** — per-task and per-intent token/turn caps, plus an
  optional per-host request pacer so a run stays quiet.
- **Sandboxed execution** — worker commands run in isolated per-task containers
  with a dedicated egress proxy (see [Container sandbox](#container-sandbox)).

---

## Features

**Evidence & findings**
- Recording MITM proxy with CA tracing; real request/response bound to findings.
- Replay / tamper engine with an encoding toolkit, budget + circuit-breaker
  governor, and a replay-safety guard.
- Verification-token gate on `confirmed`, VRT classification, severity caps.
- Retests: re-run a filed finding in a dedicated session and record the verdict.

**Control & safety**
- Target scope enforcement, argv command rules, per-route auth, approval gates.
- Prompt-injection framing on tool output; untrusted-boundary handling.
- Token/turn budgets, anti-poll and fail-loop guards, target-noise governor.

**Assets & coverage**
- Shared asset graph with companies and scope; coverage frontier and ledger.
- Asset enrichment (DNS / HTTP) gated by scope.

**Platform**
- One Go binary, Next.js UI embedded; PostgreSQL primary + SQLite traffic index.
- Multi-provider LLM workers with rotation and failover.
- MCP tools, editable agent prompts, skills, memory, and Markdown report export.

---

## Configuration

Hermite reads `config.json`, environment variables, or the **System** screens in
the UI. The essentials:

| Area | Keys |
| --- | --- |
| **Database** | `HERMITE_PG_DSN` (or `HERMITE_PG_*`); see [External PostgreSQL](INSTALL.md) |
| **LLM** | `HERMITE_LLM_PROVIDER` (`anthropic`\|`openai`\|`openai-responses`\|`ollama`\|`bedrock-gateway`), `HERMITE_LLM_MODEL`, `HERMITE_LLM_BASE_URL`, `HERMITE_LLM_API_KEY` |
| **Local models** | add the server's `host:port` to `HERMITE_LLM_PRIVATE_ENDPOINTS` so the model list / connection test may reach it |
| **Sandbox** | `HERMITE_SANDBOX` (`required` default · `off` degraded), `HERMITE_RUNNER_TOKEN`, `HERMITE_RUNNER_URL` |
| **Budgets** | `HERMITE_TASK_BUDGET_TOKENS` / `_TURNS`, `HERMITE_INTENT_BUDGET_TOKENS` / `_TURNS` (unset = unlimited) |
| **Noise** | `HERMITE_NOISE_PROFILE` (`off`\|`quiet`\|`balanced`\|`aggressive`), `HERMITE_TARGET_USER_AGENT` |
| **Storage** | `HERMITE_ARCHIVE_STORAGE` (`local` default · `s3`) |

The panel listens on **:8787**. Secrets (`.env`, `keys/`, `data/`) stay on your
host and are never committed. For the full option list, reverse-proxy / HTTPS
deployment, external PostgreSQL and backups, see **[INSTALL.md](INSTALL.md)**.

### Multi-provider workers

Configure provider profiles in **System → LLM**, set the worker count to ≥ 2 in
**System → Settings**, then select an ordered **LLM config chain** on the task and
enable **multi-LLM worker rotation**. Rotation assigns successive intents across
providers (A, B, A, B…); each intent keeps its provider unless it fails over.
Turning rotation off restores ordered task-level failover.

---

## Architecture

Hermite is a Go monolith with the Next.js UI embedded, backed by PostgreSQL. Agent
capabilities come from the [`norma`](https://github.com/Autumn-27/norma) SDK
(`agentcore` / `tool` / `permission` / `harness` / `memory` / `transcript`).

```mermaid
flowchart TB
  subgraph FE["Frontend — Next.js (embedded in the single binary)"]
    UI["Dashboard · Tasks · Assets · Coverage · Traffic · Workspace · Settings"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/* · JWT auth · SSE"]
    ENG["engine scheduling loop"]
    MGR["Manager — task / engine / store lifecycle"]
  end
  subgraph AG["agent (norma SDK)"]
    GO["goals — decomposition + scope extraction"]
    PL["planner — sole intent generator"]
    WK["worker — executor ×N"]
    MA["mainagent — human-in-the-loop"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["Asset graph — assets / companies / scope"]
    EGRAPH["Exploration graph — nodes / anchors / activity"]
  end
  subgraph SUB["Supporting subsystems"]
    PROXY["Recording proxy — MITM + CA tracing"]
    GUARD["guard / intercept — tool approval gate"]
    ENR["enrich — DNS / HTTP"]
    EXT["MCP · skills · memory · report"]
  end
  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP fully traced"| PROXY
  WK --> GUARD
```

---

## Development

```bash
make verify        # gofmt + build + vet + lint + go tests, and the web lint/typecheck/tests/builds
go test ./...      # backend tests (needs a PostgreSQL reachable via HERMITE_PG_DSN)
```

The frontend lives in `web/` (Next.js, Biome, i18n, static export). The backend is
plain Go (`server/`, `agent/`, `db/`, `traffic/`, `intercept/`, `evidence/`,
`report/`). See `AGENTS.md` / `CLAUDE.md` for contributor conventions where present.

---

## Security

Hermite is an offensive-security tool that drives autonomous agents against live
targets. Read **[SECURITY.md](SECURITY.md)** for the threat model, the sandbox and
egress design, and how to report a vulnerability. Highlights:

- Worker commands run in isolated per-task sandboxes with a scoped egress proxy
  (`HERMITE_SANDBOX=required` by default; `off` is an explicit, logged downgrade).
- All target-bound tool calls pass the scope/deny gate; command rules fail closed.
- Tool output is treated as untrusted input to the model, with prompt-injection
  framing.

### Container sandbox

With `HERMITE_SANDBOX=required` (the default), the server refuses to start tasks
unless the runner is available, and each task's commands run in a throwaway
container with a dedicated egress proxy. Put a strong `HERMITE_RUNNER_TOKEN` in
`.env` (`HERMITE_RUNNER_TOKEN=$(openssl rand -hex 32)`). `HERMITE_SANDBOX=off`
disables isolation and is for trusted, local experimentation only.

---

## License & authorized use

Hermite is licensed under the **GNU Affero General Public License v3.0 only
(AGPL-3.0-only)** — see [LICENSE](LICENSE).

**Provenance.** Hermite incorporates open-source components under the AGPL-3.0 and
MIT licenses. The complete upstream copyright, license and author notices are
preserved in [`NOTICE`](NOTICE) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md),
and every file carrying third-party code bears a per-file change notice.

**Corresponding source (AGPL §13).** Because Hermite is network-deployable, the
running application offers its corresponding source to every user: the web UI
shows a **Source** link and the backend exposes `GET /api/source` (public). Set
`HERMITE_SOURCE_URL` to point it at your fork.

Derivative works must also be released under AGPL-3.0; in particular, if you modify
Hermite and provide it to users over a network, you must make the corresponding
complete source available to those users. The license does not restrict *how* the
software may be used — the authorization requirement below is an additional term
from the maintainers.

> **Permitted use.** Use Hermite only against systems you own, or that you are
> explicitly authorized to test: your own lab, your organization's assets, or a
> bug-bounty / vulnerability-disclosure program's targets within its published
> scope and rules of engagement. **Any use without authorization is prohibited.**

### Disclaimer

Hermite is provided "as is", without warranty of any kind. The authors and
contributors are not liable for any misuse or damage caused by this software. You
are solely responsible for complying with all applicable laws and for obtaining
proper authorization before testing any system.

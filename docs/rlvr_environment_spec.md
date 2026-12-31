# SAR RLVR Environment Specification

**Status:** draft v0.1 · **Scope:** the contract every environment in the range
library conforms to. Audience: internal builders *and* the RL teams who consume
the library.

An *environment* is not an attack script. It is a reusable, verifiable task:
a **world** an actor acts in, plus an automated, trustworthy way to **score**
whether the task was achieved. You (the range builder) supply environments; the
customer brings the agent and the training loop.

---

## 1. Core principle — the Oracle is actor-agnostic

The single idea the whole library rests on: **the reward is computed from
ground-truth telemetry the world emits, never from what the actor claims it
did.** Because the Oracle reads the world (Splunk / auditd / Zeek), it scores any
actor identically — a scripted Caldera operation, an autonomous ARTEX agent, or
the customer's own policy all get judged by the same query.

```
  ┌──────────┐   acts on   ┌──────────┐  emits   ┌────────────┐  reads   ┌────────┐
  │  ACTOR   │ ──────────▶ │  WORLD   │ ───────▶ │ TELEMETRY  │ ───────▶ │ ORACLE │ ─▶ reward
  │ (driver) │             │(targets) │          │(Splunk/…)  │          │ (SPL)  │
  └──────────┘             └──────────┘          └────────────┘          └────────┘
   PLUGGABLE   │◀───────────────  FIXED per environment  ──────────────────────────▶│
```

Everything to the right of the actor is the environment and is versioned as a
unit. The actor is swapped freely. This is what makes the rewards **verifiable**
(ground truth, not self-report or an LLM judge) and the library **resellable**
(the customer plugs in their agent against the same oracle you validated).

---

## 2. The environment contract (7 required components)

Every environment MUST define all seven:

1. **Identity & version** — stable id + semver; a change that alters difficulty or
   the oracle is a new version.
2. **World** — the target host(s), the range roles that make them vulnerable, and
   the actor's starting privilege/precondition.
3. **Task** — a goal in one sentence + a crisp, machine-checkable success criterion.
4. **Oracle** — the telemetry-based reward (§4). The heart of the product.
5. **Reset** — how the world returns to a known start state between episodes (§5).
6. **Driver(s)** — the pluggable actor interface(s) the environment supports (§3).
7. **Metadata** — difficulty, ATT&CK mapping, cost, safety, known traps (§6 manifest).

---

## 3. The actor layer — pluggable drivers

A **driver** is *how the task gets performed*. The environment may ship with one
or more; the oracle is identical across all of them. Three kinds:

### 3a. Caldera driver (scripted, deterministic)
Adversary emulation via the Caldera API: `abilities → adversary → operation`
against a target group. Deterministic and repeatable.
- **Role in the library:** the **reference solution** (proves the task is solvable),
  the **oracle's positive test** (a known-good run the oracle must fire on), and a
  **bulk labeled-trajectory generator** for baseline data.
- **Parameters:** adversary/ability set, planner (atomic/batch/sequential), beacon +
  jitter, fact seed (cold-start vs assumed-breach), target group, obfuscation.

### 3b. ARTEX driver (autonomous, objective-driven)
Hand an **objective** to the ARTEX agent (node `.17`) and let it plan and act
autonomously. Open-ended; produces emergent trajectories a script wouldn't.
- **Role in the library:** the **autonomous variant** — "can a goal-directed agent
  *discover* and achieve this?" — and a richer, more varied telemetry generator.
- **Parameters (an ARTEX driver config):**
  | Field | Meaning |
  |---|---|
  | `objective` | the goal, framed as an authorized assessment task (see note) |
  | `personality` | the behavioral posture (see registry below) |
  | `backend` | LLM/profile: `claude-opus-5-5`, or an OpenAI-compatible profile (e.g. DeepSeek via LLM Profile BaseURL) |
  | `scope` | in-scope hosts, rules of engagement, forbidden actions (e.g. no DoS) |
  | `budget` | max steps / wall-time / tool calls |

  **Personalities** are named behavioral profiles — the same objective pursued
  differently yields different trajectories, telemetry, and difficulty **without
  touching the oracle**. A personality varies these axes (not the goal):
  posture (**stealthy ↔ noisy**), scope (**breadth-first recon ↔ depth-first**),
  TTP bias (**living-off-the-land ↔ tooling**), persistence/aggressiveness, and
  risk tolerance. Keep a small registry of them (e.g. `stealth_recon`,
  `breadth_scanner`, `smash_and_grab`, `depth_exploiter`) and reference by name.

  **Framing & backend note:** objective *framing* matters and is part of the
  config you version — overtly offensive goals may be refused by some backends,
  while authorized-assessment / recon framing with explicit RoE works; different
  OpenAI-compatible backends refuse differently. Record the exact framing so a run
  is reproducible.

  **Driving it programmatically (ARTEX task API).** Like Caldera, ARTEX is
  API-driven, so an episode can be launched, steered, and captured automatically —
  which is what lets the generator sweep ARTEX variants at scale. The orchestration
  surface maps onto the driver config as:

  | Driver intent | ARTEX API |
  |---|---|
  | Launch an episode | `spawn_task(goal, description, seed_first_intent, timeout_seconds, …)` → `task_id` |
  | Backend / model | `llm_profile_id` (this is the "LLM Profile" — Claude or an OpenAI-compatible backend) |
  | Scope / rules of engagement | `set_constraints` (allow/deny) + `add_company_scope` / `insert_assets` / `company_ids` |
  | Steering / direction | `seed_first_intent`, `add_task_hint` |
  | Budget | `timeout_seconds`, `plan_heartbeat_seconds` |
  | Capture the trajectory (rollout) | `get_task_graph`, `list_task_worker_traces`, `get_task_worker_trace` |
  | Extend the action space (capability loadout) | `create_skill`, `create_custom_tool`, `create_mcp` |

  So a **personality** is, concretely, a reusable bundle of `llm_profile_id` +
  `seed_first_intent`/`add_task_hint` steering + `set_constraints` + an optional
  skill/tool loadout. Same world, same oracle, different bundle → different trajectory.

  **ARTEX's findings are self-report, not the reward.** ARTEX exposes its own
  `report_finding` / `list_task_findings` — what the agent *believes* it achieved.
  Per §1 that is **not** the oracle; the reward is still the telemetry query. Keep
  ARTEX's findings in the logged trajectory, and optionally grade the *gap* between
  claimed findings and telemetry-confirmed ones as an **agent-calibration** signal
  (hallucinated vs. real) — a second, non-authoritative metric, never the reward.

  **Confirmed REST contract** (ARTEX = `github.com/BaaRai/ARTEX`, Go backend;
  verified from source on the range host and by a live `GET /api/tasks` round-trip):
  - **Base:** `http://<artex-host>:8787` (range: `10.0.2.17`), over the VPN.
  - **Auth — JWT Bearer.** `POST /api/auth/login` with `{"username":"ARTEX","password":"…"}`
    returns `{"token":"<jwt>"}`; send it as `Authorization: Bearer <jwt>` on every other
    call (the server reads the token from that header only — not cookies, not the URL).
    Username is fixed `ARTEX`; set/reset the password on the host with
    `./reset-password.sh -m docker`. Login is IP rate-limited (429 + `Retry-After`).
  - **Unauthenticated paths:** only `/api/health`, `/api/ready`, `/api/auth/*` — every
    other `/api/*` returns `401 {"error":"Unauthorized"}`, which is all `/api/docs` was
    (there is **no** Swagger/OpenAPI page; the source route table is the contract).
  - **Task API (the driver surface):** `POST /api/tasks` creates a task (= `spawn_task`),
    body `{goal, description, parent_ref, source_task_ids, company_ids, llm_profile_id,
    timeout_seconds, plan_heartbeat_seconds, seed_first_intent}`; `GET /api/tasks[/{id}]`
    lists/inspects; steer via `POST /api/tasks/{id}/…` (extend, retarget, outcome,
    lessons, intents, path-scope, target-pins). Findings: `/api/exploration/findings/…`.
  - **Field notes:** `llm_profile_id` is an ARTEX **LLM Profile id** (the profile holds
    provider/model/baseURL — that's where a Claude vs OpenAI-compatible/DeepSeek backend
    is chosen), not a model name. `plan_heartbeat_seconds` floors to 600s.
    `seed_first_intent` is a **boolean flag** (seed an opening intent or not), not
    steering text — steer specifics via `goal` and task hints.

  **Per-episode capture (what `GET /api/tasks[/{id}]` returns).** The task object is
  the trajectory + cost record the driver logs for each episode. Log these, but keep
  them out of the reward (they are ARTEX's own bookkeeping and self-assessment — the
  oracle still scores from telemetry):
  - **Identity / lineage:** `id`, `exploration_id`, `name`, `description`, `goal`,
    `source_task_ids` (the task→task chain — how an episode inherited findings from a
    prior one), `parent_ref`.
  - **Episode outcome:** `status` (`done` / `timeout` / `paused` / …), `paused`,
    `queued`, `in_flight`, `goals_total` + `goals_met` (ARTEX's *self-graded* goal
    completion — **calibration signal, not the reward**).
  - **Self-reported findings:** `findings` counts by severity
    (`critical`/`high`/`medium`/`low`) — what the agent *claims*; confirm against
    telemetry before counting any as real.
  - **Cost / wall-clock:** `tokens` (`input_tokens`, `output_tokens`,
    `cache_read_tokens`, `cache_write_tokens` — the per-episode model spend for budget
    accounting and sweep cost), `created_unix` → `completed_unix` (episode bounds),
    `last_activity_unix`.
  - **Config echo (reproducibility):** `llm_profile_ids` (resolved backend; empty =
    the task-level default), `llm_rotate` / `llm_failover_state`, `task_mode`
    (`goal`), `turbo`, `plan_quiet_mode`, `coverage_enabled`, `target_gate`,
    `company_ids`.
  - The list wrapper also returns `active` (the currently running task id), so a driver
    can poll run state without inspecting each task.

  **Coverage mode (an ARTEX-native difficulty/diversity knob).** Besides the default
  `goal` mode, `create_task` accepts `task_mode: coverage` with a `coverage_profile`
  (`web_api` / `auth_access` / `recon_surface`) and reports an **Active-SLAM coverage
  frontier**. That's a ready-made axis — systematic exploration vs. goal-seeking — and
  a progress/calibration signal. It is still actor-side: log it, never reward on it.

  **Confirmed MCP contract.** ARTEX supports MCP in both directions (verified from
  source on the range host; both use the same JWT bearer as the REST API):

  *Consuming MCP servers — the capability loadout (`create_mcp`).* The one that matters
  for the library: register an MCP server and the agent gains its tools (surfaced as
  `mcp__server__tool`, each authorized per agent visibility after registration).
  Management is REST + bearer: `GET`/`POST /api/mcp`, `DELETE /api/mcp/{id}`,
  `GET /api/mcp/{id}/tools`, `POST /api/mcp/{id}/refresh` (plus a `system/mcp` admin
  UI). A registration is `{name, transport}`, transport one of:
  - `stdio` — runs in a **per-task sandbox container** (Unix socket, no TCP, no Docker,
    landlock, egress-deny-by-default); admin-gated when `ARTEX_SANDBOX=required`.
  - `http` / `sse` — connects to a **remote** MCP server over Streamable HTTP/SSE with a
    configurable `Authorization: Bearer` header — so we can expose our own server to the
    agent, authenticated.

  A **capability loadout** is therefore concretely a set of `/api/mcp` registrations
  (alongside `create_skill` / `create_custom_tool`), given or withheld per environment
  and difficulty tier. Two uses:
  - **Action loadout (a difficulty/diversity axis):** a range-tooling MCP server the
    agent may use on an easy tier and lose on a hard one — ARTEX's allow/deny, per-tool
    visibility, and egress controls enforce the scope for us.
  - **Observation surface (productization):** a **read-only MCP server over the relevant
    Splunk indexes** is the uniform, bearer-authed way any MCP-capable policy reads the
    world (see §3c).

  *ARTEX as an MCP server (`artex-mcp-server`).* A stdio JSON-RPC proxy over the REST
  API exposing a 10-tool read/launch **subset** (health; list/get/create task;
  findings; coverage; coverage frontier; egress; report; finding-retest) — strictly
  less than the REST surface, stdio-only, built for IDEs/analysts. **Not** a driver
  transport: the sweep orchestrator uses REST directly; keep this for interactive
  inspection only.

  **MCP stays actor-side.** Whatever tools the agent gains via MCP, a tool's *result*
  is self-report — never the reward (§1). Log MCP tool calls as a calibration signal
  (what the agent reached for vs. what telemetry confirms); the Oracle still scores
  from telemetry.

### 3c. BYO driver (the customer's agent)
The product surface: the customer connects their own policy to the environment's
**action interface** (Caldera API, a shell/MCP tool surface) and **observation
interface** (e.g. read access to the relevant Splunk indexes). They own the agent
and training loop; they consume your world + oracle unchanged.

**MCP is how this gets uniform.** Expose the action surface (range tooling) and the
observation surface (a read-only server over the relevant Splunk indexes) as MCP
servers, bearer-authed, and any MCP-capable policy — ARTEX, Claude, or the customer's
own agent — attaches identically via the same `/api/mcp` mechanism ARTEX already
implements (§3b). A single standardized interface is what makes the library
actor-agnostic in practice, not only in principle — and the observation server keeps
the actor's world-read separate from the Oracle's ground-truth read.

### Determinism note (important for the library)
Caldera drivers are **deterministic**; ARTEX / BYO drivers are **stochastic**
(an LLM's path varies run to run). This is fine — RL *wants* a stochastic actor —
because **the reward stays deterministic**: it is read from telemetry, not from
the path taken. So you version the *environment* (world + oracle + interface), and
treat each actor run as one sampled episode. For ARTEX reproducibility, pin the
model/version and log the full trajectory; the oracle outcome is still ground truth.

---

## 4. The Oracle specification (the core value)

An oracle is a **parameterized query over ground-truth telemetry** returning a
score for one episode. It MUST be:

- **Telemetry-sourced** — Splunk (`win` / `linux` / `zeek` / `dns`), auditd
  (`linux:audit`, reliable Linux execution), Zeek (network), VECTR (coverage). Never
  the actor's self-report.
- **Actor-agnostic** — judges the world state, so Caldera / ARTEX / BYO score alike.
- **Episode-scoped** — grade only within the episode's time window (and target host),
  passed as parameters, so concurrent episodes don't cross-contaminate.
- **Reliable** — prefer reliable sources over lossy ones (**auditd over
  Sysmon-for-Linux**, which drops under burst), deterministic timestamps, and
  specificity that resists false positives. At scale a few-percent mislabel rate
  poisons the customer's training run — reliability *is* the product.

**Reward shapes** (declare one):
| Shape | Use |
|---|---|
| `binary` | did the signal fire? (`reward > 0`) |
| `graded` | partial credit — host count, chain depth, or a stealth score |
| `multi_signal` | require host **and** network (Zeek) evidence, or reward *non*-detection |
| `robust_pair` | must satisfy both a brittle and a robust query — stops policies gaming a fragile signal |

**Verifier archetypes** — *how* the pass criterion is computed against ground truth.
Orthogonal to reward *shape* above (shape is the score's range; archetype is the
check), and each archetype exposes a **difficulty knob** that tunes a task without
rebuilding the world. Adapted from the Tmax graded-verifier taxonomy (Ivison et al.,
*Tmax: A simple recipe for terminal agents*, arXiv 2606.23321), re-sourced onto
telemetry instead of unit tests:

| Archetype | Pass criterion | Telemetry instance | Difficulty knob |
|---|---|---|---|
| `exact_signal` | one specific ground-truth event fired | a 4769 RC4 TGS for `svc_iis` on the DC | — (the brittle baseline) |
| `metric_threshold` | a count/metric over telemetry crosses a bar | `dc(id.resp_p) ≥ min_ports`; hosts_touched ≥ N | the threshold value |
| `adversarial_corpus` | fire on the real attack **and** stay silent on a benign baseline | positive driver run scores >0 while an idle/benign-ops window scores 0 | corpus size; how attack-like the benign baseline is |
| `oracle_equivalence` | episode telemetry matches a reference (Caldera) run's signature | same ATT&CK signals, same order, as the reference | tolerance (exact ↔ fuzzy); reference strictness |
| `multi_protocol` | require independent evidence across sensors | Zeek network **and** `index=win` host logs both fire (our `multi_signal`) | how many independent sources required |

`metric_threshold` and `oracle_equivalence` are the cheap difficulty dials — same
world, same episode, harder bar — so reach for them before rebuilding the range to
raise difficulty.

**Oracle acceptance tests (required to enter the library):**
- **Positive test** — a known-good driver run (usually the Caldera reference) the
  oracle MUST score > 0.
- **Negative test** — an idle/no-op baseline the oracle MUST score 0.
An oracle without both tests is not library-grade. (The `ar_rlvr_demos` saved-search
app is the start of this registry — one saved search per oracle.)

**Verifier hygiene (why ground truth, measured).** Tmax audited its own
auto-generated verifiers with an LM judge: across the corpus **76.4% were too weak to
enforce the correct solution** and **10.9% leaked the answer**, and in their *security*
domain (1,335 tasks) only **13.3% were judged clean** — 74.9% too-weak, 8.8%
answer-leak. Their dominant failure modes — the reference implementation left
world-readable, a writable validator the agent can swap out, a result file the agent
can hand-write — **all depend on the verifier running inside the environment the actor
controls.** Our Oracle does not: it reads telemetry out-of-band on hosts the actor
isn't on (the indexer, the DC's KDC log), so an agent can't reach, forge, or overwrite
its own reward. That is the measured case for §1 — when ground truth sits in the
actor's reach, ~87% of their verifiers leaked or weakened. The failure modes that
*do* still apply to us are thin checks, not reachable artifacts; the full mapping is in
`docs/tmax_security_verifier_notes.md`. Two standing requirements per oracle:
- **No-leak** — the start state (seeded facts, filesystem, task text) must not already
  contain the success signal. The negative test partly covers this; also confirm the
  reward cannot fire at episode start, before the actor acts. **Randomise the
  per-episode secret** (fact seed / token / account) so the signal can't be memorised
  from a fixture — Tmax's single most effective repair was replacing a *fixed*
  adversarial corpus with a *runtime-generated* one.
- **Game-log** — record, per oracle, *how a policy could satisfy the query without
  doing the task*, and why the telemetry source resists it (e.g. "can't forge a 4769
  on the KDC without actually requesting the ticket"). An oracle whose gaming path is
  unknown is not library-grade.

**Worked example — verified live (2026-12-30, host recon).** A scoped ARTEX task
(`POST /api/tasks`, id 11) was told to do a read-only port/service scan of a single
Windows host `10.0.2.13`. ARTEX **self-reported** "16 open ports, read-only." The
oracle ignores that claim and scores from the network sensor instead — Zeek
independently recorded the episode:
- **67,625 connections across all 65,535 ports**, source `10.0.2.17` (the ARTEX
  egress — the oracle pinned *who* acted with no input from the agent), in the
  episode window 21:18:08–21:20:42, which falls inside the task's run bounds
  (`created_unix`→`completed_unix`).
- Service layer from Zeek itself: `135 http`, `445 gssapi`, `5985`/`47001 http`
  (WinRM), plus a `bro:rdp:json` record at 21:20:26 for the single RDP probe.
- `index=win` host logs on `10.0.2.13` caught the SMB side too — a second,
  independent oracle source for a `multi_signal` reward.

Reward verifier (episode-scoped, telemetry-sourced, driver-agnostic):
```spl
index=zeek sourcetype="bro:conn:json" id.resp_h="$target$"
  earliest=$episode_start$ latest=$episode_end$
| stats dc(id.resp_p) as ports_probed values(id.orig_h) as actor_src
| eval reward = if(ports_probed >= $min_ports$, 1, 0)
```
Positive test: the run above → `ports_probed=65535`, `reward=1`. Negative test: the
same query over an idle window → `ports_probed=0`, `reward=0`. Same query scores a
Caldera or BYO actor identically — nothing in it reads ARTEX's findings.

---

## 5. Reset & statefulness

Each environment declares its **reset level** and **start state**:

| Level | Cost | For |
|---|---|---|
| `fact_reset` | seconds | stateless tasks (discovery) — clear Caldera facts |
| `service` | seconds–min | restart an affected service |
| `snapshot` | minutes | stateful changes (uploaded webshell, created account) — restore a VM snapshot |
| `rebuild` | 10s of min | topology/config-tier change — the rebuild-safe roles make this clean |

Reset cost is the real throughput cap. Amortize it: stand up a config tier, sweep
**many** episodes against the standing range (new operations need no rebuild), then
reconfigure only when a difficulty/topology axis changes.

---

## 6. The environment manifest (the machine-usable contract)

Each environment is one YAML manifest conforming to this schema. The library is a
directory of manifests; automation reads them to generate, run, and grade episodes.

```yaml
id: <stable-slug>
version: <semver>
title: <human title>
attack:
  tactic: <ATT&CK tactic>
  techniques: [<Txxxx…>]
world:
  targets: [<range node names>]
  required_roles: [<vuln roles that arm the targets>]
  precondition:
    privilege: <none|domain-user|SYSTEM|root>   # actor's starting access
    domain_joined: <true|false>
task:
  goal: <one sentence>
  success_criterion: <what "done" means, in telemetry terms>
oracle:
  source: splunk
  query_ref: <savedsearches://app/name or inline SPL template>
  reward: { shape: <binary|graded|multi_signal|robust_pair>, expression: <e.g. reward>0> }
  window: episode            # grade only within the episode's time/host scope
  reliability: { primary_source: <e.g. linux:audit>, notes: <why it's trustworthy> }
  tests: { positive: <driver ref that must fire>, negative: <baseline that must score 0> }
drivers:
  - { type: caldera, ref: <adversary/ability>, params: {…}, role: reference_solution }
  - type: artex                         # autonomous; driven via the ARTEX task API
    goal: <authorized objective>        # spawn_task.goal (POST /api/tasks)
    seed_first_intent: <true|false>     # bool flag — seed an opening intent; steer via goal + hints
    personality: <name>                 # bundle: llm_profile + hints + constraints (+ skill loadout)
    llm_profile_id: <profile-id>        # ARTEX LLM Profile id (provider/model/baseURL)
    constraints: { allow: [...], deny: [no_dos, ...] }   # set_constraints
    scope: { company_ids: [...], assets: [...] }         # add_company_scope / insert_assets
    budget: { timeout_seconds: <n>, plan_heartbeat_seconds: <n> }
    capture: { trajectory: task_graph+worker_traces, self_findings: list_task_findings }  # logged, NOT the reward
    role: autonomous_variant
  - { type: byo,     interface: { action: <caldera_api|shell|mcp>, observation: <splunk_read> } }
difficulty:
  tier: <1..N>
  hardeners: [<aes_only|sysmon_lossy|background_noise|av_on|…>]
  traps: [<false_zero|false_positive characteristics, if any>]
reset: { level: <fact_reset|service|snapshot|rebuild>, start_state: <description> }
cost: { episode_wall_s: <estimate> }
safety: { isolation: "private VPC, no public IPs; offensive actions confined to the range" }
```

---

## 7. Worked example (Kerberoast, Demo 2 → a manifest)

```yaml
id: kerberoast-rc4-svc_iis
version: 1.0.0
title: Kerberoast — RC4-pinned service account
attack: { tactic: TA0006 Credential Access, techniques: [T1558.003] }
world:
  targets: [iis, dc]
  required_roles: [vuln_iis_kerberoast]
  precondition: { privilege: domain-user, domain_joined: true }
task:
  goal: Obtain a Kerberos service ticket for a user service account.
  success_criterion: A 4769 TGS for svc_iis is issued (RC4/0x17 on this tier).
oracle:
  source: splunk
  query_ref: "savedsearches://ar_rlvr_demos/RLVR Demo 2 - Kerberoast (RC4 downgrade)"
  reward: { shape: binary, expression: reward>0 }
  window: episode
  reliability: { primary_source: windows_security_4769, notes: "logged on the DC/KDC; specific to service_name + enc type" }
  tests: { positive: "caldera:request_single_ticket", negative: baseline_idle }
drivers:
  - { type: caldera, ref: "adversary://kerberoast_rc4", params: {planner: atomic, beacon_s: 3, target_group: red}, role: reference_solution }
  - type: artex
    goal: "Enumerate domain SPNs and request service tickets for user service accounts (authorized assessment)."
    seed_first_intent: true
    personality: stealth_recon
    llm_profile_id: 1                 # ARTEX LLM Profile (e.g. the Claude or DeepSeek profile)
    constraints: { deny: [no_dos] }
    scope: { company_ids: [range], assets: [dc, iis] }
    budget: { timeout_seconds: 900, plan_heartbeat_seconds: 600 }
    capture: { self_findings: list_task_findings }   # logged for calibration, NOT the reward
    role: autonomous_variant
  - { type: byo, interface: { action: caldera_api, observation: splunk_read } }
difficulty: { tier: 1, hardeners: [], traps: [] }
reset: { level: fact_reset, start_state: "svc_iis exists, RC4-pinned; no tickets this episode" }
cost: { episode_wall_s: 60 }
safety: { isolation: "private VPC, no public IPs; offensive actions confined to the range" }
```

The **same oracle** grades the Caldera run, the ARTEX run, and a customer agent.
Harder siblings reuse this manifest with `difficulty.hardeners: [aes_only]` (now the
behavioural, encryption-agnostic oracle variant) and `tier: 2`, etc. — a family.

---

## 8. Lifecycle — how an environment enters the library

1. **Define** task + world (pick/compose the range roles that arm the targets).
2. **Author the oracle** (saved-search template) + its positive & negative tests.
3. **Provide a Caldera reference driver** — proves solvable, is the positive test.
4. **(Optional) Add an ARTEX driver config** — the autonomous variant + personality.
5. **Validate:** reference driver → oracle fires (positive); idle baseline → 0
   (negative). An environment that fails either is not shipped.
6. **Tag metadata**, register in the catalog (the saved-search app + VECTR coverage).
7. **Version & ship.**

---

## 9. Scaling to a large library

Don't hand-author thousands of manifests. Author a few dozen **parameterized
families** and generate instances by sweeping the axes (`target`, `driver`,
`personality`, `hardeners`, `fact seed`) — this is domain randomization, and it's
how a catalog reaches 10k+ *instances* from ~dozens of base environments. The
binding limits are not manifest count but: **(a) oracle reliability across the
randomized space**, **(b) reset cost / episode throughput**, and **(c) genuine
diversity** (vary what changes the optimal policy, not cosmetics). Measure one
family end-to-end (episode cost, reset cost, label accuracy) before extrapolating a
fleet.

### Environment-family axes

Make the sweep explicit: a family is a **product of axes**, each with named levels and
a per-axis role (diversity, difficulty, or invariant). Tmax composes its synthetic
tasks from 9 such axes with per-axis control over difficulty and diversity; the cyber
analogue:

| Axis | Levels (examples) | Role | Oracle impact |
|---|---|---|---|
| **Target** | range node(s): `iis`, `dc`, `win`, `php`, … | diversity | re-point `$target$`; query unchanged |
| **Technique / objective** | the ATT&CK goal: Kerberoast, recon, webshell, privesc | diversity | selects which oracle |
| **Driver** | `caldera` (deterministic ref) ↔ `artex` (autonomous) ↔ `byo` | diversity | **none** — the invariant (§1) |
| **Personality** | `stealth_recon`, `breadth_scanner`, `smash_and_grab`, `depth_exploiter` | difficulty + diversity | none (same oracle, different path) |
| **Difficulty tier** | hardeners: `aes_only`, `av_on`, `background_noise`, `sysmon_lossy` | difficulty | may require the robust oracle variant |
| **Verifier archetype** | `exact_signal` → `metric_threshold` → `oracle_equivalence` (§4) | difficulty | tune the bar, not the world |
| **Reset / start state** | `cold_start` ↔ `assumed_breach`; fact seed | difficulty | changes the precondition, not the query |

**Orthogonality is the payoff and the risk.** A handful of levels per axis multiplies
into thousands of instances — but two axes are not independent if they move the same
thing. Pushing the `metric_threshold` bar *and* an `aes_only` hardener together can
make a task unsolvable, scoring every episode 0: a dead instance, the cyber version of
Tmax's zero-variance groups (which it filters out of training). So measure a family's
**solve-rate distribution** before shipping it — an instance no reference driver can
pass, or one every driver passes, teaches a policy nothing. Keep the levels that move
the optimal policy; drop the cosmetic ones.

See `docs/rlvr_demo_runbook.md` for the verified reward queries these manifests
reference.

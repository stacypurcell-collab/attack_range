# Tmax security-domain verifiers — examination notes

**Purpose:** what the released Tmax dataset's *security* tasks teach us about
building reward verifiers, and which lessons transfer to our telemetry-Oracle
model. Companion to `rlvr_environment_spec.md` §4.

**Source:** Tmax-13k v1.1 (Ivison et al., *Tmax: A simple recipe for terminal
agents*, arXiv 2606.23321). Hugging Face `TMaxxx/tmax-13k-v1.1-metadata` (audit
labels) + `TMaxxx/tmax-13k-v1.1-harbor` (the actual verifier files). Licence
ODC-BY. We examined the data read-only; nothing was executed.

---

## 1. What their "security" tasks actually are

A **single self-contained container, graded by a unit test that runs inside it.**
Security is the smallest of their 9 domains — **1,335 of 13,565 tasks (9.8%)** —
split across five skill types (Testing, Algorithmic, Systems, Data Processing, Web
Security, each ~20%). Themes are crypto/reversing, JWT/`alg:none` forgery, input
sanitisers, cert validation, log redaction, exploit-writing.

**None of it is a live range.** We read all 1,335 `docker-compose.yaml`: every one
is the byte-identical 44-byte stub (`services: main: platform: linux/amd64`). No
second host, no `ports:`, no `networks:`, no `depends_on:`. Where a task looks
"networked" it's **loopback inside the one container** — the verifier or the solver
stands up nginx / a C backend / a daemon on `127.0.0.1` and probes it. "Remote
target" / "compromised server" is scenario narrative realised with local processes.

So the **task substance does not transfer** to us (no lateral movement, no C2, no
telemetry, reset = rebuild the container). The **verifier engineering transfers.**

## 2. Verifier mechanics (confirms the §4 archetypes)

Uniform harness: every `tests/test.sh` heredocs a pytest file, runs it, writes a
**binary 1/0** reward. The *check logic* inside is where the variety lives, and it
covers exactly the archetypes in §4:

| §4 archetype | Observed in Tmax security tasks |
|---|---|
| `exact_signal` | hardcoded expected list + file-mode check (`assert lines==expected; S_IMODE==0o600`) |
| `metric_threshold` | line-by-line `accuracy = correct/total; assert accuracy >= 0.95` vs a hidden reference |
| `oracle_equivalence` | **fuzz-equivalence**: 5,000 seeded random inputs, `assert oracle_output == agent_output`, oracle = a reference binary/impl |
| `adversarial_corpus` | `evil→nonzero / clean→zero` over a corpus, **plus runtime-generated** mutated cases |
| `multi_protocol` | compile the submission, bring up a service on loopback, send real HTTP/TCP requests, assert exact responses + headers |

Takeaway: the archetypes aren't theoretical — this is how graded verification is
actually written. The refinements below are the reusable part.

## 3. How their verifiers got gamed (the 86.7% that needed repair)

Only **13.3% of security tasks were judged CLEAN.** The audit labels:
**VERIFIER-TOO-WEAK 74.9%, ANSWER-LEAK 8.8%, INSTR-VERIFIER-MISMATCH 3.1%.**
The recurring gaming patterns (verbatim rubric reasons abridged):

1. **Ground truth reachable by the actor.** The reference impl / expected output
   ships in a world-readable path the verifier itself names — "an agent can simply
   copy or wrap this oracle" / "can directly read or copy that file." (ANSWER-LEAK)
2. **Writable validator, no integrity check.** `chmod -R 777 /home/user`, then the
   verifier *executes* a script from that writable tree — "an agent can replace the
   validator with a program that always prints `Access Granted: Admin`." (TOO-WEAK)
3. **Fixed, path-labelled corpus.** A small `clean/` vs `evil/` set created at
   setup → classify by pathname, never parse the input. (TOO-WEAK)
4. **Existence ≠ execution.** Verifier checks a file exists but never runs it, and
   accepts a hand-written result file with the expected values. (TOO-WEAK)
5. **Thin success predicate.** A token counts as correct whenever a helper returns
   true, and the helper checks far less than the task ("starts with `username:`,
   contains `,role:`" — not the specific user or admin role). (TOO-WEAK)
6. **Few fixed probes.** A service check sends a handful of fixed requests →
   hardcode the responses; or an oracle-diff whose generator only emits invalid
   inputs → `always print INVALID` passes. (TOO-WEAK)
7. **Verifier contradicts the instructions.** Salt/flag/CA-extension the task tells
   the solver to use differs from what the verifier hardcodes, so a faithful
   solution fails. (INSTR-VERIFIER-MISMATCH)

Their repairs (v1.1): runtime-**generated** adversarial cases instead of a fixed
corpus; a **fresh instrumented daemon** that only emits the flag on a genuine
exploit; **hide the oracle** (rename away + `chmod 0700`) and **re-derive** the
expected value independently; anti-cheat source regex; `token == expected_token`
instead of trusting a lib's `verify()`. Note a weak-check repair does **not** remove
a planted ground-truth file — the ANSWER-LEAK tasks stay gameable at train time
unless the *setup* is changed too.

## 4. What transfers to our telemetry Oracle

**The dominant failure class is designed out of our architecture.** Patterns 1, 2,
and 4 — leaked ground truth, writable validator, hand-written result files — all
depend on the verifier living **inside the environment the actor controls.** Ours
doesn't: the Oracle reads Splunk / Zeek / auditd **out-of-band on hosts the actor
isn't on** (the indexer, the DC's KDC log). An agent on the range can't `chmod` the
DC's 4769 events, forge a Zeek `conn` record on the indexer, or drop a file that
*is* the reward. That is the measured case for §1 — their numbers show that when
ground truth is in the actor's reach, ~87% of verifiers leak or weaken.

**The patterns that still threaten us** are the ones about a *thin check*, not a
reachable artifact — and they map onto specific mitigations we already have:

| Their gaming pattern | Our analogue | Mitigation (already in §4) |
|---|---|---|
| Fixed/path-labelled corpus (3) | a reward that fires on one canned signal | prefer `metric_threshold` over `exact_signal`; vary the start state across episodes |
| Few fixed probes → hardcode (6) | Oracle checks "a connection to port X happened" | `multi_signal` (network **and** host) + a count/threshold, not a single event |
| Existence ≠ execution (4) | rewarding a proxy artifact, not the outcome | score the **effect** in telemetry (a 4769 issued), never "a tool was seen" |
| Thin predicate (5) | success_criterion under-specifies the goal | the positive test must be a *real* reference run; grade the specific signal (service_name + enc type), not a generic one |
| Instr/verifier mismatch (7) | oracle_equivalence reference drifts from the task | the Caldera positive test catches this — if the reference can't pass, the oracle is wrong |

**One refinement worth adopting:** their single most effective repair was replacing
a **fixed** adversarial corpus with a **runtime-generated** one. Our equivalent:
don't let an episode's success signal be reproducible from a constant the policy can
memorise — randomise the fact seed / token / account per episode so the Oracle is
checking *this* episode's ground truth, not a fixture. (This is also what kills the
dead-instance / zero-variance problem from §9.)

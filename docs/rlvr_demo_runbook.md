# SAR Detection & RLVR Demo Runbook

A practical guide for running sanctioned adversary-emulation chains in the range,
verifying the resulting telemetry in Splunk via SPL, and treating each verifier
as a **deterministic reward** for Reinforcement Learning with Verifiable Rewards
(RLVR). Everything here runs in the isolated lab (private `10.0.2.0/24` behind the
WireGuard router; no target has a public IP).

Each demo is a self-contained recipe: the technique, the Caldera ability the
operator runs, the verifier SPL that scores it, and a sample of the real output.

---

## The verify-loop (the RLVR pattern)

```
technique  ->  Caldera ability (operator runs)  ->  verifier SPL (reward)  ->  pass/fail
```

Two principles make the reward trustworthy:

1. **Attribute the action — but know your platform's lineage limits.** On
   Windows, every Caldera action carries the agent as its parent, so
   `ParentImage="C:\Program Files\Caldera\sandcat.exe"` is a rock-solid anchor
   that separates emulated activity from background noise. On **Linux this does
   not hold**: Sysmon-for-Linux only builds lineage for processes whose
   ProcessCreate it witnessed, and the agent starts before Sysmon, so its
   children land with `ParentImage="-"` and a zero `ParentProcessGuid` —
   attribution by process tree is impossible. There, anchor **behaviourally** on
   the technique artifact instead (see Demo 3).

2. **Telemetry is ground truth, not the attack tool's exit code.** A Caldera link
   can report failure (`status=1`) while the technique actually succeeded (see
   Demo 2). Score the loop on what the environment *recorded*, never on what the
   offensive tool *claimed*. An RLVR reward keyed on the tool's status would have
   mislabelled a real detection as a miss.

A good verifier also matches *how the technique manifests*. A query that assumes
the wrong artifact returns a false zero on a technique that genuinely ran (see
Demo 1). Design the reward around the real signal, and prefer a **behavioural**
signal over a brittle indicator where one exists.

---

## Telemetry map (what is visible where)

| Source | Host(s) | Index | Key events |
|---|---|---|---|
| Sysmon (Windows) | DC, IIS, WIN | `win` | ProcessCreate (1), NetworkConnect (3), FileCreate (11), DNS (22) |
| Windows Security | DC, IIS, WIN | `win` | 4688, 4624/4634, 4769 (Kerberos TGS), 4768 |
| PowerShell | DC, IIS, WIN | `win` | 4104 script-block |
| Sysmon for Linux | php (+ other Linux nodes) | `linux` (`sysmon:linux`) | ProcessCreate (1), NetworkConnect (3) — lossy under burst; see `roles/linux_telemetry` |
| auditd | php (+ other Linux nodes) | `linux` (`linux:audit`) | execve/execveat (`syscall=59`) — reliable capture + `ppid`/`auid` lineage; see `roles/auditd_telemetry` |
| Zeek | network sensor | `zeek` | conn/http/dns/files/... (network only) |

Coverage is **asymmetric**: Windows nodes have rich host telemetry; Linux host
execution became visible with the `linux_telemetry` role (Sysmon) and is now made
*reliable* by the `auditd_telemetry` role — Sysmon drops execs under burst and has
no usable agent lineage; auditd does neither (see Demo 3 and the auditd bake-off).
The C2 beacon itself (`POST /beacon` to the Caldera server) is visible in `zeek`
for any OS and is a universal network reward.

---

## Per-session setup

1. **VPN.** After a suspend/resume the router's public IP changes — update the
   WireGuard `Endpoint` (see the resume checklist) and bring the tunnel up.
2. **Agents.** Confirm the agents are alive and **trusted** — Caldera will not
   task untrusted agents, and trust is dropped when an agent goes dark:
   ```bash
   curl -s -H "KEY: ADMIN123" http://10.0.2.16:8888/api/v2/agents \
     | jq -r '.[] | [.paw, .platform, "trusted="+(.trusted|tostring)] | @tsv'
   ```
   Re-trust any that show `trusted=false`:
   ```bash
   curl -s -X PATCH -H "KEY: ADMIN123" -H "Content-Type: application/json" \
     -d '{"trusted": true}' http://10.0.2.16:8888/api/v2/agents/<paw>
   ```
   A short beacon interval makes a chain finish in seconds instead of minutes:
   `-d '{"sleep_min":2,"sleep_max":4}'` on the same endpoint.

**Running SPL from the CLI** (Splunk REST oneshot, admin creds are the lab default):
```bash
curl -sk -u admin:changeme123! \
  'https://10.0.2.10:8089/services/search/jobs/oneshot' \
  --data-urlencode search='search index=win ... | stats count' \
  -d output_mode=csv -d count=0
```

---

## Demo 1 — Discovery

**Tactic:** Discovery · **Techniques:** T1087, T1057, T1018, T1135, T1033

**Run it.** Operations -> Create Operation -> Adversary **Discovery** (12 abilities),
Group `red`, Start. Abilities task at the next beacon.

**What actually runs.** These abilities are PowerShell *cmdlets executed
in-process* (`Get-WmiObject Win32_UserAccount`, `$env:username`, `Get-SmbShare`,
`nltest /dsgetdc`, ...). There is **no** child `whoami.exe`/`ipconfig.exe` to
catch — so a "discovery binary process-create" query scores **zero on a technique
that absolutely ran**. That is the trap this demo teaches.

**Verifier (reward) — attributed execution + the command itself:**
```
index=win source="*Microsoft-Windows-Sysmon*" EventCode=1
  ParentImage="C:\\Program Files\\Caldera\\sandcat.exe" Image="*\\powershell.exe"
| rex field=CommandLine "(?i)-(?:enc(?:odedcommand)?|command|c)\s+(?<cmd>.*)$"
| eval cmd=coalesce(cmd, CommandLine)
| stats count as reward values(cmd) as commands by host
```
`reward > 0` per host means Caldera executed there; `commands` gives per-technique
granularity for free. PowerShell 4104 is the corroborating detail layer.

**Sample output (verified):** 16 `sandcat.exe -> powershell.exe` spawns on each of
AR-WIN-12, AR-WIN-13 and the DC (~730 PowerShell 4104 script blocks), with the
commands mapping cleanly to ATT&CK:

| Command | ATT&CK |
|---|---|
| `$env:username` | T1033 System Owner/User Discovery |
| `Get-WmiObject -Class Win32_UserAccount` | T1087 Account Discovery |
| `Get-SmbShare \| ConvertTo-Json` | T1135 Network Share Discovery |
| `nltest /dsgetdc:$env:USERDOMAIN` | T1018 Remote System Discovery |

---

## Demo 2 — Kerberoasting

**Tactic:** Credential Access · **Technique:** T1558.003

**Target (pre-built by `roles/vuln_iis_kerberoast`).** Service account `svc_iis`
with SPN `HTTP/webapp.attackrange.local`, pinned to **RC4-only**
(`msDS-SupportedEncryptionTypes = 4`). Any domain principal can request its
service ticket, and the KDC must issue it as **RC4 (0x17)** — crackable offline.

**Run it.** Build a focused profile (Adversaries -> + -> add **Request All Tickets
via PowerShell**) or use the stock **Super Spy** profile, then run an operation
against group `red`. The agents request a TGS for every SPN in the domain,
including `svc_iis`.

**Verifier (reward) — the RC4 downgrade:**
```
index=win EventCode=4769 service_name=svc_iis TicketEncryptionType=0x17
| stats count as reward by service_name TicketEncryptionType host
```

**Sample output (verified).** The RC4 ticket for `svc_iis` stands alone against an
all-AES baseline:

| service_name | encryption | count |
|---|---|---|
| AR-…$ / WIN-12$ / WIN-13$ / krbtgt | AES256 (0x12) | 3 each |
| **svc_iis** | **RC4 (0x17) — roastable** | **3** |

Execution attribution: `sandcat.exe -> powershell.exe` on all three agents.
Note that 4769 is logged on the **DC** (the KDC issues the ticket), regardless of
which member host requested it.

**Behavioural verifier (robust).** An RC4-pinned account makes `0x17` a crisp
signal, but a hardened (AES) SPN account defeats the "RC4" rule. The
encryption-agnostic signal is a TGS request for a *user* account (not a `$`
machine account, not `krbtgt`):
```
index=win EventCode=4769 NOT service_name="*$" service_name!=krbtgt
| stats count by service_name
```

**Reading note — tool status vs. telemetry.** The operation console may show the
link **failed** with:
```
Ldap Error(0x51 -- Server Down): ldap_connect
Failed to retrieve DN for domain "%USERDNSDOMAIN%"
Warning: No valid targets specified, reverting to current domain.
```
This is **not** a failure of the roast. The agent runs as `SYSTEM`, which has no
`%USERDNSDOMAIN%` environment variable, so the `setspn -T %USERDNSDOMAIN%`
enumeration step errors — then *reverts to the current domain* and enumerates the
SPNs anyway. The tickets are requested and the reward fires. Caldera marks the
link `status=1` only because `setspn` exited non-zero. **The reward query is the
authority, not the console.** For a clean `status=0`, use **Request A Single
Ticket via PowerShell** with the SPN set directly to
`HTTP/webapp.attackrange.local`, which skips enumeration entirely.

---

## Demo 3 — Linux Execution & Discovery

**Tactic:** Discovery · **Techniques:** T1033, T1087.001, T1082 · **Host:** the
php node (the Linux sandcat agent runs as **root**)

**Run it.** Build a `Linux Discovery` adversary profile (Adversaries -> + -> add
the abilities below, **Save**), then create an operation against group `red`
**with that profile selected** — if you leave the adversary unset, Caldera runs an
empty `ad-hoc` profile and the op sits at `links=0`. Only the Linux agent has a
shell executor for these, so it is the one that runs them. Abilities (all stock,
linux `sh` executor):

| Ability | ATT&CK | Artifact |
|---|---|---|
| Current User | T1033 System Owner/User Discovery | `sh -c whoami` |
| Enumerate all accounts (Local) | T1087.001 Local Account Discovery | `cat /etc/passwd` |
| Environment variables discovery (…linux) | T1082 System Information Discovery | `env` |
| Collect ARP details | T1016 / T1018 | needs `net-tools` (`apt install net-tools`), else fails `status=1` |

**The finding — Linux has no usable agent lineage.** The Windows demos anchor on
`ParentImage=...\sandcat.exe`. On Linux that anchor returns **zero even though
the abilities ran**: every sandcat child lands with `ParentImage="-"` and
`ParentProcessGuid={00000000-0000-0000-0000-000000000000}`. Sysmon-for-Linux only
tracks processes whose ProcessCreate it saw; the agent started before Sysmon (and
rode through suspend/resume), so it is not in the process table and nothing points
back to it. The `sh -c` wrapper is no better — capture is inconsistent (`sh -c
whoami` was logged as a `dash` process, but `cat` and `env` appeared only as the
bare binary).

**Verifier (reward) — behavioural, anchored on the technique artifact:**
```
index=linux EventID=1 User=root
  (CommandLine="cat /etc/passwd" OR CommandLine="sh -c whoami" OR CommandLine="env")
| eval technique=case(CommandLine=="sh -c whoami","T1033",
    CommandLine=="cat /etc/passwd","T1087.001", CommandLine=="env","T1082")
| stats count as reward values(Image) as image by technique
```

**Sample output (verified).** Three techniques, each a clean hit, as `root`, at
the correct `_time`:

| technique | artifact | image |
|---|---|---|
| T1033 | `sh -c whoami` | `/usr/bin/dash` |
| T1087.001 | `cat /etc/passwd` | `/usr/bin/cat` |
| T1082 | `env` | `/usr/bin/env` |

**The RLVR lesson.** Attribution models do not transfer across platforms. The
Windows "parent is the agent" anchor is a dead end on Linux; the portable reward
is the **behavioural** one — detect the technique by the action it performs
(reading `/etc/passwd`, dumping `env`), which is how Linux detection works
regardless of process lineage. If you need lineage attribution anyway, restart
the agent *while Sysmon is running* so its ProcessCreate is captured — then
children link by `ParentProcessGuid` — but that breaks on every restart or
resume, so prefer the behavioural anchor.

---

## Linux capture — auditd vs Sysmon-for-Linux (bake-off)

Demo 3 exposed a second problem, worse than the lineage one: **Sysmon-for-Linux
drops execution events silently.** Re-running the discovery burst, `arp -a`
returned `status=0` in Caldera yet never landed in `index=linux` — Sysmon's eBPF
ring buffer overwrites short-lived process events under load and exposes **no
counter** to say it happened. For a verifiable-reward pipeline that is
disqualifying: a missing reward is indistinguishable from an ability that never
ran.

**Bake-off.** auditd (kernel syscall audit) was installed alongside Sysmon and
both fed the same 30× discovery burst (fired in ~1 s):

| artifact | auditd captured | Sysmon captured |
|---|---|---|
| `arp` (T1016) | **30 / 30** | 27 / 30 |
| `whoami` (T1033) | **30 / 30** | 28 / 30 |
| `cat /etc/passwd` (T1087.001) | 35 | 33 |
| `env` (T1082) | 34 | 31 |

auditd held `lost=0`, `backlog=0` throughout (`auditctl -s` reports the `lost`
counter, so drops are *measurable*). It also **restores the lineage Demo 3 called
impossible**: the SYSCALL record carries a real `ppid` and `auid` (the immutable
login UID, stable across `sudo`), so agent children *can* be attributed by PID —
the zero-GUID problem is a Sysmon artefact, not a Linux one.

**Formalised** in the `auditd_telemetry` role (applied to the php node; runs
**alongside** Sysmon, which is kept for its clean NetworkConnect events). auditd
forwards to `index=linux`, `sourcetype=linux:audit`; `execve` is `syscall=59`
(x86-64). Indexer-side timestamp props for `linux:audit` live in the
`splunk_linux_telemetry` app, so a rebuilt indexer parses them deterministically.

**Reliable reward anchors (auditd):**
```
# by technique artifact (portable, behavioural — the recommended default)
index=linux sourcetype=linux:audit type=SYSCALL syscall=59
  (comm=arp OR comm=whoami OR comm=cat OR comm=env)
| stats count as reward values(exe) as exe by comm

# by agent lineage (now possible): children of the sandcat PID
index=linux sourcetype=linux:audit type=SYSCALL syscall=59 ppid=<sandcat-pid>
```
Resolve the agent PID with `pgrep -x sandcat` on the php node. Prefer the
behavioural form as the reward; reach for `ppid`/`auid` when you need provenance.

---

## Appendix — quick reference

**Caldera (C2 on the kali node):** `http://10.0.2.16:8888`, header `KEY: ADMIN123`
(red) / `BLUEADMIN123` (blue). Agents: `/api/v2/agents`; operations:
`/api/v2/operations`; abilities: `/api/v2/abilities`; adversaries:
`/api/v2/adversaries`.

**Splunk indexer:** `10.0.2.10` (REST `:8089`, web `:8000`). Indexes: `win`,
`linux`, `zeek`, `dns`.

**Status:** Demos 1 (Discovery), 2 (Kerberoast) and 3 (Linux Execution) are
verified end-to-end. Note the platform split in the reward anchor: Windows
attributes by `ParentImage=...\sandcat.exe`; on Linux, prefer the **behavioural**
anchor on the technique artifact, now backed by **auditd** (`linux:audit`,
`roles/auditd_telemetry`) which captures reliably and restores `ppid`/`auid`
lineage — Sysmon-for-Linux is kept alongside for NetworkConnect (see Demo 3 and
the auditd bake-off).

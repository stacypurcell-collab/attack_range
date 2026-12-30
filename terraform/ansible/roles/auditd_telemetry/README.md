# auditd_telemetry

Reliable Linux process-execution telemetry via **auditd**, forwarded to Splunk as
`index=linux`, `sourcetype=linux:audit`. Runs **alongside** `linux_telemetry`
(Sysmon-for-Linux); the two are complementary:

| | execution capture | lineage | network events |
|---|---|---|---|
| Sysmon-for-Linux (`linux_telemetry`) | lossy under burst — eBPF ring buffer drops **silently** | `ParentImage="-"`, zero `ParentProcessGuid` | clean `EventID=3` |
| **auditd (`auditd_telemetry`)** | **no silent drops** — sized kernel backlog + `lost` counter | reliable `ppid` + `auid` (immutable login UID) | clunky |

Measured on the php node (30x discovery burst, fired in ~1s): auditd captured
**30/30** of `arp` and `whoami` with `lost=0`; Sysmon-for-Linux dropped ~7–10% of
the same burst with no counter to flag it. See `docs/rlvr_demo_runbook.md`.

## What it does
- Installs `auditd` + `audispd-plugins`.
- Deploys an `execve`/`execveat` ruleset (`/etc/audit/rules.d/exec.rules`) with a
  generous backlog (`-b 16384`) so bursts are queued, not dropped.
- Sets `log_group = adm`, makes `/var/log/audit` group-traversable, and adds the
  forwarder user to `adm`, so the UF can read `audit.log`.
- Deploys a UF input app (`ar_auditd`) monitoring `/var/log/audit/audit.log`.

Indexer-side timestamp parsing for `sourcetype=linux:audit` lives in the
`splunk_linux_telemetry` role's `ar_linux_telemetry` app.

## Reward anchor (RLVR)
auditd is the execution-capture backbone. `execve` is `syscall=59` (x86-64).
Attribute agent activity by auditd's reliable fields — children of the Caldera
agent by PID:
```
index=linux sourcetype=linux:audit syscall=59 ppid=<sandcat PID>
```
(resolve the PID with `pgrep sandcat`), or behaviourally on the technique
artifact (`comm="arp"`, `exe="/usr/bin/cat"`). `auid` gives the original login
identity even across `sudo`.

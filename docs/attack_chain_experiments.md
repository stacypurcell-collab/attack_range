# Attack-Chain Experiments — Purple-Team Playbook

A reproducible way to run a full intrusion chain **inside the isolated SAR**, watch it land
in the telemetry, and pair each step with the **detective control** that sees it and the
**preventive control** that stops it.

Chain under test:

```
recon → initial access → persistence → lateral movement → C2 → collection → exfiltration
```

Everything here is contained in the live-testing range (`templates/gcp/vuln_live_gcp.yml`,
see [vuln_live_range_runbook.md](vuln_live_range_runbook.md)). The range has no route to the
public internet except the WireGuard management tunnel and NAT egress; targets are
deliberately vulnerable and patch-frozen.

> **Scope of this doc.** This is a **detection-and-prevention** playbook. The offense is
> *driven* by ARTEX (the range's autonomous red-teamer) or by an operator using the Kali
> tooling; each phase names the ATT&CK technique and, where it exists, the
> [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) test to emulate it, so
> emulation comes from a maintained library rather than bespoke payloads. The depth here is
> in the **Detect** (Splunk SPL) and **Prevent** columns.

---

## 1. Telemetry inventory (validated against the live range)

What each sensor gives you, confirmed present in Splunk on range `ae72e9e1`:

| Source | Index / sourcetype | Key events / fields | Covers |
|---|---|---|---|
| Zeek (PHP .14, IIS .12 + sensor .15) | `zeek` / `bro:conn:json` | `id.orig_h`, `id.resp_h`, `id.resp_p`, `proto`, `service`, `duration`, `orig_bytes`, `resp_bytes`, `conn_state` | recon, C2 beacons, exfil volume |
| | `zeek` / `bro:http:json` | `method`, `uri`, `host`, `user_agent`, `status_code`, `request_body_len`, `response_body_len`, `uri` | web exploit, webshell, HTTP C2 |
| | `zeek` / `bro:dns:json` | `query`, `qtype_name`, `answers` | DNS C2 / DNS exfil |
| | `zeek` / `bro:ssl:json` | `ja3`, `ja3s`, `server_name`, `validation_status` | TLS C2 fingerprinting |
| | `zeek` / `bro:smb_mapping:json`, `bro:smb_files:json`, `bro:rdp:json` | share/file/rdp metadata | lateral movement |
| Sysmon (dc, iis, win) | `win` / `XmlWinEventLog` | EID **1** proc, **3** net, **10** LSASS, **11** file, **13** reg, **22** DNS; fields `Image`, `ParentImage`, `CommandLine`, `ParentCommandLine`, `DestinationIp`, `TargetFilename` | process/host behaviour |
| Windows Security (dc, iis, win) | `win` / `XmlWinEventLog` | **4688** proc+cmdline, **4104** PS script block, **4624/4648** logon, **4768/4769/4776** auth, **4662** dir access, **4698** task, **7045** service, **4720** account | auth, persistence, cred abuse |
| VECTR | web UI :8081 | assessment / campaign tracking | map runs to ATT&CK, track detect/prevent coverage |

Baseline-present codes: `1, 11, 13, 22, 4688, 4104, 4624, 4648, 4672, 4768, 4769, 4776`.
Codes marked **⟳ appears on run** below are not in baseline (they require the attack step):
`Sysmon 10, 4662, 4698, 7045, 4720`.

---

## 2. Running an experiment

1. **Open a VECTR assessment** (`:8081`) for the run; create one campaign per phase so detect/prevent
   coverage is tracked per technique.
2. **Drive the offense** from the Kali box (`10.0.2.16`) or via ARTEX (`:8787`). Point it at a
   single phase at a time and let the telemetry settle (~1 min) before moving on — this keeps the
   log timeline clean and makes the chain legible.
3. **Watch the Detect searches** below in Splunk (`:8000`). Run each over the experiment window.
4. **Record** which controls fired in VECTR; then apply the Prevent control and re-run the phase to
   confirm it's closed.

All Detect searches assume `index=zeek` / `index=win` and a tight `earliest`/`latest` around the run.
Field names follow the Splunk Add-on for Windows / Sysmon TA; adjust to your CIM data model if you
normalise (`Processes`, `Authentication`, `Network_Traffic`).

---

## 3. The chain, phase by phase

### Phase 1 — Recon (T1595 Active Scanning, T1046 Network Service Discovery)

- **Emulate:** host/port sweep and web enumeration from Kali (`nmap`, `ffuf`, `nikto`) against
  the PHP/IIS/DC hosts.
- **See it (Detect):** one source touching many ports/hosts in a short window.

```spl
index=zeek sourcetype="bro:conn:json" earliest=-15m
| stats dc(id.resp_p) AS ports dc(id.resp_h) AS hosts values(id.resp_p) AS port_list by id.orig_h
| where ports > 20 OR hosts > 5
| sort - ports
```
Web content discovery (404 fan-out):
```spl
index=zeek sourcetype="bro:http:json" status_code=404 earliest=-15m
| stats count dc(uri) AS uniq_uris by id.orig_h id.resp_h
| where uniq_uris > 30
```
- **Prevent:** network segmentation and host firewalls so only required services are reachable;
  reduce the exposed surface; rate-limit / alert on scan patterns at the perimeter.

---

### Phase 2 — Initial Access (T1190 Exploit Public-Facing Application)

Targets: PHP (PHP2Shell, CVE-2026-109618/9) and IIS/ASP.NET (NemesIIS, CVE-2026-142748).

- **Emulate:** exploit the web target; the signal is an anomalous request followed by the web
  service spawning a shell/interpreter.
- **See it (Detect):** web server process spawns a shell — the single highest-fidelity signal.

```spl
index=win sourcetype="XmlWinEventLog" EventCode=1
  (ParentImage="*\\w3wp.exe" OR ParentImage="*\\php*.exe" OR ParentImage="*\\httpd.exe")
  (Image="*\\cmd.exe" OR Image="*\\powershell.exe" OR Image="*\\sh" OR Image="*\\bash")
| table _time host ParentImage Image CommandLine
```
Suspicious write into web root (webshell dropped):
```spl
index=win sourcetype="XmlWinEventLog" EventCode=11
  TargetFilename IN ("*\\inetpub\\wwwroot\\*","*\\htdocs\\*","*\\www\\*")
  (TargetFilename="*.aspx" OR TargetFilename="*.asp" OR TargetFilename="*.php" OR TargetFilename="*.jsp")
| table _time host Image TargetFilename
```
Zeek view (anomalous POST to the app):
```spl
index=zeek sourcetype="bro:http:json" method=POST earliest=-15m
| stats count values(uri) AS uris by id.orig_h id.resp_h user_agent
| where count > 0
```
- **Prevent:** patch (the vuln is deliberately frozen here — unfreezing via
  `windows_freeze_updates`/`vuln_iis_disable_windows_update` closes it); run the app pool as a
  least-privileged identity; put a WAF/virtual patch in front; strip write perms on web roots.

---

### Phase 3 — Persistence (T1505.003 Web Shell, T1053.005 Scheduled Task, T1136 Create Account, T1547 Run Key)

- **Emulate:** install a webshell / scheduled task / service / run-key / new account
  (Atomic Red Team `T1053.005`, `T1136.001`, `T1547.001`).
- **See it (Detect):**

Scheduled task created — **⟳ appears on run** (EID 4698):
```spl
index=win sourcetype="XmlWinEventLog" EventCode=4698
| table _time host TaskName Task_Content
```
New local account — **⟳** (EID 4720):
```spl
index=win sourcetype="XmlWinEventLog" EventCode=4720
| table _time host TargetUserName SubjectUserName
```
Run-key / autostart registry write (Sysmon 13):
```spl
index=win sourcetype="XmlWinEventLog" EventCode=13
  TargetObject IN ("*\\CurrentVersion\\Run*","*\\CurrentVersion\\RunOnce*")
| table _time host Image TargetObject Details
```
- **Prevent:** application allow-listing (WDAC/AppLocker); restrict who can create tasks/services;
  monitor and alert on new privileged accounts; constrained-language PowerShell.

---

### Phase 4 — Lateral Movement (T1021.002 SMB/Admin Shares, T1047 WMI, T1550.002 Pass-the-Hash, T1558 Kerberos)

- **Emulate:** move from the web host toward `dc`/`win` with `impacket` (psexec/wmiexec/smbexec),
  pass-the-hash, or Kerberos abuse.
- **See it (Detect):**

Remote service install (PsExec-style) — **⟳** (EID 7045):
```spl
index=win sourcetype="XmlWinEventLog" EventCode=7045
| table _time host Service_Name Service_File_Name Service_Type
```
Network logon with explicit creds from an internal host (PtH / remote exec):
```spl
index=win sourcetype="XmlWinEventLog" EventCode=4624 Logon_Type=3
  NOT Source_Network_Address IN ("-","127.0.0.1","::1")
| stats count values(Account_Name) AS accts by host Source_Network_Address
| where count > 3
```
Kerberoasting (bulk service-ticket requests, RC4):
```spl
index=win sourcetype="XmlWinEventLog" EventCode=4769 Ticket_Encryption_Type=0x17
| stats count dc(Service_Name) AS svcs by Account_Name
| where svcs > 5
```
Zeek SMB to the DC from a non-admin host:
```spl
index=zeek sourcetype="bro:smb_mapping:json" earliest=-15m
| stats count values(path) AS shares by id.orig_h id.resp_h
```
- **Prevent:** SMB signing; LAPS for local admin; tiered admin / no shared local-admin creds;
  disable NTLM where possible; AES-only Kerberos; restrict `Admin$`/`C$` access.

---

### Phase 5 — Command & Control (T1071 App-Layer Protocol, T1573 Encrypted Channel, T1071.004 DNS)

- **Emulate:** beacon from a compromised host back to the Kali C2 (`sliver`, `havoc`,
  `powershell-empire`, `merlin`) over HTTPS or DNS.
- **See it (Detect):**

Beaconing — regular small connections to one destination:
```spl
index=zeek sourcetype="bro:conn:json" earliest=-30m
| bin _time span=1m
| stats count sum(orig_bytes) AS bytes by _time id.orig_h id.resp_h id.resp_p
| stats count AS intervals avg(count) AS avg_conns stdev(count) AS jitter by id.orig_h id.resp_h id.resp_p
| where intervals > 8 AND jitter < 2
| sort - intervals
```
Known-tool TLS fingerprint (JA3) / self-signed C2 cert:
```spl
index=zeek sourcetype="bro:ssl:json" (validation_status="self signed certificate" OR ja3=*)
| stats count values(ja3) AS ja3 values(server_name) AS sni by id.orig_h id.resp_h
| where count > 5
```
Long-lived connection (interactive C2):
```spl
index=zeek sourcetype="bro:conn:json" duration>300
| table _time id.orig_h id.resp_h id.resp_p duration orig_bytes resp_bytes
```
DNS C2 (high query volume / long labels):
```spl
index=zeek sourcetype="bro:dns:json"
| eval qlen=len(query)
| stats count avg(qlen) AS avg_len max(qlen) AS max_len dc(query) AS uniq by id.orig_h
| where uniq > 100 AND max_len > 50
```
- **Prevent:** egress filtering (allow-list outbound; block direct host→internet); force web traffic
  through an inspecting proxy; block the C2 destination; alert on self-signed TLS and known C2 JA3.

---

### Phase 6 — Collection / Credential Access (T1003.001 LSASS, T1003.006 DCSync, T1087 Account Discovery, T1005 Local Data)

- **Emulate:** dump LSASS (`mimikatz`/`nanodump`), DCSync (`impacket-secretsdump`), enumerate AD,
  stage local files (Atomic `T1003.001`, `T1003.006`).
- **See it (Detect):**

LSASS access by an unusual process — **⟳** (Sysmon 10):
```spl
index=win sourcetype="XmlWinEventLog" EventCode=10 TargetImage="*\\lsass.exe"
  NOT SourceImage IN ("*\\MsMpEng.exe","*\\wininit.exe","*\\services.exe")
| table _time host SourceImage GrantedAccess
```
DCSync — replication rights pulled by a non-DC account — **⟳** (EID 4662):
```spl
index=win sourcetype="XmlWinEventLog" EventCode=4662
  Properties="*1131f6aa-9c07-11d1-f79f-00c04fc2dcd2*"
  NOT Account_Name IN ("*$","MSOL_*")
| table _time host Account_Name Properties
```
AD enumeration burst (SharpHound-style):
```spl
index=win sourcetype="XmlWinEventLog" EventCode=4104
  (ScriptBlockText="*DirectorySearcher*" OR ScriptBlockText="*LDAP://*" OR ScriptBlockText="*Get-DomainUser*")
| table _time host ScriptBlockText
```
- **Prevent:** Credential Guard / LSASS PPL; restrict directory-replication rights to DCs only;
  alert on DCSync from non-DCs; tiered admin; honeytoken accounts.

---

### Phase 7 — Exfiltration (T1041 Exfil over C2, T1048 Exfil over Alternative Protocol, T1567 Web Service)

- **Emulate:** push staged data out over the C2 channel, raw HTTP, or DNS.
- **See it (Detect):**

Large outbound transfer to one destination:
```spl
index=zeek sourcetype="bro:conn:json" earliest=-30m
| stats sum(orig_bytes) AS out_bytes count by id.orig_h id.resp_h id.resp_p
| where out_bytes > 10000000
| sort - out_bytes
```
Outbound/inbound byte ratio inverted (host sending far more than it receives):
```spl
index=zeek sourcetype="bro:conn:json"
| stats sum(orig_bytes) AS out sum(resp_bytes) AS in by id.orig_h id.resp_h
| eval ratio=round(out/(in+1),1)
| where out > 1000000 AND ratio > 5
```
DNS exfil (volume + entropy of labels): reuse the Phase-5 DNS search with a higher `uniq` threshold.
- **Prevent:** DLP on egress; egress allow-listing and byte-rate alerting; block/inspect DNS to
  external resolvers; segment data stores from hosts that can reach the internet.

---

## 4. Stitching the full chain

A single correlation view — one source host walking several phases in order — is the strongest
signal and the best RLVR/ACE training target:

```spl
(index=win sourcetype="XmlWinEventLog" (EventCode=1 OR EventCode=4688 OR EventCode=4624 OR EventCode=4698 OR EventCode=7045 OR EventCode=10 OR EventCode=4662))
OR (index=zeek (sourcetype="bro:http:json" OR sourcetype="bro:conn:json" OR sourcetype="bro:ssl:json"))
| eval phase=case(
    sourcetype=="bro:http:json" AND method=="POST","2-initial-access",
    EventCode==1 OR EventCode==4688,"3-execution",
    EventCode==4698 OR EventCode==7045,"3-persistence",
    EventCode==4624 AND Logon_Type==3,"4-lateral",
    sourcetype=="bro:ssl:json","5-c2",
    EventCode==10 OR EventCode==4662,"6-collection",
    sourcetype=="bro:conn:json","7-exfil-candidate",
    true(),"other")
| transaction host maxspan=1h
| table _time host phase
```
Tune `host`/subject correlation to the actual compromised host once a run is recorded; this is the
scaffold, not a tuned detection.

---

## 5. Detective-controls summary

| Phase | Primary detection | Data source | Baseline? |
|---|---|---|---|
| Recon | port/host fan-out | Zeek conn | ✅ |
| Initial Access | web proc spawns shell | Sysmon 1 | ✅ |
| Persistence | task/account/run-key | 4698 / 4720 / Sysmon 13 | ⟳ / ⟳ / ✅ |
| Lateral | remote svc install, net logon, kerberoast | 7045 / 4624 / 4769 | ⟳ / ✅ / ✅ |
| C2 | beacon periodicity, JA3, long conn | Zeek conn/ssl | ✅ |
| Collection | LSASS access, DCSync | Sysmon 10 / 4662 | ⟳ / ⟳ |
| Exfil | large/asymmetric outbound, DNS | Zeek conn/dns | ✅ |

**⟳** = the event is attack-only; confirm the detection fires during a live run and tune thresholds.

## 6. Preventive-controls summary

| Phase | Preventive control |
|---|---|
| Recon | segmentation, host firewalls, minimal exposed services |
| Initial Access | patch, least-priv app pool, WAF, web-root write restrictions |
| Persistence | app allow-listing, task/service restrictions, privileged-account monitoring |
| Lateral | SMB signing, LAPS, tiering, NTLM reduction, AES Kerberos |
| C2 | egress filtering, inspecting proxy, C2/JA3 blocking |
| Collection | Credential Guard/PPL, replication-rights restriction, DCSync alerting |
| Exfil | DLP, egress allow-listing + byte-rate alerts, DNS inspection |

---

## 7. Caveats

- **Field names** follow the Splunk Add-on for Windows / Sysmon TA. If a search returns nothing,
  verify the field (`... | fieldsummary`) — some TAs expose `Process_Command_Line` vs `CommandLine`,
  `Account_Name` vs `user`, etc.
- **Attack-only codes (⟳)** aren't in baseline; a detection referencing them can only be confirmed
  after the matching phase runs.
- **Target fidelity:** the web targets are patch-frozen on purpose; "patch" as a preventive control
  is demonstrated by unfreezing updates, not left on.
- **Thresholds** here are starting points. Record one clean run, then tune each threshold to the
  range's own baseline before treating a search as a control.

# detect_iis_webshell

Blue-team **detection content** for the IIS host. Extends the Sysmon **FileCreate (Event ID 11)**
include rules so that files written under the web root — and server-side script files written
anywhere — are logged. This role introduces **no vulnerability**; it only improves telemetry.

## Why

The stock [SwiftOnSecurity](https://github.com/SwiftOnSecurity/sysmon-config) config shipped by
`P4T12ICK.ludus_ar_windows` logs FileCreate for many script/executable extensions but **not** for
`.aspx/.asmx/.ashx` and **not** for the `C:\inetpub\` tree. As a result:

- A webshell dropped as `shell.aspx` under the web root produced **no Event 11** — the only on-host
  trace was the `App_Web_*.dll` compilation artifact.
- A privilege-escalation binary (e.g. `PrintSpoofer64.exe`) uploaded via an insecure upload form and
  staged under `C:\inetpub\wwwroot\uploads\` was likewise unlogged at write time.

Both map to ATT&CK **T1505.003 (Server Software Component: Web Shell)** and the staging of tooling.

## What it adds

Seven `TargetFilename` entries are merged into the existing `FileCreate onmatch="include"` RuleGroup
and Sysmon is hot-reloaded with `sysmon64 -c` (no service restart):

| RuleName | condition | value |
|---|---|---|
| `T1505.003-WebRoot` | begin with | `C:\inetpub\` |
| `T1505.003-WebShell` | end with | `.aspx` `.asmx` `.ashx` `.asax` `.ascx` `.asp` |

The `C:\inetpub\` rule closes **both** blind spots above. The stock config is backed up once to
`SwiftOnSecurity.xml.pre-webshell.bak` before the first change. The merge is **idempotent** — a
re-run that finds all rules present reports `OK added=0` and does not reload.

## Requirements / ordering

Must run **after** `P4T12ICK.ludus_ar_windows` (which installs Sysmon and the base config). The role
fails fast with a clear message if the config is missing. Wired on the `iis` node in the template
after the base/vuln roles.

## Detect

```
index=win EventCode=11 (RuleName="T1505.003-*" OR TargetFilename="C:\\inetpub\\*")
| table _time host User Image TargetFilename RuleName
```

Highest fidelity — the IIS worker writing a server-side script is almost always a shell being planted:

```
index=win EventCode=11 Image="*\\w3wp.exe" TargetFilename="*.aspx"
| table _time host TargetFilename
```

## Prevent

- Disallow write access by the app-pool identity to the web root (`wwwroot` and any upload dirs);
  serve uploads from a non-executable path.
- Disable classic ASP/ASP.NET handlers where not required; use request filtering to block execution
  of uploaded content.

## Variables

| Variable | Default | Purpose |
|---|---|---|
| `detect_iis_webshell_sysmon_config` | `C:\Program Files\ansible\SwiftOnSecurity.xml` | Active Sysmon config to extend |
| `detect_iis_webshell_sysmon_exe` | `C:\Windows\sysmon64.exe` | Binary used to hot-reload the config |

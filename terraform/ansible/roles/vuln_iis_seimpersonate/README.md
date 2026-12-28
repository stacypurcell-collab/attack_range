# vuln_iis_seimpersonate

Confirms the IIS application-pool identity retains **SeImpersonatePrivilege** — the precondition
for the *potato* family of local privilege escalations (PrintSpoofer, RoguePotato, JuicyPotato)
from an app-pool/service context to **SYSTEM**.

This is a Windows **default**, so the role verifies rather than creates the condition. It installs
no tools and ships no exploit. Exploitation (e.g. running PrintSpoofer from an uploaded web shell)
is performed by the range's red-team tooling on the Kali node or by ARTEX — never by this role.

## ATT&CK
- T1134 (Access Token Manipulation) / T1068 (Exploitation for Privilege Escalation)

## Detect (Splunk, validated range telemetry)
- `index=win EventCode=1 ParentImage="*\\w3wp.exe" Image IN ("*\\cmd.exe","*\\powershell.exe","*\\rundll32.exe")`
- Named-pipe creation/connection: Sysmon `EventCode IN (17,18)` with suspicious pipe names
- Security `EventCode=4673` (sensitive privilege use) / `4674` from a w3wp-descended process

## Prevent
- Run the app pool under a dedicated least-privilege identity or a **gMSA**
- Where a custom service account is used, remove `SeImpersonatePrivilege` if the workload doesn't need it
- Monitor for and alert on child processes of `w3wp.exe`

## Variables
See `defaults/main.yml` — `vuln_iis_seimpersonate_app_pool`, `vuln_iis_seimpersonate_assert`.

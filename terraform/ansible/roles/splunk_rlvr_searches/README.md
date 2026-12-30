# splunk_rlvr_searches

Deploys an **`ar_rlvr_demos`** Splunk app on the indexer holding the verified
RLVR demo / verification **saved searches** (Reports), so they are preloaded in
Search & Reporting and **survive a clean rebuild**. A search saved only through
the UI lives in `search/local/savedsearches.conf` and is lost when the range is
rebuilt; this role ships them in a bundled app instead.

## Searches (one "reward" query per demo, from `docs/rlvr_demo_runbook.md`)
| Report | Index | Signal |
|---|---|---|
| Demo 1 — Discovery (attributed execution) | `win` | `sandcat.exe -> powershell.exe` in-process discovery |
| Demo 2 — Kerberoast (RC4 downgrade) | `win` | `4769` RC4 (`0x17`) TGS for `svc_iis` |
| Demo 2b — Kerberoast (behavioural) | `win` | `4769` TGS for a non-machine, non-krbtgt SPN |
| Demo 3 — Linux Discovery (Sysmon) | `linux` | `sysmon:linux` behavioural (lossy under burst) |
| Demo 3b — Linux Discovery (auditd) | `linux` | `linux:audit` `syscall=59`, reliable + `ppid`/`auid` |

All are exported globally (`metadata/local.meta`, `export = system`) and default
to a 7-day window — open any Report and adjust the time picker.

## Apply / find
- Build-time: wired onto the `splunk` node in `templates/gcp/vuln_live_gcp.yml`.
- Running range: `ansible-playbook -i inventory.yaml apply_rlvr_searches.yml`
  (from the attack-range-api container). Restarts Splunk to load the app.
- In the UI: **Search & Reporting -> Reports**, or search `| rest
  /services/saved/searches | search eai:acl.app=ar_rlvr_demos`.

They are **reports**, not alerts. To have one run on a schedule and notify, open
it and **Edit -> Edit Schedule**.

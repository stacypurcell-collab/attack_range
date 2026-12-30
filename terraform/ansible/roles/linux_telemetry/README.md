# linux_telemetry

Host-execution telemetry for Linux range nodes. The Windows nodes already ship
Sysmon + Windows Event Logs to Splunk via a Universal Forwarder; the Linux nodes
historically had **no host telemetry at all** — only their network traffic was
visible, via Zeek. A Caldera ability that runs locally on a Linux node (e.g. a
`ps`/`id` discovery command) therefore produced nothing in Splunk. This role
closes that gap.

It installs:

1. **Sysmon for Linux** (from the Microsoft apt repo) with a config that captures
   every `ProcessCreate` (event id 1) and `NetworkConnect` (event id 3). Sysmon
   logs to syslog; an `rsyslog` rule routes those events to
   `/var/log/sysmon/sysmon.log`.
2. **Splunk Universal Forwarder** (the same 9.3.0 build the Zeek node uses),
   configured to forward `/var/log/sysmon/sysmon.log` to the range indexer under
   `index = linux`, `sourcetype = sysmon:linux`.

## Why ProcessCreate is the reward signal

On Linux the Caldera `sandcat` agent runs each ability via a shell, so the
process it spawns carries the agent binary as its parent. A `ProcessCreate`
event whose parent is the agent is a deterministic, attributable "the agent
executed here" signal — the Linux counterpart to the Windows
`ParentImage="…\sandcat.exe"` anchor used for the Windows demos.

## Variables

| Variable | Default | Purpose |
|---|---|---|
| `linux_telemetry_uf_url` | 9.3.0 linux UF `.deb` | Universal Forwarder package |
| `linux_telemetry_splunk_ip` | `10.0.2.10` | Range indexer (override per node) |
| `linux_telemetry_splunk_port` | `9997` | Indexer receiving port |
| `linux_telemetry_splunk_password` | `changeme123!` | UF admin seed password |
| `linux_telemetry_index` | `linux` | Index the events land in |
| `linux_telemetry_sysmon_config` | `/etc/sysmon/config.xml` | Sysmon config path |
| `linux_telemetry_sysmon_log` | `/var/log/sysmon/sysmon.log` | Routed Sysmon log |

## Usage

Attach to any Linux node in a range template:

```yaml
- role: linux_telemetry
  vars:
    linux_telemetry_splunk_ip: 10.0.2.10
```

## Prerequisites on the indexer

The target `index` must exist on the Splunk server. For the live range it was
created with:

```
curl -k -u admin:<pw> https://10.0.2.10:8089/services/data/indexes -d name=linux
```

To make this reproducible across rebuilds, add `linux` to the Splunk server's
`indexes.conf` (in the `P4T12ICK.ludus_ar_splunk` role) rather than creating it
by hand.

## Productionising the parsing

Events land raw under `sourcetype = sysmon:linux`. For CIM-compliant field
extraction (so `Image`, `CommandLine`, `ParentImage`, etc. are parsed without
`rex`), install the **Splunk Add-on for Sysmon for Linux** (or Microsoft Sysmon
TA with Linux support) on the search head/indexer. Not required for the raw
events to be searchable.

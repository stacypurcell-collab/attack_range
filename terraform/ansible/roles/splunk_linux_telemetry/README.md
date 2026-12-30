# splunk_linux_telemetry

Indexer-side companion to the `linux_telemetry` role. Runs on the **Splunk
server** and deploys a small Splunk app (`ar_linux_telemetry`) so the Linux
host-telemetry config survives a clean rebuild instead of living only on the
live indexer.

The app provides:

- **`local/indexes.conf`** — the `linux` index that `linux_telemetry` forwards
  to (`index=linux`, `sourcetype=sysmon:linux`).
- **`local/props.conf`** — a `source::` timestamp override. The
  `Splunk_TA_sysmon-for-linux` add-on (installed by `P4T12ICK.ludus_ar_splunk`)
  parses each event's embedded `<UtcTime>`, which drifts on suspended/resumed
  VMs. A `source::` stanza outranks the TA's sourcetype stanza and stamps events
  at ingest time (`DATETIME_CONFIG = CURRENT`), while the TA still supplies the
  CIM field extractions.

## Usage

Attach after the Splunk server role on the splunk node:

```yaml
roles:
  - role: P4T12ICK.ludus_ar_splunk
    vars: { ... }
  - role: splunk_linux_telemetry
```

A restart is triggered when any config changes (via `splunk restart
--run-as-root`, required because Splunk 10.2 runs as root here).

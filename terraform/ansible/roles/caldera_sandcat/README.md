# caldera_sandcat

Deploys the **MITRE Caldera Sandcat** emulation agent to a range endpoint and runs it persistently,
so the Caldera operator (on the kali node, `kali_bootstrap` installs the server) can execute
ATT&CK abilities against the host and exercise the range's detections (Splunk / Sysmon / Zeek).

This is **assume-breach** setup, the standard adversary-emulation / purple-team workflow: the agent
is placed over the normal admin channel, beacons to the C2, and only runs the abilities an operator
sends from the Caldera console. The role performs **no exploitation** itself.

## What it does

**Windows** (`tasks/windows.yml`):
1. Downloads the agent from `<server>/file/download` (the Caldera server compiles it on demand;
   `file: sandcat.go` + `platform: windows` headers select the build) to
   `C:\Program Files\Caldera\sandcat.exe`.
2. Registers a `CalderaSandcat` scheduled task that runs the agent at boot as `SYSTEM`.
3. Starts it immediately if it is not already running.

**Linux** (`tasks/linux.yml`):
1. Downloads the Linux build to `/opt/caldera-agent/sandcat` (`0755`).
2. Installs and enables a `caldera-sandcat` systemd service (`Restart=always`).

The download is idempotent (`force: false` — fetched once); re-runs leave a running agent in place.

## Requirements

- Facts must be gathered (the role dispatches on `ansible_os_family`).
- Reachability to the Caldera server on `:8888` (all range nodes share `10.0.2.0/24`).
- Windows tasks use `community.windows.win_scheduled_task`.

## Variables

| Variable | Default | Purpose |
|---|---|---|
| `caldera_sandcat_server` | `http://10.0.2.16:8888` | Caldera C2 (kali node) |
| `caldera_sandcat_group` | `red` | Agent group operations target |
| `caldera_sandcat_win_exe` | `C:\Program Files\Caldera\sandcat.exe` | Windows agent path |
| `caldera_sandcat_linux_bin` | `/opt/caldera-agent/sandcat` | Linux agent path |

## Usage

Run it as a **post-build step**, not as a role on each node: the agent binary is downloaded from
the Caldera server, which on a fresh build comes up (on the kali node) only after the targets are
provisioned. The repo ships `terraform/ansible/deploy_sandcat.yml` for this:

```
ansible-playbook -i inventory.yaml deploy_sandcat.yml
```

## Verifying check-in

Confirm from the hosts (authoritative, independent of the Caldera API):

```
# Windows: Get-Process sandcat ; Get-NetTCPConnection -RemotePort 8888
# Linux:   systemctl is-active caldera-sandcat ; ss -tnp | grep 8888
```

Once the Caldera server is reachable, the operator API lists them:

```
curl -s -H "KEY: <api_key_red>" http://10.0.2.16:8888/api/v2/agents \
  | jq '.[] | {host, platform, group, paw}'
```

> **Note (Kali packaging):** Kali's `caldera` 5.3.0 reads the identity policy by an old
> `aiohttp-security` string key, so with `aiohttp-security` 0.5.0 every authenticated `/api/v2`
> call 500s and the UI cannot list agents. The `kali_bootstrap` role backports the upstream fix
> (`aiohttp_security_api.IDENTITY_KEY`), so a range built from this repo does not hit this. The
> host-side checks above remain the ground-truth confirmation regardless.

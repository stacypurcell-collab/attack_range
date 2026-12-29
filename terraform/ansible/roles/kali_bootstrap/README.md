# kali_bootstrap (bundled role)

Converts a Debian cloud image into Kali Linux (rolling). GCP has no official Kali image, so GCP
templates start from `debian-12` (`debian-cloud`) and run this role before `P4T12ICK.ar_kali`.
On a genuine Kali image the role does nothing. Completion is recorded in `/etc/kali_bootstrap_done`, and a half-finished conversion (from a failed or interrupted run) is resumed on retry.

The role ships in this repository (a dot-free role name under `terraform/ansible/roles/`), so
Attack Range uses it directly and does not install it from Ansible Galaxy.

## What it does

1. Downloads the Kali archive keyring.
2. Disables the Debian apt sources and points `/etc/apt/sources.list` at `kali-rolling`.
   Other sources (such as Google's guest-agent repository) are left alone.
3. Runs a non-interactive `full-upgrade` through `/usr/local/sbin/kali-bootstrap-apt`, which
   repairs (`dpkg --configure -a`, `apt-get --fix-broken install`) and retries up to 3 times,
   keeping existing config files. Full apt output goes to `/var/log/kali_bootstrap.log`.
4. Installs systemd-boot into the EFI partition (including the `EFI/BOOT` fallback path GCE
   boots from) and registers the Kali kernel. The GCE image's original GRUB loader can't boot
   the upgraded system, so without this the VM stops in the UEFI firmware menu after rebooting.
5. Installs the Kali metapackages in `kali_bootstrap_metapackages` (default `kali-linux-headless`).
6. Configures DHCP for every Ethernet interface with systemd-networkd. Kali renames the NIC
   (`ens4` becomes `eth0`) and the Debian image's netplan config stops applying, so without
   this the VM comes back from the reboot with no network.
7. Reboots and checks that the host now reports Kali.
8. Installs **MITRE Caldera** (the Kali `caldera` package) and runs it as a `caldera.service`
   systemd unit under the packaged `_caldera` user. This step is idempotent and also runs on an
   already-converted host, so Caldera can be added to a live range without a rebuild
   (`--tags caldera`).

Expect the conversion to add roughly 15–30 minutes to the build.

## MITRE Caldera

The adversary-emulation server for driving ATT&CK-mapped operations against the range's Windows
targets. The web UI listens on **`http://<kali-ip>:8888`**. With `kali_bootstrap_caldera_insecure`
(default `true`) the service starts `server.py --insecure`, which uses the packaged
`conf/default.yml` with the known lab logins **`red` / `admin`** and **`blue` / `admin`**. Set the
variable to `false` to have Caldera generate `conf/local.yml` with random credentials on first
start (printed to `journalctl -u caldera`) instead. Set `kali_bootstrap_install_caldera: false` to
skip Caldera entirely.

The role also **backports one upstream fix** to the packaged source: Kali's `caldera` 5.3.0 looks up
the identity policy by the string key `'aiohttp_security_identity_policy'`, which `aiohttp-security`
0.5.0 moved to an `AppKey`, so every authenticated `/api/v2` call returns HTTP 500 and the UI cannot
list agents. The fix (already on `mitre/caldera` master) swaps the lookup to
`aiohttp_security_api.IDENTITY_KEY`. The task is idempotent and should be dropped once Kali ships a
`caldera` package that includes it.

## Variables

See `defaults/main.yml`. The most useful one:

- `kali_bootstrap_metapackages`: `[kali-linux-headless]` by default. Use `[kali-linux-core]` for a
  quicker, minimal build, or `[kali-linux-default]` for the full tool set.
- `kali_bootstrap_install_caldera` (default `true`): install and enable MITRE Caldera.
- `kali_bootstrap_caldera_insecure` (default `true`): use the known lab logins on `:8888` instead of
  randomly generated ones.

## Usage

```yaml
- name: kali
  image_family: "debian-12"
  image_project: "debian-cloud"
  instance_type: "e2-standard-2"
  ip_last_octet: 12
  linux: true
  user_name: kali
  roles:
  - kali_bootstrap
  - role: P4T12ICK.ar_kali
```

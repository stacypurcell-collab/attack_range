# Golden images for the Attack Range

**Status:** design + ARTEX proof-of-concept (POC) in `packer/`. Living document — we refine this
as we plan the larger golden-range image.

## Goal

Stop repeating slow, deterministic provisioning on every range build. Bake the host-independent,
expensive work into reusable GCP custom images once, so nodes boot nearly-ready and Ansible only
does the per-range last mile.

## Today's build model (and why it's slow)

A range build is two tools in sequence:

1. **Terraform** creates fresh VMs from stock public base images (`debian-12`, `windows-2022`,
   `ubuntu-2204-lts`) on the range's isolated VPC.
2. **Ansible** converges every live VM from scratch — on *every* build — applying local roles and
   Ansible Galaxy roles (the `P4T12ICK.*` ludus/ar roles, `microsoft.ad`, `community.windows`, …).

The wall-clock is dominated by work that is identical each run: the Debian→Kali conversion
(`kali_bootstrap`, ~15–30 min), the Splunk install, and the cold Docker builds on the agent hosts
(ARTEX's two-stage Go+Node build ~30–60 min; also ACE, PentestGPT). The two-phase GCP build
(VPN → WireGuard → lab) adds more on top.

## The golden-image model: bake once, boot fast

**Packer** is a build-time tool: it spins up a throwaway VM from a base image, runs provisioners
(the *same* Ansible roles), captures the result as a versioned GCP custom image, and destroys the
temp VM. Range builds then point nodes at that pre-baked image; the VMs boot already-provisioned,
and Ansible shrinks to the glue that can't be frozen.

Packer does **not** replace Terraform + Ansible + Galaxy — it changes *when* the heavy parts run.
Galaxy stays the source of the roles; a bake just invokes them once, offline, instead of at every
boot.

| | Today (converge at boot) | Golden image (bake once) |
|---|---|---|
| Slow work (Kali conv, Splunk, ARTEX build) | re-runs live every build | baked once into the image |
| Base image | stock public image | custom, pre-provisioned image |
| Ansible's job at build | everything | last-mile, per-range config only |
| Build time | ~60–90 min+ | ~10 min |
| Reproducibility | drifts with upstream apt/Galaxy/pip | pinned artifact, versioned |

## The bake-vs-boot split (the core principle)

Every provisioning step is one of two kinds:

- **Bake** — host-independent, identical every build: OS/tool packages, the Kali conversion,
  Splunk/Sysmon binaries, prebuilt Docker images, tool installs.
- **Boot** — depends on *this* range: domain join, IPs/hostnames, WireGuard/VPN, Splunk forwarder
  → this Splunk host, certs, **secrets**, and anything referencing live peers (the Kerberoast
  account on the DC, Sandcat agents pointing at the live C2).

**Secrets never bake.** Per-range secrets are generated at boot so every range is unique; baking
them would make all ranges share credentials.

Mechanically, we tag each Ansible task `bake` or `boot`:

- **Packer bake:** `ansible-playbook … --tags bake`
- **Range build on a golden image:** `ansible-playbook … --skip-tags bake` (boot tasks only)
- **Range build on a stock image:** no tag filter (full run — unchanged legacy behaviour)

Because only golden-ized roles carry `bake` tags, `--skip-tags bake` on the full `lab.yaml` is
safe: the golden node skips its baked tasks while every other role runs in full.

## ARTEX POC — the first target

ARTEX is the highest-payoff single node: its two-stage `docker compose build` is the longest
deterministic step in a build. Files: `packer/artex.pkr.hcl`, `packer/bake_artex.yml`, and the
tagged `terraform/ansible/roles/artex_server/`.

### Split of the `artex_server` role

| Task | Tag | Why |
|---|---|---|
| apt prereqs; Docker engine/compose/buildx; enable Docker | `bake` | host-independent |
| `artex-secret` / `artex-up` helpers, `artex.service` unit | `bake` | render with generic defaults |
| Clone ARTEX (pinned commit) | `bake` | source is host-independent |
| **`docker compose build` (2-stage)** | `bake` | the whole ~30–60 min |
| Throwaway `.env` for the build (`bake_only` guard) | `bake` | see note below |
| Generate `pg_password` / `runner_token` / `secret_key` | `boot` | unique per range |
| Write real `.env`; verify Secret Manager; start; health; setup token | `boot` | needs live secrets + the key |

**The throwaway `.env`.** ARTEX's `docker-compose.yml` marks `POSTGRES_PASSWORD` required
(`${POSTGRES_PASSWORD:?…}`), so `docker compose build` fails with no `.env`. The bake writes a
placeholder `.env` (dummy values, `ARTEX_VERSION`/`ARTEX_REVISION` = the pinned commit for the UI
banner) purely so the build interpolates. It is guarded by `artex_server_bake_only` so a normal
full run never clobbers the real `.env`, and at boot the real secret-gen + `.env` write
overwrites it before ARTEX ever starts. `artex.service` is installed but **not enabled** at bake,
so a golden-image VM won't auto-start ARTEX before the boot tasks run.

### How the baked Docker images travel

The built images live in `/var/lib/docker` on the boot disk, so capturing the disk captures them.
The bake stops Docker before the image is finalized so the overlay store is quiescent. On boot,
`artex-up` runs `docker compose up -d` (no `--build`), so it **reuses** the prebuilt `artex:local`
and sandbox images instead of rebuilding. That reuse is the entire win.

### Packer build (isolation)

`googlecompute` builder, source `ubuntu-2204-lts`, `e2-standard-4`, on the project **`default`
VPC** (not the range's `ar-vpc-*`), impersonating `cyber-range-sa`. Output: a custom image in the
`ar-artex-golden` family. It never touches range instances, disks, snapshots, or Terraform state.
Run instructions: `packer/README.md`.

### Wiring a golden image into a range build

1. Point the `artex` node at the image — set `image_name` (or `image_family: ar-artex-golden`) +
   `image_project: cyberrange-37729` in the node's template entry, replacing the stock
   `ubuntu-2204-lts` / `ubuntu-os-cloud`. (Same `image_name` mechanism used to pin the NemesIIS
   image.) Keep this in a **template variant**, so the live range config is untouched.
2. Run the role with `--skip-tags bake` so only boot tasks execute.
3. Pin `artex_server_version` to the baked commit in that variant — a golden image is tied to the
   ARTEX commit it was built from.

### Validating the POC

- Bake time (one-off) vs. the ~30–60 min it saves per range build.
- From the golden image: ARTEX reaches `/api/health` 200 in ~1–2 min; `docker images` shows the
  prebuilt images (no rebuild); secrets are freshly generated per range; the Anthropic key is
  still pulled from Secret Manager at start.

### POC build notes (first successful bake, 2026-12-29)

- **Bake time ~25 min** (`e2-standard-4`), producing `ar-artex-golden-0326ab227645-20261229`
  (~9 GB stored, 5.35 GB of prebuilt Docker images). That one-off replaces the ~30–60 min that
  runs at *every* range build today. The boot-side win (ARTEX up in ~1–2 min from the image) is
  validated at the next range build that points the `artex` node at the family.
- **Two gotchas fixed during the POC (both in `packer/artex.pkr.hcl` / the role):**
  1. *Do not set `impersonate_service_account`.* ADC is already configured to impersonate
     `cyber-range-sa` (`~/SAR/check-gcp-creds.sh`), so adding it makes the SA impersonate itself
     → `iam.serviceAccounts.getAccessToken denied`. Let Packer use ADC directly.
  2. *The builder runs the distro's older Ansible*, which resolves every task's module at parse
     time — even `boot` tasks the bake skips. Keep bake-run roles compatible: use
     `ansible.builtin.systemd`, not the 2.17+ `systemd_service` alias. (If a bake task ever needs
     a newer module, install a modern ansible on the builder instead of the apt package.)

## Risks / caveats

- **Staleness** — the baked ARTEX version is frozen; a bump means a re-bake. Pinning the commit is
  required, and freezing a version is often desirable for an adversary range (cf. the NemesIIS
  image that upstream silently patched out from under us).
- **Base-image match** — pin the Ubuntu source image so the apt repo and built images stay
  compatible.
- **Builder permissions / firewall** — `compute.images.create` + SSH (tcp/22) to the builder on
  the `default` VPC.
- **Keep secrets out** — already handled; don't let a future change bake `.env` or `/etc/artex/*`.

## Path to the larger golden range image

The POC proves the pattern on one node. To generalize:

- **Next targets, by payoff:** the Kali box (`kali_bootstrap` Debian→Kali conversion + Caldera),
  then ACE/PentestGPT (more cold Docker builds), then Splunk. Windows nodes (domain-joined) bake
  less cleanly — their heavy state is the domain join, which is inherently per-range (boot).
- **Image families + versioning:** one family per node type (`ar-artex-golden`, `ar-kali-golden`,
  …); Terraform tracks "latest" or pins a name. Treat an image like a released artifact.
- **Bake pipeline:** one `*.pkr.hcl` per node, each reusing its role with `--tags bake`. A future
  Makefile target can bake the set.
- **Relationship to snapshots.** The dated restore-point snapshots we take of a *built* range
  (see the snapshots note) are host/domain-pinned — good only for restoring that exact range.
  Golden images are the generalized form: baked *before* host-specific config, reusable across any
  build. A golden image is "a snapshot taken before domain join, as code."
- **Keep ACE out of the public fork.** No ACE source or config goes into golden images or roles
  committed to the public repo.

## Open questions

- Wire `--skip-tags bake` into the SAR build command per-node, or add a self-idempotent
  "images already present → skip build" guard so the build flow needs no change? (POC uses tags.)
- One combined golden image per range vs. per-node images? Per-node is more composable and matches
  the template's per-host `image_*` fields.
- Bake cadence / who owns re-baking when ARTEX (or Kali tooling) updates.

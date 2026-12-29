# Packer golden images

Pre-bakes the slow, host-independent parts of a range node into a reusable GCP custom image so
range builds boot nearly-ready instead of re-provisioning from scratch every time. See
[`docs/golden_images.md`](../docs/golden_images.md) for the design and the bake-vs-boot split.

## ARTEX POC (`artex.pkr.hcl`)

Bakes Docker, the pinned ARTEX source, and the two-stage `docker compose build` (~30–60 min of
work today) into an image in the `ar-artex-golden` family. The per-range work — generate
secrets, write `.env`, start the stack — still runs at range build via the `artex_server`
role's `boot`-tagged tasks.

### Prerequisites

- **Packer** on the machine you run this from (`brew install packer`). Ansible is installed on
  the builder VM by the Packer run itself, so it is not needed locally.
- Valid GCP credentials that can impersonate `cyber-range-sa` (run `~/SAR/check-gcp-creds.sh`).
  The principal needs `compute.images.create` (and VM create/delete) in `cyberrange-37729`.
- A firewall rule on the `default` VPC allowing SSH (tcp/22) to the builder, so Packer can
  connect. If `default-allow-ssh` is absent, add a temporary rule or pass `-var`s to use a
  network that has one.

### Build

```bash
cd packer
packer init .
packer build artex.pkr.hcl
# pin a different ARTEX commit:
packer build -var artex_version=<sha> artex.pkr.hcl
```

Output: a custom image named `ar-artex-golden-<commit>-<date>` in the `ar-artex-golden` family,
labelled `purpose=golden, component=artex`.

### Safety / isolation

- The builder runs on the project **`default` VPC**, not the range's `ar-vpc-*` network — no
  contact with range hosts, no IP collision.
- Packer uses its own throwaway VM and produces a new image. It never touches range instances,
  disks, snapshots, or Terraform state, so a suspended range still resumes unchanged.
- No service account is attached to the builder; the bake does not read Secret Manager (the
  Anthropic key is only needed at run time, which happens at boot on the real range host).

### Using the image in a range build

Point the `artex` node at the golden image and run the role with `--skip-tags bake` so only the
boot tasks execute. See `docs/golden_images.md` → "Wiring a golden image into a range build".

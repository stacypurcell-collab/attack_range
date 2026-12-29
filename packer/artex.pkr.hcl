# ARTEX golden image — Packer POC. See docs/golden_images.md.
#
# Bakes the host-independent, slow part of the artex_server role into a reusable GCP image:
# Docker, the pinned ARTEX source, and the two-stage `docker compose build`. The per-range
# work (generate secrets, write .env, start) still runs at range build, via the role's
# `boot`-tagged tasks (ansible-playbook ... --skip-tags bake).
#
# Isolation: builds a throwaway VM on the project's `default` VPC (NOT the range's ar-vpc-*),
# authenticating by impersonating cyber-range-sa (same principal range builds use). It never
# touches the range's instances, disks, snapshots, or Terraform state. No service account is
# attached to the builder — the bake does not read Secret Manager.
#
# Run (needs Packer locally; ansible is installed on the builder VM, not here):
#   cd packer
#   packer init .
#   packer build artex.pkr.hcl
# Pin a different ARTEX commit with: packer build -var artex_version=<sha> artex.pkr.hcl

packer {
  required_plugins {
    googlecompute = {
      source  = "github.com/hashicorp/googlecompute"
      version = ">= 1.1.0"
    }
  }
}

variable "project_id" {
  type    = string
  default = "cyberrange-37729"
}

variable "zone" {
  type    = string
  default = "us-east1-b"
}

variable "machine_type" {
  type    = string
  default = "e2-standard-4"
}

# Isolated builder network — the project default VPC, deliberately not the range's ar-vpc-*.
variable "network" {
  type    = string
  default = "default"
}

variable "subnetwork" {
  type    = string
  default = "default"
}

variable "image_family" {
  type    = string
  default = "ar-artex-golden"
}

# Pin ARTEX to a commit for a reproducible image (github.com/BaaRai/ARTEX). Bump and re-bake
# to update. Default is the commit this POC pinned.
variable "artex_version" {
  type    = string
  default = "0326ab22764565cbc7fdf318747d1973d26b5b82"
}

locals {
  image_name = "ar-artex-golden-${substr(var.artex_version, 0, 12)}-${formatdate("YYYYMMDD", timestamp())}"
}

source "googlecompute" "artex" {
  project_id                  = var.project_id
  zone                        = var.zone
  machine_type                = var.machine_type
  source_image_family         = "ubuntu-2204-lts"
  source_image_project_id     = ["ubuntu-os-cloud"]
  ssh_username                = "packer"
  network                     = var.network
  subnetwork                  = var.subnetwork
  disk_size                   = 40
  disk_type                   = "pd-balanced"
  # ADC is already configured to impersonate cyber-range-sa (see ~/SAR/check-gcp-creds.sh), so
  # Packer authenticates as cyber-range-sa through ADC. Do NOT also set
  # impersonate_service_account: that double-impersonation needs the SA to hold token-creator on
  # itself and fails with "iam.serviceAccounts.getAccessToken denied".
  image_name                  = local.image_name
  image_family                = var.image_family
  image_description           = "ARTEX golden image; pinned ARTEX ${var.artex_version}. Boot tasks (secrets, .env, start) still run at range build. See docs/golden_images.md."
  image_labels = {
    purpose      = "golden"
    component    = "artex"
    artex_commit = substr(var.artex_version, 0, 12)
  }
}

build {
  sources = ["source.googlecompute.artex"]

  # Install ansible on the builder. The bake uses only ansible.builtin modules, so the
  # distro package is enough.
  provisioner "shell" {
    inline = [
      "cloud-init status --wait || true",
      "sudo apt-get update -y",
      "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y ansible",
      "mkdir -p /tmp/ansible/roles",
    ]
  }

  # Upload just the artex_server role and the bake playbook.
  provisioner "file" {
    source      = "../terraform/ansible/roles/artex_server"
    destination = "/tmp/ansible/roles"
  }

  provisioner "file" {
    source      = "./bake_artex.yml"
    destination = "/tmp/ansible/bake_artex.yml"
  }

  # Run the artex_server role, bake tasks only, against the builder itself.
  provisioner "shell" {
    inline = [
      "cd /tmp/ansible && sudo ANSIBLE_ROLES_PATH=/tmp/ansible/roles ansible-playbook -i 'localhost,' -c local bake_artex.yml --tags bake --extra-vars 'artex_server_bake_only=true artex_server_version=${var.artex_version}'",
    ]
  }

  # Capture a clean image: stop Docker so the overlay store is quiescent, and trim build
  # cache to keep the image small. artex.service is installed but NOT enabled at bake, so the
  # golden image never auto-starts ARTEX before the boot tasks write the real .env.
  provisioner "shell" {
    inline = [
      "sudo docker builder prune -f || true",
      "sudo systemctl stop docker.socket docker || true",
      "sudo sync",
    ]
  }
}

# Changelog

klab follows [semantic versioning](https://semver.org). While the version is 0.x, a minor release may change commands or defaults.

## Unreleased

- Fixed: the first `klab backup` to S3 seemed to hang for 15 minutes when the bucket did not exist. klab makes it now, and says when a place does not answer.
- Security: `klab node remove` stops the containers on the removed machine. Before, they kept running there, connected to the cluster, until the machine restarted. `klab up` could then wait many minutes for PostgreSQL.
- `klab up` says why, when it waits long for a service.
- After bringing back `klab.yaml` and the keys on a new machine, `klab restore` says what else this platform needs.

## 0.4.0 - 2027-01-02

- `klab backup` saves all databases, files, caches and keys, encrypted, to the place under `backup` in `klab.yaml`. `klab status` shows the age of the last backup.
- `klab restore` brings a backup back: here, or on new machines together with `klab up`. `--check` only tests that it would work.

## 0.3.1 - 2027-01-02

- Security: the helper that makes and deletes the folders of databases and applications no longer has critical known vulnerabilities. It is now the official `ubuntu` image.
- The storage system OpenEBS no longer sends statistics about your cluster to Google Analytics.
- `klab up` and `klab status` say which domains have no certificate yet. `klab up` asks for it again; before, a domain that did not point to the machine in time never got one.
- Fixed: `klab up --remove postgres` left the database half removed, so that it could not be turned on again.
- Fixed: turning off the last service failed with "no objects passed to apply".

## 0.3.0 - 2027-01-01

One file, `klab.yaml`, now describes the whole platform: machines, services and applications. The commands that work from your own `k0sctl.yaml` stay.

- `klab init` writes the file, `klab plan` shows what it would change, and `klab up` creates, changes or repairs the platform. `klab status`, `klab verify`, `klab start` and `klab stop` do the rest.
- `services` turns on PostgreSQL, RustFS, Forgejo, monitoring and Infisical. `klab login` opens them.
- `apps` runs your applications, each with its own database, cache, bucket, passwords and network access, and with more copies when they are busy. `klab app list`, `klab logs` and `klab secrets set` belong to them.
- `domain` makes an application or Forgejo public, with a certificate from Let's Encrypt and a limit on login attempts. Nothing else is public.
- `forgejo: {domain: ..., builds: on}` builds images when somebody pushes, without root.
- Several machines: traffic between them is encrypted, and applications and PostgreSQL move when a worker fails. `klab node add`, `remove` and `list` work with `klab.yaml`.
- `klab upgrade` moves a platform to the versions of a new klab. It checks first, keeps a copy, and stops at the first problem.
- klab can prepare the machine it runs on without SSH (`localhost` in k0sctl).
- Log lines go to the error stream, so that the output of a command can be used by other programs.

### Know before you use it

- There is no command for backups yet. Files in RustFS and Forgejo exist once, on one machine.
- All visitors enter through one machine.
- Kubernetes 1.36.7 cannot install the services. klab installs 1.36.8.
- Several machines are tested with one controller and two workers, on Intel/AMD only. Several controllers are not tested.

## 0.2.0 - 2026-12-30

- New: `klab cluster init` writes `k0sctl.yaml` for a new cluster. It finds the machine's address, login and GPU, and can fill in your own template.
- `examples/k0sctl.yaml` is replaced by the template `examples/k0sctl.template.yaml`.

## 0.1.1 - 2026-12-30

- `klab cluster bootstrap` no longer fails on a new machine when it looks for the node before the node has registered.
- klab downloads its pinned `k0sctl` without GitHub's API, whose limit per address made new installations fail on shared networks.

## 0.1.0 - 2026-12-30

First public release. Private development builds were numbered 0.4 to 0.6; this release is newer than all of them.

### What it does

- `klab cluster bootstrap`, `apply`, `status` and `validate`: prepare every machine in a native `k0sctl.yaml`, install k0s with Cilium, CRI-O and crun, and check the result with test containers.
- `klab node add`: prepare a machine as control plane, CPU worker or NVIDIA GPU worker, detect which one it is, and join it.
- `klab node remove`: move containers off a node, take it out of the cluster safely, and protect data stored only on it.
- `klab node inspect`, `plan` and `list`, and `--dry-run` for every command that changes something.
- Ubuntu, Debian, Fedora/RHEL family, openSUSE and Arch families, and WSL2, on x86_64 and aarch64.

### Fixed since the last private build

- New CRI-O and NVIDIA Container Toolkit releases no longer break node setup. klab installed the newest package but accepted only one exact version; it now installs the tested version and accepts newer patches.
- CRI-O starts on machines that do not have Podman. klab hid the `conmon` program that CRI-O brings along.
- openSUSE nodes accept the CRI-O repository key and get the tools that a minimal installation lacks, and Arch nodes with an nftables firewall are no longer refused.
- A first install with the Gateway API no longer hangs at random while Cilium's agent and operator wait for each other.
- Downloads are repeated when a server refuses or drops them for a moment.
- When a preparation step fails, klab names the step.
- Applying a cluster no longer upgrades an NVIDIA Container Toolkit that already works.
- A firewall that drops all traffic is always detected, and long nftables chains no longer collect duplicate rules. Both checks could fail at random.
- NVIDIA device detection could fail at random on native Linux.
- A failed login or missing sudo right is now reported as such instead of as a broken pipe.
- A dropped connection can no longer leave a node script half executed.
- The default k0sctl download is checked against a checksum built into klab.
- The kubeconfig is private from the moment it is created.

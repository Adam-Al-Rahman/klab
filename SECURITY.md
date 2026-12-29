# Security policy

## Reporting vulnerabilities

Please do not open a public issue. Use [private vulnerability reporting](https://github.com/Adam-Al-Rahman/klab/security/advisories/new). If that page is unavailable, open an issue that only asks for a private contact, without any details. Only the latest release receives fixes.

## How klab protects your machines

- **SSH:** connections never ask for a password and always check host keys. `klab node add` accepts the key of a machine it has never seen (trust on first use) and refuses a changed key. If you cannot rule out interception on that first connection, add the key to `known_hosts` yourself first. `--dry-run`, `cluster bootstrap`, `cluster apply` and `node remove` require a known key; `node inspect` does too unless you pass `--accept-new-host-keys`.
- **Commands:** local programs are started with argument lists, not through a shell. Values placed in remote scripts are first parsed as versions, IP addresses or networks.
- **Remote scripts:** a node runs a script only after receiving all of it, so a dropped connection cannot leave half a script executed. One klab operation at a time can change a node or a cluster.
- **Downloads:** all use HTTPS. The default k0sctl is checked against a SHA-256 built into klab, kubectl against the checksum published by Kubernetes, and crun against its signature from pinned signing keys. CRI-O and NVIDIA packages are checked by the package manager with the vendor's repository key. On Arch, CRI-O comes from its official installer, pinned to one commit, which checks SHA-256.
- **Your configuration:** `k0sctl.yaml` is backed up, validated and replaced in one step. The kubeconfig in `.klab/kubeconfig/` gives full control of the cluster and is readable only by you.
- **Confirmation:** `cluster bootstrap`, `cluster apply` and `node remove` ask first, unless you pass `--yes`. **`node add` does not ask**: it also re-checks and repairs existing nodes. Use `--dry-run` to see what it would do.

## What to watch out for

klab has root access to your machines. It installs packages, changes `/etc`, turns off swap and sleep, changes firewall rules, and can restart CRI-O; on Arch it can upgrade the whole system. Use it only on machines you administer. Read the plan, keep backups, and try a new operating system release on a spare machine first.

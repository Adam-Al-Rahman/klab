# Node setup, step by step

This page explains what `klab node add` does and what must be in place first. Applications stay in your own GitOps repository; `klab` owns host prerequisites and delegates Kubernetes installation to managed `k0sctl`.

## Execution locations

| Tag | Meaning |
|---|---|
| `[WORKSTATION]` | Machine or WSL distribution where `klab` and the native `k0sctl.yaml` live |
| `[NODE]` | Linux target being prepared over OpenSSH |

The node setup path has one operator command. No per-node shell script, `pacman`, `apt`, `crio`, `crun`, `nvidia-ctk`, `mount`, `systemctl`, `kubectl`, Helm or `k0sctl` command is required from the operator.

## Compatibility snapshot — 2026-12-28

| Component | Selected version | Why |
|---|---:|---|
| k0s | `v1.36.8+k0s.0` | Latest k0s 1.36 patch; Cilium 1.20.6 tests Kubernetes through 1.36 |
| k0sctl | `v0.35.0` | Latest stable k0sctl release |
| Cilium | `1.20.6` | Latest stable 1.20 patch; official compatibility matrix lists Kubernetes 1.33–1.36 |
| CRI-O | `1.36.10` | Kubernetes 1.36-matched patch; newer 1.36 patches are accepted |
| crun | `1.32` | Latest stable signed release |
| NVIDIA Container Toolkit | `1.20.3` | Latest stable release; newer 1.x releases are accepted |
| NVIDIA device plugin | `0.20.2` | Latest stable chart and plugin image |
| Gateway API CRDs | `v1.6.3` | Pinned integration bundle used with Cilium 1.20.6 |

Kubernetes 1.38.0 was released on 2026-12-16, and k0s's latest stable release is 1.37.4. This lab does not use them yet: Cilium 1.20.6's official compatibility page lists Kubernetes 1.33–1.36 as tested/guaranteed. The latest-compatible choice is k0s 1.36.8, not the numerically newest Kubernetes minor. See the [README](README.md#tested-versions-2026-12-28) for upstream links.

## Prerequisites and trust boundary

### `[WORKSTATION]`

- Install `klab` once; see the [README](README.md#install).
- Keep the native `k0sctl.yaml` for the existing cluster in the working directory, or pass it with `--config`.
- Have a trusted SSH identity (private key/agent or standard OpenSSH authentication) for the target. OpenSSH aliases in `~/.ssh/config` are supported. `ProxyJump` and `ProxyCommand` are not currently supported by the k0sctl transport profile.
- The workstation must have an OpenSSH client. If it is missing, a mutating klab operation installs the package through the local package manager when supported. Read-only/dry-run paths do not install workstation packages.

### `[NODE]`

- Linux target on a supported package family: APT, DNF, Zypper or Arch-family.
- `systemd` is PID 1, cgroup v2 is active, kernel is at least 5.10, `/sys/kernel/btf/vmlinux` exists, and architecture is x86_64 or aarch64.
- The SSH user is already root or can run `sudo -n bash -c 'test "$(id -u)" -eq 0'`. klab verifies a non-interactive root shell before changing anything; it does not create users or write a broad `NOPASSWD:ALL` sudoers file.
- The node already has a stable Kubernetes-facing address, or is reachable through a route that yields a stable static source address. DHCP/dynamic node addresses are rejected unless the operator explicitly supplies an already-assigned static `--private-address`.
- For NVIDIA nodes, a working native Linux NVIDIA driver (`nvidia-smi -L`) or the Windows-provided WSL driver (`/dev/dxg` plus working `nvidia-smi`) must already be available. klab does not install a native NVIDIA kernel/display driver.

Do not configure the target's IP, gateway, DNS, Wi-Fi, VPN, SSH daemon, authorized_keys or sudo policy as part of node addition. Those are connectivity and trust prerequisites; changing them over the same SSH connection can lock out the provisioner.

## One-command node addition

Run from `[WORKSTATION]` in the repository/configuration directory:

```bash
# Controller-only node
klab node add --role controller

# Worker (CPU or NVIDIA GPU, detected automatically)
klab node add --role worker

# GPU machine used as a CPU-only worker
klab node add --role worker --gpu=none

# Controller which can also run user workloads
klab node add --role controller+worker
```

When no target is passed, klab uses SSH loopback (`127.0.0.1`), suitable only when running inside the new target WSL distribution; the operation will reject it if that address is already declared in the cluster. For a remote target, specify its DNS/IP or OpenSSH alias:

```bash
klab node add --role worker --host worker-02
klab node add --role worker --host gpu-02 --user ops --key ~/.ssh/k0s_cluster
klab node add --role worker --host worker-03 --dry-run
```

The hostname is discovered remotely using `hostname -s`, normalized to lowercase and validated as RFC-1123. klab stores it as k0sctl's per-host `hostname` override; it does not rename the Linux host. The Kubernetes-facing IP is derived from `ip route get <cluster-api-IP>`. Use `--private-address` only to select a different address that is already assigned to the target.

The command proceeds as follows:

1. `[WORKSTATION]` Acquires the cluster-operation lock, validates the native k0sctl/Cilium contract, resolves the SSH host alias/user/port/key with `ssh -G`, and ensures the managed k0sctl version is available.
2. `[NODE]` Discovers OS, architecture, hostname, kernel/BTF, cgroup mode, systemd, CRI-O/crun, GPU driver, WSL interface and route-selected source IP.
3. `[WORKSTATION]` Preflights every existing node before any host mutation. Duplicate node names, IPs and SSH endpoints are rejected.
4. `[NODE]` Reconciles existing hosts and prepares the new host, with idempotent package/runtime/kernel/swap/mount/firewall steps.
5. `[WORKSTATION]` Adds the new host to `k0sctl.yaml`, preserving comments and atomically writing a backup. Controller roles receive their own API and etcd peer addresses; `controller+worker` receives `noTaints: true`; workers receive no controller-only config.
6. `[WORKSTATION]` Runs managed `k0sctl apply --no-wait`, then waits for the API, Cilium, nodes and requested GPU resource to become ready.
7. `[NODE]` CPU/GPU smoke workloads execute and are deleted after verification.

`--dry-run` performs discovery and prints the intended node/config changes. It does not mutate the target, update the YAML, install local tools or invoke k0sctl.

## What klab prepares on the machine

These steps would otherwise be manual `[NODE]` commands.

| Step | klab behavior |
|---|---|
| Set lowercase hostname | Detect `hostname -s`, normalize and set k0sctl's node-name override. The Linux hostname itself is unchanged. |
| Configure static IP | Derive the route-selected source IP; reject DHCP/dynamic native addresses. Do not modify network interfaces or routes. |
| Configure SSH | Use existing trusted OpenSSH access; no user/key/authorized_keys setup is performed. |
| Grant passwordless sudo | Verify root or a passwordless root shell via `sudo -n bash -c`. Never create `NOPASSWD:ALL`. |
| Disable swap (native Linux; WSL2 keeps the `.wslconfig` swap) | `swapoff -a`, verify empty `swapon --show`, persistently disable active fstab swap lines and mask discovered swap units on native Linux. |
| Disable sleep/suspend | Apply logind lid/idle settings and mask sleep/suspend/hibernate targets on native Linux. WSL-specific power controls stay with Windows/WSL. |
| Install CRI-O/crun | Install a CRI-O patch matching the Kubernetes minor; install signed crun `1.32` and set it as the default OCI runtime. |
| Configure overlay/CDI | Generate the CRI-O drop-in shown below and verify the effective configuration returned by `crio config`. |
| Install NVIDIA Toolkit | Only on nodes with a detected (or requested) NVIDIA GPU; verifies a working driver first. CPU-only nodes do not install NVIDIA packages. |
| Configure firewall | Install persistent, idempotent nftables allowances on supported default-drop input/forward chains. Unsupported OUTPUT default-drop and active UFW/firewalld policies fail closed. |
| Verify BTF/runtime | Verify `/sys/kernel/btf/vmlinux`, cgroup v2, CRI-O service/socket/status, overlay storage, CDI directories and `crun` selection. |
| Verify reboot safety | Persist the WSL `/var/run/netns` shared mount and order it before CRI-O/k0s. No automatic host reboot is performed. |

### CRI-O configuration managed by klab

The generated drop-in is equivalent to the following TOML (NVIDIA Toolkit adds its own separate runtime-handler drop-in on GPU nodes):

```toml
[crio.runtime]
default_runtime = "crun"
cgroup_manager = "systemd"
cdi_spec_dirs = ["/etc/cdi", "/var/run/cdi"]

[crio]
storage_driver = "overlay"

[crio.runtime.runtimes.crun]
runtime_path = "/usr/local/bin/crun"
monitor_path = "/usr/libexec/crio/conmon"
runtime_type = "oci"
runtime_root = "/run/crun"
```

`storage_driver` belongs in the top-level `[crio]` table, not `[crio.image]`. CRI-O already has native CDI support; there is no separate `enable_cdi` boolean to turn on in this profile. The configured CDI directories are what CRI-O scans for CDI specs.

Every supported host receives `/etc/containers/registries.conf.d/99-klab.conf` with `unqualified-search-registries = ["docker.io"]`, without replacing administrator-owned registry configuration. Arch-family CRI-O installation uses the official version-matched static bundle, not Arch's rolling `cri-o` package.

## GPU-specific host and Kubernetes configuration

### Native Linux GPU node

1. `[NODE]` A supported NVIDIA kernel driver must already be installed and visible via `nvidia-smi -L`.
2. klab installs NVIDIA Container Toolkit `1.20.3` and configures the non-default CRI-O runtime handler `nvidia`; `crun` remains the default runtime and the NVIDIA wrapper tries the low-level runtime `crun` first and retains `runc` as a fallback.
3. `nvidia-ctk cdi generate --output=/etc/cdi/nvidia.yaml` creates the native CDI specification. The NVIDIA CDI refresh service regenerates it after supported driver/toolkit events.
4. klab registers the node with `nvidia.com/gpu.present=true` and `klab.io/accelerator=nvidia` labels.

### WSL2 GPU node

1. The Windows host must provide a supported NVIDIA driver; WSL must expose `/dev/dxg` and a working `nvidia-smi`.
2. klab installs only the WSL-side NVIDIA Container Toolkit. It does not install a Linux NVIDIA kernel/display driver.
3. `nvidia-container-runtime.mode=auto` uses WSL JIT-CDI. No persistent `/etc/cdi/nvidia.yaml` is generated inside WSL.

### Kubernetes side

klab owns the NVIDIA device-plugin chart exactly once in native k0s Helm extensions: chart/app `0.20.2`, `runtimeClassName: nvidia`, `nvidiaDriverRoot: /`, `deviceListStrategy: cdi-annotations`, `failOnInitError: true`, and `nodeSelector: nvidia.com/gpu.present=true`. The plugin is not to be installed again by Flux. klab creates the `nvidia` RuntimeClass and waits for `nvidia.com/gpu` allocatable capacity.

## Network and firewall notes

The example lab uses Cilium cluster-pool IPAM and VXLAN. This does not require the worker and controller to share one Ethernet broadcast domain, but it still requires route-level reachability between node addresses and the API endpoint. Cilium `k8sServiceHost` must match the selected k0s API endpoint.

On a default-drop nftables host, klab adds idempotent source/destination allowances for the declared pod, service and node CIDRs, plus `lxc*` and `cilium_*` interface traffic in the appropriate input/forward chains. It never flushes the existing ruleset and checks that nftables persistence is enabled before applying live changes. A default-drop OUTPUT chain is rejected because host-egress policy is not managed. Active UFW/firewalld installations are not yet supported by this release and are rejected rather than bypassed. Cloud security groups, Windows Defender Firewall, VPN ACLs and router rules remain external responsibilities.

## Verification checklist

The checks below are performed by klab automatically; the operator does not need to run them manually. They are listed here to define the acceptance contract.

- [ ] Detected hostname is valid lowercase RFC-1123 and does not collide with a declared node name.
- [ ] Selected `privateAddress` is present on the host and is not a detected DHCP address unless it was explicitly overridden.
- [ ] On native Linux, `swapon --show` is empty; native Linux swap units and sleep/hibernate targets are masked.
- [ ] `crio config` reports `default_runtime = "crun"`, `storage_driver = "overlay"`, and both CDI spec directories.
- [ ] CRI-O is active, `/var/run/crio/crio.sock` exists, CRI status responds, `/sys/kernel/btf/vmlinux` is readable, and `/var/run/netns` reports shared propagation.
- [ ] Cilium agent DaemonSet is ready and each Kubernetes node reports `Ready`.
- [ ] CPU smoke pod schedules, starts and is cleaned up.
- [ ] For an NVIDIA node, `nvidia.com/gpu` is allocatable and a one-GPU pod using `runtimeClassName: nvidia` runs `nvidia-smi -L` successfully and is cleaned up.

## Recovery and GitOps boundary

If the existing cluster needs host repair, `[WORKSTATION]` runs:

```bash
klab cluster apply --yes
```

This reconciles every declared host before applying the native k0sctl config. Do not manually patch `/var/run/netns`, edit CRI-O config, remove Kubernetes taints or reset k0s as a substitute for diagnosing the failure. If node addition prepared the host and updated the config but k0sctl failed, the native config and its backup are retained; rerun `klab cluster apply --yes` after correcting the underlying cause.

The rest of the original platform workflow remains separate from node provisioning: commit your `cluster/` manifests to Git, seal/bootstrap application secrets, configure Infisical machine identities, and let Flux reconcile application resources. `klab` does not replace the application GitOps control plane.

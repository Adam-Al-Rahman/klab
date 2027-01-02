# klab

**klab is a single-command Linux node provisioner for a k0s + Cilium + CRI-O + crun cluster.** It discovers a target, prepares the operating system and runtime, registers the host in the existing native `k0sctl.yaml`, invokes managed `k0sctl`, and verifies the node and its CNI. The operator declares node intent; klab owns the implementation details.

## Install

klab runs on Linux (x86_64 and aarch64). Download the static binary from the [releases page](https://github.com/Adam-Al-Rahman/klab/releases) and check it:

```bash
version=v0.4.0
arch=$(uname -m)
curl -fLO "https://github.com/Adam-Al-Rahman/klab/releases/download/$version/klab-linux-$arch"
curl -fLO "https://github.com/Adam-Al-Rahman/klab/releases/download/$version/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify "klab-linux-$arch" --repo Adam-Al-Rahman/klab   # optional: proves GitHub built it from this source
install -D -m 0755 "klab-linux-$arch" ~/.local/bin/klab
```

Or build it from source; see [Build](#build).

## Before you rely on it

klab changes machines as root. Every change to `main`, and a weekly run, prepares nodes on Ubuntu 24.04 and 26.04, Debian 13, Fedora 43, openSUSE Tumbleweed and Arch Linux, creates real one-node platforms with services and applications on x86_64 and aarch64, and one with a controller and two workers on x86_64 ([CI](.github/workflows/ci.yml)).

Not covered by those tests: several controllers, several machines on aarch64, NVIDIA GPUs, WSL2, and RHEL-family distributions other than Fedora. WSL2 with an NVIDIA GPU is used daily on one development machine. Try the others on a spare machine first. While the version is 0.x, commands and defaults may still change between minor versions; see the [changelog](CHANGELOG.md).

## A new cluster

On the machine that becomes the first node, with an SSH key that may log in to it and `sudo` without a password:

```bash
klab cluster init        # finds the address, login and GPU, and writes k0sctl.yaml
klab cluster bootstrap   # prepares the machine and creates the cluster
```

`--host` creates the cluster on another machine over SSH. `--dry-run` only prints the configuration.

To create the same platform on any machine, keep a template in Git and pass it with `--template`. It is an ordinary k0sctl configuration in which klab replaces these words: `KLAB_NODE_ADDRESS`, `KLAB_SSH_HOST`, `KLAB_SSH_USER`, `KLAB_SSH_PORT`, `KLAB_SSH_KEY` and the list item `KLAB_NODE_LABELS`. [klab's own template](examples/k0sctl.template.yaml) shows where they go.

The address must not change later. klab warns when it was given out by DHCP: reserve it in your router or cloud network.

## One file: klab.yaml

```bash
klab init        # writes klab.yaml for this machine
klab plan        # shows what would change, and changes nothing
klab up          # creates the cluster, or changes or repairs it
klab verify      # tests that it works and is closed to outsiders
```

```yaml
name: platform
nodes:
  - host: local            # this machine; needs no SSH. Or an IP address or SSH name
    role: controller+worker
    gpu: auto              # none: do not use the GPU
services:                  # what is not mentioned is off
  postgres: on             # databases, run by CloudNativePG
  rustfs: on               # S3 storage for files
  forgejo: off             # Git, issues and packages
  monitoring: off          # measurements, alerts and dashboards
  infisical: off           # a place for the secrets of a team
backup: {to: /mnt/backup/klab} # for `klab backup`
apps:
  shop:
    image: ghcr.io/me/shop:1.4.0
    port: 3000
    uses: [postgres, valkey, rustfs]
    scale: {min: 1, max: 5}
overrides:                 # only for urgent fixes
  kubernetes: v1.36.8+k0s.0
  charts:
    cilium: {values: {hubble: {enabled: false}}}
```

| Command | What it does |
|---|---|
| `klab status` | Shows the nodes, and the applications that are not ready |
| `klab login SERVICE` | Opens a service as its administrator: a database prompt, or a website that only your computer can open |
| `klab app list`, `klab logs APP` | Shows the applications, and what one of them writes |
| `klab secrets set APP NAME` | Gives an application a secret, such as the key of a payment service. klab asks for the value |
| `klab backup`, `klab backup --list` | Saves all data and keys, encrypted, and shows what was saved |
| `klab restore [BACKUP]` | Brings back the newest backup, or the one you name. `--check` only tests that it would work |
| `klab upgrade` | Moves to the versions of this klab, step by step, and stops at the first problem |
| `klab stop`, `klab start` | Stops everything, databases last, and starts it again. Data is kept |
| `klab node add HOST --role worker` | Writes the machine into `klab.yaml` and adds it to the cluster |
| `klab node remove NODE` | Moves the containers away, then removes the machine from both |
| `klab node list` | Lists the machines |
| `klab secrets create` | Makes the keys of the platform. `klab up` does this too |

All commands are safe to repeat. Commands that change machines ask first; `--yes` skips the question.

**Keys:** they are in `~/.klab-secrets/<name>/`, readable by you only, and never in Git. Keep a copy outside the machine: without it, a backup of the cluster cannot be read. klab refuses to work with a missing or different key instead of making the cluster's passwords unreadable.

**Backups:** `klab backup` saves every database, the files in RustFS and Forgejo, the caches, `klab.yaml` and the keys. Applications keep running. Measurements are not saved. [restic](https://restic.net) encrypts everything, stores only what changed, and keeps 7 daily, 4 weekly and 6 monthly backups. `backup.to` is a folder on **another disk**, or a place outside your home such as `s3:https://HOST/BUCKET` or `sftp:USER@HOST:/FOLDER`; put the login for S3 into `~/.klab-secrets/<name>/backup.env`, as `AWS_ACCESS_KEY_ID=...` and `AWS_SECRET_ACCESS_KEY=...`.

Write down the password of the backups (the line `backup:` in `~/.klab-secrets/<name>/passwords.yaml`) and keep it outside the computer: without it nobody can read them. klab does not start backups by itself. For one each night, add this line with `crontab -e`, and look at `klab status`, which shows the age of the last one:

```
0 3 * * * cd ~/platform && ~/.local/bin/klab backup >> .klab/backup.log 2>&1
```

`klab restore` first saves what is there now, loads the backup next to it, and replaces the data only when all of it has loaded; meanwhile the applications are stopped for a moment. Try it with `klab restore --check` once in a while: it loads everything and changes nothing. It needs free space for a second copy of the data.

**On new machines**, when the old ones are lost: run `klab restore --from PLACE` in an empty folder. It asks for the password and brings back `klab.yaml` and the keys. Correct the machines in `klab.yaml`, then run `klab up` and `klab restore`.

**Services:** each one is a module in [kubernetes-orchestration](https://github.com/Adam-Al-Rahman/kubernetes-orchestration/tree/main/modules), which Flux installs from the exact commit that this version of klab was tested with. klab makes their passwords. Turning off a service that is installed needs `klab up --remove SERVICE`, because its data goes too.

**Applications:** each gets its own closed part of the cluster. klab starts more copies, up to `max`, when they are busy, and replaces a version only when the new one answers.

| `uses` | The application gets | Variables |
|---|---|---|
| `postgres` | Its own database and user | `DATABASE_URL`, encrypted and with a checked certificate |
| `valkey` | Its own small Valkey | `VALKEY_URL`, and the same as `REDIS_URL` |
| `rustfs` | Its own bucket, and a user for only this bucket | `S3_BUCKET` and the `AWS_` variables that S3 libraries read by themselves. Turn on "path style" in the library |

`PORT` is always set. Optional settings:

| Setting | Meaning | Default |
|---|---|---|
| `health` | Path that answers 200 when the application works | `/` |
| `env` | More variables, not secret | none |
| `cpu`, `memory` | What a copy normally needs, and its memory limit | `100m`, `256Mi` |
| `internet` | May open HTTPS connections to the internet | `false` |
| `command` | Instead of the command of the image, as a list | the image's |
| `user` | User number, for an image that would run as root. Root is refused | the image's |

Removing an application from `klab.yaml` removes it from the cluster, but keeps its database and its bucket.

`klab status` says when no machine has room for another copy, and when PostgreSQL is the bottleneck.

**Public access:** nothing can be reached from the internet unless it has a `domain`:

```yaml
apps:
  shop:
    domain: shop.example.com
    login: /login            # ten tries a minute for each visitor
services:
  forgejo: {domain: git.example.com}
certificates: {email: you@example.com}
```

`klab up` then opens the ports 80 and 443 on one machine, gets certificates from Let's Encrypt and renews them. Two steps are yours: point the domain at that machine (`klab up` shows its address), and let both ports through at your provider or router. If you do this after `klab up`, run it once more: it says which domains have no certificate yet, and asks again. All visitors enter through that one machine: while it is off, the websites are too.

**Builds:** with `forgejo: {domain: git.example.com, builds: on}`, a push to Forgejo can build an image. Each job gets a throwaway container without root, which reaches Forgejo and the internet, but none of your services. Without jobs, no container runs. In the repository, save a Forgejo token that may write packages as the secret `REGISTRY_TOKEN`, and add `.forgejo/workflows/build.yaml`:

```yaml
on: {push: {branches: [main]}}
jobs:
  build:
    runs-on: linux
    steps:
      - uses: actions/checkout@v4
      - run: build-image my-team/shop:${{ github.sha }}
        env:
          REGISTRY_USER: my-name
          REGISTRY_TOKEN: ${{ secrets.REGISTRY_TOKEN }}
```

Then write `image: git.example.com/my-team/shop:COMMIT` in `klab.yaml` and run `klab up`, which also gives the application a login to fetch it. A build does not change a running application by itself.

**Upgrades:** each klab release brings tested versions of everything. Install it, look at `klab plan`, and run `klab upgrade`. It checks the platform, keeps a copy of the cluster's state (on the controller, in `/var/lib/klab/before-upgrade`) and of all databases (in `.klab/before-upgrade`), replaces one machine after the other, and checks again. It stops at the first problem; running it again continues. With one machine, applications pause while Kubernetes and the database restart.

**Several machines:** give each a `role` in `klab.yaml`, or use `klab node add`. Traffic between them is then encrypted. With two machines for containers, PostgreSQL keeps a second copy on the other machine, which takes over when the first one fails, and applications move by themselves. Files in RustFS and the cache of an application live on one machine: when it fails, they wait until it is back.

**Generated files:** klab keeps the k0sctl configuration and the login of the cluster in `.klab/`, which Git ignores. Do not edit them. `klab plan --full` prints the configuration.

**Other machines:** klab uses your SSH configuration. Log in once with `ssh HOST` first, so that SSH knows the machine, and make sure that user is root or may use `sudo` without a password. For a machine you can also set `address` (when klab picks the wrong one), `user`, `port` and `key`, and `shared: true` (a GPU worker that also runs ordinary containers).

The commands below work from your own `k0sctl.yaml` instead. They are used when there is no `klab.yaml`, or with `--config FILE`.

## The operator interface

For a running cluster, node addition is one command. The target may be omitted only when `klab` is running inside the new target node itself; otherwise specify its SSH host or alias:

```bash
# Add a new control-plane node on the local host
klab node add --role controller

# Add a remote worker; klab detects whether it is a CPU or an NVIDIA GPU node
klab node add --role worker --host worker-02

# Add a remote control-plane node that also schedules workloads
klab node add --role controller+worker --host edge-02
```

Use connection overrides only when SSH configuration cannot resolve the target:

```bash
klab node add --role worker --host gpu-02 --user ops --key ~/.ssh/k0s_cluster
klab node add --role worker --host 192.0.2.24 --user ops --key ~/.ssh/k0s_cluster --gpu=nvidia
klab node add --role worker --host worker-03 --dry-run
```

`--host` accepts an IP, DNS name, or OpenSSH alias. If omitted, klab targets `127.0.0.1` (useful when running inside the new target WSL distribution; this will be rejected if that address is already declared in the cluster). It resolves effective user, port and key using the workstation's OpenSSH configuration. `--user` and `--key` override those values. The detected short hostname is normalized and validated as a lowercase RFC-1123 Kubernetes node name; klab writes it as a k0sctl per-host `hostname` override and does not rename the operating-system host.

The Kubernetes-facing node IP is derived from the route to the existing API endpoint. Native Linux targets must use a stable, non-DHCP address. A multi-homed target can select an already-assigned address with `--private-address <IP>`. klab never reconfigures an interface, route, Wi-Fi/VPN, static address, router ACL or Windows firewall over the same SSH path.

### What each node is set up for

klab inspects the target and prepares it for its job:

| Command | Target | Result | Runs |
|---|---|---|---|
| `--role controller` | any | control plane | nothing but the control plane |
| `--role worker` | no GPU | CPU worker | ordinary containers |
| `--role worker` | NVIDIA GPU | GPU worker, reserved with the taint `nvidia.com/gpu=present:NoSchedule` | GPU containers only |
| `--role worker --shared` | NVIDIA GPU | GPU worker, not reserved | GPU and ordinary containers |
| `--role controller+worker` | either | control plane that is also a CPU or GPU worker | control plane and containers |

- `--gpu=auto` is the default. Use `--gpu=none` to add a GPU machine as a CPU node, or `--gpu=nvidia` to fail unless a GPU is usable. If a native Linux node has an NVIDIA GPU but no working driver, klab stops and says so; it does not install kernel drivers.
- A GPU worker is reserved only if another declared node accepts ordinary containers when it is added. Otherwise CoreDNS and similar pods would have nowhere to run.
- Workers are labelled `klab.io/node-type=cpu` or `klab.io/node-type=gpu`.
- After joining, klab runs its test containers on the new node itself.

A GPU container needs the `nvidia` RuntimeClass and a GPU request. The RuntimeClass sends it to a GPU node and tolerates the taint:

```yaml
spec:
  runtimeClassName: nvidia
  containers:
    - name: train
      image: nvcr.io/nvidia/cuda:12.8.1-base-ubuntu24.04
      command: ["nvidia-smi"]
      resources:
        limits:
          nvidia.com/gpu: 1
```

klab prepares machines that already exist and are reachable over SSH. It does not create machines or scale the cluster automatically.

### Removing a node

```bash
klab node list
klab node remove worker-02 --dry-run
klab node remove worker-02
```

`NODE` is a hostname, private address or SSH address from `klab node list`. klab then:

1. Refuses to remove the only controller, the controller that holds the API address, or the only node that accepts ordinary containers.
2. Stops if persistent volumes exist only on that node, as OpenEBS Hostpath volumes do. `--abandon-volumes` continues without them; their files stay on the machine's disk.
3. Drains the node. If any container cannot move, klab makes the node available again and stops. Containers created without a Deployment or similar owner must be deleted by hand first.
4. For a controller, removes it from etcd and confirms that. k0sctl 0.35.0 cannot do this with k0s 1.36.8: it logs a warning and wipes the controller anyway, which can stop the cluster.
5. Lets k0sctl delete the node and uninstall k0s, then checks both.
6. Deletes the cluster encryption key from a removed controller, and removes the node from `k0sctl.yaml` and from the other nodes' firewall rules.

If a removal is interrupted, run the same command again before `klab cluster apply`, which would re-add the node. k0sctl also applies any other pending `k0sctl.yaml` changes during the removal. CRI-O, GPU tools and system settings stay on the machine; restart it to clear leftover network state. The machine must be reachable over SSH, so klab cannot remove one that is broken or switched off.

**You do not install or run CRI-O, crun, NVIDIA Toolkit, kubectl, Helm or k0sctl manually.** k0sctl is a managed implementation dependency invoked by klab. The only external prerequisites are a working trusted SSH connection and root or existing non-interactive sudo access on the target. klab does not create SSH users, keys, authorized_keys entries, or `NOPASSWD:ALL` sudoers grants.

## Ownership model

| Responsibility | Owner |
|---|---|
| Resolve SSH profile, discover hostname/IP/OS/kernel/cgroups/GPU | klab |
| Repositories, package signing keys, CRI-O and crun | klab |
| Kernel/sysctl/modules, swap, power-management and mount prerequisites | klab |
| CRI-O default runtime, overlay storage and CDI search paths | klab |
| NVIDIA Container Toolkit, RuntimeClass and device-plugin chart | klab, only for NVIDIA nodes |
| Native `k0sctl.yaml` mutation, backup and validation | klab |
| Kubernetes install/join and role handling | managed k0sctl, invoked by klab |
| CNI/datapath/Hubble | Cilium from the cluster's bootstrap Helm extension |
| Application workloads and secrets | the operator's GitOps repository (for example Flux) |

The existing native `k0sctl.yaml` is the only cluster inventory and desired cluster configuration. klab does not create a second node inventory. YAML updates use structured validation plus a comment-preserving, atomic edit and a timestamped backup under `.klab/backups/`.

## Tested versions (2026-12-28)

The newest release is not always the compatible choice. Kubernetes 1.38.0 was released on 2026-12-16 and k0s's newest stable release is `v1.37.4+k0s.0`; however, Cilium 1.20.6's official compatibility page lists Kubernetes 1.33–1.36 as its tested/guaranteed versions. klab therefore validates the highest current k0s 1.36 patch, rather than silently moving this cluster onto an unlisted Kubernetes 1.37/1.38 combination.

| Component | Current release used by this build | Selection |
|---|---:|---|
| k0s | `v1.36.8+k0s.0` | Latest k0s 1.36 patch; compatible with the tested Cilium 1.20 matrix |
| k0sctl | `v0.35.0` | Latest stable k0sctl release |
| Cilium | `1.20.6` | Latest stable release in the compatible 1.20 line; chart is tested through Kubernetes 1.36 |
| CRI-O | `1.36.10` | Same Kubernetes minor as k0s; newer 1.36 patches are accepted |
| crun | `1.32` | Latest stable signed upstream release at the snapshot date |
| NVIDIA Container Toolkit | `1.20.3` | Latest stable toolkit at the snapshot date; newer 1.x releases are accepted |
| NVIDIA k8s-device-plugin | `0.20.2` | Latest stable plugin/chart; CDI annotations are configured |
| Gateway API CRDs | `v1.6.3` experimental bundle | Pinned to the Cilium 1.20.6 integration tested in this project |

Sources: [Kubernetes releases](https://kubernetes.io/releases/), [k0s releases](https://github.com/k0sproject/k0s/releases), [k0sctl releases](https://github.com/k0sproject/k0sctl/releases), [Cilium 1.20.6 compatibility](https://docs.cilium.io/en/v1.20/network/kubernetes/compatibility/), [CRI-O releases](https://github.com/cri-o/cri-o/releases), [crun releases](https://github.com/containers/crun/releases), [NVIDIA Container Toolkit releases](https://github.com/NVIDIA/nvidia-container-toolkit/releases), [NVIDIA device-plugin releases](https://github.com/NVIDIA/k8s-device-plugin/releases).

klab rejects Kubernetes minors outside its validated Cilium 1.20.6 / Kubernetes 1.36 pairing. Do not change only the k0s version in YAML to 1.37 or 1.38. Upgrade the Cilium release and its compatibility contract first, then update the pinned CRI-O/tooling matrix and integration tests.

## Native k0sctl configuration

Pass your existing configuration with the global `--config` option. If `k0sctl.yaml` is in the current directory, the default is sufficient:

```bash
klab cluster validate
klab node list
klab --config /path/to/kubernetes-lab/k0sctl.yaml node list
```

`klab cluster init` writes this file for a new cluster, see [A new cluster](#a-new-cluster). Your file also owns everything that Kubernetes installs at the start, such as OpenEBS and Flux.

klab validates these networking invariants before provisioning:

- k0sctl API `k0sctl.k0sproject.io/v1beta1`, `kind: Cluster`, and at least one controller.
- Every host's CRI socket is `remote:unix:///var/run/crio/crio.sock`.
- k0s uses `network.provider: custom` and `network.kubeProxy.disabled: true`.
- Kubernetes NodeIPAM is disabled with `controllerManager.extraArgs.allocate-node-cidrs: "false"` because Cilium cluster-pool IPAM is the single PodCIDR allocator.
- The Cilium `chartname` is exactly `cilium/cilium`, version `1.20.6`, and the embedded values explicitly set `k8sServiceHost`, `k8sServicePort`, `kubeProxyReplacement: true`, `ipam.mode: cluster-pool`, and a pool matching k0s `network.podCIDR`.
- Cilium BPF auto-mount cannot be disabled unless a separately validated bpffs manager is introduced.
- The selected API endpoint must be an IP address. `api.externalAddress`, when set, takes precedence over `api.address`; DNS-valued endpoints are not supported by this route-discovery implementation.

For a new controller, klab writes that controller's own API bind address and etcd peer address; it does not copy the first controller's IP. `controller+worker` maps to the native k0sctl role with `noTaints: true`. A pure `worker` receives no controller-only k0s config. The existing first controller's API endpoint remains the joining endpoint; multi-controller HA requires a separately designed stable API endpoint/load balancer and an odd-numbered etcd controller set.

### Cilium bootstrap ordering

klab runs **`k0sctl apply --no-wait`** so k0sctl does not block waiting for node readiness before the custom CNI (Cilium) is installed. If `gatewayAPI.enabled` is true but the required CRDs are absent, klab creates a temporary k0sctl staging document with only that feature disabled, waits for the API server and Cilium, installs and verifies the pinned Gateway API v1.6.3 CRDs, then applies the original native config unchanged. Routine applies do not toggle Gateway API once the CRDs exist.

## What happens on a node

For the new target and every already-declared cluster node, klab performs the required read-only discovery before the first mutation. Existing nodes are reconciled before the new node is joined; this is also the repair path for the WSL2 `/var/run/netns` propagation failure that prevents Cilium's agent container from starting.

The remote provisioning script then:

1. Checks Linux distribution, architecture, systemd PID 1, kernel version, cgroup v2, BTF, swap, root/non-interactive sudo and (when requested) the NVIDIA host driver.
2. Adds the official CRI-O repository and signing key for APT, DNF or Zypper; on Arch-family systems it uses the upstream CRI-O static bundle matching the Kubernetes minor rather than the rolling Arch `cri-o` package.
3. Installs CRI-O at the tested patch for the Kubernetes minor, keeping a newer patch if one is already installed, and installs/reconciles signed crun `1.32` at `/usr/local/bin/crun`.
4. Configures CRI-O with `crun` as the default OCI runtime, systemd cgroups, `overlay` storage and CDI specification directories `/etc/cdi` and `/var/run/cdi`.
5. Enables IP forwarding and required kernel modules, disables active swap, persists swap-off where appropriate, and masks native Linux sleep/hibernate targets.
6. Prepares `/var/run/netns` as a dedicated recursively shared mount. A systemd unit restores it before CRI-O and k0s start on every boot; this avoids the CRI-O error `path "/var/run/netns" is mounted on "/" but it is not a shared or slave mount`.
7. Applies klab-managed, idempotent nftables allowances for the cluster's pod/service/node CIDRs and Cilium endpoint interfaces on default-drop input/forward chains, and checks that the rules are persisted.
8. Restarts/reconciles CRI-O only when the managed runtime configuration changes and verifies the service, socket, CRI status, effective runtime, overlay storage, CDI paths, BTF and swap state.
9. For NVIDIA nodes, installs the pinned NVIDIA Toolkit, configures a non-default `nvidia` runtime handler and runtime mode `auto`, generates native Linux CDI, or uses WSL2 JIT-CDI without creating a persistent CDI file.

### Arch Linux behavior

Arch and supported Arch-derived distributions are detected from both `ID` and `ID_LIKE`. Arch is a rolling distribution and does not support partial upgrades. If required base packages are missing, or an explicitly requested NVIDIA Toolkit package is missing/out of date, klab uses `pacman -Syu --needed` to keep the package database and system packages consistent. It then installs the version-matched official CRI-O static bundle for the cluster Kubernetes minor. It does not install the rolling Arch `cri-o` package when that package would mismatch k0s. This conditional full system upgrade is an intentional side effect of preparing an incomplete Arch host and must be considered before running on an important workstation/server.

### NVIDIA and CDI behavior

- Native Linux: a working NVIDIA kernel driver must already be installed and visible through `nvidia-smi`. klab installs the NVIDIA Container Toolkit `1.20.3` unless a newer 1.x release is already installed, configures the CRI-O `nvidia` runtime handler, keeps `crun` as the default runtime, sets the NVIDIA wrapper's ordered low-level runtime candidates to `crun:runc` (crun first, runc fallback), and generates `/etc/cdi/nvidia.yaml`. The Toolkit refresh unit keeps the spec current.
- WSL2: the Windows-provided driver must expose `/dev/dxg` and a working `nvidia-smi`. klab never installs a native Linux NVIDIA kernel/display driver in WSL. It configures Toolkit runtime mode `auto`, which uses JIT-CDI; no persistent `/etc/cdi/nvidia.yaml` is created.
- In the cluster, klab owns one NVIDIA device-plugin Helm release: chart/app `0.20.2`, `runtimeClassName: nvidia`, `nvidiaDriverRoot: /`, `deviceListStrategy: cdi-annotations`, `failOnInitError: true`, and the node selector `nvidia.com/gpu.present=true`. It creates the `nvidia` RuntimeClass, waits for `nvidia.com/gpu` to become allocatable, and runs an ephemeral GPU smoke pod with a one-GPU limit and `nvidia-smi -L`. The pod is removed after verification. Do not create a competing Flux HelmRelease for the same plugin.

### Firewall support boundary

This release manages supported nftables default-drop input and forward chains. A default-drop OUTPUT chain is rejected because host-egress policy is not yet managed. If active UFW or firewalld is detected, klab fails closed rather than claiming Cilium networking is ready: those policy integrations are not implemented in this version. If iptables has default-drop INPUT/FORWARD/OUTPUT policy and no supported nftables manager is available, klab also fails closed. It never flushes an existing ruleset. Cloud security groups, Windows Defender Firewall, routers, VPN ACLs and network routes remain outside the tool's authority.

## Verification and recovery

After `k0sctl apply`, klab waits for the API server, Cilium DaemonSet, and every node to reach Ready. It then runs a short-lived CPU pod and, for an explicit NVIDIA node, a short-lived GPU pod that requests `nvidia.com/gpu: 1` using `runtimeClassName: nvidia` and executes `nvidia-smi -L`. Successful scheduling alone is not considered GPU verification; the device must be visible inside the container.

The following read-only operations are available when diagnosing a failure:

```bash
klab cluster status
klab node list
klab node inspect --ip <IP_OR_HOSTNAME>
klab node add --role worker --host <IP_OR_HOSTNAME> --dry-run
```

For an existing cluster, **`klab cluster apply --yes`** re-runs host reconciliation on every declared host and then invokes k0sctl. Use this before attempting manual `mount`, `systemctl`, `crictl`, `kubectl`, Helm or package-manager recovery. klab keeps the updated k0sctl file and backup if a later apply fails; rerun `klab cluster apply --yes` after the underlying issue is resolved. A node-add operation is not a distributed transaction: previously reconciled hosts may remain changed if a later host fails.

`--dry-run` on `node add` discovers the host and prints the planned host/config changes without installing local tools, mutating remote hosts, editing YAML or invoking k0sctl.

## Compatibility and security limits

- The target must already be reachable over trusted OpenSSH. `ProxyJump` and `ProxyCommand` are rejected because the current k0sctl host profile cannot preserve those transport settings safely.
- Remote SSH authentication and root/non-interactive sudo must already work. klab does not edit SSH daemon config, create users, generate authorized_keys or create a broad passwordless-sudo rule.
- The target must use systemd as PID 1, cgroup v2, architecture x86_64/aarch64, kernel 5.10+ with BTF, and a supported distro package adapter. Passing preflight does not prove all Cilium eBPF helpers exist; live Cilium readiness is the final check.
- Native Linux NVIDIA driver installation, AMD/Intel accelerator provisioning, static network reconfiguration, proxy/bastion, air-gap, cloud firewall and automated reboot orchestration are not implemented.
- WSL2 addresses can change across distro/Windows restarts. Keep the established controller API address, etcd peer address and Cilium endpoint stable. WSL2 is a development/lab target, not a production HA control plane.
- Adding an additional controller does not create a stable HA API endpoint on its own. Design etcd quorum, API load balancing and failure domains separately.

## Settings

| Environment variable | Effect |
|---|---|
| `KLAB_DATA_DIR` | Where k0sctl and kubectl are kept (default `~/.local/share/klab`) |
| `KLAB_K0SCTL_PATH`, `KLAB_KUBECTL_PATH` | Use this binary instead of downloading one; its version must match |
| `KLAB_K0SCTL_VERSION` | Use another k0sctl release (untested) |
| `RUST_LOG` | Log filter, for example `klab=debug` (same as `--verbose`) |

Next to your `k0sctl.yaml`, klab creates `.klab/` with the cluster's administrator kubeconfig, configuration backups and a lock. Keep `.klab/` and `.k0sctl-klab-stage-*.yaml` out of Git.

## Related docs

- [`SETUP.md`](SETUP.md): step-by-step node setup, and which steps run where.
- [`docs/kubernetes-lab-integration-contract.md`](docs/kubernetes-lab-integration-contract.md): what klab owns and what belongs in your GitOps repository.
- [`SECURITY.md`](SECURITY.md): how klab protects your machines, and how to report a problem.
- [`CHANGELOG.md`](CHANGELOG.md)

## Build

`rust-toolchain.toml` selects the Rust version; rustup installs it automatically.

```bash
cargo build --locked --release   # target/release/klab
task ci                          # formatting, tests, lint and release build
```

To release: set the version in `Cargo.toml`, add a `## <version>` section to the changelog, and push the tag `v<version>`. GitHub runs all tests, builds both binaries and publishes them.

## License

Apache-2.0. See [LICENSE](LICENSE).

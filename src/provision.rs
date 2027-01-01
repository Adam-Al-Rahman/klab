use std::net::IpAddr;

use anyhow::{bail, Context, Result};

use crate::{
    cli::{Accelerator, GpuMode, NodeRole},
    config::{kubernetes_minor, ClusterFile},
    ssh::{run_remote_script, SshTarget},
};

#[derive(Debug, Clone, Default)]
pub struct RemoteFacts {
    pub hostname: String,
    pub id: String,
    pub id_like: String,
    pub version_id: String,
    pub architecture: String,
    pub kernel: String,
    pub init_system: String,
    pub is_wsl: bool,
    pub package_manager: String,
    pub crio_version: String,
    pub crun_path: String,
    pub has_nvidia_smi: bool,
    /// An NVIDIA display/3D controller is on the PCI bus, driver or not.
    pub has_nvidia_pci: bool,
    pub has_dri_render: bool,
    pub has_dxg: bool,
    pub kernel_btf: bool,
    pub bpffs_mounted: bool,
    pub cgroup_fs: String,
    pub can_sudo: bool,
    /// Address selected by the route to the cluster API server, when requested.
    pub private_address: String,
    pub private_address_dynamic: bool,
}

/// Cluster-internal source networks that must reach peer nodes and the host.
/// These are read from the native k0sctl config; klab does not introduce a
/// second customer-facing network inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallConfig {
    pub pod_cidrs: Vec<String>,
    pub service_cidrs: Vec<String>,
    pub node_cidrs: Vec<String>,
}

impl FirewallConfig {
    pub fn from_cluster(cluster: &ClusterFile, additional_node_ip: Option<&str>) -> Result<Self> {
        let mut node_cidrs = Vec::new();
        for host in &cluster.hosts {
            push_host_cidr(&mut node_cidrs, &host.private_address)?;
        }
        if let Some(address) = additional_node_ip {
            push_host_cidr(&mut node_cidrs, address)?;
        }
        node_cidrs.sort();
        node_cidrs.dedup();
        Ok(Self {
            pod_cidrs: cluster.pod_cidrs.clone(),
            service_cidrs: cluster.service_cidrs.clone(),
            node_cidrs,
        })
    }

    fn validate(&self) -> Result<()> {
        if self.pod_cidrs.is_empty() || self.service_cidrs.is_empty() || self.node_cidrs.is_empty()
        {
            bail!("firewall policy requires podCIDR, serviceCIDR, and at least one node privateAddress from native k0sctl.yaml");
        }
        Ok(())
    }

    fn shell_array(values: &[String]) -> String {
        if values.is_empty() {
            return "()".to_owned();
        }
        let entries = values
            .iter()
            .map(|value| format!("\"{value}\""))
            .collect::<Vec<_>>()
            .join(" ");
        format!("({entries})")
    }
}

fn push_host_cidr(output: &mut Vec<String>, address: &str) -> Result<()> {
    let parsed: IpAddr = address
        .parse()
        .with_context(|| format!("invalid node privateAddress {address:?}"))?;
    let prefix = if parsed.is_ipv4() { 32 } else { 128 };
    output.push(format!("{parsed}/{prefix}"));
    Ok(())
}

impl RemoteFacts {
    pub fn parse(output: &str) -> Result<Self> {
        let mut facts = Self::default();
        for line in output.lines() {
            let Some(value) = line.strip_prefix("KLAB_FACT:") else {
                continue;
            };
            let Some((key, value)) = value.split_once('=') else {
                continue;
            };
            match key {
                "hostname" => facts.hostname = value.to_owned(),
                "id" => facts.id = value.to_owned(),
                "id_like" => facts.id_like = value.to_owned(),
                "version_id" => facts.version_id = value.to_owned(),
                "architecture" => facts.architecture = value.to_owned(),
                "kernel" => facts.kernel = value.to_owned(),
                "init_system" => facts.init_system = value.to_owned(),
                "is_wsl" => facts.is_wsl = value == "true",
                "package_manager" => facts.package_manager = value.to_owned(),
                "crio_version" => facts.crio_version = value.to_owned(),
                "crun_path" => facts.crun_path = value.to_owned(),
                "has_nvidia_smi" => facts.has_nvidia_smi = value == "true",
                "has_nvidia_pci" => facts.has_nvidia_pci = value == "true",
                "has_dri_render" => facts.has_dri_render = value == "true",
                "has_dxg" => facts.has_dxg = value == "true",
                "kernel_btf" => facts.kernel_btf = value == "true",
                "bpffs_mounted" => facts.bpffs_mounted = value == "true",
                "cgroup_fs" => facts.cgroup_fs = value.to_owned(),
                "can_sudo" => facts.can_sudo = value == "true",
                "private_address" => facts.private_address = value.to_owned(),
                "private_address_dynamic" => facts.private_address_dynamic = value == "true",
                _ => {}
            }
        }
        if facts.id.is_empty() || facts.architecture.is_empty() || facts.hostname.is_empty() {
            bail!("remote discovery returned incomplete host facts; expected an /etc/os-release Linux host with a hostname");
        }
        Ok(facts)
    }

    pub fn package_family(&self) -> Result<&'static str> {
        let family = format!("{} {}", self.id, self.id_like).to_ascii_lowercase();
        if family.contains("ubuntu") || family.contains("debian") {
            return Ok("apt");
        }
        if ["fedora", "rhel", "rocky", "almalinux", "centos", "ol"]
            .iter()
            .any(|distro| family.split_whitespace().any(|part| part == *distro))
        {
            return Ok("dnf");
        }
        if ["opensuse", "sles", "sled"]
            .iter()
            .any(|distro| family.contains(distro))
        {
            return Ok("zypper");
        }
        if family
            .split_whitespace()
            .any(|part| matches!(part, "arch" | "manjaro" | "endeavouros"))
        {
            return Ok("pacman");
        }
        bail!(
            "unsupported Linux distribution id={:?}, id_like={:?}; supported package adapters are APT, DNF, Zypper and version-pinned Arch CRI-O bundles",
            self.id,
            self.id_like
        )
    }

    pub fn validate_address_selection(&self, explicit_address: bool) -> Result<()> {
        if !self.is_wsl && self.private_address_dynamic && !explicit_address {
            bail!("the address selected for Kubernetes is DHCP/dynamic. Assign this node a stable static address before joining it, or provide an explicit --private-address that is already configured on the node; klab will not rewrite network routes over SSH.");
        }
        Ok(())
    }

    /// Convert the detected Linux hostname to the lowercase RFC-1123 name
    /// Kubernetes expects. This is a k0sctl per-host override: it does not
    /// rename the operating-system host or disrupt SSH/network identity.
    pub fn kubernetes_hostname(&self) -> Result<String> {
        let normalized = self.hostname.trim().to_ascii_lowercase();
        if !is_rfc1123_hostname(&normalized) {
            bail!("detected hostname {:?} cannot be normalized to an RFC-1123 Kubernetes node name; use only letters, digits, dots and hyphens, with alphanumeric label boundaries", self.hostname);
        }
        Ok(normalized)
    }

    /// Decide which accelerator the node is prepared for. A GPU without a
    /// working driver is an error under `auto`: silently joining it as a CPU
    /// node would hide the problem.
    pub fn select_accelerator(&self, requested: GpuMode, role: NodeRole) -> Result<Accelerator> {
        let runs_workloads = role != NodeRole::Controller;
        match requested {
            GpuMode::None => Ok(Accelerator::None),
            GpuMode::Nvidia if !runs_workloads => bail!("--gpu=nvidia requires a worker-capable role: use --role worker or --role controller+worker"),
            GpuMode::Nvidia => Ok(Accelerator::Nvidia),
            GpuMode::Auto if !runs_workloads => Ok(Accelerator::None),
            GpuMode::Auto if self.has_nvidia_smi => Ok(Accelerator::Nvidia),
            GpuMode::Auto if self.has_nvidia_pci => bail!("node {} has an NVIDIA GPU but no working driver (`nvidia-smi -L` failed). Install the NVIDIA driver and retry, or pass --gpu=none to add it as a CPU node.", self.hostname),
            GpuMode::Auto => Ok(Accelerator::None),
        }
    }

    pub fn validate_for(&self, accelerator: Accelerator) -> Result<()> {
        let family = self.package_family()?;
        let expected_package_manager = match family {
            "apt" => "apt-get",
            "dnf" => "dnf",
            "zypper" => "zypper",
            "pacman" => "pacman",
            _ => unreachable!("package_family returns only known package managers"),
        };
        if self.package_manager != expected_package_manager {
            bail!("detected distro family {family} but package-manager discovery returned {:?}; expected {expected_package_manager}", self.package_manager);
        }
        if !self.can_sudo {
            bail!("klab needs root, or sudo without a password, on this machine (`sudo -n bash -c` failed). To allow it for the user you log in with: echo \"$(id -un) ALL=(ALL) NOPASSWD: ALL\" | sudo tee /etc/sudoers.d/90-klab");
        }
        if !self.init_system.eq_ignore_ascii_case("systemd") {
            if self.is_wsl {
                bail!("WSL requires systemd as PID 1 for this k0s/CRI-O profile. Add [boot]\nsystemd=true to /etc/wsl.conf, run `wsl --shutdown` from Windows, restart the distribution, and retry.");
            }
            bail!(
                "node must use systemd; detected init system {:?}",
                self.init_system
            );
        }
        if self.cgroup_fs != "v2" {
            bail!("Kubernetes 1.35+ requires cgroup v2 by default; detected cgroup {:?}. Enable unified cgroup v2 on the host before provisioning.", self.cgroup_fs);
        }
        let (kernel_major, kernel_minor) = parse_kernel_release(&self.kernel)
            .context("could not parse the remote Linux kernel release")?;
        if (kernel_major, kernel_minor) < (5, 10) {
            bail!(
                "Linux kernel {} is too old for the Cilium 1.20 profile; require 5.10 or newer",
                self.kernel
            );
        }
        if !self.kernel_btf {
            bail!("kernel BTF is unavailable at /sys/kernel/btf/vmlinux; Cilium 1.20 requires CONFIG_DEBUG_INFO_BTF=y");
        }
        if self.architecture != "x86_64" && self.architecture != "aarch64" {
            bail!(
                "unsupported architecture {:?}; supported architectures are x86_64 and aarch64",
                self.architecture
            );
        }
        if !self.hostname.is_empty() {
            self.kubernetes_hostname()?;
        }
        if accelerator == Accelerator::Nvidia && self.is_wsl && !self.has_dxg {
            bail!("NVIDIA GPU was requested on WSL, but /dev/dxg is missing; klab will not install a Linux kernel driver inside WSL");
        }
        if accelerator == Accelerator::Nvidia && !self.has_nvidia_smi {
            if self.is_wsl {
                bail!("NVIDIA GPU was requested on WSL, but nvidia-smi is unavailable. Install a supported NVIDIA Windows driver on the Windows host and update WSL; klab will not install a Linux display/kernel driver inside WSL.");
            }
            bail!("NVIDIA GPU was requested, but nvidia-smi is unavailable. klab installs the NVIDIA Container Toolkit after a host driver is present; kernel-driver installation is deliberately not automated because it can replace a working kernel/driver stack.");
        }
        if matches!(accelerator, Accelerator::Amd | Accelerator::Intel) {
            bail!("{} GPU provisioning is not enabled in klab v{}. The host will not be partially configured or labelled as accelerator-ready; AMD/Intel require separately tested driver, runtime and Kubernetes device-plugin providers.", match accelerator { Accelerator::Amd => "AMD", Accelerator::Intel => "Intel", _ => "requested" }, env!("CARGO_PKG_VERSION"));
        }
        tracing::debug!(
            hostname = %self.hostname,
            distribution = %self.id,
            version = %self.version_id,
            package_manager = family,
            architecture = %self.architecture,
            wsl = self.is_wsl,
            "host platform detected"
        );
        Ok(())
    }
}

pub fn is_rfc1123_hostname(hostname: &str) -> bool {
    if hostname.is_empty() || hostname.len() > 253 || hostname != hostname.to_ascii_lowercase() {
        return false;
    }
    hostname.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

fn parse_kernel_release(release: &str) -> Option<(u32, u32)> {
    let mut components = release.split('.');
    let major = components.next()?.parse().ok()?;
    let minor_text = components.next()?;
    let minor_digits: String = minor_text
        .chars()
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    let minor = minor_digits.parse().ok()?;
    Some((major, minor))
}

pub fn discover(target: &SshTarget) -> Result<RemoteFacts> {
    let output = run_remote_script(target, DISCOVERY_SCRIPT, false)
        .context("discovering remote Linux host")?;
    RemoteFacts::parse(&output)
}

/// Verify that an explicitly selected Kubernetes-facing IP is already
/// assigned to the target node. klab never changes host networking remotely.
pub fn verify_address_assigned(
    target: &SshTarget,
    address: &str,
    require_static: bool,
) -> Result<()> {
    let parsed: IpAddr = address
        .parse()
        .context("private address must be an IP literal")?;
    let (family, expected) = if parsed.is_ipv4() {
        ("-4", parsed.to_string())
    } else {
        ("-6", parsed.to_string())
    };
    let script = format!(
        r#"set -eu
address='{expected}'
if ! command -v ip >/dev/null 2>&1; then
  echo 'iproute2 is required to validate a node address' >&2
  exit 2
fi
line=$(ip -o {family} addr show scope global | awk -v wanted="$address" '{{ split($4, pair, "/"); if (pair[1] == wanted) {{ print $0; exit }} }}')
if [[ -z "$line" ]]; then
  echo "selected address $address is not assigned to a global interface on this node" >&2
  exit 3
fi
if [[ "{require_static}" == "true" ]] && grep -qw dynamic <<<"$line"; then
  echo "selected address $address is DHCP/dynamic; a static address is required for a native Kubernetes node" >&2
  exit 4
fi
printf 'KLAB_ADDRESS_ASSIGNED:%s\n' "$address"
"#
    );
    let output = run_remote_script(target, &script, false)
        .context("verifying explicitly selected node address on the target host")?;
    let marker = format!("KLAB_ADDRESS_ASSIGNED:{expected}");
    if !output.lines().any(|line| line == marker.as_str()) {
        bail!("target node did not confirm that {expected} is assigned to a global interface");
    }
    Ok(())
}

/// Discover a node and select its Kubernetes-facing address by asking the
/// remote kernel which source address it would use to reach the existing API.
pub fn discover_for_api(target: &SshTarget, api_address: &str) -> Result<RemoteFacts> {
    let api: IpAddr = api_address
        .parse()
        .context("cluster API address must be an IP address")?;
    let script = format!("KLAB_API_ADDRESS='{}'\n{}", api, DISCOVERY_SCRIPT);
    let output = run_remote_script(target, &script, false)
        .context("discovering remote Linux host and its API-facing address")?;
    RemoteFacts::parse(&output)
}

pub fn print_plan(facts: &RemoteFacts, accelerator: Accelerator, stream: &str) -> Result<()> {
    facts.validate_for(accelerator)?;
    println!(
        "[NODE] {} | {} {} | {}",
        facts.hostname, facts.id, facts.version_id, facts.architecture
    );
    println!("Kernel: {}", facts.kernel);
    println!(
        "Package manager: {} ({})",
        facts.package_manager,
        facts.package_family()?
    );
    println!("Init: {}", facts.init_system);
    println!("WSL: {}", facts.is_wsl);
    println!("Kubernetes/CRI-O stream: {}", stream);
    println!("Current CRI-O: {}", facts.crio_version);
    println!("Current crun: {}", facts.crun_path);
    println!("cgroup filesystem: {}", facts.cgroup_fs);
    println!("kernel BTF: {}", facts.kernel_btf);
    println!(
        "bpffs already mounted: {} (Cilium autoMount manages it otherwise)",
        facts.bpffs_mounted
    );
    if facts.is_wsl {
        println!("WSL GPU device (/dev/dxg): {}", facts.has_dxg);
    }
    println!("\nPlanned operations:");
    println!("  1. Install required repository-management tools");
    if facts.package_family()? == "pacman" {
        println!("  2. Check required Arch packages; run a full pacman -Syu only if dependencies or the requested NVIDIA Toolkit are missing/outdated");
        println!("  3. Install the official checksum-verified CRI-O {} static bundle and signed crun 1.32", stream);
    } else {
        println!(
            "  2. Add the official CRI-O {} package repository and signing key",
            stream
        );
        println!("  3. Install CRI-O at the tested patch for the k0s minor (a newer patch is kept) and install signed crun 1.32");
    }
    println!("  4. Configure CRI-O to use crun, overlay storage and native CDI search paths");
    println!("  5. Configure IP forwarding and kernel prerequisites");
    println!(
        "  6. Disable swap now and in fstab on native Linux; keep the .wslconfig swap on WSL2"
    );
    println!("  7. Reconcile Cilium pod/service/node CIDRs and lxc*/cilium_* ingress+egress on supported nftables default-drop chains");
    println!("  8. Prepare /var/run/netns as a persistent shared mount before CRI-O and k0s start");
    println!("  9. Install a controller pre-start hook for API-server security-file ownership and audit-log permissions");
    println!(" 10. Enable/start CRI-O only when needed; verify service, socket and CRI status");
    if accelerator == Accelerator::Nvidia {
        println!(
            " 11. Add NVIDIA's official Container Toolkit repository and install its packages"
        );
        println!(" 12. Configure the NVIDIA runtime handler in CRI-O");
        if facts.is_wsl {
            println!(" 13. Configure NVIDIA runtime mode=auto; use WSL2 JIT-CDI (no persistent CDI file)");
        } else {
            println!(
                " 13. Enable the NVIDIA CDI refresh service or generate a native CDI specification"
            );
        }
        println!(" 14. Register the NVIDIA Kubernetes device-plugin Helm extension automatically");
    }
    println!("\nNo host changes have been made.");
    Ok(())
}

pub fn provision(
    target: &SshTarget,
    facts: &RemoteFacts,
    accelerator: Accelerator,
    stream: &str,
    firewall: &FirewallConfig,
) -> Result<String> {
    facts.validate_for(accelerator)?;
    firewall.validate()?;
    let script = provisioning_script(stream, accelerator, facts.is_wsl, firewall)?;
    let output = run_remote_script(target, &script, true).context("provisioning Linux node")?;
    if !output
        .lines()
        .any(|line| line == "KLAB_RESULT:status=ready")
        || !output
            .lines()
            .any(|line| line == "KLAB_RESULT:socket=/var/run/crio/crio.sock")
        || !output
            .lines()
            .any(|line| line == "KLAB_RESULT:netns=shared")
    {
        bail!("remote provisioning did not confirm CRI-O readiness and shared /var/run/netns mount propagation; inspect the klab-netns-mount.service before retrying");
    }
    Ok(output)
}

fn provisioning_script(
    stream: &str,
    accelerator: Accelerator,
    is_wsl: bool,
    firewall: &FirewallConfig,
) -> Result<String> {
    let stream = kubernetes_minor(stream)?;
    let stream = stream.trim_start_matches('v');
    let gpu_enabled = if accelerator == Accelerator::Nvidia {
        "1"
    } else {
        "0"
    };
    firewall.validate()?;
    let firewall_block = firewall_helper_script(firewall);
    let gpu_block = match accelerator {
        Accelerator::None => {
            "# No accelerator requested; leave vendor drivers untouched.".to_owned()
        }
        Accelerator::Nvidia if is_wsl => NVIDIA_SCRIPT_WSL.to_owned(),
        Accelerator::Nvidia => NVIDIA_SCRIPT_NATIVE.to_owned(),
        Accelerator::Amd | Accelerator::Intel => {
            bail!("AMD/Intel provisioning is not implemented in this release")
        }
    };
    Ok(BASE_PROVISION_SCRIPT
        .replace("__CRIO_STREAM__", stream)
        .replace("__GPU_ENABLED__", gpu_enabled)
        .replace("__FIREWALL_HELPER__", &firewall_block)
        .replace("__NVIDIA_BLOCK__", &gpu_block))
}

/// Stop a remaining node from accepting traffic from a removed one, both in
/// the live rules and in the helper that restores them at boot.
pub(crate) fn forget_node_firewall(
    target: &SshTarget,
    remaining: &FirewallConfig,
    removed_address: &str,
) -> Result<()> {
    let mut removed = Vec::new();
    push_host_cidr(&mut removed, removed_address)?;
    let script = FORGET_NODE_SCRIPT
        .replace("__REMOVED__", &removed[0])
        .replace(
            "__NODE_CIDRS__",
            &FirewallConfig::shell_array(&remaining.node_cidrs),
        );
    run_remote_script(target, &script, true).context("removing the old node's firewall rules")?;
    Ok(())
}

const FORGET_NODE_SCRIPT: &str = r#"set -Eeuo pipefail
REMOVED='__REMOVED__'
TAG="klab-$(printf '%s' "$REMOVED" | tr -c 'A-Za-z0-9' '_' | cut -c1-40)"
HELPER=/usr/local/libexec/klab-firewall.sh
if [[ -f "$HELPER" ]]; then
  sed -i 's|^NODE_CIDRS=.*|NODE_CIDRS=__NODE_CIDRS__|' "$HELPER"
fi
if command -v nft >/dev/null 2>&1; then
  nft -a list ruleset | awk -v tag="$TAG" '
    $1 == "table" { family=$2; table=$3 }
    $1 == "chain" { chain=$2 }
    index($0, "comment \"" tag "\"") || index($0, "comment \"" tag "-destination\"") {
      print family, table, chain, $NF
    }' | while read -r family table chain handle; do
    nft delete rule "$family" "$table" "$chain" handle "$handle"
  done
fi
if [[ "$REMOVED" == *:* ]]; then binary=ip6tables; else binary=iptables; fi
if command -v "$binary" >/dev/null 2>&1 && "$binary" -w 30 -S DOCKER-USER >/dev/null 2>&1; then
  while "$binary" -w 30 -D DOCKER-USER -s "$REMOVED" -m comment --comment "$TAG-source" -j ACCEPT 2>/dev/null; do :; done
  while "$binary" -w 30 -D DOCKER-USER -d "$REMOVED" -m comment --comment "$TAG-destination" -j ACCEPT 2>/dev/null; do :; done
fi
"#;

fn firewall_helper_script(firewall: &FirewallConfig) -> String {
    FIREWALL_HELPER_TEMPLATE
        .replace(
            "__POD_CIDRS__",
            &FirewallConfig::shell_array(&firewall.pod_cidrs),
        )
        .replace(
            "__SERVICE_CIDRS__",
            &FirewallConfig::shell_array(&firewall.service_cidrs),
        )
        .replace(
            "__NODE_CIDRS__",
            &FirewallConfig::shell_array(&firewall.node_cidrs),
        )
}

const DISCOVERY_SCRIPT: &str = r#"set -eu
if [ ! -r /etc/os-release ]; then echo 'KLAB_FACT:error=not-linux-or-no-os-release'; exit 2; fi
. /etc/os-release
printf 'KLAB_FACT:hostname=%s\n' "$(hostname -s 2>/dev/null | tr -d '\r')"
printf 'KLAB_FACT:id=%s\n' "${ID:-unknown}"
printf 'KLAB_FACT:id_like=%s\n' "${ID_LIKE:-}"
printf 'KLAB_FACT:version_id=%s\n' "${VERSION_ID:-unknown}"
printf 'KLAB_FACT:architecture=%s\n' "$(uname -m)"
printf 'KLAB_FACT:kernel=%s\n' "$(uname -r)"
INIT=unknown
if [ "$(ps -p 1 -o comm= 2>/dev/null | tr -d ' ')" = systemd ]; then INIT=systemd; fi
printf 'KLAB_FACT:init_system=%s\n' "$INIT"
WSL=false
if grep -qiE 'microsoft|wsl' /proc/version /proc/sys/kernel/osrelease 2>/dev/null; then WSL=true; fi
printf 'KLAB_FACT:is_wsl=%s\n' "$WSL"
PM=unknown
for candidate in apt-get dnf zypper pacman; do if command -v "$candidate" >/dev/null 2>&1; then PM=$candidate; break; fi; done
printf 'KLAB_FACT:package_manager=%s\n' "$PM"
CRIO_VERSION=missing
if command -v crio >/dev/null 2>&1; then CRIO_VERSION=$(crio --version 2>/dev/null | head -n1 | tr ' ' '_'); fi
printf 'KLAB_FACT:crio_version=%s\n' "$CRIO_VERSION"
CRUN_PATH=missing
if command -v crun >/dev/null 2>&1; then CRUN_PATH=$(command -v crun); fi
printf 'KLAB_FACT:crun_path=%s\n' "$CRUN_PATH"
NVIDIA=false
if grep -qiE 'microsoft|wsl' /proc/version /proc/sys/kernel/osrelease 2>/dev/null; then PATH="/usr/lib/wsl/lib:$PATH"; export PATH; fi
if command -v nvidia-smi >/dev/null 2>&1 && nvidia-smi -L >/dev/null 2>&1; then NVIDIA=true
elif [ -x /usr/lib/wsl/lib/nvidia-smi ] && /usr/lib/wsl/lib/nvidia-smi -L >/dev/null 2>&1; then NVIDIA=true
fi
printf 'KLAB_FACT:has_nvidia_smi=%s\n' "$NVIDIA"
NVIDIA_PCI=false
for device in /sys/bus/pci/devices/*; do
  if [ "$(cat "$device/vendor" 2>/dev/null)" = 0x10de ]; then
    case "$(cat "$device/class" 2>/dev/null)" in 0x03*) NVIDIA_PCI=true ;; esac
  fi
done
printf 'KLAB_FACT:has_nvidia_pci=%s\n' "$NVIDIA_PCI"
DRI=false
if compgen -G '/dev/dri/renderD*' >/dev/null 2>&1; then DRI=true; fi
printf 'KLAB_FACT:has_dri_render=%s\n' "$DRI"
DXG=false
if [ -c /dev/dxg ] || [ -e /dev/dxg ]; then DXG=true; fi
printf 'KLAB_FACT:has_dxg=%s\n' "$DXG"
BTF=false
if [ -r /sys/kernel/btf/vmlinux ]; then BTF=true; fi
printf 'KLAB_FACT:kernel_btf=%s\n' "$BTF"
BPFFS=false
if grep -q '^[^ ]* /sys/fs/bpf bpf ' /proc/mounts; then BPFFS=true; fi
printf 'KLAB_FACT:bpffs_mounted=%s\n' "$BPFFS"
CGROUP=unknown
if [ -e /sys/fs/cgroup/cgroup.controllers ]; then CGROUP=v2; elif grep -q 'type cgroup ' <<<"$(mount)"; then CGROUP=v1; fi
printf 'KLAB_FACT:cgroup_fs=%s\n' "$CGROUP"
CAN_SUDO=false
if [ "$(id -u)" -eq 0 ] || (command -v sudo >/dev/null 2>&1 && sudo -n bash -c 'test "$(id -u)" -eq 0' >/dev/null 2>&1); then CAN_SUDO=true; fi
printf 'KLAB_FACT:can_sudo=%s\n' "$CAN_SUDO"
PRIVATE_ADDRESS=""
PRIVATE_DYNAMIC=false
if [ -n "${KLAB_API_ADDRESS:-}" ] && command -v ip >/dev/null 2>&1; then
  # Only bash and grep here: a minimal system may not have awk yet.
  if [[ "$(ip -o route get "$KLAB_API_ADDRESS" 2>/dev/null)" =~ \ src\ ([^\ ]+) ]]; then PRIVATE_ADDRESS=${BASH_REMATCH[1]}; fi
  if [ -n "$PRIVATE_ADDRESS" ] && grep -q ' dynamic ' <<<"$(ip -o addr show 2>/dev/null | grep -F " $PRIVATE_ADDRESS/")"; then
    PRIVATE_DYNAMIC=true
  fi
fi
printf 'KLAB_FACT:private_address=%s\n' "$PRIVATE_ADDRESS"
printf 'KLAB_FACT:private_address_dynamic=%s\n' "$PRIVATE_DYNAMIC"
"#;

const BASE_PROVISION_SCRIPT: &str = r###"#!/usr/bin/env bash
set -Eeuo pipefail
# Name the step that stopped the script; some tools fail without a message.
trap 'echo "klab: line $LINENO failed (exit $?): $BASH_COMMAND" >&2' ERR

CRIO_STREAM="__CRIO_STREAM__"
GPU_ENABLED="__GPU_ENABLED__"
CONFIG_CHANGED=0
case "$CRIO_STREAM" in
  1.37) EXPECTED_CRIO_VERSION=1.37.5 ;;
  1.36) EXPECTED_CRIO_VERSION=1.36.10 ;;
  1.35) EXPECTED_CRIO_VERSION=1.35.13 ;;
  *) echo "no validated CRI-O patch mapping for Kubernetes v${CRIO_STREAM}" >&2; exit 9 ;;
esac
NVIDIA_TOOLKIT_VERSION=1.20.3

# version_accepted FOUND TESTED FIELDS: FOUND shares the first FIELDS version
# numbers with TESTED and is not older. Security updates installed by the
# distribution are therefore kept instead of failing the node.
version_accepted() {
  [[ -n "$1" && "$(cut -d. -f1-"$3" <<<"$1")" == "$(cut -d. -f1-"$3" <<<"$2")" ]] || return 1
  printf '%s\n%s\n' "$2" "$1" | sort -V -C
}
crio_version() { crio --version 2>/dev/null | sed -n 's/^crio version \([0-9][0-9.]*\).*/\1/p'; }
nvidia_toolkit_accepted() {
  command -v nvidia-ctk >/dev/null 2>&1 || return 1
  local version
  version=$(nvidia-ctk --version 2>/dev/null | sed -n '1s/.* version \([0-9][0-9.]*\).*/\1/p')
  version_accepted "$version" "$NVIDIA_TOOLKIT_VERSION" 1
}

BEFORE_CRIO_VERSION=missing
if command -v crio >/dev/null 2>&1; then BEFORE_CRIO_VERSION=$(crio --version 2>/dev/null | head -n1 || true); fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "klab provisioning script must run as root" >&2
  exit 10
fi
if [[ ! -r /etc/os-release ]]; then
  echo "unsupported host: /etc/os-release is missing" >&2
  exit 11
fi
. /etc/os-release
IS_WSL_HOST=0
if grep -qiE 'microsoft|wsl' /proc/version /proc/sys/kernel/osrelease 2>/dev/null; then IS_WSL_HOST=1; fi
printf '[NODE] preparing hostname=%s distro=%s version=%s architecture=%s WSL=%s\n' \
  "$(hostname -s 2>/dev/null || hostname)" "${ID:-unknown}" "${VERSION_ID:-unknown}" "$(uname -m)" "$IS_WSL_HOST"
if ! command -v systemctl >/dev/null 2>&1 || [[ "$(ps -p 1 -o comm= 2>/dev/null | tr -d ' ')" != "systemd" ]]; then
  echo "systemd must be PID 1 for this klab provisioning profile" >&2
  exit 12
fi
if [[ "$(uname -m)" != "x86_64" && "$(uname -m)" != "aarch64" ]]; then
  echo "unsupported architecture: $(uname -m)" >&2
  exit 13
fi

# Check the requested NVIDIA host driver before installing or changing packages.
if [[ "$GPU_ENABLED" == "1" ]]; then
  if grep -qiE 'microsoft|wsl' /proc/version /proc/sys/kernel/osrelease 2>/dev/null; then
    export PATH="/usr/lib/wsl/lib:${PATH}"
    if [[ ! -x /usr/lib/wsl/lib/nvidia-smi ]] && ! command -v nvidia-smi >/dev/null 2>&1; then
      echo "WSL NVIDIA driver interface is missing; install/update the NVIDIA Windows driver and run wsl --update on Windows" >&2
      exit 14
    fi
  fi
  if ! command -v nvidia-smi >/dev/null 2>&1 || ! nvidia-smi -L >/dev/null 2>&1; then
    echo "NVIDIA host driver is not working; install a supported host driver first. klab will not replace a kernel driver automatically" >&2
    exit 15
  fi
fi

crio_accepted() {
  command -v crio >/dev/null 2>&1 || return 1
  systemctl cat crio.service >/dev/null 2>&1 || return 1
  version_accepted "$(crio_version)" "$EXPECTED_CRIO_VERSION" 2
}

install_crio_apt() {
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o DPkg::Lock::Timeout=300 update
  apt-get -o DPkg::Lock::Timeout=300 install -y ca-certificates curl gnupg util-linux nftables iproute2
  install -d -m 0755 /etc/apt/keyrings
  local key_tmp
  key_tmp=$(mktemp)
  curl --proto '=https' --tlsv1.2 --retry 5 --retry-connrefused -fsSLo "$key_tmp" \
    "https://download.opensuse.org/repositories/isv:/cri-o:/stable:/v${CRIO_STREAM}/deb/Release.key"
  gpg --batch --yes --dearmor -o /etc/apt/keyrings/cri-o-apt-keyring.gpg "$key_tmp"
  rm -f "$key_tmp"
  chmod 0644 /etc/apt/keyrings/cri-o-apt-keyring.gpg
  cat > /etc/apt/sources.list.d/klab-cri-o.list <<EOF
# Managed by klab. CRI-O stream follows the Kubernetes minor version.
deb [signed-by=/etc/apt/keyrings/cri-o-apt-keyring.gpg] https://download.opensuse.org/repositories/isv:/cri-o:/stable:/v${CRIO_STREAM}/deb/ /
EOF
  apt-get -o DPkg::Lock::Timeout=300 update
  local packages=()
  if ! crio_accepted; then packages+=("cri-o=${EXPECTED_CRIO_VERSION}-*"); fi
  if ((${#packages[@]})); then
    apt-get -o DPkg::Lock::Timeout=300 install -y "${packages[@]}"
  fi
}

install_crio_dnf() {
  if ! command -v dnf >/dev/null 2>&1; then echo "DNF is required for this RPM host" >&2; exit 21; fi
  dnf -y install ca-certificates curl util-linux gnupg2 nftables iproute diffutils
  install -d -m 0755 /etc/yum.repos.d
  cat > /etc/yum.repos.d/klab-cri-o.repo <<EOF
[klab-cri-o]
name=CRI-O stable v${CRIO_STREAM} (managed by klab)
baseurl=https://download.opensuse.org/repositories/isv:/cri-o:/stable:/v${CRIO_STREAM}/rpm/
enabled=1
autorefresh=1
gpgcheck=1
gpgkey=https://download.opensuse.org/repositories/isv:/cri-o:/stable:/v${CRIO_STREAM}/rpm/repodata/repomd.xml.key
EOF
  dnf -y makecache
  # CRI-O's RPM packaging requires container-selinux on supported RPM hosts.
  dnf -y install container-selinux
  local packages=()
  if ! crio_accepted; then packages+=("cri-o-${EXPECTED_CRIO_VERSION}"); fi
  if ((${#packages[@]})); then dnf -y install "${packages[@]}"; fi
}

install_crio_arch() {
  local arch release get_tmp needs_sync=0 package
  local required_packages=(ca-certificates curl coreutils diffutils tar gzip gnupg conntrack-tools iproute2 iptables-nft nftables containers-common)
  if [[ "$GPU_ENABLED" == "1" ]]; then required_packages+=(nvidia-container-toolkit); fi
  for package in "${required_packages[@]}"; do
    if ! pacman -Q "$package" >/dev/null 2>&1; then needs_sync=1; break; fi
  done
  if [[ "$GPU_ENABLED" == "1" ]] && ! nvidia_toolkit_accepted; then
    needs_sync=1
  fi
  # Arch does not support partial upgrades. Perform a full sync only when this
  # node is missing a required package or the explicitly requested toolkit
  # version; repeated reconciliations do not upgrade an already prepared node.
  if [[ "$needs_sync" == "1" ]]; then
    pacman -Syu --needed --noconfirm "${required_packages[@]}"
  fi
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "unsupported Arch architecture: $(uname -m)" >&2; exit 24 ;;
  esac
  release="v${EXPECTED_CRIO_VERSION}"
  if ! crio_accepted; then
    # Use the upstream CRI-O packaging installer pinned to an immutable commit.
    # It downloads the official static bundle and verifies SHA-256 (or cosign if present).
    get_tmp=$(mktemp /tmp/klab-crio-get.XXXXXX)
    curl --proto '=https' --tlsv1.2 --retry 5 --retry-connrefused -fsSLo "$get_tmp" \
      https://raw.githubusercontent.com/cri-o/packaging/7f9c9e50aeb3fef7081cc108924e5e6e67c132d0/get
    chmod 0700 "$get_tmp"
    bash "$get_tmp" -a "$arch" -t "$release"
    rm -f "$get_tmp"
  fi
}

install_crio_zypper() {
  if ! command -v zypper >/dev/null 2>&1; then echo "Zypper is required for this RPM host" >&2; exit 22; fi
  zypper --non-interactive install --auto-agree-with-licenses ca-certificates curl util-linux gpg2 nftables iproute2 diffutils util-linux-systemd gawk
  install -d -m 0755 /etc/zypp/repos.d
  cat > /etc/zypp/repos.d/klab-cri-o.repo <<EOF
[klab-cri-o]
name=CRI-O stable v${CRIO_STREAM} (managed by klab)
enabled=1
autorefresh=1
baseurl=https://download.opensuse.org/repositories/isv:/cri-o:/stable:/v${CRIO_STREAM}/rpm/
type=rpm-md
gpgcheck=1
gpgkey=https://download.opensuse.org/repositories/isv:/cri-o:/stable:/v${CRIO_STREAM}/rpm/repodata/repomd.xml.key
EOF
  zypper --non-interactive --gpg-auto-import-keys refresh klab-cri-o
  local packages=()
  if ! crio_accepted; then packages+=("cri-o=${EXPECTED_CRIO_VERSION}"); fi
  if ((${#packages[@]})); then
    zypper --non-interactive --gpg-auto-import-keys install --auto-agree-with-licenses "${packages[@]}"
  fi
}

case "${ID}" in
  ubuntu|debian) install_crio_apt ;;
  fedora|rhel|rocky|almalinux|ol|centos) install_crio_dnf ;;
  opensuse*|sles|sled) install_crio_zypper ;;
  arch|manjaro|endeavouros) install_crio_arch ;;
  *)
    if [[ " ${ID_LIKE:-} " == *" ubuntu "* || " ${ID_LIKE:-} " == *" debian "* ]]; then
      install_crio_apt
    elif [[ " ${ID_LIKE:-} " == *" fedora "* || " ${ID_LIKE:-} " == *" rhel "* ]]; then
      install_crio_dnf
    elif [[ " ${ID_LIKE:-} " == *" opensuse "* || " ${ID_LIKE:-} " == *" sles "* ]]; then
      install_crio_zypper
    elif [[ " ${ID_LIKE:-} " == *" arch "* ]]; then
      install_crio_arch
    else
      echo "unsupported distro id=${ID} id_like=${ID_LIKE:-none}; supported package adapters: apt, dnf, zypper, arch (version-pinned static bundle)" >&2
      exit 23
    fi
    ;;
esac

if ! command -v crio >/dev/null 2>&1; then echo "CRI-O installation completed but crio binary is missing" >&2; exit 30; fi

# Install a pinned, upstream crun release and verify its detached signature.
# The package-manager crun may lag or differ across distros; the exact same
# binary is therefore used on Arch, Ubuntu, Fedora and openSUSE nodes.
install_crun_verified() {
  local arch asset work key_file public_key binary signature key_fingerprints verify_status
  if [[ -x /usr/local/bin/crun ]] && grep -Eq '^crun version 1\.32([[:space:]]|$)' <<<"$(/usr/local/bin/crun --version)"; then
    return 0
  fi
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "unsupported crun architecture: $(uname -m)" >&2; exit 26 ;;
  esac
  asset="crun-1.32-linux-${arch}"
  work=$(mktemp -d /tmp/klab-crun.XXXXXX)
  # shellcheck disable=SC2064 # $work is local, so expand it now.
  trap "rm -rf -- '$work'" EXIT
  key_file="$work/crun.keyring"
  public_key="$work/crun-public.asc"
  binary="$work/$asset"
  signature="$work/$asset.asc"
  curl --proto '=https' --tlsv1.2 --retry 5 --retry-connrefused -fsSLo "$key_file" \
    https://raw.githubusercontent.com/containers/crun/1.32/crun.keyring
  awk '
    /^-----BEGIN PGP PUBLIC KEY BLOCK-----$/ { copy=1 }
    copy { print }
    /^-----END PGP PUBLIC KEY BLOCK-----$/ { copy=0 }
  ' "$key_file" > "$public_key"
  gpg --batch --homedir "$work" --import "$public_key" >/dev/null 2>&1
  key_fingerprints=$(gpg --batch --homedir "$work" --with-colons --fingerprint --list-keys \
    | awk -F: '
        $1 == "pub" { primary=1; next }
        $1 == "sub" { primary=0; next }
        primary && $1 == "fpr" { print $10; primary=0 }
      ')

  for expected_fingerprint in \
    "AC404C1C0BF735C63FF4D562263D6DF2E163E1EA" \
    "C2428CD75720FACDCF76B6EA17DE5ECB75A1100E"; do
    if ! grep -Fxq "$expected_fingerprint" <<< "$key_fingerprints"; then
      echo "crun official keyring is missing pinned fingerprint: $expected_fingerprint" >&2
      exit 27
    fi
  done
  curl --proto '=https' --tlsv1.2 --retry 5 --retry-connrefused -fsSLo "$binary" \
    "https://github.com/containers/crun/releases/download/1.32/${asset}"
  curl --proto '=https' --tlsv1.2 --retry 5 --retry-connrefused -fsSLo "$signature" \
    "https://github.com/containers/crun/releases/download/1.32/${asset}.asc"
  if ! gpg --batch --homedir "$work" --status-fd 1 \
    --verify "$signature" "$binary" > "$work/verify.status"; then
    echo "crun 1.32 detached signature verification failed" >&2
    exit 28
  fi

  verify_status=$(awk '$2 == "VALIDSIG" { print $NF; exit }' "$work/verify.status")

  case "$verify_status" in
    AC404C1C0BF735C63FF4D562263D6DF2E163E1EA|C2428CD75720FACDCF76B6EA17DE5ECB75A1100E)
      ;;
    *)
      echo "crun 1.32 signature was not made by a pinned upstream signing key: ${verify_status:-missing}" >&2
      exit 28
      ;;
  esac
  install -o root -g root -m 0755 "$binary" /usr/local/bin/crun
  rm -rf "$work"
  trap - EXIT
  if ! grep -Eq '^crun version 1\.32([[:space:]]|$)' <<<"$(/usr/local/bin/crun --version)"; then
    echo "installed crun binary is not version 1.32" >&2
    exit 29
  fi
}
install_crun_verified

CRUN_PATH=/usr/local/bin/crun
# CRI-O packages keep conmon outside PATH and name it in their own crun entry,
# which the entry below replaces.
CONMON_PATH=/usr/libexec/crio/conmon
if [[ ! -x "$CONMON_PATH" ]] && ! CONMON_PATH=$(command -v conmon); then
  echo "CRI-O is installed without conmon, which starts its containers" >&2
  exit 31
fi
install -d -m 0755 /etc/crio/crio.conf.d
CRUN_CONFIG=/etc/crio/crio.conf.d/99-z-klab-crun.conf
CRUN_CONFIG_TMP=$(mktemp)
cat > "$CRUN_CONFIG_TMP" <<EOF
# Managed by klab. Keep the OCI runtime contract explicit.
[crio.runtime]
default_runtime = "crun"
cgroup_manager = "systemd"
cdi_spec_dirs = ["/etc/cdi", "/var/run/cdi"]

[crio]
storage_driver = "overlay"

[crio.runtime.runtimes.crun]
runtime_path = "${CRUN_PATH}"
monitor_path = "${CONMON_PATH}"
runtime_type = "oci"
runtime_root = "/run/crun"
EOF
if [[ ! -f "$CRUN_CONFIG" ]] || ! cmp -s "$CRUN_CONFIG_TMP" "$CRUN_CONFIG"; then
  install -o root -g root -m 0644 "$CRUN_CONFIG_TMP" "$CRUN_CONFIG"
  CONFIG_CHANGED=1
fi
rm -f "$CRUN_CONFIG_TMP"

# Make unqualified image names deterministic on every supported Linux host.
# A containers/image drop-in avoids replacing administrator-owned registries.conf.
install -d -m 0755 /etc/containers/registries.conf.d
REGISTRY_CONFIG=/etc/containers/registries.conf.d/99-klab.conf
REGISTRY_CONFIG_TMP=$(mktemp)
cat > "$REGISTRY_CONFIG_TMP" <<'EOF'
unqualified-search-registries = ["docker.io"]
EOF
if [[ ! -f "$REGISTRY_CONFIG" ]] || ! cmp -s "$REGISTRY_CONFIG_TMP" "$REGISTRY_CONFIG"; then
  install -o root -g root -m 0644 "$REGISTRY_CONFIG_TMP" "$REGISTRY_CONFIG"
  CONFIG_CHANGED=1
fi
rm -f "$REGISTRY_CONFIG_TMP"

# Kubernetes node prerequisites. Do not rewrite interface or firewall configuration.
cat > /etc/sysctl.d/99-klab-kubernetes.conf <<'EOF'
# Managed by klab.
net.ipv4.ip_forward = 1
# The usual default of 128 runs out with many pods ("too many open files").
fs.inotify.max_user_instances = 8192
vm.swappiness = 10
EOF
sysctl -p /etc/sysctl.d/99-klab-kubernetes.conf >/dev/null

if command -v modprobe >/dev/null 2>&1; then
  MODS=""
  if modprobe overlay 2>/dev/null; then MODS="${MODS}overlay\n"; elif ! grep -qw overlay /proc/filesystems; then
    echo "overlay filesystem is unavailable" >&2; exit 32
  fi
  if modprobe -n br_netfilter >/dev/null 2>&1; then MODS="${MODS}br_netfilter\n"; modprobe br_netfilter 2>/dev/null || true; fi
  if [[ -n "$MODS" ]]; then
    install -d -m 0755 /etc/modules-load.d
    printf '%b' "$MODS" > /etc/modules-load.d/klab-kubernetes.conf
  fi
fi

# Disable active swap for this boot. On non-WSL hosts, preserve fstab and
# comment only active swap entries so swap is not re-enabled on next boot.
# WSL2 keeps the swap set in .wslconfig: Windows caps its memory, and without
# swap one heavy program outside Kubernetes stalls the whole node. k0s sets
# failSwapOn to false, and the kubelet never swaps containers unless told to.
if (( ! IS_WSL_HOST )) && command -v swapoff >/dev/null 2>&1; then swapoff -a; fi
if (( ! IS_WSL_HOST )) && command -v swapon >/dev/null 2>&1 && grep -q . <<<"$(swapon --noheadings 2>/dev/null)"; then
  echo "swap remains active after swapoff; kubelet may reject this host" >&2
  exit 37
fi
if ! grep -qiE 'microsoft|wsl' /proc/version /proc/sys/kernel/osrelease 2>/dev/null && [[ -f /etc/fstab ]]; then
  if awk 'NF >= 3 && $1 !~ /^#/ && $3 == "swap" { found=1 } END { exit !found }' /etc/fstab; then
    cp -a /etc/fstab "/etc/fstab.klab-backup.$(date +%s)"
    awk 'NF >= 3 && $1 !~ /^#/ && $3 == "swap" { print "# disabled by klab: " $0; next } { print }' /etc/fstab > /etc/fstab.klab.tmp
    install -o root -g root -m 0644 /etc/fstab.klab.tmp /etc/fstab
    rm -f /etc/fstab.klab.tmp
    systemctl daemon-reload
  fi
fi
if ! grep -qiE 'microsoft|wsl' /proc/version /proc/sys/kernel/osrelease 2>/dev/null; then
  # Mask discovered swap units as well as disabling current swap and fstab entries.
  while IFS= read -r swap_unit; do
    [[ -n "$swap_unit" ]] && systemctl mask "$swap_unit" >/dev/null
  done < <(systemctl list-units --type=swap --all --no-legend | awk '{print $1}')
  install -d -m 0755 /etc/systemd/logind.conf.d
  cat > /etc/systemd/logind.conf.d/99-klab-server.conf <<'EOF'
[Login]
HandleLidSwitch=ignore
HandleLidSwitchExternalPower=ignore
HandleLidSwitchDocked=ignore
IdleAction=ignore
EOF
  systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target >/dev/null
  systemctl daemon-reload
fi

# Verify installed CRI-O minor against Kubernetes before enabling the service.
CRIO_VERSION_TEXT=$(crio --version | head -n1 || true)
if [[ "$BEFORE_CRIO_VERSION" != "$CRIO_VERSION_TEXT" ]]; then CONFIG_CHANGED=1; fi
if ! crio_accepted; then
  echo "CRI-O must be ${EXPECTED_CRIO_VERSION} or a newer ${CRIO_STREAM} patch, installed with its crio.service; found: ${CRIO_VERSION_TEXT}" >&2
  exit 33
fi

# Cilium mounts /var/run/netns into its agent with HostToContainer
# propagation. CRI-O requires the host source mount to be shared or slave.
# WSL2 commonly exposes /var/run/netns as a directory on a private root mount,
# so create a dedicated self-bind mount and make it rshared. CRI-O does not
# resolve the /var/run -> /run symlink: it matches "/var/run/netns" against "/",
# so "/" must be shared too. That is systemd's default, which WSL2 omits.
# Persist it with a systemd unit that runs before CRI-O and k0s on every boot.
install -d -m 0755 /usr/local/libexec /etc/systemd/system
NETNS_HELPER=/usr/local/libexec/klab-netns-mount.sh
NETNS_HELPER_TMP=$(mktemp)
cat > "$NETNS_HELPER_TMP" <<'KLAB_NETNS_HELPER_EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
NETNS_DIR=/var/run/netns
install -d -o root -g root -m 0755 "$NETNS_DIR"
if ! mountpoint -q "$NETNS_DIR"; then
  mount --bind "$NETNS_DIR" "$NETNS_DIR"
fi
mount --make-rshared "$NETNS_DIR"
# Not recursive: only the root mount itself changes.
case "$(findmnt --noheadings --output PROPAGATION --mountpoint /)" in
  shared*) ;;
  *) mount --make-shared / ;;
esac
PROPAGATION=$(findmnt --noheadings --output PROPAGATION --target "$NETNS_DIR" | awk 'NR == 1 { print $1 }')
case "$PROPAGATION" in
  shared|rshared|shared:*) ;;
  *)
    echo "klab: $NETNS_DIR must be a shared mount for Cilium; found propagation=${PROPAGATION:-unknown}" >&2
    exit 1
    ;;
esac
printf 'KLAB_NETNS:propagation=shared\n'
KLAB_NETNS_HELPER_EOF
if [[ ! -f "$NETNS_HELPER" ]] || ! cmp -s "$NETNS_HELPER_TMP" "$NETNS_HELPER"; then
  install -o root -g root -m 0755 "$NETNS_HELPER_TMP" "$NETNS_HELPER"
fi
rm -f "$NETNS_HELPER_TMP"
NETNS_UNIT=/etc/systemd/system/klab-netns-mount.service
NETNS_UNIT_TMP=$(mktemp)
cat > "$NETNS_UNIT_TMP" <<'KLAB_NETNS_UNIT_EOF'
[Unit]
Description=Prepare shared network namespace mount for Cilium (managed by klab)
After=local-fs.target
Before=crio.service k0scontroller.service k0sworker.service

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/klab-netns-mount.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
KLAB_NETNS_UNIT_EOF
if [[ ! -f "$NETNS_UNIT" ]] || ! cmp -s "$NETNS_UNIT_TMP" "$NETNS_UNIT"; then
  install -o root -g root -m 0644 "$NETNS_UNIT_TMP" "$NETNS_UNIT"
fi
rm -f "$NETNS_UNIT_TMP"
# Make the ordering dependency explicit even when CRI-O or k0s is started
# outside the normal multi-user boot transaction.
for UNIT in crio.service k0scontroller.service k0sworker.service; do
  DROPIN_DIR="/etc/systemd/system/${UNIT}.d"
  install -d -m 0755 "$DROPIN_DIR"
  DROPIN_TMP=$(mktemp)
  cat > "$DROPIN_TMP" <<'KLAB_NETNS_DROPIN_EOF'
[Unit]
Requires=klab-netns-mount.service
After=klab-netns-mount.service
KLAB_NETNS_DROPIN_EOF
  if [[ ! -f "$DROPIN_DIR/10-klab-netns-mount.conf" ]] || ! cmp -s "$DROPIN_TMP" "$DROPIN_DIR/10-klab-netns-mount.conf"; then
    install -o root -g root -m 0644 "$DROPIN_TMP" "$DROPIN_DIR/10-klab-netns-mount.conf"
  fi
  rm -f "$DROPIN_TMP"
done

# k0s creates its dedicated kube-apiserver account during controller install.
# k0sctl uploads API-server policy/encryption files before the controller is
# started, so perform ownership and audit-log directory setup in ExecStartPre
# (after the account exists but before kube-apiserver opens these files).
K0S_FILES_HELPER=/usr/local/libexec/klab-k0scontroller-prestart.sh
K0S_FILES_HELPER_TMP=$(mktemp)
cat > "$K0S_FILES_HELPER_TMP" <<'KLAB_K0S_FILES_HELPER_EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
API_USER=kube-apiserver
API_CONFIG_DIR=/etc/k0s
AUDIT_LOG=/var/log/k0s/audit.log
NEEDS_API_USER=0
[[ -f "$API_CONFIG_DIR/audit-policy.yaml" || -f "$API_CONFIG_DIR/encryption-config.yaml" ]] && NEEDS_API_USER=1
if [[ -f /etc/k0s/k0s.yaml ]] && grep -Fq "$AUDIT_LOG" /etc/k0s/k0s.yaml; then
  NEEDS_API_USER=1
fi
(( NEEDS_API_USER == 1 )) || exit 0
if ! getent passwd "$API_USER" >/dev/null 2>&1; then
  echo "klab: $API_USER account is missing before k0scontroller start; refusing to start with unreadable API-server security files" >&2
  exit 1
fi
API_GROUP=$(id -gn "$API_USER")
for file in "$API_CONFIG_DIR/audit-policy.yaml" "$API_CONFIG_DIR/encryption-config.yaml"; do
  if [[ -e "$file" ]]; then
    chown "$API_USER:$API_GROUP" "$file"
    chmod 0400 "$file"
  fi
done
if [[ -f /etc/k0s/k0s.yaml ]] && grep -Fq "$AUDIT_LOG" /etc/k0s/k0s.yaml; then
  install -d -o "$API_USER" -g "$API_GROUP" -m 0750 /var/log/k0s
  if [[ -e "$AUDIT_LOG" ]]; then
    chown "$API_USER:$API_GROUP" "$AUDIT_LOG"
    chmod 0600 "$AUDIT_LOG"
  fi
fi
KLAB_K0S_FILES_HELPER_EOF
if [[ ! -f "$K0S_FILES_HELPER" ]] || ! cmp -s "$K0S_FILES_HELPER_TMP" "$K0S_FILES_HELPER"; then
  install -o root -g root -m 0755 "$K0S_FILES_HELPER_TMP" "$K0S_FILES_HELPER"
fi
rm -f "$K0S_FILES_HELPER_TMP"
K0S_CONTROLLER_DROPIN_DIR=/etc/systemd/system/k0scontroller.service.d
install -d -m 0755 "$K0S_CONTROLLER_DROPIN_DIR"
K0S_FILES_DROPIN_TMP=$(mktemp)
cat > "$K0S_FILES_DROPIN_TMP" <<'KLAB_K0S_FILES_DROPIN_EOF'
[Service]
ExecStartPre=/usr/local/libexec/klab-k0scontroller-prestart.sh
KLAB_K0S_FILES_DROPIN_EOF
if [[ ! -f "$K0S_CONTROLLER_DROPIN_DIR/20-klab-api-server-files.conf" ]] || ! cmp -s "$K0S_FILES_DROPIN_TMP" "$K0S_CONTROLLER_DROPIN_DIR/20-klab-api-server-files.conf"; then
  install -o root -g root -m 0644 "$K0S_FILES_DROPIN_TMP" "$K0S_CONTROLLER_DROPIN_DIR/20-klab-api-server-files.conf"
fi
rm -f "$K0S_FILES_DROPIN_TMP"

# WSL2 mirrored networking overwrites Cilium's packet marks; see the helper.
WSL_MARK_HELPER=/usr/local/libexec/klab-wsl-mark.sh
WSL_MARK_UNIT=/etc/systemd/system/klab-wsl-mark.service
if (( IS_WSL_HOST )); then
  cat > "$WSL_MARK_HELPER" <<'KLAB_WSL_MARK_EOF'
#!/usr/bin/env bash
# WSL2 mirrored networking sets mark 0x1 on every packet the host sends, after
# Cilium has marked it as host traffic. Cilium then treats the host as "world",
# so NetworkPolicies drop kubelet health checks. Put the host mark (0xc00) back
# on packets entering Cilium. Nothing else is touched, including WSL's own rule.
set -Eeuo pipefail
command -v nft >/dev/null || { echo "klab: nft is required on WSL2" >&2; exit 1; }
nft -f - <<'KLAB_NFT_EOF'
table inet klab_wsl
delete table inet klab_wsl
table inet klab_wsl {
  chain restore_host_mark {
    type filter hook output priority 10; policy accept;
    oifname "cilium_host" meta mark 0x1 counter meta mark set 0xc00
  }
}
KLAB_NFT_EOF
printf 'KLAB_WSL:host-mark=restored\n'

# WSL2 mirrored networking sends 127.0.0.1 traffic through loopback0 and needs a
# priority-0 "lookup local" rule for the replies. Cilium deletes one such rule at
# every start (it expects only the kernel default), which ends in a dead loopback:
# SSH, etcd and the API server all fail. "goto 2" jumps to WSL's own local lookup
# and does not match Cilium's delete.
if [[ -e /sys/class/net/loopback0 ]] && grep -q 'lookup local' <<<"$(ip -4 rule show pref 2)"; then
  INTERFACES=$(ip -4 rule show pref 0 | sed -n 's/.* iif \([^ ]*\) .*/\1/p'; echo loopback0)
  for INTERFACE in $(printf '%s\n' "$INTERFACES" | sort -u); do
    for PROTOCOL in tcp udp; do
      if ! grep -q "iif $INTERFACE .*ipproto $PROTOCOL goto 2" <<<"$(ip -4 rule show pref 0)"; then
        ip -4 rule add pref 0 iif "$INTERFACE" ipproto "$PROTOCOL" goto 2
      fi
    done
  done
  printf 'KLAB_WSL:loopback-rules=protected\n'
fi
KLAB_WSL_MARK_EOF
  chmod 0755 "$WSL_MARK_HELPER"
  cat > "$WSL_MARK_UNIT" <<'KLAB_WSL_MARK_UNIT_EOF'
[Unit]
Description=Keep Cilium and WSL2 mirrored networking compatible (managed by klab)
After=nftables.service
PartOf=nftables.service
Before=k0scontroller.service k0sworker.service

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/klab-wsl-mark.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
KLAB_WSL_MARK_UNIT_EOF
fi

systemctl daemon-reload
systemctl enable --now klab-netns-mount.service
if (( IS_WSL_HOST )); then
  systemctl enable klab-wsl-mark.service
  systemctl restart klab-wsl-mark.service
fi
/usr/local/libexec/klab-netns-mount.sh >/dev/null
NETNS_PROPAGATION=$(findmnt --noheadings --output PROPAGATION --target /var/run/netns | awk 'NR == 1 { print $1 }')
case "$NETNS_PROPAGATION" in
  shared|rshared|shared:*) ;;
  *) echo "Cilium mount prerequisite failed: /var/run/netns propagation=${NETNS_PROPAGATION:-unknown}" >&2; exit 38 ;;
esac
ROOT_PROPAGATION=$(findmnt --noheadings --output PROPAGATION --mountpoint /)
case "$ROOT_PROPAGATION" in
  shared*) ;;
  *) echo "Cilium mount prerequisite failed: / propagation=${ROOT_PROPAGATION:-unknown}" >&2; exit 38 ;;
esac

# CRI-O static bundles (used on Arch) rely on compiled defaults plus drop-ins
# and may not ship a top-level config file. NVIDIA's config tool expects its
# target path to exist, so create an empty base file without replacing config.
install -d -m 0755 /etc/crio/crio.conf.d
if [[ ! -e /etc/crio/crio.conf ]]; then
  install -o root -g root -m 0644 /dev/null /etc/crio/crio.conf
fi

# Install/apply the managed cluster-source firewall policy. It only adds
# allows for declared pod/service CIDRs and node peer addresses. Existing
# policies and unrelated rules are not flushed or replaced.
install -d -m 0755 /usr/local/libexec
FIREWALL_TMP=$(mktemp)
cat > "$FIREWALL_TMP" <<'KLAB_FIREWALL_EOF'
__FIREWALL_HELPER__
KLAB_FIREWALL_EOF
if [[ ! -f /usr/local/libexec/klab-firewall.sh ]] || ! cmp -s "$FIREWALL_TMP" /usr/local/libexec/klab-firewall.sh; then
  install -o root -g root -m 0755 "$FIREWALL_TMP" /usr/local/libexec/klab-firewall.sh
fi
rm -f "$FIREWALL_TMP"
/usr/local/libexec/klab-firewall.sh install

__NVIDIA_BLOCK__

systemctl enable crio
if systemctl is-active --quiet crio; then
  if [[ "$CONFIG_CHANGED" == "1" ]]; then
    systemctl restart crio
  fi
else
  systemctl start crio
fi
for _ in $(seq 1 30); do
  [[ -S /var/run/crio/crio.sock ]] && break
  sleep 1
done
if [[ ! -S /var/run/crio/crio.sock ]]; then
  systemctl --no-pager --full status crio || true
  echo "CRI-O socket /var/run/crio/crio.sock did not appear" >&2
  exit 34
fi
if ! systemctl is-active --quiet crio; then
  echo "CRI-O service is not active" >&2
  exit 35
fi
if ! crio status info >/dev/null 2>&1; then
  echo "CRI-O daemon is active but its CRI status endpoint is not responding" >&2
  exit 36
fi
if (( ! IS_WSL_HOST )) && grep -q . <<<"$(swapon --noheadings 2>/dev/null)"; then
  echo "swap is still active after provisioning" >&2
  exit 39
fi
CRIO_EFFECTIVE_CONFIG=$(crio config 2>/dev/null)
if ! grep -Eq 'default_runtime = "crun"' <<<"$CRIO_EFFECTIVE_CONFIG"; then
  echo "CRI-O's effective configuration does not select crun as the default runtime" >&2
  exit 47
fi
if ! grep -Eq 'storage_driver = "overlay"' <<<"$CRIO_EFFECTIVE_CONFIG"; then
  echo "CRI-O's effective configuration does not select overlay storage" >&2
  exit 50
fi
if ! grep -Fq '/etc/cdi' <<<"$CRIO_EFFECTIVE_CONFIG" || ! grep -Fq '/var/run/cdi' <<<"$CRIO_EFFECTIVE_CONFIG"; then
  echo "CRI-O's effective configuration does not include both CDI specification directories" >&2
  exit 51
fi
if [[ ! -r /sys/kernel/btf/vmlinux ]]; then
  echo "kernel BTF disappeared during provisioning" >&2
  exit 48
fi
if [[ "$GPU_ENABLED" == "1" && "$IS_WSL_HOST" == "0" && ! -f /etc/cdi/nvidia.yaml && ! -f /var/run/cdi/nvidia.yaml ]]; then
  echo "NVIDIA CDI specification is missing on a native Linux host" >&2
  exit 49
fi
if [[ "$GPU_ENABLED" == "1" && "$IS_WSL_HOST" == "1" ]]; then
  echo "KLAB_RESULT:nvidia_cdi=jit-wsl"
fi
printf 'KLAB_RESULT:crio=%s\n' "$CRIO_VERSION_TEXT"
printf 'KLAB_RESULT:crun=%s\n' "$(/usr/local/bin/crun --version | head -n1)"
printf 'KLAB_RESULT:socket=/var/run/crio/crio.sock\n'
printf 'KLAB_RESULT:netns=shared\n'
printf 'KLAB_RESULT:status=ready\n'
"###;

const FIREWALL_HELPER_TEMPLATE: &str = r###"#!/usr/bin/env bash
set -Eeuo pipefail
POD_CIDRS=__POD_CIDRS__
SERVICE_CIDRS=__SERVICE_CIDRS__
NODE_CIDRS=__NODE_CIDRS__
SOURCES=("${POD_CIDRS[@]}" "${SERVICE_CIDRS[@]}" "${NODE_CIDRS[@]}")

source_tag() {
  printf 'klab-%s' "$(printf '%s' "$1" | tr -c 'A-Za-z0-9' '_' | cut -c1-40)"
}

# Read the whole listing first: `nft | grep -q` can kill nft early, which
# pipefail reports as "not found" and would add the same rule again.
has_rule() {
  local listing
  listing=$(nft list chain "$family" "$table" "$chain" 2>/dev/null) || return 1
  grep -Fq "comment \"$1\"" <<<"$listing"
}

apply_nft() {
  local family table chain hook source tag expression destination_expression interface_pattern
  while read -r family table chain hook; do
    [[ -n "$family" && -n "$table" && -n "$chain" && -n "$hook" ]] || continue
    for source in "${SOURCES[@]}"; do
      tag=$(source_tag "$source")
      case "$family" in
        inet)
          if [[ "$source" == *:* ]]; then expression="ip6 saddr"; else expression="ip saddr"; fi
          ;;
        ip)
          [[ "$source" != *:* ]] || continue
          expression="ip saddr"
          ;;
        ip6)
          [[ "$source" == *:* ]] || continue
          expression="ip6 saddr"
          ;;
        *) continue ;;
      esac
      if has_rule "$tag"; then
        continue
      fi
      nft insert rule "$family" "$table" "$chain" $expression "$source" accept comment "$tag"
      if [[ "$hook" == "forward" ]]; then
        destination_expression="${expression/saddr/daddr}"
        if ! has_rule "${tag}-destination"; then
          nft insert rule "$family" "$table" "$chain" $destination_expression "$source" accept comment "${tag}-destination"
        fi
      fi
    done
    for interface_pattern in 'lxc*' 'cilium_*'; do
      tag="klab-cilium-interface-${interface_pattern//[^A-Za-z0-9]/_}"
      if ! has_rule "${tag}-in"; then
        nft insert rule "$family" "$table" "$chain" iifname "$interface_pattern" accept comment "${tag}-in"
      fi
      # Packets to and from Cilium endpoint interfaces traverse FORWARD.
      # Match both directions; the per-rule comments make restarts idempotent.
      if [[ "$hook" == "forward" ]] && ! has_rule "${tag}-out"; then
        nft insert rule "$family" "$table" "$chain" oifname "$interface_pattern" accept comment "${tag}-out"
      fi
    done
  done < <(nft list ruleset | awk '
    $1 == "table" { family=$2; table=$3; sub(/{.*/, "", table) }
    $1 == "chain" { chain=$2; sub(/{.*/, "", chain) }
    /type filter hook (input|forward)/ && /policy drop/ {
      if (match($0, /hook (input|forward)/)) {
        hook=substr($0, RSTART + 5, RLENGTH - 5)
        print family, table, chain, hook
      }
    }
  ')
}

install_persistent_nft_unit() {
  cat > /etc/systemd/system/klab-firewall.service <<'EOF'
[Unit]
Description=klab Kubernetes cluster firewall allowances
After=nftables.service
PartOf=nftables.service

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/klab-firewall.sh apply
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable klab-firewall.service >/dev/null
}


# WSL2 Docker owns the iptables-nft FORWARD chains. Do not modify its
# nftables tables directly: install Kubernetes allowances through DOCKER-USER.
wsl_docker_forward_backend() {
  local family table chain hook found=0

  grep -qiE 'microsoft|wsl' \
    /proc/version /proc/sys/kernel/osrelease 2>/dev/null || return 1

  [[ -n "$DROP_CHAINS" ]] || return 1

  # Only accept the exact Docker-managed IPv4/IPv6 forwarding chains.
  # Any additional default-drop chain must use another validated adapter.
  while read -r family table chain hook; do
    [[ -n "$family" ]] || continue

    case "$family/$table/$chain/$hook" in
      ip/filter/FORWARD/forward|ip6/filter/FORWARD/forward)
        found=1
        ;;
      *)
        return 1
        ;;
    esac
  done <<< "$DROP_CHAINS"

  [[ "$found" -eq 1 ]] || return 1
  systemctl is-active --quiet docker.service || return 1

  command -v iptables >/dev/null 2>&1 || return 1
  command -v ip6tables >/dev/null 2>&1 || return 1

  grep -Fq '(nf_tables)' <<<"$(iptables --version)" || return 1
  grep -Fq '(nf_tables)' <<<"$(ip6tables --version)" || return 1

  grep -Fxq -- '-P FORWARD DROP' <<<"$(iptables -S FORWARD 2>/dev/null)" || return 1
  grep -Fxq -- '-P FORWARD DROP' <<<"$(ip6tables -S FORWARD 2>/dev/null)" || return 1

  grep -Fxq -- '-A FORWARD -j DOCKER-USER' <<<"$(iptables -S FORWARD 2>/dev/null)" || return 1
  grep -Fxq -- '-A FORWARD -j DOCKER-USER' <<<"$(ip6tables -S FORWARD 2>/dev/null)" || return 1

  iptables -S DOCKER-USER >/dev/null 2>&1 || return 1
  ip6tables -S DOCKER-USER >/dev/null 2>&1 || return 1

  return 0
}

ensure_docker_user_accept() {
  local binary="$1" comment="$2"
  shift 2

  if ! "$binary" -w 30 -C DOCKER-USER "$@" \
      -m comment --comment "$comment" -j ACCEPT 2>/dev/null; then
    "$binary" -w 30 -I DOCKER-USER 1 "$@" \
      -m comment --comment "$comment" -j ACCEPT
  fi
}

apply_docker_user_rules() {
  local source binary tag interface_pattern interface_tag

  # Permit traffic originating from and destined for Kubernetes networks.
  for source in "${SOURCES[@]}"; do
    if [[ "$source" == *:* ]]; then
      binary=ip6tables
    else
      binary=iptables
    fi

    tag=$(source_tag "$source")

    ensure_docker_user_accept "$binary" "${tag}-source" \
      -s "$source"

    ensure_docker_user_accept "$binary" "${tag}-destination" \
      -d "$source"
  done

  # Cilium endpoint interfaces use lxc* and cilium_* names.
  # iptables interface wildcard syntax uses a trailing '+'.
  for binary in iptables ip6tables; do
    for interface_pattern in 'lxc+' 'cilium_+'; do
      interface_tag="klab-cilium-${interface_pattern//[^A-Za-z0-9]/_}"

      ensure_docker_user_accept "$binary" "${interface_tag}-in" \
        -i "$interface_pattern"

      ensure_docker_user_accept "$binary" "${interface_tag}-out" \
        -o "$interface_pattern"
    done
  done
}

install_persistent_docker_user_unit() {
  cat > /etc/systemd/system/klab-firewall.service <<'EOF'
[Unit]
Description=klab Kubernetes firewall allowances for WSL2 Docker
After=docker.service
PartOf=docker.service

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/klab-firewall.sh apply
RemainAfterExit=yes

[Install]
WantedBy=docker.service
EOF

  systemctl daemon-reload
  systemctl enable klab-firewall.service >/dev/null
}

# Some distributions (Arch) do not keep the unit active after it has run.
nftables_loaded() {
  systemctl is-active --quiet nftables.service && return 0
  [[ "$(systemctl show nftables.service -p RemainAfterExit --value)" == "no" \
    && "$(systemctl show nftables.service -p Result --value)" == "success" \
    && "$(systemctl show nftables.service -p ExecMainStartTimestampMonotonic --value)" != "0" ]]
}

mode="${1:-install}"
if command -v ufw >/dev/null 2>&1 && grep -q '^Status: active' <<<"$(ufw status 2>/dev/null)"; then
  echo "active UFW detected; klab will not claim Cilium networking is ready because UFW forwarding/interface policy is not yet managed safely. Use a supported nftables policy for this cluster or provide a separately validated firewall integration." >&2
  exit 63
fi
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld.service; then
  echo "active firewalld detected; klab will not claim Cilium forwarding is ready because firewalld policy objects are not yet managed by this release. Use a supported nftables policy or provide a separately validated firewall integration." >&2
  exit 64
fi
if command -v nft >/dev/null 2>&1; then
  # This release manages INPUT and FORWARD default-drop chains. A default-drop
  # OUTPUT policy needs its own egress rules and persistence contract; fail
  # closed rather than silently declaring the node ready with a partial policy.
  OUTPUT_DROP_CHAINS=$(nft list ruleset | awk '
    $1 == "table" { family=$2; table=$3; sub(/{.*/, "", table) }
    $1 == "chain" { chain=$2; sub(/{.*/, "", chain) }
    /type filter hook output/ && /policy drop/ { print family, table, chain }
  ')
  if [[ -n "$OUTPUT_DROP_CHAINS" ]]; then
    echo "nftables OUTPUT policy is default-drop, which this release does not manage; refusing to claim Cilium networking is ready" >&2
    exit 65
  fi
  DROP_CHAINS=$(nft list ruleset | awk '
    $1 == "table" { family=$2; table=$3; sub(/{.*/, "", table) }
    $1 == "chain" { chain=$2; sub(/{.*/, "", chain) }
    /type filter hook (input|forward)/ && /policy drop/ {
      if (match($0, /hook (input|forward)/)) {
        hook=substr($0, RSTART + 5, RLENGTH - 5)
        print family, table, chain, hook
      }
    }
  ')
  if [[ -n "$DROP_CHAINS" ]]; then
    # WSL2 Docker owns the default-drop FORWARD chains. Use DOCKER-USER
    # rather than writing into Docker-managed nftables tables.
    if wsl_docker_forward_backend; then
      apply_docker_user_rules

      if [[ "$mode" == "install" ]]; then
        install_persistent_docker_user_unit
        systemctl restart klab-firewall.service
      fi

      echo "KLAB_FIREWALL:managed=docker-user"
      exit 0
    fi

    # Refuse before touching the live ruleset if we cannot guarantee persistence.
    if [[ "$mode" == "install" ]]; then
      if ! nftables_loaded; then
        echo "default-drop nftables rules are active, but nftables.service is not active; refusing to add non-persistent firewall rules" >&2
        exit 60
      fi
      if ! systemctl is-enabled --quiet nftables.service; then
        echo "nftables.service is not enabled; refusing to add non-persistent firewall rules" >&2
        exit 61
      fi
    fi
    apply_nft <<< "$DROP_CHAINS"
    if [[ "$mode" == "install" ]]; then install_persistent_nft_unit; systemctl restart klab-firewall.service; fi
    echo "KLAB_FIREWALL:managed=nftables"
    exit 0
  fi
fi
if command -v iptables >/dev/null 2>&1 && { grep -qE '^-P INPUT DROP$' <<<"$(iptables -S INPUT 2>/dev/null)" || grep -qE '^-P FORWARD DROP$' <<<"$(iptables -S FORWARD 2>/dev/null)" || grep -qE '^-P OUTPUT DROP$' <<<"$(iptables -S OUTPUT 2>/dev/null)"; }; then
  echo "iptables INPUT/FORWARD/OUTPUT policy is DROP but no supported persistent firewall integration was detected; refusing to continue" >&2
  exit 62
fi
echo "KLAB_FIREWALL:managed=none"
"###;

const NVIDIA_SCRIPT_NATIVE: &str = r#"# NVIDIA kernel driver must already be supported and operational.
if nvidia_toolkit_accepted; then
  : # Keep the installed release; upgrades belong to the administrator.
elif command -v pacman >/dev/null 2>&1; then
  pacman -S --needed --noconfirm nvidia-container-toolkit
elif command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o DPkg::Lock::Timeout=300 install -y ca-certificates curl gnupg util-linux
  install -d -m 0755 /usr/share/keyrings
  curl --proto '=https' --tlsv1.2 --retry 5 --retry-connrefused -fsSL https://nvidia.github.io/libnvidia-container/gpgkey \
    | gpg --batch --yes --dearmor -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
  chmod 0644 /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
  curl --proto '=https' --tlsv1.2 --retry 5 --retry-connrefused -fsSL https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list \
    | sed 's#deb https://#deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] https://#g' \
    > /etc/apt/sources.list.d/nvidia-container-toolkit.list
  apt-get -o DPkg::Lock::Timeout=300 update
  apt-get -o DPkg::Lock::Timeout=300 install -y {nvidia-container-toolkit,nvidia-container-toolkit-base,libnvidia-container-tools,libnvidia-container1}="${NVIDIA_TOOLKIT_VERSION}-1"
elif command -v dnf >/dev/null 2>&1; then
  dnf -y install ca-certificates curl util-linux gnupg2
  install -d -m 0755 /etc/yum.repos.d
  curl --proto '=https' --tlsv1.2 --retry 5 --retry-connrefused -fsSL https://nvidia.github.io/libnvidia-container/stable/rpm/nvidia-container-toolkit.repo \
    -o /etc/yum.repos.d/nvidia-container-toolkit.repo
  dnf -y makecache
  dnf -y install {nvidia-container-toolkit,nvidia-container-toolkit-base,libnvidia-container-tools,libnvidia-container1}-"${NVIDIA_TOOLKIT_VERSION}"
elif command -v zypper >/dev/null 2>&1; then
  zypper --non-interactive install --auto-agree-with-licenses ca-certificates curl util-linux gpg2
  install -d -m 0755 /etc/zypp/repos.d
  repo_tmp=$(mktemp)
  curl --proto '=https' --tlsv1.2 --retry 5 --retry-connrefused -fsSLo "$repo_tmp" \
    https://nvidia.github.io/libnvidia-container/stable/rpm/nvidia-container-toolkit.repo
  if [[ ! -f /etc/zypp/repos.d/nvidia-container-toolkit.repo ]] || ! cmp -s "$repo_tmp" /etc/zypp/repos.d/nvidia-container-toolkit.repo; then
    install -o root -g root -m 0644 "$repo_tmp" /etc/zypp/repos.d/nvidia-container-toolkit.repo
  fi
  rm -f "$repo_tmp"
  zypper --non-interactive --gpg-auto-import-keys refresh
  zypper --non-interactive --gpg-auto-import-keys install --auto-agree-with-licenses {nvidia-container-toolkit,nvidia-container-toolkit-base,libnvidia-container-tools,libnvidia-container1}="${NVIDIA_TOOLKIT_VERSION}"
else
  echo "NVIDIA Container Toolkit installation is unsupported for this package manager" >&2
  exit 40
fi

if ! command -v nvidia-ctk >/dev/null 2>&1; then
  echo "NVIDIA Container Toolkit packages installed but nvidia-ctk is missing" >&2
  exit 41
fi
NVIDIA_CTK_VERSION=$(nvidia-ctk --version 2>&1 || true)
if ! nvidia_toolkit_accepted; then
  echo "NVIDIA Container Toolkit must be ${NVIDIA_TOOLKIT_VERSION} or newer within major version 1; found ${NVIDIA_CTK_VERSION:-unknown}" >&2
  exit 52
fi
nvidia_config_snapshot() {
  {
    if [[ -d /etc/crio ]]; then
      find /etc/crio -type f -print0 | sort -z | xargs -0 -r sha256sum
    fi
    if [[ -f /etc/nvidia-container-runtime/config.toml ]]; then
      sha256sum /etc/nvidia-container-runtime/config.toml
    fi
  }
}
NVIDIA_CONFIG_BEFORE=$(nvidia_config_snapshot)
nvidia-ctk runtime configure --runtime=crio --config=/etc/crio/crio.conf --drop-in-config=/etc/crio/crio.conf.d/99-klab-nvidia.conf
nvidia-ctk config --set nvidia-container-runtime.mode=auto --in-place
# Keep crun first for the NVIDIA wrapper, with runc as a safety fallback.
nvidia-ctk config --set nvidia-container-runtime.runtimes=crun:runc --in-place
if ! grep -Eq '^[[:space:]]*runtimes[[:space:]]*=.*crun.*runc' /etc/nvidia-container-runtime/config.toml; then
  echo "NVIDIA Container Runtime must try crun first, with runc retained as a fallback" >&2
  exit 54
fi
NVIDIA_CONFIG_AFTER=$(nvidia_config_snapshot)
if [[ "$NVIDIA_CONFIG_BEFORE" != "$NVIDIA_CONFIG_AFTER" ]]; then CONFIG_CHANGED=1; fi
install -d -m 0755 /etc/cdi
if grep -q nvidia-cdi-refresh <<<"$(systemctl list-unit-files nvidia-cdi-refresh.service --no-legend 2>/dev/null)"; then
  # Preserve NVIDIA's event-driven refresh path, but direct the CDI spec into
  # /etc/cdi as required by this cluster's CRI-O configuration.
  install -d -m 0755 /etc/systemd/system/nvidia-cdi-refresh.service.d
  cat > /etc/systemd/system/nvidia-cdi-refresh.service.d/klab.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/bin/nvidia-ctk cdi generate --output=/etc/cdi/nvidia.yaml
EOF
  systemctl daemon-reload
  systemctl enable --now nvidia-cdi-refresh.path
  systemctl enable nvidia-cdi-refresh.service
  systemctl restart nvidia-cdi-refresh.service
else
  nvidia-ctk cdi generate --output=/etc/cdi/nvidia.yaml
  cat > /etc/systemd/system/klab-nvidia-cdi-refresh.service <<'EOF'
[Unit]
Description=Regenerate NVIDIA CDI specification for CRI-O
After=systemd-modules-load.service
Before=crio.service

[Service]
Type=oneshot
ExecStart=/usr/bin/nvidia-ctk cdi generate --output=/etc/cdi/nvidia.yaml

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now klab-nvidia-cdi-refresh.service
fi
grep -q 'nvidia.com/gpu' <<<"$(nvidia-ctk cdi list 2>/dev/null)" || {
  echo "NVIDIA CDI device entries were not generated" >&2
  exit 46
}
"#;

const NVIDIA_SCRIPT_WSL: &str = r#"# WSL2 uses the Windows-provided NVIDIA kernel driver. Never install a Linux
# NVIDIA kernel/display driver inside this distribution.
export PATH="/usr/lib/wsl/lib:${PATH}"
if [[ ! -x /usr/lib/wsl/lib/nvidia-smi ]] && ! command -v nvidia-smi >/dev/null 2>&1; then
  echo "WSL NVIDIA driver interface is unavailable; klab will not install a Linux kernel driver" >&2
  exit 42
fi
if ! nvidia-smi -L >/dev/null 2>&1; then
  echo "WSL NVIDIA driver interface is present but nvidia-smi cannot enumerate a GPU" >&2
  exit 43
fi
if nvidia_toolkit_accepted; then
  : # Keep the installed release; upgrades belong to the administrator.
elif command -v pacman >/dev/null 2>&1; then
  pacman -S --needed --noconfirm nvidia-container-toolkit
elif command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o DPkg::Lock::Timeout=300 install -y ca-certificates curl gnupg util-linux
  install -d -m 0755 /usr/share/keyrings
  curl --proto '=https' --tlsv1.2 --retry 5 --retry-connrefused -fsSL https://nvidia.github.io/libnvidia-container/gpgkey \
    | gpg --batch --yes --dearmor -o /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
  chmod 0644 /usr/share/keyrings/nvidia-container-toolkit-keyring.gpg
  curl --proto '=https' --tlsv1.2 --retry 5 --retry-connrefused -fsSL https://nvidia.github.io/libnvidia-container/stable/deb/nvidia-container-toolkit.list \
    | sed 's#deb https://#deb [signed-by=/usr/share/keyrings/nvidia-container-toolkit-keyring.gpg] https://#g' \
    > /etc/apt/sources.list.d/nvidia-container-toolkit.list
  apt-get -o DPkg::Lock::Timeout=300 update
  apt-get -o DPkg::Lock::Timeout=300 install -y {nvidia-container-toolkit,nvidia-container-toolkit-base,libnvidia-container-tools,libnvidia-container1}="${NVIDIA_TOOLKIT_VERSION}-1"
else
  echo "WSL NVIDIA Toolkit provisioning currently requires the APT package adapter" >&2
  exit 44
fi
if ! command -v nvidia-ctk >/dev/null 2>&1; then
  echo "NVIDIA Container Toolkit packages installed but nvidia-ctk is missing" >&2
  exit 45
fi
NVIDIA_CTK_VERSION=$(nvidia-ctk --version 2>&1 || true)
if ! nvidia_toolkit_accepted; then
  echo "NVIDIA Container Toolkit must be ${NVIDIA_TOOLKIT_VERSION} or newer within major version 1; found ${NVIDIA_CTK_VERSION:-unknown}" >&2
  exit 53
fi
nvidia_config_snapshot() {
  {
    if [[ -d /etc/crio ]]; then
      find /etc/crio -type f -print0 | sort -z | xargs -0 -r sha256sum
    fi
    if [[ -f /etc/nvidia-container-runtime/config.toml ]]; then
      sha256sum /etc/nvidia-container-runtime/config.toml
    fi
  }
}
NVIDIA_CONFIG_BEFORE=$(nvidia_config_snapshot)
nvidia-ctk runtime configure --runtime=crio --config=/etc/crio/crio.conf --drop-in-config=/etc/crio/crio.conf.d/99-klab-nvidia.conf
# NVIDIA Container Runtime mode=auto selects JIT-CDI on WSL2. Do not create a
# persistent CDI spec: the WSL runtime constructs it in memory per container.
nvidia-ctk config --set nvidia-container-runtime.mode=auto --in-place
# Keep crun first for the NVIDIA wrapper, with runc as a safety fallback.
nvidia-ctk config --set nvidia-container-runtime.runtimes=crun:runc --in-place
if ! grep -Eq '^[[:space:]]*runtimes[[:space:]]*=.*crun.*runc' /etc/nvidia-container-runtime/config.toml; then
  echo "NVIDIA Container Runtime must try crun first, with runc retained as a fallback" >&2
  exit 54
fi
NVIDIA_CONFIG_AFTER=$(nvidia_config_snapshot)
if [[ "$NVIDIA_CONFIG_BEFORE" != "$NVIDIA_CONFIG_AFTER" ]]; then CONFIG_CHANGED=1; fi
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_remote_facts() {
        let facts = RemoteFacts::parse(
            "KLAB_FACT:hostname=node-01\nKLAB_FACT:id=ubuntu\nKLAB_FACT:version_id=26.04\nKLAB_FACT:architecture=x86_64\nKLAB_FACT:kernel=6.6.87.2-microsoft-standard-WSL2\nKLAB_FACT:init_system=systemd\nKLAB_FACT:cgroup_fs=v2\nKLAB_FACT:can_sudo=true\nKLAB_FACT:is_wsl=true\nKLAB_FACT:package_manager=apt-get\nKLAB_FACT:has_nvidia_smi=true\nKLAB_FACT:has_dxg=true\nKLAB_FACT:kernel_btf=true\nKLAB_FACT:bpffs_mounted=false\nKLAB_FACT:private_address=10.0.0.20\n",
        )
        .unwrap();
        assert_eq!(facts.hostname, "node-01");
        assert_eq!(facts.id, "ubuntu");
        assert_eq!(facts.package_manager, "apt-get");
        assert!(facts.can_sudo);
        assert_eq!(facts.cgroup_fs, "v2");
        assert!(facts.is_wsl);
        assert!(facts.has_nvidia_smi);
        assert!(facts.has_dxg);
        assert!(facts.kernel_btf);
        assert!(!facts.bpffs_mounted);
        assert_eq!(facts.private_address, "10.0.0.20");
    }

    #[test]
    fn validates_supported_apt_host() {
        let facts = RemoteFacts {
            id: "ubuntu".into(),
            version_id: "26.04".into(),
            architecture: "x86_64".into(),
            init_system: "systemd".into(),
            kernel: "6.8.0-test".into(),
            cgroup_fs: "v2".into(),
            package_manager: "apt-get".into(),
            can_sudo: true,
            kernel_btf: true,
            ..RemoteFacts::default()
        };
        assert!(facts.validate_for(Accelerator::None).is_ok());
    }

    #[test]
    fn auto_gpu_mode_follows_the_detected_hardware_and_role() {
        let gpu = RemoteFacts {
            has_nvidia_smi: true,
            has_nvidia_pci: true,
            ..Default::default()
        };
        let cpu = RemoteFacts::default();
        for role in [NodeRole::Worker, NodeRole::ControllerWorker] {
            let select = |facts: &RemoteFacts, mode| facts.select_accelerator(mode, role).unwrap();
            assert_eq!(select(&gpu, GpuMode::Auto), Accelerator::Nvidia);
            assert_eq!(select(&gpu, GpuMode::None), Accelerator::None);
            assert_eq!(select(&cpu, GpuMode::Auto), Accelerator::None);
        }
        assert_eq!(
            gpu.select_accelerator(GpuMode::Auto, NodeRole::Controller)
                .unwrap(),
            Accelerator::None
        );
        assert!(gpu
            .select_accelerator(GpuMode::Nvidia, NodeRole::Controller)
            .is_err());
    }

    #[test]
    fn auto_gpu_mode_refuses_a_gpu_without_a_working_driver() {
        let facts = RemoteFacts {
            has_nvidia_pci: true,
            ..Default::default()
        };
        let error = facts
            .select_accelerator(GpuMode::Auto, NodeRole::Worker)
            .unwrap_err();
        assert!(error.to_string().contains("--gpu=none"));
        assert_eq!(
            facts
                .select_accelerator(GpuMode::None, NodeRole::Worker)
                .unwrap(),
            Accelerator::None
        );
    }

    #[test]
    fn refuses_nvidia_without_driver_before_mutating() {
        let facts = RemoteFacts {
            id: "ubuntu".into(),
            version_id: "26.04".into(),
            architecture: "x86_64".into(),
            init_system: "systemd".into(),
            kernel: "6.8.0-test".into(),
            cgroup_fs: "v2".into(),
            package_manager: "apt-get".into(),
            can_sudo: true,
            kernel_btf: true,
            ..RemoteFacts::default()
        };
        assert!(facts.validate_for(Accelerator::Nvidia).is_err());
    }

    #[test]
    fn refuses_missing_kernel_btf_for_cilium() {
        let facts = RemoteFacts {
            id: "ubuntu".into(),
            architecture: "x86_64".into(),
            init_system: "systemd".into(),
            kernel: "6.8.0-test".into(),
            cgroup_fs: "v2".into(),
            package_manager: "apt-get".into(),
            can_sudo: true,
            kernel_btf: false,
            ..RemoteFacts::default()
        };
        assert!(facts
            .validate_for(Accelerator::None)
            .unwrap_err()
            .to_string()
            .contains("CONFIG_DEBUG_INFO_BTF"));
    }

    #[test]
    fn refuses_wsl_nvidia_without_dxg_device() {
        let facts = RemoteFacts {
            id: "ubuntu".into(),
            version_id: "26.04".into(),
            architecture: "x86_64".into(),
            init_system: "systemd".into(),
            kernel: "6.18.58.1-microsoft-standard-WSL2".into(),
            cgroup_fs: "v2".into(),
            package_manager: "apt-get".into(),
            can_sudo: true,
            is_wsl: true,
            has_nvidia_smi: true,
            has_dxg: false,
            kernel_btf: true,
            ..RemoteFacts::default()
        };
        assert!(facts
            .validate_for(Accelerator::Nvidia)
            .unwrap_err()
            .to_string()
            .contains("/dev/dxg"));
    }

    #[test]
    fn hostname_is_normalized_to_lowercase_rfc1123_without_host_rename() {
        assert!(is_rfc1123_hostname("gpu-node-01"));
        assert!(is_rfc1123_hostname("node-01.example.internal"));
        assert!(!is_rfc1123_hostname("-bad-node"));
        assert!(!is_rfc1123_hostname("bad_node"));
        let facts = RemoteFacts {
            hostname: "Node-A1".into(),
            ..RemoteFacts::default()
        };
        assert_eq!(facts.kubernetes_hostname().unwrap(), "node-a1");
        let invalid = RemoteFacts {
            hostname: "bad_node".into(),
            ..RemoteFacts::default()
        };
        assert!(invalid.kubernetes_hostname().is_err());
    }

    #[test]
    fn rejects_dynamic_private_address_for_native_nodes() {
        let facts = RemoteFacts {
            hostname: "worker-01".into(),
            id: "arch".into(),
            architecture: "x86_64".into(),
            init_system: "systemd".into(),
            kernel: "6.12.0-test".into(),
            cgroup_fs: "v2".into(),
            package_manager: "pacman".into(),
            can_sudo: true,
            kernel_btf: true,
            private_address_dynamic: true,
            ..RemoteFacts::default()
        };
        assert!(facts
            .validate_address_selection(false)
            .unwrap_err()
            .to_string()
            .contains("DHCP/dynamic"));
        assert!(facts.validate_address_selection(true).is_ok());
    }

    #[test]
    fn accepts_arch_with_pinned_pacman_adapter() {
        let facts = RemoteFacts {
            hostname: "gpu-worker".into(),
            id: "arch".into(),
            architecture: "x86_64".into(),
            init_system: "systemd".into(),
            kernel: "6.12.0-test".into(),
            cgroup_fs: "v2".into(),
            package_manager: "pacman".into(),
            can_sudo: true,
            kernel_btf: true,
            ..RemoteFacts::default()
        };
        assert!(facts.validate_for(Accelerator::None).is_ok());
    }

    #[test]
    fn accepts_arch_derivative_through_id_like() {
        let facts = RemoteFacts {
            hostname: "gpu-worker".into(),
            id: "garuda".into(),
            id_like: "arch".into(),
            architecture: "x86_64".into(),
            init_system: "systemd".into(),
            kernel: "6.12.0-test".into(),
            cgroup_fs: "v2".into(),
            package_manager: "pacman".into(),
            can_sudo: true,
            kernel_btf: true,
            ..RemoteFacts::default()
        };
        assert!(facts.validate_for(Accelerator::None).is_ok());
    }

    #[test]
    fn parses_wsl_kernel_release() {
        assert_eq!(
            parse_kernel_release("6.6.87.2-microsoft-standard-WSL2"),
            Some((6, 6))
        );
        assert_eq!(parse_kernel_release("5.15.146-ubuntu"), Some((5, 15)));
        assert_eq!(parse_kernel_release("unknown"), None);
    }

    #[test]
    fn rejects_cgroup_v1() {
        let facts = RemoteFacts {
            id: "ubuntu".into(),
            architecture: "x86_64".into(),
            init_system: "systemd".into(),
            kernel: "6.8.0-test".into(),
            cgroup_fs: "v1".into(),
            package_manager: "apt-get".into(),
            can_sudo: true,
            ..RemoteFacts::default()
        };
        assert!(facts
            .validate_for(Accelerator::None)
            .unwrap_err()
            .to_string()
            .contains("cgroup v2"));
    }

    #[test]
    fn rejects_kernel_below_cilium_minimum() {
        let facts = RemoteFacts {
            id: "ubuntu".into(),
            architecture: "x86_64".into(),
            init_system: "systemd".into(),
            kernel: "5.4.0-test".into(),
            cgroup_fs: "v2".into(),
            package_manager: "apt-get".into(),
            can_sudo: true,
            ..RemoteFacts::default()
        };
        assert!(facts
            .validate_for(Accelerator::None)
            .unwrap_err()
            .to_string()
            .contains("5.10"));
    }

    #[test]
    fn rejects_user_without_passwordless_sudo() {
        let facts = RemoteFacts {
            id: "ubuntu".into(),
            version_id: "26.04".into(),
            architecture: "x86_64".into(),
            init_system: "systemd".into(),
            package_manager: "apt-get".into(),
            can_sudo: false,
            ..RemoteFacts::default()
        };
        assert!(facts
            .validate_for(Accelerator::None)
            .unwrap_err()
            .to_string()
            .contains("sudo without a password"));
    }

    fn test_firewall() -> FirewallConfig {
        FirewallConfig {
            pod_cidrs: vec!["10.244.0.0/16".into()],
            service_cidrs: vec!["10.96.0.0/12".into()],
            node_cidrs: vec!["10.0.0.10/32".into()],
        }
    }

    #[test]
    fn firewall_helper_contains_all_native_cluster_cidrs() {
        let script = firewall_helper_script(&test_firewall());
        assert!(script.contains("10.244.0.0/16"));
        assert!(script.contains("10.96.0.0/12"));
        assert!(script.contains("10.0.0.10/32"));
    }

    #[test]
    fn derives_crio_stream_from_kubernetes_minor() {
        let script =
            provisioning_script("v1.36.8+k0s.0", Accelerator::None, false, &test_firewall())
                .unwrap();
        assert!(script.contains("CRIO_STREAM=\"1.36\""));
        assert!(script.contains("EXPECTED_CRIO_VERSION=1.36.10"));
        assert!(script.contains("crio_accepted"));
        assert!(script.contains("isv:/cri-o:/stable:/v${CRIO_STREAM}/deb"));
        assert!(script.contains("install_crio_arch()"));
        assert!(script.contains("\" ${ID_LIKE:-} \" == *\" arch \"*"));
        assert!(script.contains("klab-firewall.sh install"));
        assert!(script.contains("nft insert rule"));
        assert!(script.contains("iifname \"$interface_pattern\""));
        assert!(script.contains(
            "systemctl mask sleep.target suspend.target hibernate.target hybrid-sleep.target"
        ));
        assert!(script.contains("/var/run/netns"));
        assert!(script.contains("mount --make-rshared"));
        assert!(script.contains("mount --make-shared /"));
        assert!(script.contains("klab-wsl-mark.service"));
        assert!(script.contains("ipproto \"$PROTOCOL\" goto 2"));
        assert!(script.contains("meta mark 0x1 counter meta mark set 0xc00"));
        assert!(script.contains("Cilium mount prerequisite failed: / propagation"));
        assert!(script.contains("klab-netns-mount.service"));
        assert!(script.contains("Requires=klab-netns-mount.service"));
        assert!(script.contains("hook (input|forward)"));
        assert!(script.contains("OUTPUT_DROP_CHAINS"));
        assert!(script.contains("nftables OUTPUT policy is default-drop"));
        assert!(script.contains("iptables -S OUTPUT"));
        assert!(script.contains("oifname \"$interface_pattern\""));
        assert!(script.contains("destination_expression=\"${expression/saddr/daddr}\""));
        assert!(script.contains("systemctl restart klab-firewall.service"));
        assert!(script.contains("active UFW detected"));
        assert!(script.contains("active firewalld detected"));
    }

    #[test]
    fn arch_uses_version_matched_signed_static_crio_bundle() {
        let script =
            provisioning_script("v1.36.8+k0s.0", Accelerator::None, false, &test_firewall())
                .unwrap();
        assert!(script.contains("install_crio_arch()"));
        assert!(script.contains(r#"release="v${EXPECTED_CRIO_VERSION}""#));
        assert!(script.contains("cri-o/packaging/7f9c9e50aeb3fef7081cc108924e5e6e67c132d0/get"));
        assert!(script.contains(r#"bash "$get_tmp" -a "$arch" -t "$release""#));
        assert!(script.contains("pacman -Syu --needed --noconfirm"));
    }

    #[test]
    fn wsl_nvidia_does_not_require_a_persistent_cdi_yaml() {
        let script =
            provisioning_script("v1.36.8+k0s.0", Accelerator::Nvidia, true, &test_firewall())
                .unwrap();
        assert!(script.contains("IS_WSL_HOST=1"));
        assert_eq!(script.matches("swapoff -a").count(), 1);
        assert!(script.contains("if (( ! IS_WSL_HOST )) && command -v swapoff"));
        assert!(script.contains(r#""$IS_WSL_HOST" == "0""#));
        assert!(script.contains("KLAB_RESULT:nvidia_cdi=jit-wsl"));
    }

    #[test]
    fn includes_nvidia_toolkit_configuration() {
        let script = provisioning_script(
            "v1.36.8+k0s.0",
            Accelerator::Nvidia,
            false,
            &test_firewall(),
        )
        .unwrap();
        assert!(script.contains("nvidia-ctk runtime configure --runtime=crio"));
        assert!(script.contains("nvidia-ctk cdi generate --output=/etc/cdi/nvidia.yaml"));
        assert!(script.contains("klab-nvidia-cdi-refresh.service"));
        assert!(script.contains("nvidia-cdi-refresh.service"));
        assert!(script.contains("nvidia-container-runtime.mode=auto"));
        assert!(script.contains("nvidia-container-runtime.runtimes=crun:runc"));
        assert!(script.contains("nvidia_config_snapshot()"));
        assert!(script.contains("sha256sum /etc/nvidia-container-runtime/config.toml"));
        assert!(script.contains("runtimes[[:space:]]*=.*crun.*runc"));
        assert!(!script.contains("runtimes=/usr/local/bin/crun"));
        assert!(
            script.contains("NVIDIA Container Toolkit must be ${NVIDIA_TOOLKIT_VERSION} or newer")
        );
        assert!(script.contains("NVIDIA_TOOLKIT_VERSION=1.20.3"));
        assert!(script.contains("NVIDIA_CONFIG_BEFORE=$(nvidia_config_snapshot)"));
        assert!(script.contains("99-z-klab-crun.conf"));
        assert!(script.contains("cgroup_manager = \"systemd\""));
        assert!(script.contains("cdi_spec_dirs = [\"/etc/cdi\", \"/var/run/cdi\"]"));
        assert!(script.contains("nvidia-cdi-refresh.service.d/klab.conf"));
        assert!(script.contains("if [[ \"$CONFIG_CHANGED\" == \"1\" ]]"));
    }

    #[test]
    fn wsl_nvidia_uses_jit_cdi_without_persistent_spec() {
        let script =
            provisioning_script("v1.36.8+k0s.0", Accelerator::Nvidia, true, &test_firewall())
                .unwrap();
        assert!(script.contains("nvidia-container-runtime.mode=auto"));
        assert!(script.contains("nvidia-container-runtime.runtimes=crun:runc"));
        assert!(script.contains("nvidia_config_snapshot()"));
        assert!(script.contains("sha256sum /etc/nvidia-container-runtime/config.toml"));
        assert!(script.contains("runtimes[[:space:]]*=.*crun.*runc"));
        assert!(!script.contains("runtimes=/usr/local/bin/crun"));
        assert!(script.contains("KLAB_RESULT:nvidia_cdi=jit-wsl") || script.contains("WSL2"));
        assert!(!script.contains("nvidia-ctk cdi generate"));
        assert!(script.contains("/usr/lib/wsl/lib"));
    }

    #[test]
    fn native_nvidia_zypper_installs_the_official_repo_file_idempotently() {
        assert!(NVIDIA_SCRIPT_NATIVE.contains("/etc/zypp/repos.d/nvidia-container-toolkit.repo"));
        assert!(NVIDIA_SCRIPT_NATIVE.contains("cmp -s \"$repo_tmp\""));
        assert!(!NVIDIA_SCRIPT_NATIVE
            .contains("zypper --non-interactive addrepo https://nvidia.github.io"));
    }

    #[test]
    fn nftables_firewall_checks_persistence_before_applying_live_rules() {
        let persistence_check = FIREWALL_HELPER_TEMPLATE
            .find("if ! nftables_loaded")
            .unwrap();
        let live_apply = FIREWALL_HELPER_TEMPLATE
            .find("apply_nft <<< \"$DROP_CHAINS\"")
            .unwrap();
        assert!(persistence_check < live_apply);
        assert!(FIREWALL_HELPER_TEMPLATE.contains("/type filter hook (input|forward)/"));
        assert!(FIREWALL_HELPER_TEMPLATE.contains("oifname \"$interface_pattern\" accept"));
        assert!(FIREWALL_HELPER_TEMPLATE.contains("hook=substr($0, RSTART + 5, RLENGTH - 5)"));
        assert!(FIREWALL_HELPER_TEMPLATE
            .contains("klab-cilium-interface-${interface_pattern//[^A-Za-z0-9]/_}"));
    }

    #[test]
    fn rejects_amd_provider_instead_of_faking_success() {
        let error = provisioning_script("v1.36.8+k0s.0", Accelerator::Amd, false, &test_firewall())
            .unwrap_err();
        assert!(error.to_string().contains("not implemented"));
    }

    #[test]
    fn accepts_cilium_minimum_kernel_5_10() {
        let facts = RemoteFacts {
            id: "ubuntu".into(),
            architecture: "x86_64".into(),
            init_system: "systemd".into(),
            kernel: "5.10.0-test".into(),
            cgroup_fs: "v2".into(),
            package_manager: "apt-get".into(),
            can_sudo: true,
            kernel_btf: true,
            ..RemoteFacts::default()
        };
        assert!(facts.validate_for(Accelerator::None).is_ok());
    }

    #[test]
    fn selects_package_family_from_distribution() {
        let fedora = RemoteFacts {
            id: "fedora".into(),
            package_manager: "dnf".into(),
            ..RemoteFacts::default()
        };
        let opensuse = RemoteFacts {
            id: "opensuse-leap".into(),
            package_manager: "zypper".into(),
            ..RemoteFacts::default()
        };
        let arch = RemoteFacts {
            id: "arch".into(),
            package_manager: "pacman".into(),
            ..RemoteFacts::default()
        };
        assert_eq!(fedora.package_family().unwrap(), "dnf");
        assert_eq!(opensuse.package_family().unwrap(), "zypper");
        assert_eq!(arch.package_family().unwrap(), "pacman");
    }

    #[test]
    fn generated_remote_scripts_pass_bash_syntax_check() {
        use std::process::Command;

        let scripts = [
            DISCOVERY_SCRIPT.to_owned(),
            firewall_helper_script(&test_firewall()),
            provisioning_script("v1.36.8+k0s.0", Accelerator::None, false, &test_firewall())
                .unwrap(),
            provisioning_script(
                "v1.36.8+k0s.0",
                Accelerator::Nvidia,
                false,
                &test_firewall(),
            )
            .unwrap(),
            provisioning_script("v1.36.8+k0s.0", Accelerator::Nvidia, true, &test_firewall())
                .unwrap(),
        ];
        for script in scripts {
            let output = Command::new("bash")
                .args(["-n", "-c"])
                .arg(script.as_str())
                .output()
                .expect("bash is required for Linux provisioning-script tests");
            assert!(
                output.status.success(),
                "generated bash script did not parse: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[test]
    fn installs_signed_crun_and_avoids_unneeded_crio_upgrade() {
        let cpu = provisioning_script("v1.36.8+k0s.0", Accelerator::None, false, &test_firewall())
            .unwrap();
        assert!(cpu.contains("systemctl cat crio.service >/dev/null 2>&1 || return 1"));
        assert!(cpu.contains(r#"packages+=("cri-o=${EXPECTED_CRIO_VERSION}-*")"#));
        assert!(cpu.contains(r#"packages+=("cri-o-${EXPECTED_CRIO_VERSION}")"#));
        assert!(cpu.contains("EXPECTED_CRIO_VERSION=1.36.10"));
        assert!(cpu.contains(r#"storage_driver = "overlay""#));
        assert!(cpu.contains("unqualified-search-registries = [\"docker.io\"]"));
        assert!(!cpu.contains("[crio.image]"));
        assert!(cpu.contains("install_crun_verified"));
        assert!(
            cpu.contains("https://github.com/containers/crun/releases/download/1.32/${asset}.asc")
        );
        assert!(cpu.contains("https://raw.githubusercontent.com/containers/crun/1.32/crun.keyring"));
        assert!(cpu.contains("AC404C1C0BF735C63FF4D562263D6DF2E163E1EA"));
        assert!(cpu.contains("C2428CD75720FACDCF76B6EA17DE5ECB75A1100E"));
        assert!(cpu.contains("runtime_path = \"${CRUN_PATH}\""));
        let nvidia = provisioning_script(
            "v1.36.8+k0s.0",
            Accelerator::Nvidia,
            false,
            &test_firewall(),
        )
        .unwrap();
        assert!(nvidia.contains("--drop-in-config=/etc/crio/crio.conf.d/99-klab-nvidia.conf"));
    }

    #[test]
    fn wsl_docker_firewall_uses_persistent_docker_user_chain() {
        assert!(FIREWALL_HELPER_TEMPLATE.contains("wsl_docker_forward_backend()"));
        assert!(FIREWALL_HELPER_TEMPLATE.contains("apply_docker_user_rules()"));
        assert!(FIREWALL_HELPER_TEMPLATE.contains("DOCKER-USER"));
        assert!(FIREWALL_HELPER_TEMPLATE.contains("After=docker.service"));
        assert!(FIREWALL_HELPER_TEMPLATE.contains("PartOf=docker.service"));
        assert!(FIREWALL_HELPER_TEMPLATE.contains("WantedBy=docker.service"));
        assert!(FIREWALL_HELPER_TEMPLATE.contains("lxc+"));
        assert!(FIREWALL_HELPER_TEMPLATE.contains("cilium_+"));
        assert!(FIREWALL_HELPER_TEMPLATE.contains("KLAB_FIREWALL:managed=docker-user"));
    }

    #[test]
    fn firewall_helper_fails_closed_for_unmanaged_firewall_controllers() {
        assert!(FIREWALL_HELPER_TEMPLATE.contains("exit 63"));
        assert!(FIREWALL_HELPER_TEMPLATE.contains("exit 64"));
        assert!(FIREWALL_HELPER_TEMPLATE.contains("type filter hook (input|forward)"));
        assert!(FIREWALL_HELPER_TEMPLATE.contains("iifname \"$interface_pattern\""));
        assert!(FIREWALL_HELPER_TEMPLATE.contains("oifname \"$interface_pattern\""));
    }

    /// With KLAB_SCRIPT_DIR set, also writes the scripts there, so that CI can
    /// run ShellCheck and try them on real distributions.
    #[test]
    fn generated_scripts_are_valid_bash() {
        let firewall = test_firewall();
        let node = |gpu, wsl| provisioning_script("v1.36", gpu, wsl, &firewall).unwrap();
        let scripts = [
            ("discovery", DISCOVERY_SCRIPT.to_owned()),
            ("node-cpu", node(Accelerator::None, false)),
            ("node-nvidia", node(Accelerator::Nvidia, false)),
            ("node-nvidia-wsl", node(Accelerator::Nvidia, true)),
            ("firewall", firewall_helper_script(&firewall)),
        ];
        let temporary = tempfile::tempdir().unwrap();
        let directory = std::env::var_os("KLAB_SCRIPT_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| temporary.path().to_owned());
        for (name, script) in scripts {
            assert!(!script.contains("__"), "{name} has an unfilled placeholder");
            let path = directory.join(format!("{name}.sh"));
            std::fs::write(&path, script).unwrap();
            let status = std::process::Command::new("bash")
                .arg("-n")
                .arg(&path)
                .status()
                .unwrap();
            assert!(status.success(), "{name} is not valid bash");
        }
    }

    #[test]
    fn newer_patches_are_accepted_but_other_releases_are_not() {
        let start = BASE_PROVISION_SCRIPT.find("version_accepted() {").unwrap();
        let function = &BASE_PROVISION_SCRIPT[start..];
        let function = &function[..function.find("\n}\n").unwrap() + 3];
        let accepted = |found: &str, tested: &str, fields: &str| {
            std::process::Command::new("bash")
                .args([
                    "-c",
                    &format!("set -Eeuo pipefail\n{function}version_accepted \"$@\""),
                ])
                .args(["test", found, tested, fields])
                .status()
                .unwrap()
                .success()
        };
        for (found, expected) in [
            ("1.36.10", true),
            ("1.36.11", true),
            ("1.36.9", false),
            ("1.37.10", false),
            ("", false),
        ] {
            assert_eq!(accepted(found, "1.36.10", "2"), expected, "CRI-O {found}");
        }
        assert!(accepted("1.21.0", "1.20.3", "1"));
        assert!(!accepted("1.20.2", "1.20.3", "1"));
        assert!(!accepted("2.0.0", "1.20.3", "1"));
    }
}

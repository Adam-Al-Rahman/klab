use std::{fs, net::IpAddr, path::Path};

use anyhow::{bail, Context, Result};
use serde_yaml::Value;

#[derive(Debug, Clone)]
pub struct K0sHost {
    pub role: String,
    /// Explicit k0sctl hostname override, when one is configured.
    pub hostname: Option<String>,
    pub private_address: String,
    pub ssh_address: String,
    pub ssh_user: String,
    pub ssh_port: u16,
    pub identity: Option<String>,
    pub accelerator: Option<String>,
    /// Whether ordinary pods, without any toleration, can be scheduled here.
    pub runs_general_workloads: bool,
    /// k0sctl files uploaded to control-plane hosts (audit/encryption config, etc.).
    pub files: Vec<Value>,
}

#[derive(Debug, Clone)]
pub struct ClusterFile {
    pub name: String,
    pub kubernetes_version: String,
    /// Reachable control-plane endpoint used to derive new nodes' source IP.
    pub api_address: String,
    pub api_port: u16,
    pub hosts: Vec<K0sHost>,
    /// Cluster-internal source ranges used by klab's managed host-firewall rules.
    pub pod_cidrs: Vec<String>,
    pub service_cidrs: Vec<String>,
    /// Whether the embedded Cilium chart enables Gateway API. When true, klab
    /// installs the CRDs required by the pinned Cilium release automatically.
    pub gateway_api_enabled: bool,
    pub raw: Value,
}

impl ClusterFile {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("reading native k0sctl config {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("parsing {}", path.display()))
    }

    /// A cluster that exists may have older versions than this klab installs.
    pub fn load_existing(path: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse_existing(&text).with_context(|| format!("validating {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        Self::read(text, true)
    }

    pub fn parse_existing(text: &str) -> Result<Self> {
        Self::read(text, false)
    }

    fn read(text: &str, exact_versions: bool) -> Result<Self> {
        let raw: Value = serde_yaml::from_str(text).context("parsing YAML")?;
        if raw.get("apiVersion").and_then(Value::as_str) != Some("k0sctl.k0sproject.io/v1beta1") {
            bail!("expected apiVersion k0sctl.k0sproject.io/v1beta1");
        }
        if raw.get("kind").and_then(Value::as_str) != Some("Cluster") {
            bail!("expected kind: Cluster");
        }

        let name = raw
            .get("metadata")
            .and_then(|value| value.get("name"))
            .and_then(Value::as_str)
            .context("metadata.name is required")?
            .to_owned();

        let spec = raw.get("spec").context("spec is required")?;
        let k0s = spec.get("k0s").context("spec.k0s is required")?;
        let kubernetes_version = k0s
            .get("version")
            .and_then(Value::as_str)
            .context("spec.k0s.version is required")?
            .to_owned();
        let kubernetes_minor_version = kubernetes_minor(&kubernetes_version)?;
        // This release pins Cilium 1.20.6. Its official compatibility matrix
        // lists Kubernetes 1.33–1.36 as e2e-tested/guaranteed; do not silently
        // accept a newer Kubernetes minor just because Helm's chart metadata
        // only contains a minimum kubeVersion.
        if exact_versions && kubernetes_minor_version != "v1.36" {
            bail!(
                "klab v{} validates Cilium 1.20.6 with Kubernetes 1.36 only; use a k0s 1.36.x release until a stable Cilium chart supports a newer minor (configured {kubernetes_version:?})",
                env!("CARGO_PKG_VERSION")
            );
        }

        let k0s_spec = k0s
            .get("config")
            .and_then(|value| value.get("spec"))
            .context("spec.k0s.config.spec is required")?;
        let api = k0s_spec
            .get("api")
            .context("spec.k0s.config.spec.api is required")?;
        // When k0s is behind a load balancer, externalAddress is the stable
        // endpoint used by cluster components and new joining nodes. Otherwise
        // the controller-local API address is the only reachable endpoint.
        let api_address = api
            .get("externalAddress")
            .and_then(Value::as_str)
            .or_else(|| api.get("address").and_then(Value::as_str))
            .context("spec.k0s.config.spec.api.address is required (or set externalAddress)")?;
        api_address.parse::<IpAddr>().context(
            "klab currently requires the selected API endpoint (externalAddress when set, otherwise address) to be a reachable IP address",
        )?;
        let api_port = match api.get("port") {
            Some(value) => value
                .as_u64()
                .context("spec.k0s.config.spec.api.port must be an integer")?,
            None => 6443,
        };
        if api_port == 0 || api_port > u16::MAX as u64 {
            bail!("spec.k0s.config.spec.api.port must be between 1 and 65535");
        }

        // Cilium cluster-pool IPAM owns PodCIDR allocation. Disable the
        // Kubernetes controller-manager NodeIPAM allocator so two independent
        // components do not compete to assign node PodCIDRs.
        let allocate_node_cidrs = k0s_spec
            .get("controllerManager")
            .and_then(|value| value.get("extraArgs"))
            .and_then(|value| value.get("allocate-node-cidrs"))
            .and_then(Value::as_str);
        if allocate_node_cidrs != Some("false") {
            bail!("Cilium cluster-pool IPAM requires spec.controllerManager.extraArgs.allocate-node-cidrs: \"false\" so Kubernetes NodeIPAM does not allocate PodCIDRs independently");
        }

        let network = k0s_spec
            .get("network")
            .context("spec.k0s.config.spec.network is required")?;
        if network.get("provider").and_then(Value::as_str) != Some("custom") {
            bail!("klab requires k0s network.provider: custom because Cilium owns CNI");
        }
        if network
            .get("kubeProxy")
            .and_then(|value| value.get("disabled"))
            .and_then(Value::as_bool)
            != Some(true)
        {
            bail!(
                "klab requires network.kubeProxy.disabled: true for Cilium kube-proxy replacement"
            );
        }

        let pod_cidrs = parse_network_cidrs(network, "podCIDR")?;
        let service_cidrs = parse_network_cidrs(network, "serviceCIDR")?;

        let charts = k0s
            .get("config")
            .and_then(|value| value.get("spec"))
            .and_then(|value| value.get("extensions"))
            .and_then(|value| value.get("helm"))
            .and_then(|value| value.get("charts"))
            .and_then(Value::as_sequence)
            .context("k0s Helm extensions.charts must be a sequence")?;
        // `name` is the Helm release name, not the chart identity. A release
        // named `cilium` could still install an unrelated chart. Validate the
        // actual chart reference instead.
        let cilium_chart = charts
            .iter()
            .find(|chart| chart.get("chartname").and_then(Value::as_str) == Some("cilium/cilium"));
        let Some(cilium_chart) = cilium_chart else {
            bail!("k0s bootstrap Helm charts must include Cilium (cilium/cilium)");
        };
        let cilium_version = cilium_chart
            .get("version")
            .and_then(Value::as_str)
            .context("Cilium Helm chart version is required")?;
        if exact_versions && cilium_version != "1.20.6" {
            bail!("klab v{} validates Cilium chart 1.20.6 only; configured chart version is {cilium_version:?}", env!("CARGO_PKG_VERSION"));
        }
        let values_text = cilium_chart
            .get("values")
            .and_then(Value::as_str)
            .context("the Cilium Helm chart must include an explicit values block")?;
        let cilium_values: Value =
            serde_yaml::from_str(values_text).context("parsing embedded Cilium Helm values")?;
        let cilium_api_host = cilium_values
            .get("k8sServiceHost")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .context(
                "Cilium values must explicitly set k8sServiceHost to the reachable k0s API address",
            )?;
        if cilium_api_host != api_address {
            bail!("Cilium k8sServiceHost ({cilium_api_host}) must match the selected k0s API endpoint ({api_address})");
        }
        let cilium_api_port = cilium_values
            .get("k8sServicePort")
            .and_then(Value::as_u64)
            .context("Cilium values must explicitly set k8sServicePort")?;
        if cilium_api_port != api_port {
            bail!("Cilium k8sServicePort ({cilium_api_port}) must match k0s api.port ({api_port})");
        }
        if cilium_values
            .get("kubeProxyReplacement")
            .and_then(Value::as_bool)
            != Some(true)
        {
            bail!("Cilium values must explicitly set kubeProxyReplacement: true when k0s kubeProxy is disabled");
        }
        let ipam_mode = yaml_at_path(&cilium_values, &["ipam", "mode"])
            .and_then(Value::as_str)
            .context("Cilium values must explicitly select ipam.mode: cluster-pool")?;
        if ipam_mode != "cluster-pool" {
            bail!("klab requires Cilium ipam.mode: cluster-pool; Kubernetes IPAM requires a separately validated k0s node-CIDR allocation contract");
        }
        let pool_cidrs = yaml_at_path(
            &cilium_values,
            &["ipam", "operator", "clusterPoolIPv4PodCIDRList"],
        )
        .and_then(Value::as_sequence)
        .context("Cilium cluster-pool IPAM requires ipam.operator.clusterPoolIPv4PodCIDRList")?;
        let configured: Vec<String> = pool_cidrs
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        if configured != pod_cidrs {
            bail!("Cilium clusterPoolIPv4PodCIDRList must exactly match k0s network.podCIDR (expected {:?}, got {:?})", pod_cidrs, configured);
        }
        if yaml_at_path(&cilium_values, &["bpf", "autoMount", "enabled"]).and_then(Value::as_bool)
            == Some(false)
        {
            bail!("Cilium bpf.autoMount.enabled must remain true unless the host bpffs mount is managed separately");
        }
        let gateway_api_enabled = match yaml_at_path(&cilium_values, &["gatewayAPI", "enabled"]) {
            None => false,
            Some(value) => value
                .as_bool()
                .context("Cilium gatewayAPI.enabled must be a boolean")?,
        };
        let hosts_value = spec
            .get("hosts")
            .and_then(Value::as_sequence)
            .context("spec.hosts must be a non-empty sequence")?;
        if hosts_value.is_empty() {
            bail!("spec.hosts must contain at least one host");
        }

        let mut hosts = Vec::with_capacity(hosts_value.len());
        for (index, host) in hosts_value.iter().enumerate() {
            let role = host
                .get("role")
                .and_then(Value::as_str)
                .with_context(|| format!("spec.hosts[{index}].role is required"))?
                .to_owned();
            if !["controller", "worker", "controller+worker"].contains(&role.as_str()) {
                bail!("spec.hosts[{index}].role has unsupported value {role:?}");
            }
            let install_flags = host
                .get("installFlags")
                .and_then(Value::as_sequence)
                .context(format!(
                    "spec.hosts[{index}].installFlags must include the CRI-O socket flag"
                ))?;
            if !install_flags
                .iter()
                .filter_map(Value::as_str)
                .any(|flag| flag == "--cri-socket=remote:unix:///var/run/crio/crio.sock")
            {
                bail!("spec.hosts[{index}] must set --cri-socket=remote:unix:///var/run/crio/crio.sock in installFlags");
            }
            let local = Value::Mapping(
                [("address", crate::ssh::LOCAL), ("user", crate::ssh::LOCAL)]
                    .map(|(key, value)| (key.into(), value.into()))
                    .into_iter()
                    .collect(),
            );
            let is_local = yaml_at_path(host, &["localhost", "enabled"]).and_then(Value::as_bool)
                == Some(true);
            let ssh = if is_local {
                &local
            } else {
                host.get("ssh").with_context(|| {
                    format!("spec.hosts[{index}] needs either ssh or localhost.enabled")
                })?
            };
            let ssh_address = ssh
                .get("address")
                .and_then(Value::as_str)
                .with_context(|| format!("spec.hosts[{index}].ssh.address is required"))?
                .to_owned();
            let ssh_user = ssh
                .get("user")
                .and_then(Value::as_str)
                .with_context(|| format!("spec.hosts[{index}].ssh.user is required"))?
                .to_owned();
            let ssh_port_raw = match ssh.get("port") {
                Some(value) => value
                    .as_u64()
                    .with_context(|| format!("spec.hosts[{index}].ssh.port must be an integer"))?,
                None => 22,
            };
            let ssh_port = u16::try_from(ssh_port_raw).context(format!(
                "spec.hosts[{index}].ssh.port must be between 1 and 65535"
            ))?;
            if ssh_port == 0 {
                bail!("spec.hosts[{index}].ssh.port must be between 1 and 65535");
            }
            let identity = match ssh.get("keyPath") {
                Some(Value::Null) | None => None,
                Some(value) => Some(
                    value
                        .as_str()
                        .with_context(|| {
                            format!("spec.hosts[{index}].ssh.keyPath must be a string")
                        })?
                        .to_owned(),
                ),
            };
            let private_address = match host.get("privateAddress") {
                Some(Value::Null) | None => ssh_address.clone(),
                Some(value) => value
                    .as_str()
                    .with_context(|| {
                        format!("spec.hosts[{index}].privateAddress must be a string")
                    })?
                    .to_owned(),
            };
            private_address.parse::<IpAddr>().with_context(|| {
                format!("spec.hosts[{index}].privateAddress must be a valid IP address")
            })?;
            if ssh_address.is_empty()
                || ssh_address.starts_with('-')
                || ssh_address.chars().any(char::is_whitespace)
            {
                bail!("spec.hosts[{index}].ssh.address is not a valid SSH host token");
            }
            if ssh_user.is_empty()
                || ssh_user.starts_with('-')
                || ssh_user.chars().any(char::is_whitespace)
            {
                bail!("spec.hosts[{index}].ssh.user is not a valid SSH username");
            }
            let accelerator = accelerator_from_labels(host);
            let runs_general_workloads = runs_general_workloads(host, &role);
            let files = match host.get("files") {
                None | Some(Value::Null) => Vec::new(),
                Some(Value::Sequence(files)) => files.clone(),
                Some(_) => bail!("spec.hosts[{index}].files must be a sequence"),
            };

            let hostname = match host.get("hostname") {
                None | Some(Value::Null) => None,
                Some(value) => {
                    let hostname = value
                        .as_str()
                        .with_context(|| format!("spec.hosts[{index}].hostname must be a string"))?
                        .to_owned();
                    if !crate::provision::is_rfc1123_hostname(&hostname) {
                        bail!("spec.hosts[{index}].hostname must be a lowercase RFC-1123 DNS name");
                    }
                    Some(hostname)
                }
            };

            hosts.push(K0sHost {
                role,
                hostname,
                private_address,
                ssh_address,
                ssh_user,
                ssh_port,
                identity,
                accelerator,
                runs_general_workloads,
                files,
            });
        }

        if !hosts.iter().any(|host| host.role.contains("controller")) {
            bail!("at least one controller host is required");
        }
        for (index, host) in hosts.iter().enumerate() {
            if hosts[..index].iter().any(|previous| {
                previous.private_address == host.private_address
                    || (previous.ssh_address == host.ssh_address
                        && previous.ssh_port == host.ssh_port)
            }) {
                bail!(
                    "duplicate private address or SSH endpoint in spec.hosts: {} ({}:{})",
                    host.private_address,
                    host.ssh_address,
                    host.ssh_port
                );
            }
        }

        Ok(Self {
            name,
            kubernetes_version,
            api_address: api_address.to_owned(),
            api_port: api_port as u16,
            hosts,
            pod_cidrs,
            service_cidrs,
            gateway_api_enabled,
            raw,
        })
    }
}

/// Where klab keeps its own files for this configuration.
pub(crate) fn state_dir(config: &Path) -> std::path::PathBuf {
    let parent = config
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent.file_name().is_some_and(|name| name == ".klab") {
        parent.to_path_buf()
    } else {
        parent.join(".klab")
    }
}

/// Traverse a YAML value using mapping keys. `yaml_serde::Value` does not
/// implement JSON Pointer; keeping traversal explicit also makes the expected
/// YAML structure clear at each validation site.
pub(crate) fn yaml_at_path<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter()
        .try_fold(value, |current, key| current.get(*key))
}

fn parse_network_cidrs(network: &Value, key: &str) -> Result<Vec<String>> {
    let raw = network
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("spec.k0s.config.spec.network.{key} must be a CIDR string"))?;
    let cidrs: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect();
    if cidrs.is_empty() {
        bail!("spec.k0s.config.spec.network.{key} must contain at least one CIDR");
    }
    for cidr in &cidrs {
        validate_cidr(cidr).with_context(|| format!("invalid network.{key} CIDR {cidr:?}"))?;
    }
    Ok(cidrs)
}

fn validate_cidr(cidr: &str) -> Result<()> {
    let (address, prefix) = cidr
        .split_once('/')
        .with_context(|| format!("CIDR {cidr:?} must include a prefix length"))?;
    let address: IpAddr = address
        .parse()
        .with_context(|| format!("CIDR {cidr:?} has an invalid IP address"))?;
    let prefix: u8 = prefix
        .parse()
        .with_context(|| format!("CIDR {cidr:?} has an invalid prefix length"))?;
    let max_prefix = if address.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        bail!("CIDR {cidr:?} prefix must be between 0 and {max_prefix}");
    }
    Ok(())
}

pub fn kubernetes_minor(version: &str) -> Result<String> {
    let cleaned = version.strip_prefix('v').unwrap_or(version);
    let core = cleaned.split('+').next().unwrap_or(cleaned);
    let mut parts = core.split('.');
    let major = parts.next().unwrap_or_default();
    let minor = parts.next().unwrap_or_default();
    if major.is_empty()
        || minor.is_empty()
        || !major.chars().all(|ch| ch.is_ascii_digit())
        || !minor.chars().all(|ch| ch.is_ascii_digit())
    {
        bail!("invalid Kubernetes version {version:?}; expected vMAJOR.MINOR.PATCH");
    }
    Ok(format!("v{major}.{minor}"))
}

fn accelerator_from_labels(host: &Value) -> Option<String> {
    let labels = host
        .get("labels")
        .and_then(|value| value.get("apply"))
        .and_then(Value::as_sequence);
    if let Some(labels) = labels {
        for label in labels.iter().filter_map(Value::as_str) {
            if let Some(accelerator) = label.strip_prefix("klab.io/accelerator=") {
                return Some(accelerator.to_owned());
            }
            if label == "nvidia.com/gpu.present=true" {
                return Some("nvidia".to_owned());
            }
        }
    }

    // Compatibility with earlier klab-generated configurations. New nodes
    // always use the native k0sctl `labels.apply` field, which applies labels
    // through the Kubernetes API rather than asking kubelet to self-label.
    let flags = host.get("installFlags")?.as_sequence()?;
    for flag in flags.iter().filter_map(Value::as_str) {
        if let Some(value) = flag.strip_prefix("--labels=") {
            for label in value.split(',') {
                if let Some(accelerator) = label.strip_prefix("klab.io/accelerator=") {
                    return Some(accelerator.to_owned());
                }
                if label == "nvidia.com/gpu.present=true" {
                    return Some("nvidia".to_owned());
                }
            }
        }
    }
    None
}

/// Labels of a node that runs containers.
pub(crate) fn node_labels(accelerator: Option<&str>) -> Vec<String> {
    let node_type = if accelerator.is_some() { "gpu" } else { "cpu" };
    let mut labels = vec![
        "klab.io/managed=true".to_owned(),
        format!("klab.io/node-type={node_type}"),
    ];
    if let Some(accelerator) = accelerator {
        labels.push(format!("klab.io/accelerator={accelerator}"));
        if accelerator == "nvidia" {
            labels.push("nvidia.com/gpu.present=true".to_owned());
        }
    }
    labels
}

/// Taint that reserves a node for GPU pods. The NVIDIA device plugin and the
/// klab-managed `nvidia` RuntimeClass both tolerate it.
pub(crate) const GPU_TAINT: &str = "nvidia.com/gpu=present:NoSchedule";

fn runs_general_workloads(host: &Value, role: &str) -> bool {
    if role == "controller"
        || (role == "controller+worker"
            && host.get("noTaints").and_then(Value::as_bool) != Some(true)
            && !removes_control_plane_taint(host))
    {
        return false;
    }
    let blocks = |taint: &str| taint.ends_with(":NoSchedule") || taint.ends_with(":NoExecute");
    let managed = yaml_at_path(host, &["taints", "apply"]).and_then(Value::as_sequence);
    let flags = host.get("installFlags").and_then(Value::as_sequence);
    let tainted = managed
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(blocks)
        || flags
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter_map(|flag| flag.strip_prefix("--taints="))
            .any(|taints| taints.split(',').any(blocks));
    !tainted
}

fn removes_control_plane_taint(host: &Value) -> bool {
    yaml_at_path(host, &["taints", "delete"])
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(|taint| taint.split(':').next() == Some("node-role.kubernetes.io/control-plane"))
}

/// Reserve a new GPU worker for GPU pods, as managed Kubernetes services do,
/// but only when another node remains for ordinary pods such as CoreDNS.
pub(crate) fn reserve_for_gpu(
    cluster: &ClusterFile,
    role: &str,
    accelerator: Option<&str>,
    shared: bool,
) -> bool {
    !shared
        && role == "worker"
        && accelerator == Some("nvidia")
        && cluster.hosts.iter().any(|host| host.runs_general_workloads)
}

#[derive(Debug, Clone)]
pub struct NewHost {
    pub role: String,
    /// Lowercase RFC-1123 hostname override detected from the target.
    pub hostname: String,
    pub private_address: String,
    pub ssh_address: String,
    pub ssh_user: String,
    pub ssh_port: u16,
    pub identity: Option<String>,
    pub accelerator: Option<String>,
    /// Reserve the node for GPU pods with `GPU_TAINT`.
    pub gpu_only: bool,
    /// Controller-level k0sctl files inherited from an existing controller.
    pub files: Vec<Value>,
}

/// Copy the current controller's k0sctl file payloads to a newly added
/// controller. Known k0s API-server files are always placed in /etc/k0s/;
/// k0sctl's default destination is the remote user's home directory.
pub(crate) fn files_for_new_controller(files: &[Value]) -> Result<Vec<Value>> {
    let mut result = files.to_vec();
    for (index, file) in result.iter_mut().enumerate() {
        let Some(mapping) = file.as_mapping_mut() else {
            bail!("controller files[{index}] must be a YAML mapping");
        };
        let source = mapping
            .get(Value::String("src".to_owned()))
            .and_then(Value::as_str);
        let destination = mapping
            .get(Value::String("dst".to_owned()))
            .and_then(Value::as_str);
        let filename = [source, destination]
            .into_iter()
            .flatten()
            .filter_map(|candidate| {
                let path = candidate.split('?').next().unwrap_or(candidate);
                Path::new(path).file_name().and_then(|name| name.to_str())
            })
            .find(|name| matches!(*name, "audit-policy.yaml" | "encryption-config.yaml"))
            .unwrap_or_default()
            .to_owned();
        if matches!(
            filename.as_str(),
            "audit-policy.yaml" | "encryption-config.yaml"
        ) {
            // k0sctl treats `dst` as the complete remote path when it is
            // present; it does not join it with `dstDir`. Use one absolute
            // destination so both local-file and URL uploads land correctly.
            mapping.remove(Value::String("dstDir".to_owned()));
            mapping.insert(
                Value::String("dst".to_owned()),
                Value::String(format!("/etc/k0s/{filename}")),
            );
            // The kube-apiserver service account is created only when k0s
            // installs the controller. k0sctl uploads files before that point,
            // so never ask k0sctl to chown to kube-apiserver during upload. A
            // controller ExecStartPre helper applies ownership after the user
            // exists. Force a restrictive mode regardless of legacy config.
            mapping.remove(Value::String("user".to_owned()));
            mapping.remove(Value::String("group".to_owned()));
            mapping.insert(
                Value::String("perm".to_owned()),
                Value::Number(256.into()), // 0400
            );
        }
    }
    Ok(result)
}

pub(crate) const NVIDIA_REPOSITORY: &str =
    "{name: klab-nvdp, url: 'https://nvidia.github.io/k8s-device-plugin'}";

pub(crate) const NVIDIA_CHART: &str = r#"
name: klab-nvidia-device-plugin
chartname: klab-nvdp/nvidia-device-plugin
version: "0.20.2"
namespace: nvidia-device-plugin
order: 10
timeout: 10m
forceUpgrade: false
values: |
  image:
    tag: v0.20.2
  runtimeClassName: nvidia
  nvidiaDriverRoot: /
  deviceListStrategy: cdi-annotations
  failOnInitError: true
  nfd:
    enabled: false
  gfd:
    enabled: false
  affinity: {}
  nodeSelector:
    nvidia.com/gpu.present: "true"
  resources:
    requests:
      cpu: 10m
      memory: 64Mi
    limits:
      memory: 256Mi
"#;

/// Ensure that native k0s Helm extensions install NVIDIA's device-plugin chart
/// whenever at least one declared host carries the NVIDIA accelerator label.
/// The edit is textual (not YAML reserialization) so operator comments survive.
pub(crate) fn ensure_nvidia_device_plugin_locked(
    operation_lock: &crate::operation_lock::ClusterOperationLock,
    path: &Path,
) -> Result<bool> {
    operation_lock.ensure_for(path)?;
    let source = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let cluster = ClusterFile::parse(&source)?;
    if !cluster
        .hosts
        .iter()
        .any(|host| host.accelerator.as_deref() == Some("nvidia"))
    {
        return Ok(false);
    }

    let mut updated = source.clone();
    let mut changed = false;
    let raw: Value = serde_yaml::from_str(&updated).context("parsing native k0sctl YAML")?;
    let helm = raw
        .get("spec")
        .and_then(|v| v.get("k0s"))
        .and_then(|v| v.get("config"))
        .and_then(|v| v.get("spec"))
        .and_then(|v| v.get("extensions"))
        .and_then(|v| v.get("helm"))
        .context("spec.k0s.config.spec.extensions.helm is required")?;

    let repo_name = "klab-nvdp";
    let repo_url = "https://nvidia.github.io/k8s-device-plugin";
    match helm.get("repositories") {
        Some(value) => {
            let repositories = value
                .as_sequence()
                .context("k0s Helm extensions.helm.repositories must be a sequence")?;
            if let Some(existing) = repositories
                .iter()
                .find(|repo| repo.get("name").and_then(Value::as_str) == Some(repo_name))
            {
                if existing.get("url").and_then(Value::as_str) != Some(repo_url) {
                    bail!("Helm repository {repo_name:?} already exists with a different URL; refusing to overwrite it");
                }
            } else {
                let path_parts = [
                    "spec",
                    "k0s",
                    "config",
                    "spec",
                    "extensions",
                    "helm",
                    "repositories",
                ];
                let (line_index, indent) = find_mapping_key(&updated, &path_parts).context(
                    "could not locate the Helm repositories sequence without rewriting comments",
                )?;
                // A sequence item's child mapping is indented two columns beyond
                // the dash item. Do not add a second pair of spaces after the
                // computed indentation (that produces malformed YAML).
                let block = format!(
                    "{}- name: {repo_name}\n{}url: {repo_url}",
                    " ".repeat(indent + 2),
                    " ".repeat(indent + 4),
                );
                updated = insert_sequence_item(&updated, line_index, indent, &block);
                changed = true;
            }
        }
        None => {
            let charts_path = [
                "spec",
                "k0s",
                "config",
                "spec",
                "extensions",
                "helm",
                "charts",
            ];
            let (charts_index, _) = find_mapping_key(&updated, &charts_path)
                .context("could not locate the Helm charts sequence")?;
            let helm_path = ["spec", "k0s", "config", "spec", "extensions", "helm"];
            let (_, helm_indent) = find_mapping_key(&updated, &helm_path)
                .context("could not locate the Helm mapping")?;
            let repo_block = format!(
                "{}repositories:\n{}- name: {repo_name}\n{}url: {repo_url}",
                " ".repeat(helm_indent + 2),
                " ".repeat(helm_indent + 4),
                " ".repeat(helm_indent + 6),
            );
            updated = insert_before_line(&updated, charts_index, &repo_block);
            changed = true;
        }
    }

    // Re-read the current text after the optional repository insertion.
    let raw_after_repo: Value =
        serde_yaml::from_str(&updated).context("validating Helm repository edit")?;
    let helm_after_repo = raw_after_repo
        .get("spec")
        .and_then(|v| v.get("k0s"))
        .and_then(|v| v.get("config"))
        .and_then(|v| v.get("spec"))
        .and_then(|v| v.get("extensions"))
        .and_then(|v| v.get("helm"))
        .context("Helm configuration disappeared after repository edit")?;
    let charts = helm_after_repo
        .get("charts")
        .and_then(Value::as_sequence)
        .context("k0s Helm extensions.charts must be a sequence")?;
    let chart_name = "klab-nvdp/nvidia-device-plugin";
    if let Some(existing_chart) = charts
        .iter()
        .find(|chart| chart.get("chartname").and_then(Value::as_str) == Some(chart_name))
    {
        // A chart may have been added by an earlier klab release with envvar
        // injection. Normalize the existing release in place to NVIDIA's
        // documented CDI-annotation strategy, preserving all unrelated values.
        let current_values = existing_chart
            .get("values")
            .and_then(Value::as_str)
            .unwrap_or("");
        let mut values: Value = if current_values.trim().is_empty() {
            Value::Mapping(serde_yaml::Mapping::new())
        } else {
            serde_yaml::from_str(current_values)
                .context("parsing existing NVIDIA device-plugin Helm values")?
        };
        // Compare parsed YAML values, not serialized text. The original chart
        // may use a different but semantically equivalent indentation or key
        // order than serde_yaml's serializer. Text comparison would rewrite
        // the file on every invocation and break idempotence.
        let original_values = values.clone();
        set_yaml_path(
            &mut values,
            &["image", "tag"],
            Value::String("v0.20.2".to_owned()),
        )?;
        set_yaml_path(
            &mut values,
            &["runtimeClassName"],
            Value::String("nvidia".to_owned()),
        )?;
        set_yaml_path(
            &mut values,
            &["nvidiaDriverRoot"],
            Value::String("/".to_owned()),
        )?;
        set_yaml_path(
            &mut values,
            &["deviceListStrategy"],
            Value::String("cdi-annotations".to_owned()),
        )?;
        set_yaml_path(&mut values, &["failOnInitError"], Value::Bool(true))?;
        set_yaml_path(
            &mut values,
            &["nodeSelector", "nvidia.com/gpu.present"],
            Value::String("true".to_owned()),
        )?;
        let desired_values = serde_yaml::to_string(&values)
            .context("serializing normalized NVIDIA device-plugin values")?;
        let existing_version = existing_chart.get("version").and_then(Value::as_str);
        if existing_version != Some("0.20.2") || original_values != values {
            updated = replace_inline_chart_values(&updated, chart_name, &desired_values)?;
            updated = replace_inline_chart_version(&updated, chart_name, "0.20.2")?;
            changed = true;
        }
    } else {
        let max_order = charts
            .iter()
            .filter_map(|chart| chart.get("order").and_then(Value::as_u64))
            .max()
            .unwrap_or(0);
        let order = max_order.saturating_add(1).max(10);
        let charts_path = [
            "spec",
            "k0s",
            "config",
            "spec",
            "extensions",
            "helm",
            "charts",
        ];
        let (line_index, indent) = find_mapping_key(&updated, &charts_path)
            .context("could not locate the Helm charts sequence without rewriting comments")?;
        let item_indent = " ".repeat(indent + 2);
        let field_indent = " ".repeat(indent + 4);
        let values_indent = " ".repeat(indent + 6);
        let nested_indent = " ".repeat(indent + 8);
        let deep_indent = " ".repeat(indent + 10);
        let chart_block = format!(
            "{item_indent}- name: klab-nvidia-device-plugin\n{field_indent}chartname: {chart_name}\n{field_indent}version: \"0.20.2\"\n{field_indent}namespace: nvidia-device-plugin\n{field_indent}order: {order}\n{field_indent}timeout: 10m\n{field_indent}forceUpgrade: false\n{field_indent}values: |\n{values_indent}image:\n{nested_indent}tag: v0.20.2\n{values_indent}runtimeClassName: nvidia\n{values_indent}nvidiaDriverRoot: /\n{values_indent}deviceListStrategy: cdi-annotations\n{values_indent}failOnInitError: true\n{values_indent}nfd:\n{nested_indent}enabled: false\n{values_indent}gfd:\n{nested_indent}enabled: false\n{values_indent}affinity: {{}}\n{values_indent}nodeSelector:\n{nested_indent}nvidia.com/gpu.present: \"true\"\n{values_indent}resources:\n{nested_indent}requests:\n{deep_indent}cpu: 10m\n{deep_indent}memory: 64Mi\n{nested_indent}limits:\n{deep_indent}memory: 256Mi"
        );
        updated = insert_sequence_item(&updated, line_index, indent, &chart_block);
        changed = true;
    }

    if changed {
        ClusterFile::parse(&updated)
            .context("generated NVIDIA platform extension failed k0sctl validation; original file is untouched")?;
        atomic_write_with_backup(path, updated.as_bytes())?;
        tracing::info!(config = %path.display(), "ensured NVIDIA device plugin in native k0sctl Helm extensions");
    }
    Ok(changed)
}

fn set_yaml_path(root: &mut Value, path: &[&str], value: Value) -> Result<()> {
    let Some((head, tail)) = path.split_first() else {
        bail!("cannot set an empty YAML path");
    };
    let mapping = root
        .as_mapping_mut()
        .context("NVIDIA device-plugin values must be a YAML mapping")?;
    let key = Value::String((*head).to_owned());
    if tail.is_empty() {
        mapping.insert(key, value);
        return Ok(());
    }
    let child = mapping
        .entry(key)
        .or_insert_with(|| Value::Mapping(serde_yaml::Mapping::new()));
    if !child.is_mapping() {
        bail!("NVIDIA device-plugin Helm value {head:?} must be a mapping");
    }
    set_yaml_path(child, tail, value)
}

fn chart_key_location(source: &str, chart_name: &str) -> Result<(Vec<String>, usize, usize)> {
    let lines: Vec<String> = source.lines().map(str::to_owned).collect();
    let marker = format!("chartname: {chart_name}");
    let index = lines
        .iter()
        .position(|line| line.trim() == marker)
        .with_context(|| {
            format!("could not locate Helm chart {chart_name:?} without rewriting comments")
        })?;
    let indent = lines[index].len() - lines[index].trim_start().len();
    Ok((lines, index, indent))
}

fn replace_inline_chart_version(source: &str, chart_name: &str, version: &str) -> Result<String> {
    let (mut lines, chart_index, chart_indent) = chart_key_location(source, chart_name)?;
    let end = lines
        .iter()
        .enumerate()
        .skip(chart_index + 1)
        .find_map(|(index, line)| {
            let trimmed = line.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            let indent = line.len() - trimmed.len();
            (indent < chart_indent && trimmed.starts_with("- ")).then_some(index)
        })
        .unwrap_or(lines.len());
    let Some(version_index) = (chart_index + 1..end).find(|index| {
        let line = &lines[*index];
        line.trim_start().starts_with("version:")
            && line.len() - line.trim_start().len() == chart_indent
    }) else {
        bail!("existing NVIDIA device-plugin chart has no version field");
    };
    let prefix = " ".repeat(chart_indent);
    let desired = format!("{prefix}version: \"{version}\"");
    if lines[version_index] != desired {
        lines[version_index] = desired;
    }
    let mut output = lines.join("\n");
    if source.ends_with('\n') {
        output.push('\n');
    }
    Ok(output)
}

fn replace_inline_chart_values(
    source: &str,
    chart_name: &str,
    values_yaml: &str,
) -> Result<String> {
    let (mut lines, chart_index, chart_indent) = chart_key_location(source, chart_name)?;
    let chart_end = lines
        .iter()
        .enumerate()
        .skip(chart_index + 1)
        .find_map(|(index, line)| {
            let trimmed = line.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            let indent = line.len() - trimmed.len();
            (indent < chart_indent && trimmed.starts_with("- ")).then_some(index)
        })
        .unwrap_or(lines.len());
    let values_index = (chart_index + 1..chart_end).find(|index| {
        let line = &lines[*index];
        line.trim_start().starts_with("values:")
            && line.len() - line.trim_start().len() == chart_indent
    });
    let values_index = match values_index {
        Some(index) => index,
        None => {
            let version_index = (chart_index + 1..chart_end)
                .find(|index| {
                    lines[*index].trim_start().starts_with("version:")
                        && lines[*index].len() - lines[*index].trim_start().len() == chart_indent
                })
                .context("existing NVIDIA device-plugin chart has no version field")?;
            version_index + 1
        }
    };
    let values_indent = chart_indent;
    let mut block_end = values_index + 1;
    if values_index < chart_end && lines[values_index].trim_start().starts_with("values:") {
        while block_end < chart_end {
            let line = &lines[block_end];
            let trimmed = line.trim_start();
            if !trimmed.is_empty() {
                let indent = line.len() - trimmed.len();
                if indent <= values_indent {
                    break;
                }
            }
            block_end += 1;
        }
    }
    let prefix = " ".repeat(values_indent);
    let content_prefix = " ".repeat(values_indent + 2);
    let mut replacement = vec![format!("{prefix}values: |")];
    replacement.extend(
        values_yaml
            .lines()
            .filter(|line| *line != "---")
            .map(|line| format!("{content_prefix}{line}")),
    );
    lines.splice(values_index..block_end, replacement);
    let mut output = lines.join("\n");
    if source.ends_with('\n') {
        output.push('\n');
    }
    Ok(output)
}

fn find_mapping_key(source: &str, full_path: &[&str]) -> Option<(usize, usize)> {
    let mut stack: Vec<(usize, String)> = Vec::new();
    for (index, line) in source.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("---") {
            continue;
        }
        let indent = line.len() - trimmed.len();
        let mapping = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        let Some((key, _)) = mapping.split_once(':') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        while stack
            .last()
            .is_some_and(|(parent_indent, _)| *parent_indent >= indent)
        {
            stack.pop();
        }
        let matches_parent = stack.len() == full_path.len().saturating_sub(1)
            && stack
                .iter()
                .zip(full_path.iter())
                .all(|((_, name), expected)| name == expected);
        if matches_parent && key == full_path[full_path.len() - 1] {
            return Some((index, indent));
        }
        stack.push((indent, key.to_owned()));
    }
    None
}

fn insert_sequence_item(source: &str, key_line: usize, key_indent: usize, block: &str) -> String {
    let mut lines: Vec<String> = source.lines().map(str::to_owned).collect();
    let mut insertion = key_line + 1;
    for (index, line) in lines.iter().enumerate().skip(key_line + 1) {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - trimmed.len();
        if indent <= key_indent {
            insertion = index;
            break;
        }
        insertion = index + 1;
    }
    let block_lines: Vec<String> = block.lines().map(str::to_owned).collect();
    lines.splice(insertion..insertion, block_lines);
    let mut result = lines.join("\n");
    if source.ends_with('\n') {
        result.push('\n');
    }
    result
}

fn insert_before_line(source: &str, line_index: usize, block: &str) -> String {
    let mut lines: Vec<String> = source.lines().map(str::to_owned).collect();
    let block_lines: Vec<String> = block.lines().map(str::to_owned).collect();
    lines.splice(line_index..line_index, block_lines);
    let mut result = lines.join("\n");
    if source.ends_with('\n') {
        result.push('\n');
    }
    result
}

pub fn append_host_preserving_comments(path: &Path, new_host: &NewHost) -> Result<()> {
    let operation_lock = crate::operation_lock::ClusterOperationLock::acquire(
        path,
        "modify the native k0sctl configuration",
    )?;
    append_host_preserving_comments_locked(&operation_lock, path, new_host)
}

/// Append a host while the caller already holds `ClusterOperationLock`.
/// This is used by the node-add transaction to keep the lock held across the
/// configuration write and the subsequent k0sctl apply.
pub(crate) fn validate_new_host(cluster: &ClusterFile, new_host: &NewHost) -> Result<()> {
    new_host
        .private_address
        .parse::<IpAddr>()
        .context("node privateAddress must be a valid IPv4 or IPv6 address")?;
    if !["controller", "worker", "controller+worker"].contains(&new_host.role.as_str()) {
        bail!("unsupported k0s host role {:?}", new_host.role);
    }
    if !crate::provision::is_rfc1123_hostname(&new_host.hostname) {
        bail!(
            "Kubernetes hostname {:?} is not a lowercase RFC-1123 name",
            new_host.hostname
        );
    }
    if new_host.ssh_address.is_empty()
        || new_host.ssh_address.starts_with('-')
        || new_host.ssh_address.contains('@')
        || new_host.ssh_address.chars().any(char::is_whitespace)
    {
        bail!("invalid SSH address");
    }
    if new_host.ssh_user.is_empty()
        || new_host.ssh_user.starts_with('-')
        || new_host.ssh_user.contains('@')
        || new_host.ssh_user.chars().any(char::is_whitespace)
    {
        bail!("invalid SSH username");
    }
    if new_host.ssh_port == 0 {
        bail!("SSH port must be between 1 and 65535");
    }

    for existing in &cluster.hosts {
        if existing
            .hostname
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(&new_host.hostname))
        {
            bail!(
                "Kubernetes hostname {} is already declared in k0sctl.yaml",
                new_host.hostname
            );
        }
        if existing.private_address == new_host.private_address {
            bail!(
                "node IP {} is already present in k0sctl.yaml",
                new_host.private_address
            );
        }
        if existing.ssh_address == new_host.ssh_address && existing.ssh_port == new_host.ssh_port {
            bail!(
                "SSH endpoint {}:{} is already present in k0sctl.yaml",
                new_host.ssh_address,
                new_host.ssh_port
            );
        }
    }
    Ok(())
}

pub(crate) fn append_host_preserving_comments_locked(
    operation_lock: &crate::operation_lock::ClusterOperationLock,
    path: &Path,
    new_host: &NewHost,
) -> Result<()> {
    operation_lock.ensure_for(path)?;
    let source = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let cluster = ClusterFile::parse(&source)?;
    validate_new_host(&cluster, new_host)?;

    let marker = "  k0s:";
    let insert_at = source
        .lines()
        .position(|line| line == marker)
        .context("could not find top-level spec.k0s block; refusing to rewrite native YAML")?;

    let mut host_block = String::new();
    host_block.push_str("    - role: ");
    host_block.push_str(&yaml_quote(&new_host.role)?);
    host_block.push('\n');
    host_block.push_str("      hostname: ");
    host_block.push_str(&yaml_quote(&new_host.hostname)?);
    host_block.push('\n');
    host_block.push_str("      privateAddress: ");
    host_block.push_str(&yaml_quote(&new_host.private_address)?);
    host_block.push('\n');
    if new_host.role == "controller+worker" {
        host_block.push_str("      noTaints: true\n");
    }
    // k0sctl merges this per-host fragment over the cluster-wide k0s config.
    // Every additional controller needs its own API bind address and etcd
    // peer address; inheriting the first controller's values would make a
    // multi-controller cluster advertise/peer through the wrong host.
    if new_host.role == "controller" || new_host.role == "controller+worker" {
        host_block.push_str("      k0s:\n");
        host_block.push_str("        config:\n");
        host_block.push_str("          spec:\n");
        host_block.push_str("            api:\n");
        host_block.push_str("              address: ");
        host_block.push_str(&yaml_quote(&new_host.private_address)?);
        host_block.push('\n');
        host_block.push_str("            storage:\n");
        host_block.push_str("              etcd:\n");
        host_block.push_str("                peerAddress: ");
        host_block.push_str(&yaml_quote(&new_host.private_address)?);
        host_block.push('\n');
    }
    host_block.push_str("      ssh:\n");
    host_block.push_str("        address: ");
    host_block.push_str(&yaml_quote(&new_host.ssh_address)?);
    host_block.push('\n');
    host_block.push_str("        user: ");
    host_block.push_str(&yaml_quote(&new_host.ssh_user)?);
    host_block.push('\n');
    host_block.push_str(&format!("        port: {}\n", new_host.ssh_port));
    if let Some(identity) = &new_host.identity {
        host_block.push_str("        keyPath: ");
        host_block.push_str(&yaml_quote(identity)?);
        host_block.push('\n');
    }
    if !new_host.files.is_empty() {
        host_block.push_str("      files:\n");
        let rendered_files = serde_yaml::to_string(&new_host.files)
            .context("serializing inherited controller files for the new host")?;
        for line in rendered_files.lines().filter(|line| *line != "---") {
            host_block.push_str("        ");
            host_block.push_str(line);
            host_block.push('\n');
        }
    }
    host_block.push_str("      installFlags:\n");
    host_block.push_str("        - --cri-socket=remote:unix:///var/run/crio/crio.sock\n");
    // k0sctl's native labels.apply phase sets labels through the Kubernetes
    // API and rechecks them on every apply. Do not use kubelet install flags:
    // kubelet is intentionally forbidden from self-applying privileged labels
    // such as nvidia.com/gpu.present.
    if new_host.role == "worker" || new_host.role == "controller+worker" {
        let labels = node_labels(new_host.accelerator.as_deref());
        host_block.push_str("      labels:\n        apply:\n");
        for label in labels {
            host_block.push_str("          - ");
            host_block.push_str(&yaml_quote(&label)?);
            host_block.push('\n');
        }
        if new_host.gpu_only {
            host_block.push_str("      taints:\n        apply:\n          - ");
            host_block.push_str(&yaml_quote(GPU_TAINT)?);
            host_block.push('\n');
        }
    }

    let mut lines: Vec<&str> = source.lines().collect();
    let had_trailing_newline = source.ends_with('\n');
    lines.insert(insert_at, host_block.trim_end_matches('\n'));
    let mut updated = lines.join("\n");
    if had_trailing_newline {
        updated.push('\n');
    }
    // Parse the proposed document before touching the original file.
    ClusterFile::parse(&updated)
        .context("generated k0sctl YAML failed validation; original file is untouched")?;

    atomic_write_with_backup(path, updated.as_bytes())
}

/// The lines where the items of a list start, and the line after the last one.
fn list_items(source: &str, path: &[&str]) -> Result<Vec<usize>> {
    let name = path.join(".");
    let (key_line, key_indent) = find_mapping_key(source, path)
        .with_context(|| format!("could not find {name} without rewriting comments"))?;
    let lines: Vec<&str> = source.lines().collect();
    let first = (key_line + 1..lines.len())
        .find(|line| is_content(lines[*line]))
        .filter(|line| {
            lines[*line].trim_start().starts_with('-') && indent(lines[*line]) >= key_indent
        })
        .with_context(|| format!("{name} must be a list with one `- ` line per item"))?;
    let item_indent = indent(lines[first]);
    let is_item = |line: &str| indent(line) == item_indent && line.trim_start().starts_with('-');
    let end = (first..lines.len())
        .find(|line| {
            let text = lines[*line];
            is_content(text) && indent(text) <= item_indent && !is_item(text)
        })
        .unwrap_or(lines.len());
    let mut starts: Vec<usize> = (first..end)
        .filter(|line| is_content(lines[*line]) && is_item(lines[*line]))
        .collect();
    starts.push(end);
    Ok(starts)
}

fn is_content(line: &str) -> bool {
    let trimmed = line.trim_start();
    !trimmed.is_empty() && !trimmed.starts_with('#')
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn last_content_line(lines: &[&str], start: usize, end: usize) -> usize {
    (start..end)
        .rfind(|line| is_content(lines[*line]))
        .unwrap_or(start)
}

/// Delete one item of a list. Comments elsewhere survive, including those
/// directly above the following item.
pub(crate) fn remove_list_item(source: &str, path: &[&str], index: usize) -> Result<String> {
    let starts = list_items(source, path)?;
    if index + 1 >= starts.len() {
        bail!("{} has no entry {index}", path.join("."));
    }
    let lines: Vec<&str> = source.lines().collect();
    let start = starts[index];
    let last = last_content_line(&lines, start, starts[index + 1]);
    let mut kept = lines[..start].to_vec();
    kept.extend_from_slice(&lines[last + 1..]);
    checked_list_edit(source, path, &kept, |items| {
        items.remove(index);
        Ok(())
    })
}

/// Add one item, written as `key: value` lines, to the end of a list.
pub(crate) fn append_list_item(source: &str, path: &[&str], item: &str) -> Result<String> {
    let starts = list_items(source, path)?;
    let lines: Vec<&str> = source.lines().collect();
    let space = " ".repeat(indent(lines[starts[0]]));
    let end = starts[starts.len() - 1];
    let last = last_content_line(&lines, starts[starts.len() - 2], end);
    let added: Vec<String> = item
        .lines()
        .enumerate()
        .map(|(index, line)| format!("{space}{} {line}", if index == 0 { "-" } else { " " }))
        .collect();
    let mut changed = lines[..=last].to_vec();
    changed.extend(added.iter().map(String::as_str));
    changed.extend_from_slice(&lines[last + 1..]);
    checked_list_edit(source, path, &changed, |items| {
        items.push(serde_yaml::from_str(item)?);
        Ok(())
    })
}

/// Prove that an edit of the text changed this list as meant, and nothing else.
fn checked_list_edit(
    source: &str,
    path: &[&str],
    lines: &[&str],
    edit: impl FnOnce(&mut Vec<Value>) -> Result<()>,
) -> Result<String> {
    let mut updated = lines.join("\n");
    if source.ends_with('\n') {
        updated.push('\n');
    }
    let name = path.join(".");
    let mut expected: Value = serde_yaml::from_str(source).context("parsing YAML")?;
    let mut list = &mut expected;
    for key in path {
        list = list
            .get_mut(*key)
            .with_context(|| format!("{name} is missing"))?;
    }
    edit(
        list.as_sequence_mut()
            .with_context(|| format!("{name} must be a list"))?,
    )?;
    let actual: Value = serde_yaml::from_str(&updated)
        .context("the edit produced invalid YAML; the original file is untouched")?;
    if actual != expected {
        bail!("could not edit {name} without affecting other settings; edit it by hand");
    }
    Ok(updated)
}

const HOSTS: &[&str] = &["spec", "hosts"];

pub(crate) fn remove_host_preserving_comments_locked(
    operation_lock: &crate::operation_lock::ClusterOperationLock,
    path: &Path,
    index: usize,
) -> Result<()> {
    operation_lock.ensure_for(path)?;
    let source = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let updated = remove_list_item(&source, HOSTS, index)?;
    ClusterFile::parse(&updated)
        .context("k0sctl YAML without the host failed validation; original file is untouched")?;
    atomic_write_with_backup(path, updated.as_bytes())
}

pub(crate) fn yaml_quote(value: &str) -> Result<String> {
    if value.chars().any(char::is_control) {
        bail!("YAML scalar contains an unsupported control character");
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('\"', "\\\"")
    ))
}

pub(crate) fn atomic_write_with_backup(path: &Path, bytes: &[u8]) -> Result<()> {
    let link_metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting {} before atomic replacement", path.display()))?;
    if link_metadata.file_type().is_symlink() {
        bail!(
            "refusing to replace symlinked k0sctl config {}; pass the real file path",
            path.display()
        );
    }
    let parent = path
        .parent()
        .filter(|value| !value.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let backup_dir = state_dir(path).join("backups");
    fs::create_dir_all(&backup_dir)
        .with_context(|| format!("creating backup directory {}", backup_dir.display()))?;

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("k0sctl.yaml");
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let metadata = fs::metadata(path)
        .with_context(|| format!("reading permissions for {}", path.display()))?;
    let backup = backup_dir.join(format!("{file_name}.{stamp}.bak"));
    fs::copy(path, &backup)
        .with_context(|| format!("backing up {} to {}", path.display(), backup.display()))?;

    let temp = parent.join(format!(".{file_name}.{stamp}.klab.tmp"));
    let write_result = (|| -> Result<()> {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .with_context(|| format!("creating {}", temp.display()))?;
        file.write_all(bytes)
            .with_context(|| format!("writing {}", temp.display()))?;
        file.sync_all()
            .with_context(|| format!("syncing {}", temp.display()))?;
        fs::set_permissions(&temp, metadata.permissions())
            .with_context(|| format!("preserving permissions on {}", temp.display()))?;
        fs::rename(&temp, path)
            .with_context(|| format!("atomically replacing {}", path.display()))?;
        if let Ok(directory) = fs::File::open(parent) {
            let _ = directory.sync_all();
        }
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    write_result
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = r#"apiVersion: k0sctl.k0sproject.io/v1beta1
kind: Cluster
metadata:
  name: test-lab
spec:
  hosts:
    - role: controller+worker
      privateAddress: 10.0.0.10
      noTaints: true
      ssh:
        address: 10.0.0.10
        user: root
        port: 22
      installFlags:
        - --cri-socket=remote:unix:///var/run/crio/crio.sock
  k0s:
    version: v1.36.8+k0s.0
    config:
      apiVersion: k0s.k0sproject.io/v1beta1
      kind: ClusterConfig
      metadata:
        name: k0s
      spec:
        api:
          address: 10.0.0.10
        controllerManager:
          extraArgs:
            allocate-node-cidrs: "false"
        network:
          provider: custom
          podCIDR: 10.244.0.0/16
          serviceCIDR: 10.96.0.0/12
          kubeProxy:
            disabled: true
        extensions:
          helm:
            charts:
              - name: cilium
                chartname: cilium/cilium
                version: "1.20.6"
                values: |
                  kubeProxyReplacement: true
                  k8sServiceHost: 10.0.0.10
                  k8sServicePort: 6443
                  ipam:
                    mode: cluster-pool
                    operator:
                      clusterPoolIPv4PodCIDRList:
                        - 10.244.0.0/16
                  bpf:
                    autoMount:
                      enabled: true
"#;

    #[test]
    fn requires_valid_pod_and_service_cidrs_for_firewall_management() {
        let missing = VALID.replace("          podCIDR: 10.244.0.0/16\n", "");
        assert!(ClusterFile::parse(&missing).is_err());

        let invalid = VALID.replace("10.244.0.0/16", "10.244.0.0/99");
        assert!(ClusterFile::parse(&invalid).is_err());

        let valid = ClusterFile::parse(VALID).unwrap();
        assert_eq!(valid.pod_cidrs, vec!["10.244.0.0/16"]);
        assert_eq!(valid.service_cidrs, vec!["10.96.0.0/12"]);
    }

    #[test]
    fn extracts_kubernetes_minor_from_k0s_version() {
        assert_eq!(kubernetes_minor("v1.36.8+k0s.0").unwrap(), "v1.36");
    }

    #[test]
    fn rejects_kubernetes_minors_outside_the_cilium_1_20_tested_matrix() {
        for version in ["v1.37.4+k0s.0", "v1.38.0+k0s.0"] {
            let invalid = VALID.replace("v1.36.8+k0s.0", version);
            let error = ClusterFile::parse(&invalid).unwrap_err();
            assert!(error
                .to_string()
                .contains("validates Cilium 1.20.6 with Kubernetes 1.36 only"));
        }
        assert!(ClusterFile::parse(VALID).is_ok());
    }

    #[test]
    fn requires_the_validated_cilium_chart_version_even_without_gateway_api() {
        let invalid = VALID.replace("version: \"1.20.6\"", "version: \"1.20.5\"");
        // Otherwise a newer klab could not upgrade it.
        assert!(ClusterFile::parse_existing(&invalid).is_ok());
        let error = ClusterFile::parse(&invalid).unwrap_err();
        assert!(error
            .to_string()
            .contains("validates Cilium chart 1.20.6 only"));
    }

    #[test]
    fn gateway_api_is_disabled_when_not_requested() {
        let parsed = ClusterFile::parse(VALID).unwrap();
        assert!(!parsed.gateway_api_enabled);
    }

    #[test]
    fn detects_enabled_gateway_api_in_cilium_values() {
        let enabled = VALID.replace(
            "                  bpf:\n                    autoMount:\n                      enabled: true\n",
            "                  bpf:\n                    autoMount:\n                      enabled: true\n                  gatewayAPI:\n                    enabled: true\n",
        );
        let parsed = ClusterFile::parse(&enabled).unwrap();
        assert!(parsed.gateway_api_enabled);
    }

    #[test]
    fn rejects_gateway_api_when_cilium_version_is_not_the_tested_release() {
        let with_gateway = VALID
            .replace("version: \"1.20.6\"", "version: \"1.20.5\"")
            .replace(
                "                  bpf:\n                    autoMount:\n                      enabled: true\n",
                "                  bpf:\n                    autoMount:\n                      enabled: true\n                  gatewayAPI:\n                    enabled: true\n",
            );
        let error = ClusterFile::parse(&with_gateway).unwrap_err();
        assert!(error
            .to_string()
            .contains("validates Cilium chart 1.20.6 only"));
    }

    #[test]
    fn rejects_non_boolean_gateway_api_setting() {
        let invalid = VALID.replace(
            "                  bpf:\n                    autoMount:\n                      enabled: true\n",
            "                  bpf:\n                    autoMount:\n                      enabled: true\n                  gatewayAPI:\n                    enabled: yes-maybe\n",
        );
        assert!(ClusterFile::parse(&invalid).is_err());
    }

    #[test]
    fn validates_native_cilium_k0sctl_file() {
        let parsed = ClusterFile::parse(VALID).unwrap();
        assert_eq!(parsed.name, "test-lab");
        assert_eq!(parsed.kubernetes_version, "v1.36.8+k0s.0");
        assert_eq!(parsed.hosts.len(), 1);
    }

    #[test]
    fn rejects_invalid_explicit_kubernetes_hostname_override() {
        let source = VALID.replace(
            "    - role: controller+worker\n",
            "    - role: controller+worker\n      hostname: NODE-A1\n",
        );
        let error = ClusterFile::parse(&source).unwrap_err();
        assert!(error.to_string().contains("lowercase RFC-1123"));
    }

    #[test]
    fn rejects_duplicate_explicit_kubernetes_hostname_override() {
        let source = VALID.replace(
            "    - role: controller+worker\n",
            "    - role: controller+worker\n      hostname: node-01\n",
        );
        let cluster = ClusterFile::parse(&source).unwrap();
        let new_host = NewHost {
            role: "worker".to_owned(),
            hostname: "node-01".to_owned(),
            private_address: "10.0.0.11".to_owned(),
            ssh_address: "10.0.0.11".to_owned(),
            ssh_user: "root".to_owned(),
            ssh_port: 22,
            identity: None,
            accelerator: None,
            gpu_only: false,
            files: Vec::new(),
        };
        let error = validate_new_host(&cluster, &new_host).unwrap_err();
        assert!(error
            .to_string()
            .contains("hostname node-01 is already declared"));
    }

    #[test]
    fn uses_k0s_external_address_as_the_join_and_cilium_api_endpoint() {
        let config = VALID
            .replace(
                "          address: 10.0.0.10\n",
                "          address: 10.0.0.10\n          externalAddress: 10.0.0.99\n",
            )
            .replace("k8sServiceHost: 10.0.0.10", "k8sServiceHost: 10.0.0.99");
        let parsed = ClusterFile::parse(&config).unwrap();
        assert_eq!(parsed.api_address, "10.0.0.99");
    }

    #[test]
    fn rejects_external_address_when_cilium_still_targets_controller_local_ip() {
        let config = VALID.replace(
            "          address: 10.0.0.10\n",
            "          address: 10.0.0.10\n          externalAddress: 10.0.0.99\n",
        );
        let error = ClusterFile::parse(&config).unwrap_err();
        assert!(error
            .to_string()
            .contains("must match the selected k0s API endpoint"));
    }

    #[test]
    fn rejects_cilium_api_endpoint_that_differs_from_k0s_api() {
        let invalid = VALID.replace("k8sServiceHost: 10.0.0.10", "k8sServiceHost: 10.0.0.11");
        let error = ClusterFile::parse(&invalid).unwrap_err();
        assert!(error
            .to_string()
            .contains("must match the selected k0s API endpoint"));
    }

    #[test]
    fn rejects_enabled_or_missing_kubernetes_node_ipam_allocator() {
        let enabled = VALID.replace(
            "allocate-node-cidrs: \"false\"",
            "allocate-node-cidrs: \"true\"",
        );
        assert!(ClusterFile::parse(&enabled)
            .unwrap_err()
            .to_string()
            .contains("allocate-node-cidrs"));

        let missing = VALID.replace(
            "        controllerManager:\n          extraArgs:\n            allocate-node-cidrs: \"false\"\n",
            "",
        );
        assert!(ClusterFile::parse(&missing)
            .unwrap_err()
            .to_string()
            .contains("allocate-node-cidrs"));
    }

    #[test]
    fn rejects_kubernetes_ipam_without_node_cidr_contract() {
        let invalid = VALID.replace("mode: cluster-pool", "mode: kubernetes");
        assert!(ClusterFile::parse(&invalid)
            .unwrap_err()
            .to_string()
            .contains("cluster-pool"));
    }

    #[test]
    fn rejects_kube_proxy_enabled() {
        let invalid = VALID.replace("disabled: true", "disabled: false");
        assert!(ClusterFile::parse(&invalid).is_err());
    }

    #[test]
    fn rejects_non_cilium_chart_even_when_release_name_is_cilium() {
        // `name: cilium` is only the Helm release name. The `chartname`
        // determines what chart k0sctl actually installs.
        let invalid = VALID.replace("chartname: cilium/cilium", "chartname: example/example");
        assert!(ClusterFile::parse(&invalid).is_err());
    }

    #[test]
    fn accepts_cilium_chart_with_a_different_release_name() {
        // Change only the Helm release name. A broad `name: cilium` replacement
        // would also modify the `chartname: cilium/cilium` value because that
        // scalar contains the same substring.
        let valid = VALID.replacen(
            "              - name: cilium\n",
            "              - name: network-cilium\n",
            1,
        );
        assert!(valid.contains("chartname: cilium/cilium"));
        assert!(ClusterFile::parse(&valid).is_ok());
    }

    #[test]
    fn config_mutation_uses_the_shared_cluster_operation_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k0sctl.yaml");
        fs::write(&path, VALID).unwrap();
        let host = NewHost {
            role: "worker".into(),
            hostname: "worker-01".into(),
            private_address: "10.0.0.11".into(),
            ssh_address: "10.0.0.11".into(),
            ssh_user: "root".into(),
            ssh_port: 22,
            identity: None,
            accelerator: None,
            gpu_only: false,
            files: Vec::new(),
        };

        let _guard =
            crate::operation_lock::ClusterOperationLock::acquire(&path, "test a cluster operation")
                .unwrap();
        let error = append_host_preserving_comments(&path, &host).unwrap_err();
        assert!(error.to_string().contains("cluster operation"));
    }

    fn test_worker(accelerator: Option<&str>, gpu_only: bool) -> NewHost {
        NewHost {
            role: "worker".into(),
            hostname: "worker-01".into(),
            private_address: "10.0.0.11".into(),
            ssh_address: "10.0.0.11".into(),
            ssh_user: "root".into(),
            ssh_port: 22,
            identity: None,
            accelerator: accelerator.map(ToOwned::to_owned),
            gpu_only,
            files: Vec::new(),
        }
    }

    fn append_and_reload(source: &str, host: &NewHost) -> (ClusterFile, Value) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k0sctl.yaml");
        fs::write(&path, source).unwrap();
        append_host_preserving_comments(&path, host).unwrap();
        let cluster = ClusterFile::load(&path).unwrap();
        let host = cluster.raw["spec"]["hosts"][1].clone();
        (cluster, host)
    }

    fn has_label(host: &Value, expected: &str) -> bool {
        yaml_at_path(host, &["labels", "apply"])
            .and_then(Value::as_sequence)
            .unwrap()
            .iter()
            .any(|label| label.as_str() == Some(expected))
    }

    #[test]
    fn removing_an_added_host_restores_the_original_file() {
        for source in [
            VALID.to_owned(),
            VALID.replace(
                "  k0s:\n    version",
                "    # spare node\n\n  k0s:\n    version",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("k0sctl.yaml");
            fs::write(&path, &source).unwrap();
            append_host_preserving_comments(&path, &test_worker(Some("nvidia"), true)).unwrap();
            let added = fs::read_to_string(&path).unwrap();
            assert_eq!(remove_list_item(&added, HOSTS, 1).unwrap(), source);
        }
    }

    #[test]
    fn removing_a_host_keeps_the_comments_of_its_neighbours() {
        let host =
            |name: &str| format!("  # about {name}\n  - role: {name}\n    ssh:\n      port: 22\n");
        let render = |names: &[&str]| {
            let hosts: String = names.iter().map(|name| host(name)).collect();
            format!("spec:\n  hosts:\n{hosts}\n  # cluster\n  k0s:\n    version: x\n")
        };
        let updated = remove_list_item(&render(&["a", "b", "c"]), HOSTS, 1).unwrap();
        for kept in ["# about a", "# about c", "# cluster", "- role: c"] {
            assert!(updated.contains(kept), "{updated}");
        }
        assert!(!updated.contains("- role: b"));
        assert!(remove_list_item(&render(&["a"]), HOSTS, 1).is_err());
    }

    #[test]
    fn gpu_only_worker_is_tainted_and_labelled_for_gpu_pods() {
        let (cluster, host) = append_and_reload(VALID, &test_worker(Some("nvidia"), true));
        assert!(has_label(&host, "klab.io/node-type=gpu"));
        assert_eq!(host["taints"]["apply"][0].as_str(), Some(GPU_TAINT));
        assert!(cluster.hosts[0].runs_general_workloads);
        assert!(!cluster.hosts[1].runs_general_workloads);
    }

    #[test]
    fn cpu_worker_is_labelled_and_never_tainted() {
        let (cluster, host) = append_and_reload(VALID, &test_worker(None, false));
        assert!(has_label(&host, "klab.io/node-type=cpu"));
        assert!(host.get("taints").is_none());
        assert!(cluster.hosts[1].runs_general_workloads);
    }

    #[test]
    fn reserves_a_gpu_worker_only_when_ordinary_pods_have_another_node() {
        let open = ClusterFile::parse(VALID).unwrap();
        assert!(reserve_for_gpu(&open, "worker", Some("nvidia"), false));
        assert!(!reserve_for_gpu(&open, "worker", Some("nvidia"), true));
        assert!(!reserve_for_gpu(&open, "worker", None, false));
        let combined = "controller+worker";
        assert!(!reserve_for_gpu(&open, combined, Some("nvidia"), false));

        let controller_only = VALID.replace("role: controller+worker", "role: controller");
        let tainted_by_k0s = VALID.replace("      noTaints: true\n", "");
        for source in [controller_only, tainted_by_k0s] {
            let closed = ClusterFile::parse(&source).unwrap();
            assert!(!reserve_for_gpu(&closed, "worker", Some("nvidia"), false));
        }
    }

    #[test]
    fn appends_host_and_keeps_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k0sctl.yaml");
        let source = format!("{VALID}\n# preserve this operator note\n");
        fs::write(&path, source).unwrap();
        let host = NewHost {
            role: "worker".into(),
            hostname: "worker-01".into(),
            private_address: "10.0.0.11".into(),
            ssh_address: "127.0.0.1".into(),
            ssh_user: "ops".into(),
            ssh_port: 2222,
            identity: Some("~/.ssh/lab".into()),
            accelerator: Some("nvidia".into()),
            gpu_only: false,
            files: Vec::new(),
        };
        append_host_preserving_comments(&path, &host).unwrap();
        let updated = fs::read_to_string(path).unwrap();
        assert!(updated.contains("# preserve this operator note"));
        assert!(updated.contains("privateAddress: \"10.0.0.11\""));
        let parsed = ClusterFile::parse(&updated).unwrap();
        assert_eq!(parsed.hosts.len(), 2);
        assert_eq!(parsed.hosts[1].accelerator.as_deref(), Some("nvidia"));
        let raw: Value = serde_yaml::from_str(&updated).unwrap();
        let labels = raw["spec"]["hosts"][1]["labels"]["apply"]
            .as_sequence()
            .unwrap();
        assert!(labels
            .iter()
            .filter_map(Value::as_str)
            .any(|label| label == "nvidia.com/gpu.present=true"));
        assert!(!raw["spec"]["hosts"][1]["installFlags"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .any(|flag| flag.starts_with("--labels=")));
        assert!(updated.contains("klab.io/accelerator=nvidia"));
        assert!(updated.contains("nvidia.com/gpu.present=true"));
    }

    #[test]
    fn new_controller_gets_its_own_api_and_etcd_peer_addresses() {
        for role in ["controller", "controller+worker"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("k0sctl.yaml");
            fs::write(&path, VALID).unwrap();
            let host = NewHost {
                role: role.to_owned(),
                hostname: "controller-02".into(),
                private_address: "10.0.0.11".into(),
                ssh_address: "10.0.0.11".into(),
                ssh_user: "root".into(),
                ssh_port: 22,
                identity: None,
                accelerator: None,
                gpu_only: false,
                files: Vec::new(),
            };
            append_host_preserving_comments(&path, &host).unwrap();
            let updated = fs::read_to_string(path).unwrap();
            let parsed: Value = serde_yaml::from_str(&updated).unwrap();
            let added = &parsed["spec"]["hosts"][1];
            assert_eq!(
                added["k0s"]["config"]["spec"]["api"]["address"].as_str(),
                Some("10.0.0.11")
            );
            assert_eq!(
                added["k0s"]["config"]["spec"]["storage"]["etcd"]["peerAddress"].as_str(),
                Some("10.0.0.11")
            );
            let install_flags = added["installFlags"].as_sequence().unwrap();
            assert!(!install_flags
                .iter()
                .filter_map(Value::as_str)
                .any(|flag| flag.starts_with("--labels=")));
            if role == "controller" {
                assert!(added.get("labels").is_none());
                assert!(added.get("noTaints").is_none());
            } else {
                let labels = added["labels"]["apply"].as_sequence().unwrap();
                assert!(labels
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|label| label == "klab.io/managed=true"));
                assert_eq!(added.get("noTaints").and_then(Value::as_bool), Some(true));
            }
        }
    }

    #[test]
    fn new_worker_does_not_receive_controller_only_k0s_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k0sctl.yaml");
        fs::write(&path, VALID).unwrap();
        let host = NewHost {
            role: "worker".into(),
            hostname: "worker-01".into(),
            private_address: "10.0.0.11".into(),
            ssh_address: "10.0.0.11".into(),
            ssh_user: "root".into(),
            ssh_port: 22,
            identity: None,
            accelerator: None,
            gpu_only: false,
            files: Vec::new(),
        };
        append_host_preserving_comments(&path, &host).unwrap();
        let updated = fs::read_to_string(path).unwrap();
        let parsed: Value = serde_yaml::from_str(&updated).unwrap();
        let worker = &parsed["spec"]["hosts"][1];
        assert!(worker.get("k0s").is_none());
        assert!(worker["labels"]["apply"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .any(|label| label == "klab.io/managed=true"));
        assert!(!worker["installFlags"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .any(|flag| flag.starts_with("--labels=")));
    }

    #[test]
    fn new_controller_inherits_controller_files_and_fixes_security_destinations() {
        let source = VALID.replace(
            "      installFlags:\n",
            "      files:\n        - name: audit-policy\n          src: ./security/audit-policy.yaml\n          user: kube-apiserver\n          group: kube-apiserver\n          perm: \"0600\"\n        - name: encryption-config\n          src: ./security/encryption-config.yaml\n          user: kube-apiserver\n          group: kube-apiserver\n      installFlags:\n",
        );
        let parsed = ClusterFile::parse(&source).unwrap();
        assert_eq!(parsed.hosts[0].files.len(), 2);
        let files = files_for_new_controller(&parsed.hosts[0].files).unwrap();
        let audit = &files[0];
        assert_eq!(audit.get("dstDir"), None);
        assert_eq!(
            audit.get("dst").and_then(Value::as_str),
            Some("/etc/k0s/audit-policy.yaml")
        );
        assert_eq!(audit.get("perm").and_then(Value::as_u64), Some(256));
        assert!(audit.get("user").is_none());
        assert!(audit.get("group").is_none());
        let encryption = &files[1];
        assert!(encryption.get("user").is_none());
        assert!(encryption.get("group").is_none());
        assert_eq!(encryption.get("perm").and_then(Value::as_u64), Some(256));
        assert_eq!(encryption.get("dstDir"), None);
        assert_eq!(
            encryption.get("dst").and_then(Value::as_str),
            Some("/etc/k0s/encryption-config.yaml")
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k0sctl.yaml");
        fs::write(&path, source).unwrap();
        let new_host = NewHost {
            role: "controller".into(),
            hostname: "controller-02".into(),
            private_address: "10.0.0.11".into(),
            ssh_address: "10.0.0.11".into(),
            ssh_user: "root".into(),
            ssh_port: 22,
            identity: None,
            accelerator: None,
            gpu_only: false,
            files,
        };
        append_host_preserving_comments(&path, &new_host).unwrap();
        let updated = fs::read_to_string(path).unwrap();
        let parsed = ClusterFile::parse(&updated).unwrap();
        assert_eq!(parsed.hosts[1].files.len(), 2);
        assert_eq!(
            parsed.hosts[1].files[1].get("dst").and_then(Value::as_str),
            Some("/etc/k0s/encryption-config.yaml"),
        );
    }

    #[test]
    fn reads_legacy_kubelet_label_flags_for_migration_compatibility() {
        // Existing clusters created by older klab builds may still contain
        // --labels in installFlags. Continue recognizing those labels while
        // all new nodes use the k0sctl-native labels.apply phase.
        let legacy = VALID.replace(
            "        - --cri-socket=remote:unix:///var/run/crio/crio.sock\n",
            "        - --cri-socket=remote:unix:///var/run/crio/crio.sock\n        - --labels=klab.io/managed=true,klab.io/accelerator=nvidia,nvidia.com/gpu.present=true\n",
        );
        let parsed = ClusterFile::parse(&legacy).unwrap();
        assert_eq!(parsed.hosts[0].accelerator.as_deref(), Some("nvidia"));
    }

    #[test]
    fn rejects_malformed_ssh_port() {
        let invalid = VALID.replace("port: 22", "port: \"22\"");
        assert!(ClusterFile::parse(&invalid).is_err());
    }

    #[test]
    fn rejects_non_ip_private_address() {
        let invalid = VALID.replace("privateAddress: 10.0.0.10", "privateAddress: node-one");
        assert!(ClusterFile::parse(&invalid).is_err());
    }

    #[test]
    fn ensures_nvidia_device_plugin_and_repository_without_losing_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k0sctl.yaml");
        let source = VALID
            .replace(
                "  k0s:\n",
                "      labels:\n        apply:\n          - klab.io/managed=true\n          - klab.io/accelerator=nvidia\n          - nvidia.com/gpu.present=true\n  k0s:\n",
            )
            + "\n# operator note must survive\n";
        fs::write(&path, source).unwrap();
        let guard =
            crate::operation_lock::ClusterOperationLock::acquire(&path, "test NVIDIA addon")
                .unwrap();

        assert!(ensure_nvidia_device_plugin_locked(&guard, &path).unwrap());
        let updated = fs::read_to_string(&path).unwrap();
        assert!(updated.contains("# operator note must survive"));
        assert!(updated.contains("url: https://nvidia.github.io/k8s-device-plugin"));
        assert!(updated.contains("chartname: klab-nvdp/nvidia-device-plugin"));
        assert!(updated.contains("version: \"0.20.2\""));
        assert!(updated.contains("tag: v0.20.2"));
        assert!(updated.contains("deviceListStrategy: cdi-annotations"));
        assert!(updated.contains("nvidiaDriverRoot: /"));
        assert!(updated.contains("failOnInitError: true"));
        assert!(updated.contains("nvidia.com/gpu.present: \"true\""));
        assert!(updated.contains("memory: 256Mi"));
        assert!(updated.contains("runtimeClassName: nvidia"));
        let raw: Value = serde_yaml::from_str(&updated).unwrap();
        let chart_values_text = raw
            .get("spec")
            .and_then(|v| v.get("k0s"))
            .and_then(|v| v.get("config"))
            .and_then(|v| v.get("spec"))
            .and_then(|v| v.get("extensions"))
            .and_then(|v| v.get("helm"))
            .and_then(|v| v.get("charts"))
            .and_then(Value::as_sequence)
            .unwrap()
            .iter()
            .find(|chart| {
                chart.get("chartname").and_then(Value::as_str)
                    == Some("klab-nvdp/nvidia-device-plugin")
            })
            .and_then(|chart| chart.get("values"))
            .and_then(Value::as_str)
            .unwrap();
        let values: Value = serde_yaml::from_str(chart_values_text).unwrap();
        assert_eq!(
            values.get("runtimeClassName").and_then(Value::as_str),
            Some("nvidia")
        );
        assert_eq!(
            values.get("deviceListStrategy").and_then(Value::as_str),
            Some("cdi-annotations")
        );
        assert_eq!(
            values.get("failOnInitError").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            values
                .get("nodeSelector")
                .and_then(|v| v.get("nvidia.com/gpu.present"))
                .and_then(Value::as_str),
            Some("true")
        );
        assert_eq!(
            values.get("nvidiaDriverRoot").and_then(Value::as_str),
            Some("/")
        );
        assert_eq!(
            values
                .get("image")
                .and_then(|v| v.get("tag"))
                .and_then(Value::as_str),
            Some("v0.20.2")
        );
        assert!(ClusterFile::parse(&updated).is_ok());
        assert!(!ensure_nvidia_device_plugin_locked(&guard, &path).unwrap());

        // Upgrade an earlier klab-generated chart in place rather than
        // silently retaining envvar injection when a CDI GPU node is added.
        let stale = updated
            .replace("version: \"0.20.2\"", "version: \"0.20.1\"")
            .replace("tag: v0.20.2", "tag: v0.20.1")
            .replace(
                "deviceListStrategy: cdi-annotations",
                "deviceListStrategy: envvar",
            );
        fs::write(&path, stale).unwrap();
        assert!(ensure_nvidia_device_plugin_locked(&guard, &path).unwrap());
        let normalized = fs::read_to_string(&path).unwrap();
        assert!(normalized.contains("version: \"0.20.2\""));
        assert!(normalized.contains("tag: v0.20.2"));
        assert!(normalized.contains("deviceListStrategy: cdi-annotations"));
        assert!(normalized.contains("nvidiaDriverRoot: /"));
        assert!(ClusterFile::parse(&normalized).is_ok());
        assert!(!ensure_nvidia_device_plugin_locked(&guard, &path).unwrap());
    }

    #[test]
    fn appends_nvidia_repository_to_existing_repository_sequence_with_valid_yaml() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k0sctl.yaml");
        let source = VALID
            .replace(
                "          helm:\n            charts:",
                "          helm:\n            repositories:\n              - name: cilium\n                url: https://helm.cilium.io/\n            charts:",
            )
            .replace(
                "  k0s:\n",
                "      labels:\n        apply:\n          - klab.io/managed=true\n          - klab.io/accelerator=nvidia\n          - nvidia.com/gpu.present=true\n  k0s:\n",
            );
        fs::write(&path, source).unwrap();
        let guard = crate::operation_lock::ClusterOperationLock::acquire(
            &path,
            "test NVIDIA repository append",
        )
        .unwrap();

        assert!(ensure_nvidia_device_plugin_locked(&guard, &path).unwrap());
        let updated = fs::read_to_string(&path).unwrap();
        let raw: Value = serde_yaml::from_str(&updated).unwrap();
        let repositories = raw
            .get("spec")
            .and_then(|v| v.get("k0s"))
            .and_then(|v| v.get("config"))
            .and_then(|v| v.get("spec"))
            .and_then(|v| v.get("extensions"))
            .and_then(|v| v.get("helm"))
            .and_then(|v| v.get("repositories"))
            .and_then(Value::as_sequence)
            .expect("Helm repositories sequence");
        assert_eq!(repositories.len(), 2);
        assert_eq!(
            repositories[1].get("name").and_then(Value::as_str),
            Some("klab-nvdp")
        );
        assert_eq!(
            repositories[1].get("url").and_then(Value::as_str),
            Some("https://nvidia.github.io/k8s-device-plugin")
        );
        assert!(updated.contains("chartname: klab-nvdp/nvidia-device-plugin"));
    }

    #[test]
    fn rejects_non_sequence_helm_repositories_without_mutating_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k0sctl.yaml");
        let source = VALID
            .replace(
                "          helm:\n            charts:",
                "          helm:\n            repositories: invalid\n            charts:",
            )
            .replace(
                "  k0s:\n",
                "      labels:\n        apply:\n          - klab.io/managed=true\n          - klab.io/accelerator=nvidia\n          - nvidia.com/gpu.present=true\n  k0s:\n",
            );
        fs::write(&path, &source).unwrap();
        let guard = crate::operation_lock::ClusterOperationLock::acquire(
            &path,
            "test malformed NVIDIA repository",
        )
        .unwrap();

        let error = ensure_nvidia_device_plugin_locked(&guard, &path).unwrap_err();
        assert!(error
            .to_string()
            .contains("repositories must be a sequence"));
        assert_eq!(fs::read_to_string(&path).unwrap(), source);
    }

    #[test]
    fn does_not_add_nvidia_chart_to_cpu_only_cluster() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k0sctl.yaml");
        fs::write(&path, VALID).unwrap();
        let guard = crate::operation_lock::ClusterOperationLock::acquire(&path, "test CPU cluster")
            .unwrap();
        assert!(!ensure_nvidia_device_plugin_locked(&guard, &path).unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), VALID);
    }

    #[test]
    fn refuses_duplicate_ip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k0sctl.yaml");
        fs::write(&path, VALID).unwrap();
        let host = NewHost {
            role: "worker".into(),
            hostname: "worker-01".into(),
            private_address: "10.0.0.10".into(),
            ssh_address: "10.0.0.11".into(),
            ssh_user: "root".into(),
            ssh_port: 22,
            identity: None,
            accelerator: None,
            gpu_only: false,
            files: Vec::new(),
        };
        assert!(append_host_preserving_comments(&path, &host).is_err());
    }

    #[test]
    fn yaml_at_path_reads_nested_mapping_values() {
        let value: Value =
            serde_yaml::from_str("ipam:\n  operator:\n    enabled: true\n").expect("valid YAML");
        assert_eq!(
            yaml_at_path(&value, &["ipam", "operator", "enabled"]).and_then(Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn yaml_at_path_returns_none_for_missing_or_non_mapping_segments() {
        let value: Value = serde_yaml::from_str("ipam: []\n").expect("valid YAML");
        assert!(yaml_at_path(&value, &["ipam", "mode"]).is_none());
        assert!(yaml_at_path(&value, &["missing", "mode"]).is_none());
    }
}

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use serde_json::Value as JsonValue;
use serde_yaml::Value as YamlValue;

use crate::{
    config::{ClusterFile, K0sHost, NewHost},
    operation_lock::ClusterOperationLock,
    ssh::{expand_home, run_remote_script, SshTarget},
    tooling,
};

// Cilium 1.20.6 requires Gateway API v1.6.3 CRDs. This is deliberately pinned
// to the tested Cilium compatibility contract rather than tracking latest.
const GATEWAY_API_VERSION: &str = "v1.6.3";
const GATEWAY_API_CRD_BUNDLE: &str = "https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.3/experimental-install.yaml";
const GATEWAY_API_CRDS: &[&str] = &[
    "gatewayclasses.gateway.networking.k8s.io",
    "gateways.gateway.networking.k8s.io",
    "httproutes.gateway.networking.k8s.io",
    "grpcroutes.gateway.networking.k8s.io",
    "backendtlspolicies.gateway.networking.k8s.io",
    "referencegrants.gateway.networking.k8s.io",
    "tlsroutes.gateway.networking.k8s.io",
];

pub fn ensure_k0sctl() -> Result<PathBuf> {
    tooling::ensure_k0sctl()
}

pub fn apply(config: &Path) -> Result<()> {
    let operation_lock = ClusterOperationLock::acquire(config, "run k0sctl apply")?;
    apply_locked(&operation_lock, config)
}

/// Run k0sctl while the caller already owns the shared cluster-operation lock.
pub(crate) fn apply_locked(operation_lock: &ClusterOperationLock, config: &Path) -> Result<()> {
    operation_lock.ensure_for(config)?;

    // A GPU node in the native inventory implies exactly one owner for the
    // NVIDIA device-plugin Helm release. Ensure that release exists even when
    // the operator added the GPU node directly to k0sctl.yaml rather than via
    // `klab node add`.
    crate::config::ensure_nvidia_device_plugin_locked(operation_lock, config)?;

    let binary = ensure_k0sctl()?;
    let cluster = ClusterFile::load(config)?;
    let has_nvidia = cluster
        .hosts
        .iter()
        .any(|host| host.accelerator.as_deref() == Some("nvidia"));
    let gateway_api_missing =
        cluster.gateway_api_enabled && !gateway_api_crds_exist(config, &cluster)?;

    // NVIDIA's device-plugin chart sets runtimeClassName=nvidia. Kubernetes
    // rejects creation of its DaemonSet pod until that RuntimeClass exists.
    // On a fresh cluster (or an interrupted first GPU install), apply a
    // temporary k0sctl config without the device-plugin chart, wait for the
    // API and Cilium, create RuntimeClass, then apply the operator's original
    // configuration. Existing healthy NVIDIA clusters skip this staging path.
    let nvidia_runtime_class_missing =
        has_nvidia && !nvidia_runtime_class_exists(config, &cluster)?;
    let needs_staging = gateway_api_missing || nvidia_runtime_class_missing;

    if needs_staging {
        let staged_contents =
            staging_k0sctl_config(config, gateway_api_missing, nvidia_runtime_class_missing)?;
        let staged_cluster = ClusterFile::parse(&staged_contents)
            .context("temporary k0sctl staging configuration failed native validation")?;
        if gateway_api_missing && staged_cluster.gateway_api_enabled {
            bail!("temporary Gateway API staging configuration did not disable gatewayAPI.enabled");
        }
        if nvidia_runtime_class_missing
            && staged_cluster
                .hosts
                .iter()
                .any(|host| host.accelerator.as_deref() == Some("nvidia"))
        {
            let staged_raw: YamlValue = serde_yaml::from_str(&staged_contents)
                .context("parsing staged NVIDIA device-plugin configuration")?;
            if staged_raw
                .get("spec")
                .and_then(|v| v.get("k0s"))
                .and_then(|v| v.get("config"))
                .and_then(|v| v.get("spec"))
                .and_then(|v| v.get("extensions"))
                .and_then(|v| v.get("helm"))
                .and_then(|v| v.get("charts"))
                .and_then(YamlValue::as_sequence)
                .is_some_and(|charts| {
                    charts.iter().any(|chart| {
                        chart.get("chartname").and_then(YamlValue::as_str)
                            == Some("klab-nvdp/nvidia-device-plugin")
                    })
                })
            {
                bail!(
                    "temporary NVIDIA staging configuration still contains the device-plugin chart"
                );
            }
        }
        let staged = StagedK0sctlConfig::create(config, &staged_contents)?;
        run_k0sctl_apply(&binary, staged.path())?;

        let kubeconfig = export_kubeconfig(config, &cluster)?;
        let kubectl = tooling::ensure_kubectl(&cluster.kubernetes_version)?;
        wait_for_api_server(&kubectl, &kubeconfig, Duration::from_secs(300))?;
        wait_for_daemonset(
            &kubectl,
            &kubeconfig,
            "kube-system",
            "cilium",
            Duration::from_secs(300),
        )?;

        if gateway_api_missing {
            install_gateway_api_crds(&kubectl, &kubeconfig)?;
        }
        if nvidia_runtime_class_missing {
            apply_nvidia_runtime_class(&kubectl, &kubeconfig)?;
        }

        // Apply the full desired config only after all cluster-scoped APIs
        // required by its Helm extensions are available.
        run_k0sctl_apply(&binary, config)?;
    } else {
        run_k0sctl_apply(&binary, config)?;
    }

    // k0sctl uploads configured files as root. Normalize owner/mode after the
    // upload as well as in ExecStartPre, so applying an existing cluster also
    // repairs the kube-apiserver's access to audit/encryption configuration.
    reconcile_controller_security_files(&cluster)
}

pub(crate) fn run_k0sctl_apply(binary: &Path, config: &Path) -> Result<()> {
    // Render a temporary native k0sctl document that repairs the known
    // controller file-upload destinations and the API-server audit-log path.
    // The operator's source YAML (and its comments) remains untouched.
    let normalized = normalize_controller_security_files(config)?;
    let staged = StagedK0sctlConfig::create(config, &normalized)?;
    let (working_directory, config_name) = config_location(staged.path())?;
    let status = Command::new(binary)
        .current_dir(&working_directory)
        .args(apply_arguments(&config_name))
        .status()
        .with_context(|| format!("starting managed k0sctl at {}", binary.display()))?;
    if !status.success() {
        bail!("k0sctl apply failed with {status}; the native config was retained so you can inspect it and retry");
    }
    Ok(())
}

/// Check an already-running cluster before deciding whether a staged Gateway
/// API bootstrap is required. A missing/unreachable cluster is treated as a
/// fresh bootstrap; the subsequent staged apply will report real failures.
fn gateway_api_crds_exist(config: &Path, cluster: &ClusterFile) -> Result<bool> {
    let kubeconfig = match export_kubeconfig(config, cluster) {
        Ok(path) => path,
        Err(error) => {
            tracing::debug!(%error, "no usable existing kubeconfig; Gateway API bootstrap will use staged Cilium configuration");
            return Ok(false);
        }
    };
    let kubectl = tooling::ensure_kubectl(&cluster.kubernetes_version)?;
    gateway_api_crds_exist_with(&kubectl, &kubeconfig)
}

fn gateway_api_crds_exist_with(kubectl: &Path, kubeconfig: &Path) -> Result<bool> {
    let output = Command::new(kubectl)
        .args([
            "get",
            "crd",
            "-o",
            "custom-columns=:metadata.name",
            "--no-headers",
        ])
        .env("KUBECONFIG", kubeconfig)
        .output()
        .context("checking whether Gateway API CRDs already exist")?;
    if !output.status.success() {
        tracing::debug!(stderr = %String::from_utf8_lossy(&output.stderr), "Kubernetes API is not queryable while checking Gateway API CRDs");
        return Ok(false);
    }
    let output_text = String::from_utf8_lossy(&output.stdout);
    Ok(gateway_api_crds_present(&output_text))
}

fn gateway_api_crds_present(listing: &str) -> bool {
    let existing: std::collections::HashSet<&str> = listing
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    GATEWAY_API_CRDS.iter().all(|crd| existing.contains(crd))
}

/// Make a temporary k0sctl document that disables features whose cluster-wide
/// prerequisites must exist before their Helm releases can create workloads.
/// This affects only the throw-away render; the operator's YAML remains intact.
fn staging_k0sctl_config(
    config: &Path,
    disable_gateway_api: bool,
    disable_nvidia_device_plugin: bool,
) -> Result<String> {
    let source = fs::read_to_string(config)
        .with_context(|| format!("reading native k0sctl config {}", config.display()))?;
    let mut document: YamlValue =
        serde_yaml::from_str(&source).context("parsing native k0sctl YAML for staged bootstrap")?;
    let charts = document
        .get_mut("spec")
        .and_then(|value| value.get_mut("k0s"))
        .and_then(|value| value.get_mut("config"))
        .and_then(|value| value.get_mut("spec"))
        .and_then(|value| value.get_mut("extensions"))
        .and_then(|value| value.get_mut("helm"))
        .and_then(|value| value.get_mut("charts"))
        .and_then(YamlValue::as_sequence_mut)
        .context("native k0sctl Helm charts must be a sequence")?;

    if disable_gateway_api {
        let cilium = charts
            .iter_mut()
            .find(|chart| {
                chart.get("chartname").and_then(YamlValue::as_str) == Some("cilium/cilium")
            })
            .context("native k0sctl configuration does not contain cilium/cilium")?;
        let values_text = cilium
            .get("values")
            .and_then(YamlValue::as_str)
            .context("Cilium chart must have an embedded values block")?;
        let mut values: YamlValue = serde_yaml::from_str(values_text)
            .context("parsing embedded Cilium values for Gateway API staging")?;
        let root = values
            .as_mapping_mut()
            .context("Cilium values must be a YAML mapping")?;
        let gateway_key = YamlValue::String("gatewayAPI".to_owned());
        let gateway = root
            .entry(gateway_key)
            .or_insert_with(|| YamlValue::Mapping(serde_yaml::Mapping::new()));
        let gateway_mapping = gateway
            .as_mapping_mut()
            .context("Cilium gatewayAPI values must be a YAML mapping")?;
        gateway_mapping.insert(
            YamlValue::String("enabled".to_owned()),
            YamlValue::Bool(false),
        );
        let staged_values =
            serde_yaml::to_string(&values).context("serializing staged Cilium values")?;
        let cilium_mapping = cilium
            .as_mapping_mut()
            .context("Cilium chart entry must be a YAML mapping")?;
        cilium_mapping.insert(
            YamlValue::String("values".to_owned()),
            YamlValue::String(staged_values),
        );
    }

    if disable_nvidia_device_plugin {
        let original_len = charts.len();
        charts.retain(|chart| {
            chart.get("chartname").and_then(YamlValue::as_str)
                != Some("klab-nvdp/nvidia-device-plugin")
        });
        if charts.len() == original_len {
            bail!("NVIDIA hosts are declared but the klab-owned NVIDIA device-plugin chart is missing from the native config");
        }
    }

    serde_yaml::to_string(&document).context("serializing temporary native k0sctl configuration")
}

/// Compatibility helper retained for the Gateway API staging unit tests.
#[cfg(test)]
fn disable_gateway_api_for_staging(config: &Path) -> Result<String> {
    staging_k0sctl_config(config, true, false)
}

/// Return true only when an existing API server confirms the NVIDIA
/// RuntimeClass. Unreachable/new clusters are treated as missing and take the
/// staged-install path; a failed discovery never results in a false success.
fn nvidia_runtime_class_exists(config: &Path, cluster: &ClusterFile) -> Result<bool> {
    let kubeconfig = match export_kubeconfig(config, cluster) {
        Ok(path) => path,
        Err(error) => {
            tracing::debug!(%error, "no usable kubeconfig yet; NVIDIA RuntimeClass will be created during staged bootstrap");
            return Ok(false);
        }
    };
    let kubectl = tooling::ensure_kubectl(&cluster.kubernetes_version)?;
    let output = Command::new(&kubectl)
        .args(["get", "runtimeclass", "nvidia", "-o", "json"])
        .env("KUBECONFIG", &kubeconfig)
        .output()
        .context("checking whether the NVIDIA RuntimeClass already exists")?;
    if !output.status.success() {
        tracing::debug!(stderr = %String::from_utf8_lossy(&output.stderr), "NVIDIA RuntimeClass check failed; staging its creation before the device-plugin chart");
        return Ok(false);
    }
    let runtime_class: JsonValue = serde_json::from_slice(&output.stdout)
        .context("parsing the existing NVIDIA RuntimeClass")?;
    Ok(runtime_class.get("handler").and_then(JsonValue::as_str) == Some("nvidia"))
}

pub(crate) struct StagedK0sctlConfig {
    path: PathBuf,
}

impl StagedK0sctlConfig {
    pub(crate) fn create(original: &Path, contents: &str) -> Result<Self> {
        let parent = original
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = parent.join(format!(
            ".k0sctl-klab-stage-{}-{timestamp}.yaml",
            std::process::id()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let write_result = (|| -> Result<()> {
            let mut file = options.open(&path).with_context(|| {
                format!("creating temporary staged k0sctl config {}", path.display())
            })?;
            file.write_all(contents.as_bytes())
                .context("writing staged k0sctl config")?;
            file.sync_all().context("syncing staged k0sctl config")?;
            Ok(())
        })();
        if write_result.is_err() {
            let _ = fs::remove_file(&path);
        }
        write_result?;
        Ok(Self { path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagedK0sctlConfig {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_file(&self.path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                tracing::warn!(path = %self.path.display(), %error, "could not remove temporary staged k0sctl config");
            }
        }
    }
}

fn reconcile_controller_security_files(cluster: &ClusterFile) -> Result<()> {
    let audit_log_configured = cluster
        .raw
        .get("spec")
        .and_then(|value| value.get("k0s"))
        .and_then(|value| value.get("config"))
        .and_then(|value| value.get("spec"))
        .and_then(|value| value.get("api"))
        .and_then(|value| value.get("extraArgs"))
        .and_then(|value| value.get("audit-log-path"))
        .and_then(YamlValue::as_str)
        .is_some();

    for host in &cluster.hosts {
        if host.role != "controller" && host.role != "controller+worker" {
            continue;
        }
        let required_files = controller_security_file_names(host);
        if required_files.is_empty() && !audit_log_configured {
            continue;
        }

        let mut script = String::from(
            "#!/usr/bin/env bash\nset -Eeuo pipefail\nAPI_USER=kube-apiserver\nAPI_DIR=/etc/k0s\n",
        );
        script.push_str(
            "if ! getent passwd \"$API_USER\" >/dev/null 2>&1; then echo \"kube-apiserver account is missing after k0sctl apply\" >&2; exit 1; fi\nAPI_GROUP=$(id -gn \"$API_USER\")\n",
        );
        for filename in &required_files {
            script.push_str(&format!(
                "FILE=\"$API_DIR/{filename}\"\nif [[ ! -s \"$FILE\" ]]; then echo \"required API-server security file is missing: $FILE\" >&2; exit 1; fi\nchown \"$API_USER:$API_GROUP\" \"$FILE\"\nchmod 0400 \"$FILE\"\n"
            ));
        }
        if audit_log_configured {
            script.push_str(
                "install -d -o \"$API_USER\" -g \"$API_GROUP\" -m 0750 /var/log/k0s\nif [[ -e /var/log/k0s/audit.log ]]; then chown \"$API_USER:$API_GROUP\" /var/log/k0s/audit.log; chmod 0600 /var/log/k0s/audit.log; fi\n",
            );
        }

        let target = SshTarget {
            address: host.ssh_address.clone(),
            user: host.ssh_user.clone(),
            port: host.ssh_port,
            identity: host
                .identity
                .as_ref()
                .map(|path| expand_home(Path::new(path))),
            accept_new_host_keys: false,
            connect_timeout: 10,
        };
        run_remote_script(&target, &script, true).with_context(|| {
            format!(
                "reconciling kube-apiserver security-file ownership on controller {}",
                host.private_address
            )
        })?;
    }
    Ok(())
}

fn controller_security_file_names(host: &K0sHost) -> Vec<&'static str> {
    let mut names = Vec::new();
    for file in &host.files {
        for candidate in [
            file.get("src").and_then(YamlValue::as_str),
            file.get("dst").and_then(YamlValue::as_str),
        ]
        .into_iter()
        .flatten()
        {
            let path = candidate.split('?').next().unwrap_or(candidate);
            let filename = Path::new(path).file_name().and_then(|value| value.to_str());
            match filename {
                Some("audit-policy.yaml") if !names.contains(&"audit-policy.yaml") => {
                    names.push("audit-policy.yaml");
                }
                Some("encryption-config.yaml") if !names.contains(&"encryption-config.yaml") => {
                    names.push("encryption-config.yaml");
                }
                _ => {}
            }
        }
    }
    names
}

/// k0sctl resolves local `spec.hosts[*].files[].src` paths from its working
/// directory. Always run it from the directory containing the selected native
/// config, even when the operator invokes klab from elsewhere.
fn config_location(config: &Path) -> Result<(PathBuf, PathBuf)> {
    let requested = if config.is_absolute() {
        config.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolving the operator working directory")?
            .join(config)
    };
    let absolute = requested
        .canonicalize()
        .with_context(|| format!("resolving native k0sctl config {}", requested.display()))?;
    let directory = absolute
        .parent()
        .context("native k0sctl config has no parent directory")?
        .to_path_buf();
    let filename = absolute
        .file_name()
        .context("native k0sctl config has no filename")?;
    Ok((directory, PathBuf::from(filename)))
}

/// Prepare a throw-away k0sctl render that always uploads API-server
/// security files to the paths referenced by the k0s flags. The remote
/// ExecStartPre helper fixes ownership once k0s has created the service user.
fn normalize_controller_security_files(config: &Path) -> Result<String> {
    let source = fs::read_to_string(config)
        .with_context(|| format!("reading native k0sctl config {}", config.display()))?;
    let mut document: YamlValue = serde_yaml::from_str(&source)
        .context("parsing native k0sctl YAML for managed security-file rendering")?;

    let hosts = document
        .get_mut("spec")
        .and_then(|value| value.get_mut("hosts"))
        .and_then(YamlValue::as_sequence_mut)
        .context("native k0sctl spec.hosts must be a sequence")?;
    for (host_index, host) in hosts.iter_mut().enumerate() {
        let role = host
            .get("role")
            .and_then(YamlValue::as_str)
            .with_context(|| format!("spec.hosts[{host_index}].role is required"))?;
        if role != "controller" && role != "controller+worker" {
            continue;
        }
        let Some(files_value) = host.get_mut("files") else {
            continue;
        };
        let files = files_value
            .as_sequence_mut()
            .with_context(|| format!("spec.hosts[{host_index}].files must be a sequence"))?;
        for (file_index, file) in files.iter_mut().enumerate() {
            let mapping = file.as_mapping_mut().with_context(|| {
                format!("spec.hosts[{host_index}].files[{file_index}] must be a mapping")
            })?;
            let source = mapping
                .get(YamlValue::String("src".to_owned()))
                .and_then(YamlValue::as_str);
            let destination = mapping
                .get(YamlValue::String("dst".to_owned()))
                .and_then(YamlValue::as_str);
            let filename = [source, destination]
                .into_iter()
                .flatten()
                .filter_map(|candidate| {
                    let path_part = candidate.split('?').next().unwrap_or(candidate);
                    Path::new(path_part)
                        .file_name()
                        .and_then(|value| value.to_str())
                })
                .find(|name| matches!(*name, "audit-policy.yaml" | "encryption-config.yaml"))
                .unwrap_or_default()
                .to_owned();
            if matches!(
                filename.as_str(),
                "audit-policy.yaml" | "encryption-config.yaml"
            ) {
                // `dst` is the complete remote path in k0sctl; it is not
                // joined with `dstDir` when both are present.
                mapping.remove(YamlValue::String("dstDir".to_owned()));
                mapping.insert(
                    YamlValue::String("dst".to_owned()),
                    YamlValue::String(format!("/etc/k0s/{filename}")),
                );
                // k0sctl uploads controller files before the dedicated
                // kube-apiserver account exists. Never ask it to chown to a
                // not-yet-created user: the controller ExecStartPre helper
                // applies ownership after k0s creates that account.
                mapping.remove(YamlValue::String("user".to_owned()));
                mapping.remove(YamlValue::String("group".to_owned()));
                mapping.insert(
                    YamlValue::String("perm".to_owned()),
                    YamlValue::Number(256u64.into()), // 0400
                );
            }
        }
    }

    // The kube-apiserver runs as its own unprivileged account. /var/lib/k0s
    // is root-owned on standard installs, so use a dedicated writable log
    // directory and provision its ownership in a controller ExecStartPre.
    let extra_args = document
        .get_mut("spec")
        .and_then(|value| value.get_mut("k0s"))
        .and_then(|value| value.get_mut("config"))
        .and_then(|value| value.get_mut("spec"))
        .and_then(|value| value.get_mut("api"))
        .and_then(|value| value.get_mut("extraArgs"));
    if let Some(extra_args) = extra_args {
        if let Some(mapping) = extra_args.as_mapping_mut() {
            let audit_key = YamlValue::String("audit-log-path".to_owned());
            if mapping.contains_key(&audit_key) {
                mapping.insert(
                    audit_key,
                    YamlValue::String("/var/log/k0s/audit.log".to_owned()),
                );
            }
        } else {
            bail!("spec.k0s.config.spec.api.extraArgs must be a mapping when configured");
        }
    }

    serde_yaml::to_string(&document)
        .context("serializing managed native k0sctl security-file configuration")
}

fn apply_arguments(config: &Path) -> Vec<std::ffi::OsString> {
    vec![
        "apply".into(),
        "--config".into(),
        config.as_os_str().to_owned(),
        "--no-wait".into(),
    ]
}

/// Verify the cluster. When `new_node` is given, its smoke pods are pinned to
/// it, so that success proves the new node itself can do its job.
pub(crate) fn verify_cluster_after_apply(config: &Path, new_node: Option<&NewHost>) -> Result<()> {
    let cluster = ClusterFile::load_existing(config)?;
    let kubeconfig = export_kubeconfig(config, &cluster)?;
    let kubectl = tooling::ensure_kubectl(&cluster.kubernetes_version)?;

    // --no-wait is required for a custom CNI. Wait for the API server itself,
    // and reconcile RuntimeClass as an idempotent post-apply safety check.
    wait_for_api_server(&kubectl, &kubeconfig, Duration::from_secs(300))?;
    let gateway_api_crds_missing =
        cluster.gateway_api_enabled && !gateway_api_crds_exist_with(&kubectl, &kubeconfig)?;
    if gateway_api_crds_missing {
        install_gateway_api_crds(&kubectl, &kubeconfig)?;
    }
    let has_nvidia = cluster
        .hosts
        .iter()
        .any(|host| host.accelerator.as_deref() == Some("nvidia"));
    if has_nvidia {
        apply_nvidia_runtime_class(&kubectl, &kubeconfig)?;
    }

    wait_for_daemonset(
        &kubectl,
        &kubeconfig,
        "kube-system",
        "cilium",
        Duration::from_secs(300),
    )?;
    if cluster.gateway_api_enabled {
        ensure_operator_uses_gateway_settings(&kubectl, &kubeconfig)?;
    }
    let cilium_status = Command::new(&kubectl)
        .args([
            "-n",
            "kube-system",
            "rollout",
            "status",
            "daemonset/cilium",
            "--timeout=300s",
        ])
        .env("KUBECONFIG", &kubeconfig)
        .status()
        .context("checking Cilium DaemonSet readiness")?;
    if !cilium_status.success() {
        bail!("Cilium did not become ready; inspect `kubectl -n kube-system get pods -o wide` and Cilium agent logs");
    }
    if gateway_api_crds_missing {
        wait_for_deployment(
            &kubectl,
            &kubeconfig,
            "kube-system",
            "cilium-operator",
            Duration::from_secs(300),
        )?;
        restart_cilium_operator(&kubectl, &kubeconfig)?;
    } else if cluster.gateway_api_enabled {
        // The staged apply installed CRDs first; the final k0sctl apply then
        // enabled Gateway API in Cilium's Helm values. Wait for that rollout.
        wait_for_deployment(
            &kubectl,
            &kubeconfig,
            "kube-system",
            "cilium-operator",
            Duration::from_secs(300),
        )?;
        let rollout = Command::new(&kubectl)
            .args([
                "-n",
                "kube-system",
                "rollout",
                "status",
                "deployment/cilium-operator",
                "--timeout=300s",
            ])
            .env("KUBECONFIG", &kubeconfig)
            .status()
            .context("waiting for Cilium operator with Gateway API enabled")?;
        if !rollout.success() {
            bail!("cilium-operator did not become ready with Gateway API enabled");
        }
    }

    // `kubectl wait --all` fails at once while no node has registered yet, which
    // is normal for a moment on a new cluster.
    wait_for_first_node(&kubectl, &kubeconfig, Duration::from_secs(300))?;

    let node_status = Command::new(&kubectl)
        .args([
            "wait",
            "--for=condition=Ready",
            "nodes",
            "--all",
            "--timeout=300s",
        ])
        .env("KUBECONFIG", &kubeconfig)
        .status()
        .context("waiting for Kubernetes nodes to become Ready")?;
    if !node_status.success() {
        bail!("one or more Kubernetes nodes did not become Ready within five minutes");
    }

    let cpu_node = new_node
        .filter(|host| host.role != "controller" && !host.gpu_only)
        .map(|host| host.hostname.as_str());
    let gpu_node = new_node
        .filter(|host| host.accelerator.as_deref() == Some("nvidia"))
        .map(|host| host.hostname.as_str());
    if cluster.hosts.iter().any(|host| host.runs_general_workloads) {
        verify_cpu_scheduling(&kubectl, &kubeconfig, cpu_node)?;
    } else {
        println!("Skipping CPU workload smoke test: no declared node accepts ordinary workloads.");
    }
    if has_nvidia {
        wait_for_daemonset(
            &kubectl,
            &kubeconfig,
            "nvidia-device-plugin",
            "klab-nvidia-device-plugin",
            Duration::from_secs(240),
        )?;
        wait_for_nvidia_allocatable(&kubectl, &kubeconfig, Duration::from_secs(240))?;
        verify_nvidia_cdi_workload(&kubectl, &kubeconfig, gpu_node)?;
    }

    println!("\nCluster health validation:");
    run_kubectl(&kubectl, &kubeconfig, &["get", "nodes", "-o", "wide"])?;
    println!("Cilium is Ready; all Kubernetes nodes are Ready.");
    if has_nvidia {
        println!("NVIDIA device plugin registered nvidia.com/gpu resources.");
    }
    Ok(())
}

fn apply_smoke_pod(kubectl: &Path, kubeconfig: &Path, manifest: &str) -> Result<()> {
    let mut child = Command::new(kubectl)
        .args(["apply", "-f", "-"])
        .env("KUBECONFIG", kubeconfig)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("starting kubectl to apply the node scheduling smoke pod")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(manifest.as_bytes())
            .context("writing scheduling smoke pod manifest")?;
    }
    let output = child
        .wait_with_output()
        .context("waiting for smoke pod apply")?;
    if !output.status.success() {
        bail!(
            "applying scheduling smoke pod failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

fn delete_smoke_pod(kubectl: &Path, kubeconfig: &Path, name: &str) {
    let _ = Command::new(kubectl)
        .args([
            "-n",
            "kube-system",
            "delete",
            "pod",
            name,
            "--ignore-not-found=true",
            "--wait=true",
            "--timeout=30s",
        ])
        .env("KUBECONFIG", kubeconfig)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

const SMOKE_LOGS_TIMEOUT: Duration = Duration::from_secs(90);

fn wait_for_smoke_pod(
    kubectl: &Path,
    kubeconfig: &Path,
    name: &str,
    condition: &str,
    timeout: Duration,
) -> Result<String> {
    let wait_for = format!("--for={condition}");
    let pod_arg = format!("pod/{name}");
    let timeout_arg = format!("--timeout={}s", timeout.as_secs());
    let output = Command::new(kubectl)
        .args([
            "-n",
            "kube-system",
            "wait",
            wait_for.as_str(),
            pod_arg.as_str(),
            timeout_arg.as_str(),
        ])
        .env("KUBECONFIG", kubeconfig)
        .output()
        .with_context(|| format!("waiting for scheduling smoke pod {name}"))?;
    if !output.status.success() {
        let logs = Command::new(kubectl)
            .args(["-n", "kube-system", "logs", name, "--all-containers=true"])
            .env("KUBECONFIG", kubeconfig)
            .output()
            .ok()
            .map(|value| String::from_utf8_lossy(&value.stdout).trim().to_owned())
            .unwrap_or_default();
        let description = Command::new(kubectl)
            .args(["-n", "kube-system", "describe", "pod", name])
            .env("KUBECONFIG", kubeconfig)
            .output()
            .ok()
            .map(|value| String::from_utf8_lossy(&value.stdout).to_string())
            .unwrap_or_default();
        bail!(
            "scheduling smoke pod {name} did not reach {condition}: {}; logs: {}; pod details: {}",
            String::from_utf8_lossy(&output.stderr).trim(),
            logs,
            description
        );
    }
    // Logs travel through the konnectivity agent, which can connect a little
    // after the node turns Ready ("No agent available").
    let deadline = Instant::now() + SMOKE_LOGS_TIMEOUT;
    loop {
        let logs = Command::new(kubectl)
            .args(["-n", "kube-system", "logs", name, "--all-containers=true"])
            .env("KUBECONFIG", kubeconfig)
            .output()
            .context("reading scheduling smoke pod output")?;
        if logs.status.success() {
            return Ok(String::from_utf8_lossy(&logs.stdout).trim().to_owned());
        }
        if Instant::now() >= deadline {
            bail!(
                "reading logs from scheduling smoke pod {name} failed: {}",
                String::from_utf8_lossy(&logs.stderr).trim()
            );
        }
        thread::sleep(Duration::from_secs(3));
    }
}

/// Restrict a smoke pod to one node through the scheduler, so taints and
/// resource limits still apply (unlike `nodeName`, which bypasses it).
fn pin_to_node(manifest: &str, node: Option<&str>) -> Result<String> {
    let Some(node) = node else {
        return Ok(manifest.to_owned());
    };
    let mut pod: YamlValue = serde_yaml::from_str(manifest).context("parsing smoke pod")?;
    pod.get_mut("spec")
        .and_then(YamlValue::as_mapping_mut)
        .context("smoke pod has no spec")?
        .entry(YamlValue::String("nodeSelector".to_owned()))
        .or_insert_with(|| YamlValue::Mapping(serde_yaml::Mapping::new()))
        .as_mapping_mut()
        .context("smoke pod nodeSelector must be a mapping")?
        .insert(
            YamlValue::String("kubernetes.io/hostname".to_owned()),
            YamlValue::String(node.to_owned()),
        );
    serde_yaml::to_string(&pod).context("serializing smoke pod")
}

const CPU_SMOKE_MANIFEST: &str = r#"apiVersion: v1
kind: Pod
metadata:
  name: klab-cpu-scheduling-smoke
  namespace: kube-system
  labels:
    app.kubernetes.io/managed-by: klab
    klab.io/smoke-test: cpu
spec:
  restartPolicy: Never
  containers:
    - name: smoke
      image: registry.k8s.io/pause:3.10
      imagePullPolicy: IfNotPresent
"#;

fn verify_cpu_scheduling(kubectl: &Path, kubeconfig: &Path, node: Option<&str>) -> Result<()> {
    const NAME: &str = "klab-cpu-scheduling-smoke";
    let manifest = pin_to_node(CPU_SMOKE_MANIFEST, node)?;
    delete_smoke_pod(kubectl, kubeconfig, NAME);
    apply_smoke_pod(kubectl, kubeconfig, &manifest)?;
    let result = wait_for_smoke_pod(
        kubectl,
        kubeconfig,
        NAME,
        "condition=Ready",
        Duration::from_secs(180),
    );
    delete_smoke_pod(kubectl, kubeconfig, NAME);
    result.map(|_| {
        println!(
            "CPU scheduling smoke test passed on {}.",
            node.unwrap_or("a worker-capable node")
        )
    })
}

const NVIDIA_CDI_SMOKE_MANIFEST: &str = r#"apiVersion: v1
kind: Pod
metadata:
  name: klab-nvidia-cdi-smoke
  namespace: kube-system
  labels:
    app.kubernetes.io/managed-by: klab
    klab.io/smoke-test: nvidia-cdi
spec:
  restartPolicy: Never
  runtimeClassName: nvidia
  nodeSelector:
    nvidia.com/gpu.present: "true"
  containers:
    - name: smoke
      image: nvcr.io/nvidia/cuda:12.8.1-base-ubuntu24.04
      imagePullPolicy: IfNotPresent
      command: ["nvidia-smi", "-L"]
      resources:
        limits:
          nvidia.com/gpu: 1
"#;

fn verify_nvidia_cdi_workload(kubectl: &Path, kubeconfig: &Path, node: Option<&str>) -> Result<()> {
    const NAME: &str = "klab-nvidia-cdi-smoke";
    let manifest = pin_to_node(NVIDIA_CDI_SMOKE_MANIFEST, node)?;
    delete_smoke_pod(kubectl, kubeconfig, NAME);
    apply_smoke_pod(kubectl, kubeconfig, &manifest)?;
    let result = wait_for_smoke_pod(
        kubectl,
        kubeconfig,
        NAME,
        "jsonpath={.status.phase}=Succeeded",
        Duration::from_secs(300),
    );
    delete_smoke_pod(kubectl, kubeconfig, NAME);
    let logs = result?;
    if !logs.contains("GPU") && !logs.contains("NVIDIA") {
        bail!("NVIDIA CDI smoke workload completed but did not report a GPU: {logs}");
    }
    println!("NVIDIA CDI workload smoke test passed: {logs}");
    Ok(())
}

fn wait_for_deployment(
    kubectl: &Path,
    kubeconfig: &Path,
    namespace: &str,
    name: &str,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let output = Command::new(kubectl)
            .args(["-n", namespace, "get", "deployment", name, "-o", "name"])
            .env("KUBECONFIG", kubeconfig)
            .output()
            .with_context(|| format!("waiting for Deployment {namespace}/{name} to be created"))?;
        if output.status.success() && !output.stdout.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "Deployment {namespace}/{name} was not created within {timeout:?}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        thread::sleep(Duration::from_secs(3));
    }
}

fn wait_for_first_node(kubectl: &Path, kubeconfig: &Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let output = Command::new(kubectl)
            .args(["get", "nodes", "-o", "name"])
            .env("KUBECONFIG", kubeconfig)
            .output()
            .context("waiting for the first Kubernetes node to register")?;
        if output.status.success() && !output.stdout.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "no Kubernetes node registered within {timeout:?}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        thread::sleep(Duration::from_secs(3));
    }
}

fn install_gateway_api_crds(kubectl: &Path, kubeconfig: &Path) -> Result<()> {
    tracing::info!(
        version = GATEWAY_API_VERSION,
        "ensuring Gateway API CRDs required by Cilium"
    );
    let arguments = gateway_api_apply_arguments();
    let output = Command::new(kubectl)
        .args(arguments)
        .env("KUBECONFIG", kubeconfig)
        .output()
        .context("installing Gateway API CRDs")?;
    if !output.status.success() {
        bail!(
            "Gateway API {GATEWAY_API_VERSION} CRD installation failed: {}; Cilium Gateway API remains unavailable",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    for crd in GATEWAY_API_CRDS {
        let argument = format!("crd/{crd}");
        let status = Command::new(kubectl)
            .args([
                "wait",
                "--for=condition=Established",
                &argument,
                "--timeout=120s",
            ])
            .env("KUBECONFIG", kubeconfig)
            .status()
            .with_context(|| format!("waiting for Gateway API CRD {crd}"))?;
        if !status.success() {
            bail!("Gateway API CRD {crd} did not become Established");
        }
    }
    Ok(())
}

/// The operator reads its settings only when it starts, and creates this CRD only
/// with the Gateway API enabled. An operator that started with the staged settings
/// leaves every agent waiting for the CRD, so restart it before waiting for them.
fn ensure_operator_uses_gateway_settings(kubectl: &Path, kubeconfig: &Path) -> Result<()> {
    let get = |arguments: &[&str]| -> Result<String> {
        let output = Command::new(kubectl)
            .args(arguments)
            .env("KUBECONFIG", kubeconfig)
            .output()
            .context("reading Cilium's Gateway API state")?;
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    };
    let wait_until = |seconds: u64, arguments: &[&str], expected: &str| -> Result<bool> {
        let deadline = Instant::now() + Duration::from_secs(seconds);
        loop {
            if get(arguments)? == expected {
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
            thread::sleep(Duration::from_secs(3));
        }
    };
    let settings = [
        "-n",
        "kube-system",
        "get",
        "configmap/cilium-config",
        "-o",
        "jsonpath={.data.enable-gateway-api}",
    ];
    if !wait_until(300, &settings, "true")? {
        bail!("Cilium's Helm release did not enable the Gateway API within 5 minutes");
    }
    let crd = "ciliumenvoyconfigs.cilium.io";
    let definition = ["get", "crd", crd, "-o", "jsonpath={.metadata.name}"];
    if wait_until(30, &definition, crd)? {
        return Ok(());
    }
    tracing::info!("restarting cilium-operator so that it uses the Gateway API settings");
    restart_cilium_operator(kubectl, kubeconfig)
}

fn restart_cilium_operator(kubectl: &Path, kubeconfig: &Path) -> Result<()> {
    let restart = Command::new(kubectl)
        .args([
            "-n",
            "kube-system",
            "rollout",
            "restart",
            "deployment/cilium-operator",
        ])
        .env("KUBECONFIG", kubeconfig)
        .status()
        .context("restarting Cilium operator after Gateway API CRDs are installed")?;
    if !restart.success() {
        bail!("could not restart cilium-operator after Gateway API CRD installation");
    }
    let rollout = Command::new(kubectl)
        .args([
            "-n",
            "kube-system",
            "rollout",
            "status",
            "deployment/cilium-operator",
            "--timeout=300s",
        ])
        .env("KUBECONFIG", kubeconfig)
        .status()
        .context("waiting for Cilium operator after Gateway API CRD installation")?;
    if !rollout.success() {
        bail!("cilium-operator did not become ready after Gateway API CRD installation");
    }
    Ok(())
}

fn gateway_api_apply_arguments() -> [&'static str; 5] {
    [
        "apply",
        "--server-side",
        "--force-conflicts",
        "-f",
        GATEWAY_API_CRD_BUNDLE,
    ]
}

pub(crate) fn wait_for_api_server(
    kubectl: &Path,
    kubeconfig: &Path,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut last_error = String::from("API server has not answered /readyz yet");
    loop {
        let output = Command::new(kubectl)
            .args(["get", "--raw=/readyz"])
            .env("KUBECONFIG", kubeconfig)
            .output()
            .context("checking Kubernetes API server readiness")?;
        if output.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        if !stderr.is_empty() {
            last_error = stderr;
        }
        if Instant::now() >= deadline {
            bail!("Kubernetes API server did not become ready within {timeout:?}: {last_error}");
        }
        thread::sleep(Duration::from_secs(2));
    }
}

fn wait_for_daemonset(
    kubectl: &Path,
    kubeconfig: &Path,
    namespace: &str,
    name: &str,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let output = Command::new(kubectl)
            .args(["-n", namespace, "get", "daemonset", name, "-o", "name"])
            .env("KUBECONFIG", kubeconfig)
            .output()
            .with_context(|| format!("waiting for DaemonSet {namespace}/{name} to be created"))?;
        if output.status.success() && !output.stdout.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!(
                "DaemonSet {namespace}/{name} was not created within {timeout:?}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        thread::sleep(Duration::from_secs(3));
    }
}

/// Fetch the login of the cluster from its controller.
///
/// k0s renews its certificates when it starts. A login fetched in that moment
/// can have the new certificate with the old key, and would never work.
pub(crate) fn export_kubeconfig(config: &Path, cluster: &ClusterFile) -> Result<PathBuf> {
    let kubectl = tooling::ensure_kubectl(&cluster.kubernetes_version)?;
    for _ in 0..30 {
        let kubeconfig = fetch_kubeconfig(config, cluster)?;
        let output = Command::new(&kubectl)
            .args(["get", "--raw", "/version", "--request-timeout=1s"])
            .env("KUBECONFIG", &kubeconfig)
            .stdin(Stdio::null())
            .output()
            .context("trying the login with kubectl")?;
        if !is_torn_login(&String::from_utf8_lossy(&output.stderr)) {
            return Ok(kubeconfig);
        }
        tracing::debug!("the key and the certificate of the login do not match yet");
        thread::sleep(Duration::from_secs(1));
    }
    bail!("the controller keeps giving a login whose key and certificate do not match. Look at its log: sudo journalctl -u k0scontroller")
}

/// What kubectl says before it even contacts the cluster. A cluster that does
/// not answer yet, or refuses the login, is something else.
fn is_torn_login(answer: &str) -> bool {
    answer.contains("error: tls: ") || answer.contains("error: EOF")
}

fn fetch_kubeconfig(config: &Path, cluster: &ClusterFile) -> Result<PathBuf> {
    let binary = ensure_k0sctl()?;
    let (working_directory, config_name) = config_location(config)?;
    let output = Command::new(&binary)
        .current_dir(&working_directory)
        .arg("kubeconfig")
        .arg("--config")
        .arg(&config_name)
        .output()
        .with_context(|| format!("exporting kubeconfig with {}", binary.display()))?;
    if !output.status.success() {
        bail!(
            "k0sctl kubeconfig failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    if output.stdout.is_empty() {
        bail!("k0sctl returned an empty kubeconfig; refusing to create an empty credential file");
    }

    let safe_name: String = cluster
        .name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    let directory = crate::config::state_dir(config).join("kubeconfig");
    fs::create_dir_all(&directory).with_context(|| {
        format!(
            "creating private kubeconfig directory {}",
            directory.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    }
    let destination = directory.join(format!("{safe_name}.yaml"));
    let temporary = directory.join(format!(".{safe_name}.{}.tmp", std::process::id()));
    let result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            // Never readable by others, not even while it is being written.
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .with_context(|| format!("creating temporary kubeconfig {}", temporary.display()))?;
        file.write_all(&output.stdout)
            .context("writing kubeconfig")?;
        file.sync_all().context("syncing kubeconfig")?;
        fs::rename(&temporary, &destination)
            .with_context(|| format!("installing kubeconfig {}", destination.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result?;
    Ok(destination)
}

/// Kubernetes merges `scheduling` into every pod that uses the class, so GPU
/// pods reach labelled GPU nodes and tolerate their taint automatically.
const NVIDIA_RUNTIME_CLASS: &str = r#"apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: nvidia
handler: nvidia
scheduling:
  nodeSelector:
    nvidia.com/gpu.present: "true"
  tolerations:
    - key: nvidia.com/gpu
      operator: Exists
      effect: NoSchedule
"#;

fn apply_nvidia_runtime_class(kubectl: &Path, kubeconfig: &Path) -> Result<()> {
    // nvidia-ctk registers the CRI-O runtime handler named `nvidia`. Kubernetes
    // workloads that request the handler use this RuntimeClass. The handler is
    // immutable on existing RuntimeClass objects, so replace a stale object
    // before applying the managed definition. Existing pods are not restarted.
    let existing = Command::new(kubectl)
        .args(["get", "runtimeclass", "nvidia", "-o", "json"])
        .env("KUBECONFIG", kubeconfig)
        .output()
        .context("checking the current NVIDIA RuntimeClass before reconciliation")?;
    if existing.status.success() {
        let current: JsonValue = serde_json::from_slice(&existing.stdout)
            .context("parsing the current NVIDIA RuntimeClass")?;
        if current.get("handler").and_then(JsonValue::as_str) != Some("nvidia") {
            let deleted = Command::new(kubectl)
                .args(["delete", "runtimeclass", "nvidia", "--wait=true"])
                .env("KUBECONFIG", kubeconfig)
                .status()
                .context("removing a stale NVIDIA RuntimeClass handler")?;
            if !deleted.success() {
                bail!("could not remove the stale NVIDIA RuntimeClass before replacing its runtime handler");
            }
        }
    }
    let mut child = Command::new(kubectl)
        .args(["apply", "-f", "-"])
        .env("KUBECONFIG", kubeconfig)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("applying the NVIDIA RuntimeClass")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(NVIDIA_RUNTIME_CLASS.as_bytes())
            .context("sending NVIDIA RuntimeClass manifest")?;
    }
    let output = child
        .wait_with_output()
        .context("waiting for NVIDIA RuntimeClass apply")?;
    if !output.status.success() {
        bail!(
            "applying NVIDIA RuntimeClass failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

fn wait_for_nvidia_allocatable(kubectl: &Path, kubeconfig: &Path, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let output = Command::new(kubectl)
            .args(["get", "nodes", "-o", "json"])
            .env("KUBECONFIG", kubeconfig)
            .output()
            .context("querying Kubernetes GPU allocatable resources")?;
        if output.status.success() {
            let document: JsonValue = serde_json::from_slice(&output.stdout)
                .context("parsing Kubernetes NodeList JSON")?;
            let items = document
                .get("items")
                .and_then(JsonValue::as_array)
                .cloned()
                .unwrap_or_default();
            let mut gpu_nodes = 0usize;
            let mut ready_gpu_nodes = 0usize;
            for node in items {
                let labels = node.pointer("/metadata/labels");
                let is_gpu_node = labels
                    .and_then(|value| value.get("klab.io/accelerator"))
                    .and_then(JsonValue::as_str)
                    == Some("nvidia")
                    || labels
                        .and_then(|value| value.get("nvidia.com/gpu.present"))
                        .and_then(JsonValue::as_str)
                        == Some("true");
                if !is_gpu_node {
                    continue;
                }
                gpu_nodes += 1;
                let capacity = node
                    .pointer("/status/allocatable/nvidia.com~1gpu")
                    .and_then(JsonValue::as_str)
                    .and_then(|value| value.parse::<u64>().ok())
                    .unwrap_or(0);
                if capacity > 0 {
                    ready_gpu_nodes += 1;
                }
            }
            if gpu_nodes > 0 && ready_gpu_nodes == gpu_nodes {
                return Ok(());
            }
        }
        if Instant::now() >= deadline {
            bail!("NVIDIA device plugin did not advertise nvidia.com/gpu on every declared NVIDIA node; check the device-plugin DaemonSet, RuntimeClass `nvidia`, and WSL JIT-CDI logs");
        }
        thread::sleep(Duration::from_secs(5));
    }
}

pub fn validate_local(config: &Path) -> Result<ClusterFile> {
    let cluster = ClusterFile::load(config)?;
    tracing::info!(cluster = %cluster.name, hosts = cluster.hosts.len(), "native k0sctl YAML is valid");
    Ok(cluster)
}

pub fn kubectl_status(config: &Path) -> Result<()> {
    let cluster = ClusterFile::load(config)?;
    let kubeconfig = export_kubeconfig(config, &cluster)?;
    let kubectl = tooling::ensure_kubectl(&cluster.kubernetes_version)?;
    run_kubectl(&kubectl, &kubeconfig, &["get", "nodes", "-o", "wide"])
}

fn run_kubectl(binary: &Path, kubeconfig: &Path, args: &[&str]) -> Result<()> {
    let status = Command::new(binary)
        .args(args)
        .env("KUBECONFIG", kubeconfig)
        .status()
        .with_context(|| format!("starting kubectl at {}", binary.display()))?;
    if !status.success() {
        bail!("kubectl {:?} failed with {status}", args);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn tells_a_torn_login_from_a_silent_cluster() {
        // Real answers of kubectl 1.36.8.
        for torn in [
            "error: tls: private key does not match public key",
            "error: tls: failed to find any PEM data in certificate input",
            "Please enter Username: error: EOF",
        ] {
            assert!(is_torn_login(torn), "{torn}");
        }
        for other in [
            "Unable to connect to the server: context deadline exceeded",
            "Unable to connect to the server: tls: failed to verify certificate: x509: certificate signed by unknown authority",
            "error: You must be logged in to the server (Unauthorized)",
            "",
        ] {
            assert!(!is_torn_login(other), "{other}");
        }
    }

    #[test]
    fn smoke_pods_are_pinned_to_the_new_node_and_keep_other_selectors() {
        assert_eq!(
            pin_to_node(CPU_SMOKE_MANIFEST, None).unwrap(),
            CPU_SMOKE_MANIFEST
        );
        for manifest in [CPU_SMOKE_MANIFEST, NVIDIA_CDI_SMOKE_MANIFEST] {
            let pinned = pin_to_node(manifest, Some("gpu-02")).unwrap();
            let pod: YamlValue = serde_yaml::from_str(&pinned).unwrap();
            let selector = &pod["spec"]["nodeSelector"];
            assert_eq!(selector["kubernetes.io/hostname"].as_str(), Some("gpu-02"));
            assert_eq!(
                selector.get("nvidia.com/gpu.present").is_some(),
                manifest == NVIDIA_CDI_SMOKE_MANIFEST
            );
        }
    }

    #[test]
    fn gpu_smoke_manifest_requires_nvidia_runtime_and_allocatable_resource() {
        let manifest = NVIDIA_CDI_SMOKE_MANIFEST;
        assert!(manifest.contains("runtimeClassName: nvidia"));
        assert!(manifest.contains("nvidia.com/gpu: 1"));
        assert!(manifest.contains("nodeSelector:\n    nvidia.com/gpu.present: \"true\""));
    }

    #[test]
    fn k0sctl_apply_uses_the_shared_cluster_operation_lock() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("k0sctl.yaml");
        fs::write(&config, "kind: Cluster\n").unwrap();

        let _guard =
            ClusterOperationLock::acquire(&config, "hold cluster operation lock in test").unwrap();
        let error = apply(&config).unwrap_err();
        assert!(error.to_string().contains("cluster operation"));
    }

    #[test]
    fn k0sctl_apply_uses_no_wait_for_custom_cni_bootstrap() {
        let arguments = apply_arguments(Path::new("k0sctl.yaml"));
        let rendered: Vec<String> = arguments
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            rendered,
            vec!["apply", "--config", "k0sctl.yaml", "--no-wait"]
        );
    }

    #[test]
    fn controller_security_file_detection_uses_source_or_destination_basename() {
        let host = K0sHost {
            role: "controller".to_owned(),
            hostname: None,
            private_address: "192.0.2.10".to_owned(),
            ssh_address: "192.0.2.10".to_owned(),
            ssh_user: "root".to_owned(),
            ssh_port: 22,
            identity: None,
            accelerator: None,
            runs_general_workloads: true,
            files: serde_yaml::from_str(
                "- name: audit\n  src: ./security/audit-policy.yaml\n- name: encryption\n  dst: encryption-config.yaml\n",
            )
            .unwrap(),
        };
        assert_eq!(
            controller_security_file_names(&host),
            vec!["audit-policy.yaml", "encryption-config.yaml"]
        );
    }

    #[test]
    fn managed_render_fixes_controller_security_files_and_audit_log_path() {
        let source = include_str!("../tests/fixtures/native-k0sctl.yaml")
            .replace(
                "      installFlags:\n",
                "      files:\n        - name: audit-policy\n          src: ./security/audit-policy.yaml\n          user: kube-apiserver\n          group: kube-apiserver\n          perm: \"0600\"\n        - name: encryption-config\n          src: ./.secrets/encryption-config.yaml\n          user: kube-apiserver\n          group: kube-apiserver\n      installFlags:\n",
            )
            .replace(
                "        api:\n          address:",
                "        api:\n          extraArgs:\n            audit-log-path: /var/lib/k0s/audit.log\n          address:",
            );
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("k0sctl.yaml");
        fs::write(&config, &source).unwrap();

        let rendered = normalize_controller_security_files(&config).unwrap();
        let parsed = ClusterFile::parse(&rendered).unwrap();
        assert_eq!(parsed.hosts[0].files.len(), 2);
        assert_eq!(parsed.hosts[0].files[0].get("dstDir"), None);
        assert_eq!(
            parsed.hosts[0].files[0]
                .get("dst")
                .and_then(YamlValue::as_str),
            Some("/etc/k0s/audit-policy.yaml"),
        );
        assert_eq!(parsed.hosts[0].files[1].get("dstDir"), None);
        assert_eq!(
            parsed.hosts[0].files[1]
                .get("dst")
                .and_then(YamlValue::as_str),
            Some("/etc/k0s/encryption-config.yaml"),
        );
        for file in &parsed.hosts[0].files {
            assert!(file.get("user").is_none());
            assert!(file.get("group").is_none());
            assert_eq!(file.get("perm").and_then(YamlValue::as_u64), Some(256));
        }
        let extra_args = parsed
            .raw
            .get("spec")
            .and_then(|value| value.get("k0s"))
            .and_then(|value| value.get("config"))
            .and_then(|value| value.get("spec"))
            .and_then(|value| value.get("api"))
            .and_then(|value| value.get("extraArgs"))
            .expect("API server extraArgs");
        assert_eq!(
            extra_args.get("audit-log-path").and_then(YamlValue::as_str),
            Some("/var/log/k0s/audit.log"),
        );
        // Normalization is staged: do not silently rewrite operator YAML.
        assert_eq!(fs::read_to_string(config).unwrap(), source);
    }

    #[test]
    fn staging_disables_only_gateway_api_in_temporary_config() {
        let source = include_str!("../tests/fixtures/native-k0sctl.yaml");
        // The helper reads a file; exercise it with a temporary fixture.
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("k0sctl.yaml");
        fs::write(&config, source).unwrap();
        let staged = disable_gateway_api_for_staging(&config).unwrap();
        let parsed = ClusterFile::parse(&staged).unwrap();
        assert!(!parsed.gateway_api_enabled);
        let original = ClusterFile::parse(source).unwrap();
        assert!(original.gateway_api_enabled);
        assert!(staged.contains("kubeProxyReplacement: true"));
        assert!(staged.contains("ipam:") && staged.contains("cluster-pool"));
        assert!(staged.contains("chartname: cilium/cilium"));
    }

    #[test]
    fn staging_removes_the_nvidia_chart_until_runtimeclass_is_created() {
        let mut document: YamlValue =
            serde_yaml::from_str(include_str!("../tests/fixtures/native-k0sctl.yaml")).unwrap();
        let charts = document
            .get_mut("spec")
            .and_then(|v| v.get_mut("k0s"))
            .and_then(|v| v.get_mut("config"))
            .and_then(|v| v.get_mut("spec"))
            .and_then(|v| v.get_mut("extensions"))
            .and_then(|v| v.get_mut("helm"))
            .and_then(|v| v.get_mut("charts"))
            .and_then(YamlValue::as_sequence_mut)
            .unwrap();
        let plugin: YamlValue = serde_yaml::from_str(
            "- name: klab-nvidia-device-plugin\n  chartname: klab-nvdp/nvidia-device-plugin\n  version: \"0.20.2\"\n  namespace: nvidia-device-plugin\n  values: |\n    runtimeClassName: nvidia\n",
        ).unwrap();
        charts.push(plugin.as_sequence().unwrap()[0].clone());

        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("k0sctl.yaml");
        fs::write(&config, serde_yaml::to_string(&document).unwrap()).unwrap();
        let staged = staging_k0sctl_config(&config, false, true).unwrap();
        let raw: YamlValue = serde_yaml::from_str(&staged).unwrap();
        let charts = raw
            .get("spec")
            .and_then(|v| v.get("k0s"))
            .and_then(|v| v.get("config"))
            .and_then(|v| v.get("spec"))
            .and_then(|v| v.get("extensions"))
            .and_then(|v| v.get("helm"))
            .and_then(|v| v.get("charts"))
            .and_then(YamlValue::as_sequence)
            .unwrap();
        assert!(charts.iter().all(|chart| {
            chart.get("chartname").and_then(YamlValue::as_str)
                != Some("klab-nvdp/nvidia-device-plugin")
        }));
        assert!(ClusterFile::parse(&staged).unwrap().gateway_api_enabled);
    }

    #[test]
    fn staging_can_disable_gateway_api_and_nvidia_chart_together() {
        let mut document: YamlValue =
            serde_yaml::from_str(include_str!("../tests/fixtures/native-k0sctl.yaml")).unwrap();
        let charts = document
            .get_mut("spec")
            .and_then(|v| v.get_mut("k0s"))
            .and_then(|v| v.get_mut("config"))
            .and_then(|v| v.get_mut("spec"))
            .and_then(|v| v.get_mut("extensions"))
            .and_then(|v| v.get_mut("helm"))
            .and_then(|v| v.get_mut("charts"))
            .and_then(YamlValue::as_sequence_mut)
            .unwrap();
        let plugin: YamlValue = serde_yaml::from_str(
            "- name: klab-nvidia-device-plugin\n  chartname: klab-nvdp/nvidia-device-plugin\n  version: \"0.20.2\"\n  namespace: nvidia-device-plugin\n  values: |\n    runtimeClassName: nvidia\n",
        ).unwrap();
        charts.push(plugin.as_sequence().unwrap()[0].clone());

        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("k0sctl.yaml");
        fs::write(&config, serde_yaml::to_string(&document).unwrap()).unwrap();
        let staged = staging_k0sctl_config(&config, true, true).unwrap();
        let parsed = ClusterFile::parse(&staged).unwrap();
        assert!(!parsed.gateway_api_enabled);
        let raw: YamlValue = serde_yaml::from_str(&staged).unwrap();
        let charts = raw
            .get("spec")
            .and_then(|v| v.get("k0s"))
            .and_then(|v| v.get("config"))
            .and_then(|v| v.get("spec"))
            .and_then(|v| v.get("extensions"))
            .and_then(|v| v.get("helm"))
            .and_then(|v| v.get("charts"))
            .and_then(YamlValue::as_sequence)
            .unwrap();
        assert!(charts.iter().all(|chart| {
            chart.get("chartname").and_then(YamlValue::as_str)
                != Some("klab-nvdp/nvidia-device-plugin")
        }));
    }

    #[test]
    fn staged_config_file_is_removed_when_guard_drops() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("k0sctl.yaml");
        fs::write(&original, "kind: Cluster\n").unwrap();
        let staged = StagedK0sctlConfig::create(&original, "kind: Cluster\n").unwrap();
        let path = staged.path().to_path_buf();
        assert!(path.exists());
        drop(staged);
        assert!(!path.exists());
    }

    #[test]
    fn gateway_api_crd_presence_requires_the_complete_set() {
        let complete = GATEWAY_API_CRDS.join("\n");
        assert!(gateway_api_crds_present(&complete));
        let partial = GATEWAY_API_CRDS[..GATEWAY_API_CRDS.len() - 1].join("\n");
        assert!(!gateway_api_crds_present(&partial));
    }

    #[test]
    fn gateway_api_crd_bundle_is_pinned_to_cilium_compatible_release() {
        assert_eq!(GATEWAY_API_VERSION, "v1.6.3");
        assert!(GATEWAY_API_CRD_BUNDLE.ends_with("/v1.6.3/experimental-install.yaml"));
        assert!(GATEWAY_API_CRDS.contains(&"gatewayclasses.gateway.networking.k8s.io"));
        assert!(GATEWAY_API_CRDS.contains(&"tlsroutes.gateway.networking.k8s.io"));
        assert!(GATEWAY_API_CRDS.contains(&"grpcroutes.gateway.networking.k8s.io"));
    }

    #[test]
    fn gateway_api_crd_apply_uses_server_side_apply() {
        assert_eq!(
            gateway_api_apply_arguments(),
            [
                "apply",
                "--server-side",
                "--force-conflicts",
                "-f",
                GATEWAY_API_CRD_BUNDLE,
            ]
        );
    }

    #[test]
    fn nvidia_runtimeclass_manifest_is_namespaced_correctly() {
        let manifest = NVIDIA_RUNTIME_CLASS;
        let class: YamlValue = serde_yaml::from_str(manifest).unwrap();
        let toleration = &class["scheduling"]["tolerations"][0];
        // The class must tolerate exactly the taint klab puts on GPU nodes.
        assert_eq!(
            crate::config::GPU_TAINT,
            format!(
                "{}=present:{}",
                toleration["key"].as_str().unwrap(),
                toleration["effect"].as_str().unwrap()
            )
        );
        assert!(manifest.contains("kind: RuntimeClass"));
        assert!(manifest.contains("handler: nvidia"));
    }
}

//! Makes the k0sctl configuration from `klab.yaml` and from what klab finds
//! on the machines. The result is klab's own file; nobody edits it.

use std::{collections::BTreeMap, path::Path};

use anyhow::{bail, Context, Result};
use serde_yaml::{Mapping, Value};

use crate::{
    cli::NodeRole,
    config::{node_labels, ClusterFile, K0sHost, GPU_TAINT, NVIDIA_CHART, NVIDIA_REPOSITORY},
    platform::{merge, Node, Platform},
    provision::{discover_for_api, verify_address_assigned, RemoteFacts},
    ssh::{expand_home, resolve_node_target, SshTarget, LOCAL},
};

const BASE: &str = include_str!("../platform/k0sctl.yaml");

/// Files of the control plane that are not secret. Written next to the configuration.
pub const SECURITY_FILES: [(&str, &str); 2] = [
    (
        "audit-policy.yaml",
        include_str!("../platform/audit-policy.yaml"),
    ),
    (
        "pod-security.yaml",
        include_str!("../platform/pod-security.yaml"),
    ),
];

const HEADER: &str =
    "# Made by klab from klab.yaml. Do not edit: the next `klab up` replaces it.\n";

/// Any public address does: only the route to it is looked up, and nothing is sent.
const ROUTE_PROBE: &str = "1.1.1.1";

/// A machine of `klab.yaml`, with what klab found on it.
#[derive(Debug, Clone)]
pub struct Machine {
    pub host: String,
    pub role: NodeRole,
    pub hostname: String,
    pub address: String,
    pub accelerator: Option<&'static str>,
    shared: bool,
    user: String,
    port: u16,
    key: Option<String>,
}

/// Look at every machine, without changing anything. Machines of an existing
/// cluster keep the address they have there.
pub fn discover(platform: &Platform, current: Option<&ClusterFile>) -> Result<Vec<Machine>> {
    let first = platform.first_controller();
    let controller = inspect(platform, first, current, ROUTE_PROBE)?;
    let api = controller.address.clone();
    let mut machines = Vec::with_capacity(platform.nodes.len());
    for node in &platform.nodes {
        machines.push(if std::ptr::eq(node, first) {
            controller.clone()
        } else {
            inspect(platform, node, current, &api)?
        });
    }
    let mut names = BTreeMap::new();
    let mut addresses = BTreeMap::new();
    for machine in &machines {
        for (seen, value, what) in [
            (&mut names, &machine.hostname, "name"),
            (&mut addresses, &machine.address, "address"),
        ] {
            if let Some(other) = seen.insert(value.clone(), &machine.host) {
                bail!(
                    "{other} and {} have the same {what}, {value}. Every machine needs its own",
                    machine.host
                );
            }
        }
    }
    Ok(machines)
}

pub fn target(node: &Node) -> Result<SshTarget> {
    if node.host == LOCAL {
        return Ok(SshTarget::local());
    }
    let mut target = resolve_node_target(
        &node.host,
        node.user.as_deref(),
        node.port,
        node.key.as_deref(),
        10,
    )?
    .target;
    // Looking must not decide that a machine is trusted.
    target.accept_new_host_keys = false;
    Ok(target)
}

fn inspect(
    platform: &Platform,
    node: &Node,
    current: Option<&ClusterFile>,
    route_to: &str,
) -> Result<Machine> {
    let role = platform.role(node);
    let target = target(node)?;
    let facts = discover_for_api(&target, route_to)
        .with_context(|| format!("cannot look at the machine {}", node.host))?;
    let accelerator = facts.select_accelerator(node.gpu, role)?;
    facts
        .validate_for(accelerator)
        .with_context(|| format!("the machine {} is not suitable", node.host))?;
    let known = current.and_then(|cluster| {
        cluster
            .hosts
            .iter()
            .find(|host| host.ssh_address == target.address && host.ssh_port == target.port)
    });
    Ok(Machine {
        host: node.host.clone(),
        role,
        hostname: facts.kubernetes_hostname()?,
        address: address(node, &target, &facts, known)?,
        accelerator: accelerator.as_label_value(),
        shared: node.shared,
        user: target.user,
        port: target.port,
        key: target
            .identity
            .map(|path| expand_home(&path).to_string_lossy().into_owned()),
    })
}

fn address(
    node: &Node,
    target: &SshTarget,
    facts: &RemoteFacts,
    known: Option<&K0sHost>,
) -> Result<String> {
    let found = &facts.private_address;
    let wanted = match (&node.address, known) {
        (Some(address), _) => address.to_string(),
        (None, Some(known)) => known.private_address.clone(),
        (None, None) if found.is_empty() => {
            bail!(
                "found no network address on {}. Set `address` for it in klab.yaml",
                node.host
            )
        }
        (None, None) => found.clone(),
    };
    if let Some(known) = known.filter(|known| known.private_address != wanted) {
        bail!(
            "{} is in the cluster with the address {}, which cannot change to {wanted}. Remove the node first",
            node.host,
            known.private_address
        );
    }
    if wanted != *found {
        verify_address_assigned(target, &wanted, false).with_context(|| {
            format!("{} must have the address {wanted}, but has {found}. On WSL, 'networkingMode=mirrored' in .wslconfig keeps the address of Windows", node.host)
        })?;
    }
    if facts.private_address_dynamic && wanted == *found {
        eprintln!(
            "Warning: {wanted} of {} was given out by DHCP. The cluster stops working when it changes, so reserve it in your router or cloud network.",
            node.host
        );
    }
    Ok(wanted)
}

/// The complete k0sctl configuration.
const TUNNEL: &str = "                  tunnelProtocol: vxlan\n";

pub fn render(platform: &Platform, machines: &[Machine], secrets: &Path) -> Result<String> {
    let api = &machines
        .iter()
        .find(|machine| machine.role != NodeRole::Worker)
        .context("no controller")?
        .address;
    let base = BASE
        .replace("KLAB_API_ADDRESS", api)
        .replace("KLAB_NAME", &platform.name);
    let base = if machines.len() > 1 {
        // Nobody on the network between the machines can read along.
        base.replace(
            TUNNEL,
            &format!("{TUNNEL}                  encryption: {{enabled: true, type: wireguard}}\n"),
        )
    } else {
        base
    };
    let mut root: Value = serde_yaml::from_str(&base).context("klab's own template")?;

    let hosts = machines
        .iter()
        .map(|machine| host(machine, machines, api, secrets))
        .collect::<Result<Vec<Value>>>()?;
    *at(&mut root, &["spec", "hosts"])? = Value::Sequence(hosts);

    if let Some(version) = &platform.overrides.kubernetes {
        *at(&mut root, &["spec", "k0s", "version"])? = version.as_str().into();
    }
    let helm = at(
        &mut root,
        &["spec", "k0s", "config", "spec", "extensions", "helm"],
    )?;
    if machines.iter().any(|m| m.accelerator == Some("nvidia")) {
        for (list, item) in [
            ("repositories", NVIDIA_REPOSITORY),
            ("charts", NVIDIA_CHART),
        ] {
            at(helm, &[list])?
                .as_sequence_mut()
                .with_context(|| format!("klab's template has no list of {list}"))?
                .push(serde_yaml::from_str(item)?);
        }
    }
    override_charts(platform, at(helm, &["charts"])?)?;

    let text = format!("{HEADER}{}", serde_yaml::to_string(&root)?);
    ClusterFile::parse(&text).context("klab.yaml does not give a working cluster")?;
    Ok(text)
}

fn host(machine: &Machine, all: &[Machine], api: &str, secrets: &Path) -> Result<Value> {
    let mut host: Value = serde_yaml::from_str(
        "installFlags: ['--cri-socket=remote:unix:///var/run/crio/crio.sock']",
    )?;
    let mut set = |key: &str, value: Value| {
        host.as_mapping_mut()
            .expect("a mapping")
            .insert(key.into(), value);
    };
    set("role", machine.role.as_k0sctl().into());
    set("hostname", machine.hostname.as_str().into());
    set("privateAddress", machine.address.as_str().into());
    if machine.host == LOCAL {
        set("localhost", map([("enabled", true.into())]));
    } else {
        let mut ssh = vec![
            ("address", machine.host.as_str().into()),
            ("user", machine.user.as_str().into()),
            ("port", machine.port.into()),
        ];
        if let Some(key) = &machine.key {
            ssh.push(("keyPath", key.as_str().into()));
        }
        set("ssh", map(ssh));
    }
    if machine.role == NodeRole::ControllerWorker {
        set("noTaints", true.into());
    }
    if machine.role != NodeRole::Worker {
        set("files", controller_files(secrets));
        // Each further controller answers on its own address.
        if machine.address != api {
            let address: Value = machine.address.as_str().into();
            let spec = map([
                ("api", map([("address", address.clone())])),
                ("storage", map([("etcd", map([("peerAddress", address)]))])),
            ]);
            set("k0s", map([("config", map([("spec", spec)]))]));
        }
    }
    if machine.role != NodeRole::Controller {
        let labels = node_labels(machine.accelerator);
        set("labels", map([("apply", labels.into())]));
        // Reserved for GPU containers, unless nothing would be left for the others.
        let others = all.iter().any(|other| {
            other.role != NodeRole::Controller
                && (other.accelerator.is_none() || other.role == NodeRole::ControllerWorker)
        });
        if machine.role == NodeRole::Worker
            && machine.accelerator.is_some()
            && !machine.shared
            && others
        {
            set("taints", map([("apply", vec![GPU_TAINT].into())]));
        }
    }
    Ok(host)
}

fn controller_files(secrets: &Path) -> Value {
    let encryption = secrets.join("encryption-config.yaml");
    Value::Sequence(
        [
            ("audit-policy.yaml", "./audit-policy.yaml", "0400"),
            (
                "encryption-config.yaml",
                &*encryption.to_string_lossy(),
                "0400",
            ),
            ("pod-security.yaml", "./pod-security.yaml", "0444"),
        ]
        .map(|(name, source, mode)| {
            map([
                ("name", name.into()),
                ("src", source.into()),
                ("dst", format!("/etc/k0s/{name}").into()),
                ("perm", mode.into()),
            ])
        })
        .into(),
    )
}

fn override_charts(platform: &Platform, charts: &mut Value) -> Result<()> {
    let charts = charts.as_sequence_mut().context("no charts")?;
    for (name, change) in &platform.overrides.charts {
        let known: Vec<String> = charts.iter().filter_map(chart_name).collect();
        let Some(chart) = charts
            .iter_mut()
            .find(|chart| chart_name(chart).as_ref() == Some(name))
        else {
            bail!(
                "overrides.charts.{name}: there is no such chart. Use one of: {}",
                known.join(", ")
            );
        };
        if let Some(version) = &change.version {
            *at(chart, &["version"])? = version.as_str().into();
        }
        if !change.values.is_empty() {
            let values = at(chart, &["values"])?;
            let mut merged: Value = serde_yaml::from_str(values.as_str().unwrap_or_default())?;
            merge(&mut merged, &Value::Mapping(change.values.clone()));
            *values = serde_yaml::to_string(&merged)?.into();
        }
    }
    Ok(())
}

fn chart_name(chart: &Value) -> Option<String> {
    Some(chart.get("name")?.as_str()?.to_owned())
}

fn map<'a>(items: impl IntoIterator<Item = (&'a str, Value)>) -> Value {
    Value::Mapping(
        items
            .into_iter()
            .map(|(key, value)| (key.into(), value))
            .collect::<Mapping>(),
    )
}

fn at<'a>(mut value: &'a mut Value, path: &[&str]) -> Result<&'a mut Value> {
    for key in path {
        value = value
            .get_mut(*key)
            .with_context(|| format!("klab's template has no {}", path.join(".")))?;
    }
    Ok(value)
}

/// What differs between two configurations, one line each.
pub fn differences(old: &str, new: &str) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    compare(
        "",
        Some(&serde_yaml::from_str(old)?),
        Some(&serde_yaml::from_str(new)?),
        &mut lines,
    );
    Ok(lines)
}

fn compare(path: &str, old: Option<&Value>, new: Option<&Value>, lines: &mut Vec<String>) {
    if old == new {
        return;
    }
    if let (Some(old), Some(new)) = (old, new) {
        if let (Some(a), Some(b)) = (children(old), children(new)) {
            let keys = a.keys().chain(b.keys().filter(|key| !a.contains_key(*key)));
            for key in keys {
                let path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                compare(&path, a.get(key), b.get(key), lines);
            }
            return;
        }
    }
    lines.push(match (old, new) {
        (Some(old), Some(new)) => format!("~ {path}: {} -> {}", short(old), short(new)),
        (None, Some(new)) => format!("+ {path}: {}", short(new)),
        (Some(_), None) => format!("- {path}"),
        (None, None) => return,
    });
}

/// The parts of a value by name. List items are known by their own name, so that
/// adding one does not make the following ones look changed.
fn children(value: &Value) -> Option<BTreeMap<String, Value>> {
    match value {
        Value::Mapping(items) => Some(
            items
                .iter()
                .map(|(key, value)| (key.as_str().unwrap_or("?").to_owned(), value.clone()))
                .collect(),
        ),
        Value::Sequence(items) if items.iter().all(Value::is_mapping) => Some(
            items
                .iter()
                .enumerate()
                .map(|(index, item)| {
                    let name = ["hostname", "name"]
                        .iter()
                        .find_map(|key| item.get(*key)?.as_str().map(str::to_owned))
                        .or_else(|| {
                            // Objects of different kinds may share a name.
                            let name = item.get("metadata")?.get("name")?.as_str()?;
                            Some(format!("{name}/{}", item.get("kind")?.as_str()?))
                        });
                    (name.unwrap_or_else(|| index.to_string()), item.clone())
                })
                .collect(),
        ),
        // Helm values are YAML inside a text.
        Value::String(text) if text.contains('\n') => {
            let inner: Value = serde_yaml::from_str(text).ok()?;
            inner.is_mapping().then(|| children(&inner))?
        }
        _ => None,
    }
}

fn short(value: &Value) -> String {
    match value {
        Value::String(text) if !text.contains('\n') => text.clone(),
        Value::Mapping(_) => "(new settings)".to_owned(),
        other => {
            let text = serde_yaml::to_string(other).unwrap_or_default();
            text.trim().replace('\n', " ").chars().take(100).collect()
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn machine(host: &str, role: NodeRole, accelerator: Option<&'static str>) -> Machine {
        let last = host.rsplit('.').next().unwrap();
        Machine {
            host: host.into(),
            role,
            hostname: format!("node-{last}"),
            address: if host == LOCAL {
                "10.0.0.1".into()
            } else {
                host.into()
            },
            accelerator,
            shared: false,
            user: "ops".into(),
            port: 22,
            key: Some("/home/ops/.ssh/id_ed25519".into()),
        }
    }

    fn platform(more: &str) -> Platform {
        Platform::parse(&format!("name: lab\nnodes: [{{host: local}}]\n{more}")).unwrap()
    }

    fn rendered(more: &str, machines: &[Machine]) -> Result<String> {
        render(
            &platform(more),
            machines,
            Path::new("/home/ops/.klab-secrets/lab"),
        )
    }

    #[test]
    fn one_machine_needs_no_ssh() {
        let text = rendered("", &[machine(LOCAL, NodeRole::ControllerWorker, None)]).unwrap();
        let cluster = ClusterFile::parse(&text).unwrap();
        assert_eq!(cluster.name, "lab");
        assert_eq!(cluster.api_address, "10.0.0.1");
        assert!(cluster.hosts[0].runs_general_workloads);
        assert!(!text.contains("ssh:") && !text.contains("KLAB_"), "{text}");
        assert!(text.contains("/home/ops/.klab-secrets/lab/encryption-config.yaml"));
        assert!(!text.contains("nvidia"));
    }

    #[test]
    fn a_gpu_brings_the_device_plugin_that_apply_expects() {
        let text = rendered(
            "",
            &[machine(LOCAL, NodeRole::ControllerWorker, Some("nvidia"))],
        )
        .unwrap();
        // `cluster apply` must find nothing to add, or every plan would show a change.
        let folder = tempfile::tempdir().unwrap();
        let config = folder.path().join("k0sctl.yaml");
        std::fs::write(&config, &text).unwrap();
        let lock = crate::operation_lock::ClusterOperationLock::acquire(&config, "test").unwrap();
        assert!(!crate::config::ensure_nvidia_device_plugin_locked(&lock, &config).unwrap());
    }

    #[test]
    fn several_machines_get_only_what_they_need() {
        let machines = [
            machine("10.0.0.1", NodeRole::Controller, None),
            machine("10.0.0.2", NodeRole::Worker, None),
            machine("10.0.0.3", NodeRole::Worker, Some("nvidia")),
        ];
        let cluster = ClusterFile::parse(&rendered("", &machines).unwrap()).unwrap();
        let general: Vec<bool> = cluster
            .hosts
            .iter()
            .map(|h| h.runs_general_workloads)
            .collect();
        assert_eq!(general, [false, true, false]);
        // The encryption key goes to controllers only.
        let files: Vec<usize> = cluster.hosts.iter().map(|h| h.files.len()).collect();
        assert_eq!(files, [3, 0, 0]);
    }

    #[test]
    fn a_lone_gpu_worker_also_runs_ordinary_containers() {
        let machines = [
            machine("10.0.0.1", NodeRole::Controller, None),
            machine("10.0.0.2", NodeRole::Worker, Some("nvidia")),
        ];
        let cluster = ClusterFile::parse(&rendered("", &machines).unwrap()).unwrap();
        assert!(cluster.hosts[1].runs_general_workloads);
    }

    #[test]
    fn further_controllers_answer_on_their_own_address() {
        let machines = ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
            .map(|host| machine(host, NodeRole::ControllerWorker, None));
        let text = rendered("", &machines).unwrap();
        let root: Value = serde_yaml::from_str(&text).unwrap();
        let own = |index: usize| {
            let host = &root["spec"]["hosts"][index];
            host["k0s"]["config"]["spec"]["storage"]["etcd"]["peerAddress"].clone()
        };
        assert_eq!(own(1), Value::from("10.0.0.2"));
        assert_eq!(own(2), Value::from("10.0.0.3"));
        assert!(root["spec"]["hosts"][0].get("k0s").is_none());
    }

    #[test]
    fn overrides_reach_the_charts() {
        let machines = [machine(LOCAL, NodeRole::ControllerWorker, None)];
        let change = "overrides:\n  charts:\n    openebs: {version: 4.6.3, values: {engines: {local: {lvm: {enabled: true}}}}}\n";
        let before = rendered("", &machines).unwrap();
        let after = rendered(change, &machines).unwrap();
        let path = "spec.k0s.config.spec.extensions.helm.charts.openebs";
        assert_eq!(
            differences(&before, &after).unwrap(),
            [
                format!("~ {path}.values.engines.local.lvm.enabled: false -> true"),
                format!("~ {path}.version: 4.6.2 -> 4.6.3"),
            ]
        );
        let wrong = rendered("overrides: {charts: {opnebs: {version: '1'}}}", &machines);
        assert!(wrong.unwrap_err().to_string().contains("openebs"));
    }

    #[test]
    fn objects_with_the_same_name_are_told_apart() {
        let text = |first: u8, second: u8| {
            format!("r: [{{kind: A, metadata: {{name: x}}, v: {first}}}, {{kind: B, metadata: {{name: x}}, v: {second}}}]")
        };
        assert_eq!(
            differences(&text(1, 1), &text(2, 1)).unwrap(),
            ["~ r.x/A.v: 1 -> 2"]
        );
        assert_eq!(
            differences(&text(1, 1), &text(1, 2)).unwrap(),
            ["~ r.x/B.v: 1 -> 2"]
        );
    }

    #[test]
    fn a_new_machine_is_one_difference() {
        let one = [machine("10.0.0.5", NodeRole::ControllerWorker, None)];
        let two = [
            machine("10.0.0.2", NodeRole::Worker, None),
            machine("10.0.0.5", NodeRole::ControllerWorker, None),
        ];
        let lines = differences(&rendered("", &one).unwrap(), &rendered("", &two).unwrap());
        let lines = lines.unwrap();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines.contains(&"+ spec.hosts.node-2: (new settings)".to_owned()));
        // Traffic between machines is encrypted as soon as there are two.
        assert!(
            lines.iter().any(|line| line.contains("cilium")),
            "{lines:?}"
        );
    }
}

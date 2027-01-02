//! `klab node remove`: drain a node, take it out of the cluster and forget it.
//!
//! k0sctl only warns when draining, deleting the node or leaving etcd fails,
//! and wipes k0s from the host regardless. Wiping a controller that is still
//! an etcd member can cost the cluster its quorum, and k0sctl 0.35.0 always
//! fails to leave etcd on k0s 1.36.8 because it passes an unknown flag. klab
//! therefore drains and leaves etcd first, stops if either fails, and verifies
//! the result before editing the inventory.

use std::{path::Path, time::Duration};

use anyhow::{bail, Context, Result};
use serde_json::Value as JsonValue;
use serde_yaml::Value as YamlValue;

use crate::{
    app::{confirm_or_require_yes, target_from_host},
    cli::NodeRemoveArgs,
    config::{remove_host_preserving_comments_locked, ClusterFile, K0sHost},
    k0sctl::{self, StagedK0sctlConfig},
    kubectl::Kubectl,
    operation_lock::ClusterOperationLock,
    provision::{discover, forget_node_firewall, FirewallConfig},
    ssh::{run_remote_script, SshTarget},
    tooling,
};

pub(crate) fn remove_node(config_path: &Path, args: NodeRemoveArgs) -> Result<()> {
    let lock = ClusterOperationLock::acquire(config_path, "remove a node")?;
    let cluster = k0sctl::validate_local(config_path)?;
    let index = find_host(&cluster, &args.node)?;
    check_removal(&cluster, index)?;
    let host = &cluster.hosts[index];
    let is_controller = host.role != "worker";

    // Reading host facts also proves the machine is reachable, which k0sctl
    // needs in order to reset it.
    tooling::require_ssh_client()?;
    let target = target_from_host(host)?;
    let facts = discover(&target).with_context(|| {
        format!(
            "connecting to {}; klab can only remove a node it can reach",
            host.private_address
        )
    })?;
    let hostname = host
        .hostname
        .clone()
        .unwrap_or(facts.hostname)
        .to_ascii_lowercase();

    let kubectl = Kubectl::connect(config_path, &cluster)?;
    k0sctl::wait_for_api_server(
        &kubectl.binary,
        &kubectl.kubeconfig,
        Duration::from_secs(30),
    )?;
    let node = find_node(&kubectl.items("nodes")?, &host.private_address, &hostname);

    let survivor = if is_controller {
        let other = cluster
            .hosts
            .iter()
            .enumerate()
            .find(|(other, host)| *other != index && host.role != "worker")
            .map(|(_, host)| host)
            .context("no other controller remains")?;
        let other = target_from_host(other)?;
        // A healthy answer proves that etcd has quorum before it changes.
        etcd_members(&other).context("etcd must be healthy before a controller is removed")?;
        Some(other)
    } else {
        None
    };

    println!(
        "\nRemove node {hostname} ({}, {}) from cluster {}:",
        host.role, host.private_address, cluster.name
    );
    let volumes = match &node {
        Some(node) => local_volumes(&kubectl.items("persistentvolumes")?, node),
        None => Vec::new(),
    };
    if !volumes.is_empty() {
        println!("  Volumes stored only on this node:");
        for volume in &volumes {
            println!("    - {volume}");
        }
        if !args.abandon_volumes {
            bail!("{} volume(s) exist only on {hostname}, and their applications cannot start anywhere else. Back up or move the data first, or pass --abandon-volumes to continue without it. Nothing was changed.", volumes.len());
        }
        println!("  These volumes become unusable. Their files stay on the machine's disk.");
    }
    match &node {
        Some(_) => println!(
            "  1. Move its containers to other nodes (temporary emptyDir data is discarded)"
        ),
        None => println!("  1. No Kubernetes node is registered, so there is nothing to drain"),
    }
    println!("  2. Remove it from the cluster and uninstall k0s from the machine, using k0sctl");
    println!(
        "  3. Remove it from {} and from the other nodes' firewall rules",
        config_path.display()
    );
    println!("  CRI-O, GPU tools and system settings stay on the machine.");
    if host.accelerator.is_some()
        && !cluster
            .hosts
            .iter()
            .enumerate()
            .any(|(other, host)| other != index && host.accelerator.is_some())
    {
        println!(
            "  Note: this is the last GPU node; GPU containers will wait until another joins."
        );
    }
    let remaining_controllers = cluster.hosts.iter().filter(|h| h.role != "worker").count() - 1;
    if is_controller && remaining_controllers % 2 == 0 {
        println!("  Note: {remaining_controllers} controllers will remain. An odd number tolerates failures better.");
    }

    if args.dry_run {
        if let Some(node) = &node {
            println!("\nContainers that would move:");
            let mut arguments = drain_arguments(node);
            arguments.push("--dry-run=server");
            if !kubectl.show(&arguments)? {
                bail!("draining {node} would fail; see the messages above");
            }
        }
        println!("\nDry run: the node, the cluster and k0sctl.yaml were not changed.");
        return Ok(());
    }
    confirm_or_require_yes(args.yes, &format!("Remove node {hostname}?"))?;

    if let Some(node) = &node {
        drain(&kubectl, node)?;
    }
    let retry = format!(
        "{hostname} is still in {}. Fix the problem and run the same command again; do not run `klab cluster apply` first, because that would re-add the node",
        config_path.display()
    );
    if let Some(controller) = &survivor {
        leave_etcd(controller, &hostname, &host.private_address).with_context(|| retry.clone())?;
    }
    // On a retry the host may already be clean; k0sctl would then try to
    // install k0s before resetting it.
    if node.is_some() || k0s_installed(&target)? {
        reset_with_k0sctl(config_path, index).with_context(|| retry.clone())?;
    }
    verify_removed(&kubectl, node.as_deref(), &target, host, survivor.as_ref())
        .with_context(|| retry.clone())?;
    if let Err(error) = stop_containers(&target) {
        eprintln!("Warning: restart {hostname} now. Some of its containers still run and disturb the cluster: {error:#}");
    }
    replace_database_copy(&kubectl, &volumes)?;
    if is_controller {
        remove_controller_secrets(&target)?;
    }

    remove_host_preserving_comments_locked(&lock, config_path, index)?;
    println!(
        "Updated {} (backup stored under .klab/backups).",
        config_path.display()
    );

    let remaining = ClusterFile::load(config_path)?;
    let firewall = FirewallConfig::from_cluster(&remaining, None)?;
    for other in &remaining.hosts {
        let result = target_from_host(other)
            .and_then(|target| forget_node_firewall(&target, &firewall, &host.private_address));
        if let Err(error) = result {
            eprintln!(
                "Warning: node {} still allows traffic from {}: {error:#}",
                other.private_address, host.private_address
            );
        }
    }

    k0sctl::verify_cluster_after_apply(config_path, None)
        .context("the node was removed, but the remaining cluster failed validation")?;
    let pending = kubectl.read(&[
        "get",
        "pods",
        "--all-namespaces",
        "--field-selector=status.phase=Pending",
        "--no-headers",
        "--ignore-not-found",
    ])?;
    if !pending.trim().is_empty() {
        println!("\nThese containers are waiting for a node with room for them:\n{pending}");
    }
    println!(
        "\nNode {hostname} was removed. Restart that machine to clear leftover network state."
    );
    Ok(())
}

/// Find exactly one declared host by hostname, node address or SSH address.
pub(crate) fn find_host(cluster: &ClusterFile, wanted: &str) -> Result<usize> {
    let matches: Vec<usize> = cluster
        .hosts
        .iter()
        .enumerate()
        .filter(|(_, host)| {
            host.hostname
                .as_deref()
                .is_some_and(|name| name.eq_ignore_ascii_case(wanted))
                || host.private_address == wanted
                || host.ssh_address == wanted
        })
        .map(|(index, _)| index)
        .collect();
    match matches[..] {
        [index] => Ok(index),
        [] => bail!("no declared node matches {wanted:?}; use a hostname or address from `klab node list`"),
        _ => bail!("{wanted:?} matches several declared nodes; use the private address from `klab node list`"),
    }
}

/// Refuse removals that would leave a broken cluster.
fn check_removal(cluster: &ClusterFile, index: usize) -> Result<()> {
    let host = &cluster.hosts[index];
    let others = || {
        cluster
            .hosts
            .iter()
            .enumerate()
            .filter(move |(other, _)| *other != index)
            .map(|(_, host)| host)
    };
    if host.role != "worker" {
        if !others().any(|other| other.role != "worker") {
            bail!("{} is the only controller; removing it would destroy the cluster. To do that on purpose, use `k0sctl reset` and restart the machine.", host.private_address);
        }
        let configured_api = ["spec", "k0s", "config", "spec", "api", "address"]
            .iter()
            .try_fold(&cluster.raw, |value, key| value.get(*key))
            .and_then(YamlValue::as_str);
        if host.private_address == cluster.api_address
            || configured_api == Some(host.private_address.as_str())
        {
            bail!("{} is the cluster's API address, which every node uses. Move the API endpoint to another controller or a load balancer before removing it.", host.private_address);
        }
    }
    if host.runs_general_workloads && !others().any(|other| other.runs_general_workloads) {
        bail!("{} is the only node that accepts ordinary containers, including cluster DNS. Add another CPU node first.", host.private_address);
    }
    Ok(())
}

fn find_node(nodes: &[JsonValue], address: &str, hostname: &str) -> Option<String> {
    let name = |node: &JsonValue| node["metadata"]["name"].as_str().map(ToOwned::to_owned);
    nodes
        .iter()
        .find(|node| {
            node["status"]["addresses"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|entry| entry["type"] == "InternalIP" && entry["address"] == address)
        })
        .or_else(|| {
            nodes
                .iter()
                .find(|node| node["metadata"]["name"] == hostname)
        })
        .and_then(name)
}

/// Persistent volumes whose node affinity names this node.
/// PostgreSQL waits forever for the disk of a copy that was on the removed
/// machine. Without that claim it makes a new copy elsewhere.
fn replace_database_copy(kubectl: &Kubectl, lost: &[String]) -> Result<()> {
    let lost: Vec<&str> = lost
        .iter()
        .filter_map(|volume| volume.strip_prefix("postgres/")?.split(' ').next())
        .collect();
    if lost.is_empty() {
        return Ok(());
    }
    let claims = kubectl.items_in("postgres", "persistentvolumeclaims")?;
    if claims.len() <= lost.len() {
        // The only copy. Only its owner can decide what to do with it.
        return Ok(());
    }
    for name in lost {
        kubectl.show(&["-n", "postgres", "delete", "pvc", name, "--wait=false"])?;
        kubectl.show(&[
            "-n",
            "postgres",
            "delete",
            "pod",
            name,
            "--ignore-not-found",
            "--wait=false",
        ])?;
    }
    Ok(())
}

fn local_volumes(volumes: &[JsonValue], node: &str) -> Vec<String> {
    let on_node = |volume: &&JsonValue| {
        volume["spec"]["nodeAffinity"]["required"]["nodeSelectorTerms"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|term| term["matchExpressions"].as_array().into_iter().flatten())
            .flat_map(|expression| expression["values"].as_array().into_iter().flatten())
            .any(|value| value == node)
    };
    volumes
        .iter()
        .filter(on_node)
        .map(|volume| {
            let claim = &volume["spec"]["claimRef"];
            format!(
                "{}/{} ({})",
                claim["namespace"].as_str().unwrap_or("-"),
                claim["name"].as_str().unwrap_or("unclaimed"),
                volume["spec"]["capacity"]["storage"]
                    .as_str()
                    .unwrap_or("?")
            )
        })
        .collect()
}

/// Without `--force`, kubectl refuses before evicting anything when a pod has
/// no controller that would recreate it elsewhere.
fn drain_arguments(node: &str) -> Vec<&str> {
    vec![
        "drain",
        node,
        "--ignore-daemonsets",
        "--delete-emptydir-data",
        "--timeout=300s",
    ]
}

fn drain(kubectl: &Kubectl, node: &str) -> Result<()> {
    let already_cordoned =
        kubectl.read(&["get", "node", node, "-o", "jsonpath={.spec.unschedulable}"])? == "true";
    println!("\n[WORKSTATION] Moving containers off {node}...");
    if kubectl.show(&drain_arguments(node))? {
        return Ok(());
    }
    if !already_cordoned && !kubectl.show(&["uncordon", node])? {
        eprintln!("Warning: {node} still refuses new containers; run: kubectl uncordon {node}");
    }
    bail!("could not move every container off {node}, so it was not removed. Containers that already moved keep running elsewhere. See the messages above, fix the cause and retry.")
}

/// Render the inventory with the host marked `reset: true`, which makes
/// `k0sctl apply` delete the node, leave etcd and uninstall k0s from the host.
fn config_with_reset(source: &str, index: usize) -> Result<String> {
    let mut document: YamlValue =
        serde_yaml::from_str(source).context("parsing native k0sctl YAML")?;
    document
        .get_mut("spec")
        .and_then(|spec| spec.get_mut("hosts"))
        .and_then(YamlValue::as_sequence_mut)
        .and_then(|hosts| hosts.get_mut(index))
        .and_then(YamlValue::as_mapping_mut)
        .context("the host disappeared from spec.hosts")?
        .insert(YamlValue::String("reset".to_owned()), YamlValue::Bool(true));
    serde_yaml::to_string(&document).context("serializing the temporary k0sctl configuration")
}

fn reset_with_k0sctl(config_path: &Path, index: usize) -> Result<()> {
    let source = std::fs::read_to_string(config_path)
        .with_context(|| format!("reading {}", config_path.display()))?;
    let staged = StagedK0sctlConfig::create(config_path, &config_with_reset(&source, index)?)?;
    k0sctl::run_k0sctl_apply(&k0sctl::ensure_k0sctl()?, staged.path())
}

fn k0s_installed(target: &SshTarget) -> Result<bool> {
    let script = "if [ -e /usr/local/bin/k0s ] || [ -e /var/lib/k0s/pki ]; then echo KLAB_K0S=present; else echo KLAB_K0S=absent; fi\n";
    let output = run_remote_script(target, script, true)
        .context("checking whether k0s is still installed on the node")?;
    Ok(!output.lines().any(|line| line == "KLAB_K0S=absent"))
}

/// Read etcd's members as `(name, peer address)` from a running controller.
fn etcd_members(controller: &SshTarget) -> Result<Vec<(String, String)>> {
    let output = run_remote_script(
        controller,
        "timeout 30 /usr/local/bin/k0s etcd member-list\n",
        true,
    )
    .context("listing etcd members on a remaining controller")?;
    parse_etcd_members(&output)
}

fn parse_etcd_members(output: &str) -> Result<Vec<(String, String)>> {
    let document: JsonValue = output
        .lines()
        .find_map(|line| serde_json::from_str(line).ok())
        .context("k0s did not return the etcd member list as JSON")?;
    document["members"]
        .as_object()
        .context("the etcd member list has no members")?
        .iter()
        .map(|(name, url)| {
            let address = url
                .as_str()
                .and_then(|url| url.split_once("://"))
                .and_then(|(_, authority)| authority.rsplit_once(':'))
                .map(|(address, _)| address.trim_matches(['[', ']']))
                .with_context(|| format!("etcd member {name} has an unexpected address"))?;
            Ok((name.clone(), address.to_owned()))
        })
        .collect()
}

fn find_etcd_member<'a>(
    members: &'a [(String, String)],
    hostname: &str,
    address: &str,
) -> Option<&'a str> {
    members
        .iter()
        .find(|(name, peer)| peer == address || name.eq_ignore_ascii_case(hostname))
        .map(|(_, peer)| peer.as_str())
}

/// Take the controller out of etcd from a remaining controller, while both
/// still run, so that the quorum size shrinks before the member disappears.
fn leave_etcd(controller: &SshTarget, hostname: &str, address: &str) -> Result<()> {
    let members = etcd_members(controller)?;
    let Some(peer) = find_etcd_member(&members, hostname, address) else {
        return Ok(());
    };
    let peer: std::net::IpAddr = peer
        .parse()
        .context("the etcd peer address is not an IP address")?;
    println!("\n[WORKSTATION] Removing {hostname} from etcd...");
    run_remote_script(
        controller,
        &format!("timeout 60 /usr/local/bin/k0s etcd leave --peer-address {peer}\n"),
        true,
    )
    .context("removing the controller from etcd")?;
    if find_etcd_member(&etcd_members(controller)?, hostname, address).is_some() {
        bail!("{hostname} is still an etcd member");
    }
    Ok(())
}

fn verify_removed(
    kubectl: &Kubectl,
    node: Option<&str>,
    target: &SshTarget,
    host: &K0sHost,
    survivor: Option<&SshTarget>,
) -> Result<()> {
    if let Some(controller) = survivor {
        etcd_members(controller).context("etcd is not healthy after the removal")?;
    }
    if let Some(node) = node {
        let found = kubectl.read(&["get", "node", node, "--ignore-not-found", "-o", "name"])?;
        if !found.trim().is_empty() {
            bail!("Kubernetes still lists node {node}");
        }
    }
    if k0s_installed(target)? {
        bail!("k0s is still installed on {}", host.private_address);
    }
    Ok(())
}

/// k0sctl resets k0s without naming CRI-O, so every container keeps running.
/// One of them is the tunnel between the API server and the machines: requests
/// to other services would still go to the removed machine, and fail.
fn stop_containers(target: &SshTarget) -> Result<()> {
    let output = run_remote_script(
        target,
        r#"running() { find /sys/fs/cgroup/kubepods.slice -name cgroup.procs -exec cat {} + 2>/dev/null | wc -l; }
echo "Stopping $(running) processes of containers that were left."
timeout 120 systemctl stop kubepods.slice
for _ in $(seq 10); do [ "$(running)" = 0 ] && exit 0; sleep 1; done
echo "$(running) processes still run" >&2
exit 1
"#,
        true,
    )
    .context("stopping the containers on the removed machine")?;
    println!("{}", output.trim());
    Ok(())
}

/// `k0s reset` leaves files that k0sctl uploaded. The encryption key must not
/// stay behind on a machine that is no longer a controller.
fn remove_controller_secrets(target: &SshTarget) -> Result<()> {
    run_remote_script(
        target,
        "rm -f /etc/k0s/encryption-config.yaml /etc/k0s/audit-policy.yaml\n",
        true,
    )
    .context("deleting the cluster encryption key from the removed controller")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const BASE: &str = include_str!("../tests/fixtures/native-k0sctl.yaml");

    fn cluster(hosts: &[(&str, &str, bool)]) -> ClusterFile {
        let mut cluster = ClusterFile::parse(BASE).unwrap();
        let template = cluster.hosts[0].clone();
        cluster.hosts = hosts
            .iter()
            .map(|(role, address, general)| K0sHost {
                role: (*role).to_owned(),
                hostname: Some(format!("node-{}", address.rsplit('.').next().unwrap())),
                private_address: (*address).to_owned(),
                ssh_address: (*address).to_owned(),
                runs_general_workloads: *general,
                ..template.clone()
            })
            .collect();
        cluster
    }

    #[test]
    fn refuses_removals_that_break_the_cluster() {
        let error =
            |cluster: &ClusterFile, index| check_removal(cluster, index).unwrap_err().to_string();
        let single = cluster(&[
            ("controller+worker", "192.0.2.10", true),
            ("worker", "192.0.2.11", true),
        ]);
        assert!(error(&single, 0).contains("only controller"));
        check_removal(&single, 1).unwrap();

        let two_controllers = cluster(&[
            ("controller", "192.0.2.10", false),
            ("controller", "192.0.2.12", false),
        ]);
        assert!(error(&two_controllers, 0).contains("API address"));
        check_removal(&two_controllers, 1).unwrap();

        let one_cpu_node = cluster(&[
            ("controller", "192.0.2.10", false),
            ("worker", "192.0.2.11", true),
            ("worker", "192.0.2.13", false),
        ]);
        assert!(error(&one_cpu_node, 1).contains("ordinary containers"));
        check_removal(&one_cpu_node, 2).unwrap();
    }

    #[test]
    fn finds_a_node_by_name_or_address_only_when_unambiguous() {
        let mut cluster = cluster(&[
            ("controller", "192.0.2.10", false),
            ("worker", "192.0.2.11", true),
        ]);
        assert_eq!(find_host(&cluster, "NODE-11").unwrap(), 1);
        assert_eq!(find_host(&cluster, "192.0.2.11").unwrap(), 1);
        assert!(find_host(&cluster, "192.0.2.1").is_err());
        for host in &mut cluster.hosts {
            host.ssh_address = "bastion".to_owned();
        }
        assert!(find_host(&cluster, "bastion").is_err());
    }

    #[test]
    fn matches_the_kubernetes_node_by_address_before_name() {
        let nodes = [
            json!({"metadata": {"name": "a"}, "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.1"}]}}),
            json!({"metadata": {"name": "b"}, "status": {"addresses": [{"type": "InternalIP", "address": "10.0.0.11"}]}}),
        ];
        assert_eq!(find_node(&nodes, "10.0.0.1", "b").as_deref(), Some("a"));
        assert_eq!(find_node(&nodes, "10.0.0.9", "b").as_deref(), Some("b"));
        assert_eq!(find_node(&nodes, "10.0.0.9", "c"), None);
    }

    #[test]
    fn lists_only_volumes_bound_to_the_node() {
        let volume = |node: &str| {
            json!({"spec": {
                "capacity": {"storage": "8Gi"},
                "claimRef": {"namespace": "db", "name": "data"},
                "nodeAffinity": {"required": {"nodeSelectorTerms": [
                    {"matchExpressions": [{"key": "kubernetes.io/hostname", "operator": "In", "values": [node]}]}
                ]}}
            }})
        };
        let network_volume = json!({"spec": {"capacity": {"storage": "1Gi"}}});
        let volumes = [volume("a"), volume("a-2"), network_volume];
        assert_eq!(local_volumes(&volumes, "a"), ["db/data (8Gi)"]);
        assert!(local_volumes(&volumes, "c").is_empty());
    }

    #[test]
    fn finds_etcd_members_by_exact_address_or_name() {
        let members = parse_etcd_members(
            r#"{"members":{"a":"https://10.0.0.11:2380","b":"https://[fd00::1]:2380"}}"#,
        )
        .unwrap();
        assert_eq!(
            find_etcd_member(&members, "x", "10.0.0.11"),
            Some("10.0.0.11")
        );
        assert_eq!(find_etcd_member(&members, "x", "fd00::1"), Some("fd00::1"));
        // A member can use a peer address other than the node address.
        assert_eq!(
            find_etcd_member(&members, "A", "10.9.9.9"),
            Some("10.0.0.11")
        );
        assert_eq!(find_etcd_member(&members, "x", "10.0.0.1"), None);
        assert!(parse_etcd_members("no json").is_err());
    }

    #[test]
    fn marks_only_the_selected_host_for_reset() {
        let rendered: YamlValue =
            serde_yaml::from_str(&config_with_reset(BASE, 0).unwrap()).unwrap();
        assert_eq!(rendered["spec"]["hosts"][0]["reset"].as_bool(), Some(true));
        assert!(config_with_reset(BASE, 5).is_err());
    }
}

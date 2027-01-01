//! Start and stop a whole cluster without losing data.

use std::{
    collections::HashSet,
    thread,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use serde_json::Value as JsonValue;

use crate::{
    kubectl::Kubectl,
    ssh::{run_remote_script, SshTarget},
};

const STOP: &str = include_str!("../platform/stop.sh");

const START: &str = "\
set -euo pipefail
found=
for unit in k0scontroller.service k0sworker.service; do
  if systemctl cat \"$unit\" >/dev/null 2>&1; then systemctl start crio.service \"$unit\"; found=yes; fi
done
[ -n \"$found\" ] || { echo 'Kubernetes is not installed here. Run: klab up' >&2; exit 1; }
";

const RUNNING: &str =
    "/usr/local/bin/crun --root /run/crun list | awk '$3 == \"running\" { print $1 }'\n";

const START_LIMIT: Duration = Duration::from_secs(600);

pub fn stop(nodes: &[SshTarget]) -> Result<()> {
    for (phase, message) in [
        ("kubernetes", "Stopping Kubernetes..."),
        ("apps", "Stopping the applications..."),
        ("data", "Stopping the databases and storage..."),
    ] {
        println!("{message}");
        for node in nodes {
            let output = run_remote_script(node, &format!("PHASE={phase}\n{STOP}"), true)?;
            print!("{output}");
        }
    }
    Ok(())
}

/// Start the services of Kubernetes. They may be running already.
pub fn wake(nodes: &[SshTarget]) -> Result<()> {
    for node in nodes {
        run_remote_script(node, START, true)
            .with_context(|| format!("starting Kubernetes on {}", node.name()))?;
    }
    Ok(())
}

pub fn wait_until_ready(kubectl: &Kubectl, nodes: &[SshTarget]) -> Result<()> {
    let end = Instant::now() + START_LIMIT;
    loop {
        let waiting = look(kubectl, nodes)
            .unwrap_or_else(|error| vec![format!("the Kubernetes API ({error:#})")]);
        if waiting.is_empty() {
            return Ok(());
        }
        if Instant::now() >= end {
            bail!(
                "not ready after {} minutes:\n  {}",
                START_LIMIT.as_secs() / 60,
                waiting.join("\n  ")
            );
        }
        thread::sleep(Duration::from_secs(4));
    }
}

fn look(kubectl: &Kubectl, nodes: &[SshTarget]) -> Result<Vec<String>> {
    let pods = kubectl.items("pods")?;
    let waiting = not_ready(&pods, None);
    if !waiting.is_empty() {
        if let Some(old) = name_service_in_the_way(&pods, kubectl.items("nodes")?.len()) {
            kubectl.read(&[
                "-n",
                "kube-system",
                "scale",
                "replicaset",
                &old,
                "--replicas=0",
            ])?;
        }
        return Ok(waiting);
    }
    // After a stop, Kubernetes reports the old containers as ready for a while.
    // Only containers that are really running count.
    let mut running = HashSet::new();
    for node in nodes {
        running.extend(
            run_remote_script(node, RUNNING, true)?
                .lines()
                .map(str::to_owned),
        );
    }
    Ok(not_ready(&pods, Some(&running)))
}

/// With several machines, k0s gives each copy of the name service its own. When
/// one machine is left, the new copy waits for the old one to go, and the old
/// one for the new copy to run. Returns what the old one belongs to.
fn name_service_in_the_way(pods: &[JsonValue], machines: usize) -> Option<String> {
    if machines != 1 {
        return None;
    }
    let of_name_service = || {
        pods.iter().filter(|pod| {
            pod["metadata"]["namespace"] == "kube-system"
                && pod["metadata"]["labels"]["k8s-app"] == "kube-dns"
        })
    };
    let owner = |pod: &JsonValue| {
        let owner = &pod["metadata"]["ownerReferences"][0];
        (owner["kind"] == "ReplicaSet").then(|| owner["name"].as_str().map(str::to_owned))?
    };
    let new = owner(of_name_service().find(|pod| pod["spec"]["nodeName"].is_null())?)?;
    of_name_service()
        .filter(|pod| !pod["spec"]["nodeName"].is_null())
        .filter_map(owner)
        .find(|old| *old != new)
}

/// Pods that should be running and are not. Jobs come and go by themselves.
pub fn not_ready(pods: &[JsonValue], running: Option<&HashSet<String>>) -> Vec<String> {
    if pods.is_empty() {
        return vec!["no containers yet".to_owned()];
    }
    let is_up = |container: &JsonValue| {
        container["ready"] == true
            && running.is_none_or(|running| {
                let id = container["containerID"].as_str().unwrap_or_default();
                running.contains(id.strip_prefix("cri-o://").unwrap_or(id))
            })
    };
    pods.iter()
        .filter(|pod| {
            let finished = matches!(
                pod["status"]["phase"].as_str(),
                Some("Succeeded" | "Failed")
            );
            let of_a_job = pod["metadata"]["ownerReferences"]
                .as_array()
                .is_some_and(|owners| owners.iter().any(|owner| owner["kind"] == "Job"));
            let ready = pod["status"]["containerStatuses"]
                .as_array()
                .is_some_and(|all| !all.is_empty() && all.iter().all(is_up));
            !finished && !of_a_job && !ready
        })
        .map(|pod| {
            let text = |key: &str| pod["metadata"][key].as_str().unwrap_or("?").to_owned();
            let full = pod["status"]["conditions"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|condition| {
                    condition["reason"] == "Unschedulable"
                        && condition["message"]
                            .as_str()
                            .is_some_and(|message| message.contains("Insufficient"))
                });
            format!(
                "{}/{}{}",
                text("namespace"),
                text("name"),
                if full {
                    " (no machine has room for it: lower its cpu or memory, or add a machine with `klab node add`)"
                } else {
                    ""
                }
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn pod(name: &str, phase: &str, ready: bool, owner: &str) -> JsonValue {
        json!({
            "metadata": {"namespace": "a", "name": name, "ownerReferences": [{"kind": owner}]},
            "status": {"phase": phase, "containerStatuses":
                [{"ready": ready, "containerID": format!("cri-o://{name}")}]},
        })
    }

    #[test]
    fn the_name_service_makes_way_only_on_a_single_machine() {
        let pod = |set: &str, app: &str, node: Option<&str>| {
            serde_json::json!({
                "metadata": {
                    "namespace": "kube-system",
                    "labels": {"k8s-app": app},
                    "ownerReferences": [{"kind": "ReplicaSet", "name": set}],
                },
                "spec": {"nodeName": node},
            })
        };
        let stuck = [
            pod("new", "kube-dns", None),
            pod("old", "kube-dns", Some("a")),
        ];
        assert_eq!(name_service_in_the_way(&stuck, 1).as_deref(), Some("old"));
        assert_eq!(name_service_in_the_way(&stuck, 2), None);
        // Nothing to replace it, the same version, or another program.
        assert_eq!(name_service_in_the_way(&stuck[1..], 1), None);
        let same = [
            pod("one", "kube-dns", None),
            pod("one", "kube-dns", Some("a")),
        ];
        assert_eq!(name_service_in_the_way(&same, 1), None);
        let other = [pod("new", "else", None), pod("old", "else", Some("a"))];
        assert_eq!(name_service_in_the_way(&other, 1), None);
    }

    #[test]
    fn says_when_the_machines_are_full() {
        let mut waiting = pod("a", "Pending", false, "ReplicaSet");
        waiting["status"]["conditions"] = json!([{
            "type": "PodScheduled", "status": "False", "reason": "Unschedulable",
            "message": "0/1 nodes are available: 1 Insufficient memory.",
        }]);
        assert!(not_ready(&[waiting], None)[0].contains("klab node add"));
    }

    #[test]
    fn only_containers_that_really_run_are_ready() {
        let pods = [
            pod("good", "Running", true, "ReplicaSet"),
            pod("bad", "Running", false, "ReplicaSet"),
            pod("job", "Running", false, "Job"),
            pod("done", "Succeeded", false, "ReplicaSet"),
        ];
        assert_eq!(not_ready(&pods, None), ["a/bad"]);
        assert_eq!(not_ready(&pods, Some(&HashSet::new())), ["a/good", "a/bad"]);
        assert_eq!(not_ready(&[], None).len(), 1);
    }
}

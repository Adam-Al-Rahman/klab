//! The services of `klab.yaml`. Each is a module in a public repository, which
//! Flux installs. klab only says which ones, and gives them their passwords.

use std::{
    thread,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use crate::{kubectl::Kubectl, platform::Platform, secrets::Store};

const REPOSITORY: &str = "https://github.com/Adam-Al-Rahman/kubernetes-orchestration.git";

/// The tested version of the modules. A commit cannot be changed afterwards.
const MODULES: &str = "b8d8e3fa76131cf86de3386878322044f86774ab";

const LIMIT: Duration = Duration::from_secs(1200);

/// What Flux has to install, as one object. Flux removes what disappears from it.
pub fn manifest(platform: &Platform) -> Value {
    let commit = platform.overrides.modules.as_deref().unwrap_or(MODULES);
    let mut resources = vec![json!({
        "apiVersion": "source.toolkit.fluxcd.io/v1",
        "kind": "GitRepository",
        "metadata": {"name": "modules", "namespace": "flux-system"},
        "spec": {"interval": "1h", "url": REPOSITORY, "ref": {"commit": commit}},
    })];
    for name in std::iter::once("base").chain(platform.services.enabled()) {
        let depends = if name == "base" {
            json!([])
        } else {
            json!([{"name": "base"}])
        };
        resources.push(json!({
            "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
            "kind": "Kustomization",
            "metadata": {"name": name, "namespace": "flux-system"},
            "spec": {
                "dependsOn": depends,
                "interval": "1h",
                "retryInterval": "1m",
                "timeout": "15m",
                "path": format!("./modules/{name}"),
                "prune": true,
                "sourceRef": {"kind": "GitRepository", "name": "modules"},
                "wait": true,
            },
        }));
    }
    json!({
        "apiVersion": "fluxcd.controlplane.io/v1",
        "kind": "ResourceSet",
        "metadata": {
            "name": "platform",
            "namespace": "flux-system",
            "annotations": {"fluxcd.controlplane.io/reconcileEvery": "1h"},
        },
        "spec": {"resources": resources},
    })
}

/// The services in an earlier manifest.
pub fn installed(manifest: &Value) -> Vec<String> {
    resources(manifest, "Kustomization")
        .filter(|name| *name != "base")
        .map(str::to_owned)
        .collect()
}

fn resources<'a>(manifest: &'a Value, kind: &'a str) -> impl Iterator<Item = &'a str> {
    manifest["spec"]["resources"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(move |item| item["kind"] == kind)
        .filter_map(|item| item["metadata"]["name"].as_str())
}

/// The passwords that the modules expect, and the namespaces they belong in.
fn credentials(platform: &Platform, store: &mut Store) -> Result<Vec<Value>> {
    let mut objects = Vec::new();
    for service in platform.services.enabled() {
        let secrets = match service {
            "postgres" => {
                let (certificate, key) = store.authority("postgres-ca", "PostgreSQL")?;
                vec![(
                    "postgres-server-ca",
                    json!({"ca.crt": certificate, "ca.key": key}),
                )]
            }
            "rustfs" => vec![(
                "rustfs-credentials",
                json!({
                    "RUSTFS_ACCESS_KEY": "admin",
                    "RUSTFS_SECRET_KEY": store.password("rustfs-admin")?,
                }),
            )],
            _ => vec![],
        };
        objects.push(namespace(service, json!({})));
        for (name, data) in secrets {
            objects.push(secret(service, name, data));
        }
    }
    Ok(objects)
}

fn namespace(name: &str, labels: Value) -> Value {
    let mut labels = labels;
    labels["pod-security.kubernetes.io/enforce"] = "restricted".into();
    json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name, "labels": labels}})
}

fn secret(namespace: &str, name: &str, data: Value) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": name, "namespace": namespace},
        "stringData": data,
    })
}

/// Hand everything to Flux, and wait until it is installed.
pub fn apply(kubectl: &Kubectl, platform: &Platform, store: &mut Store) -> Result<()> {
    println!("\nInstalling the services...");
    let end = Instant::now() + LIMIT;
    let flux = [
        "-n",
        "flux-system",
        "wait",
        "fluxinstance/flux",
        "--for=condition=Ready",
        "--timeout=30s",
    ];
    wait(end, "Flux", || {
        let (ready, answer) = kubectl.send(&flux, "")?;
        Ok(if ready { vec![] } else { vec![answer] })
    })?;

    let objects = credentials(platform, store)?;
    // First on disk: a password that only the cluster knows would be lost with it.
    store.save()?;
    send(
        kubectl,
        &json!({"apiVersion": "v1", "kind": "List", "items": objects}),
    )?;
    let manifest = manifest(platform);
    send(kubectl, &manifest)?;
    let mut shown = Vec::new();
    wait(end, "the services", || {
        let waiting = waiting(
            &kubectl.items_in("flux-system", "kustomizations.kustomize.toolkit.fluxcd.io")?,
            &manifest,
        );
        let names: Vec<String> = waiting
            .iter()
            .map(|line| line.split(':').next().unwrap_or(line).to_owned())
            .collect();
        if names != shown && !names.is_empty() {
            println!("Waiting for: {}", names.join(", "));
            shown = names;
        }
        Ok(waiting)
    })
}

fn send(kubectl: &Kubectl, manifest: &Value) -> Result<()> {
    let arguments = [
        "apply",
        "--server-side",
        "--force-conflicts",
        "--field-manager=klab",
        "-f",
        "-",
    ];
    let text = manifest.to_string();
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        let (accepted, answer) = kubectl.send(&arguments, &text)?;
        if accepted {
            return Ok(());
        }
        if !is_passing(&answer) || Instant::now() >= end {
            bail!("Kubernetes refused a part of the platform: {answer}");
        }
        thread::sleep(Duration::from_secs(3));
    }
}

/// Answers of a Kubernetes whose parts are still starting, not about the manifest.
fn is_passing(answer: &str) -> bool {
    [
        "unable to handle the request",
        "connection refused",
        "failed calling webhook",
        "etcdserver: ",
        "TLS handshake timeout",
        "unexpected EOF",
    ]
    .iter()
    .any(|part| answer.contains(part))
}

/// Modules that do not run the wanted version yet, with the reason.
pub fn waiting(kustomizations: &[Value], manifest: &Value) -> Vec<String> {
    let commit = manifest["spec"]["resources"][0]["spec"]["ref"]["commit"]
        .as_str()
        .unwrap_or_default();
    let mut waiting: Vec<String> = resources(manifest, "Kustomization")
        .filter(|name| {
            !kustomizations
                .iter()
                .any(|found| found["metadata"]["name"] == *name)
        })
        .map(|name| format!("{name}: not created yet"))
        .collect();
    for found in kustomizations {
        let ready = found["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|condition| condition["type"] == "Ready");
        let newest = found["status"]["lastAppliedRevision"]
            .as_str()
            .is_some_and(|revision| revision.ends_with(commit))
            && found["status"]["observedGeneration"] == found["metadata"]["generation"];
        if !newest || ready.is_none_or(|ready| ready["status"] != "True") {
            waiting.push(format!(
                "{}: {}",
                found["metadata"]["name"].as_str().unwrap_or("?"),
                ready
                    .and_then(|ready| ready["message"].as_str())
                    .unwrap_or("not started yet")
            ));
        }
    }
    waiting
}

fn wait(end: Instant, what: &str, mut look: impl FnMut() -> Result<Vec<String>>) -> Result<()> {
    loop {
        let waiting = look().unwrap_or_else(|error| vec![format!("{error:#}")]);
        if waiting.is_empty() {
            return Ok(());
        }
        if Instant::now() >= end {
            bail!(
                "{what} not ready after {} minutes. Run `klab up` again after solving this:\n  {}",
                LIMIT.as_secs() / 60,
                waiting.join("\n  ")
            );
        }
        thread::sleep(Duration::from_secs(3));
    }
}

/// Open a service for the person at this computer, and for nobody else.
pub fn login(kubectl: &Kubectl, platform: &Platform, store: &mut Store, name: &str) -> Result<()> {
    if !platform.services.enabled().any(|service| service == name) {
        let on: Vec<&str> = platform.services.enabled().collect();
        bail!("{name} is not on in klab.yaml. On are: {}", on.join(", "));
    }
    match name {
        "postgres" => {
            let primary = kubectl.read(&[
                "-n",
                "postgres",
                "get",
                "clusters.postgresql.cnpg.io",
                "postgres",
                "-o",
                "jsonpath={.status.currentPrimary}",
            ])?;
            println!(
                "Administrator of all databases. \\l lists them, \\c NAME opens one, \\q quits."
            );
            kubectl.show(&[
                "-n", "postgres", "exec", "-it", &primary, "-c", "postgres", "--", "psql",
            ])?;
        }
        "rustfs" => {
            println!(
                "Website:  http://localhost:9001/rustfs/console/\nS3:       http://localhost:9000\nUser:     admin\nPassword: {}\n\nOnly this computer can open it. Ctrl-C closes it.",
                store.password("rustfs-admin")?
            );
            kubectl.show(&[
                "-n",
                "rustfs",
                "port-forward",
                "--address=127.0.0.1",
                "service/rustfs-svc",
                "9000",
                "9001",
            ])?;
        }
        other => return Err(anyhow::anyhow!("{other} has no login")).context("klab login"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn platform(services: &str) -> Platform {
        Platform::parse(&format!(
            "name: lab\nnodes: [{{host: local}}]\nservices: {services}"
        ))
        .unwrap()
    }

    #[test]
    fn tries_again_only_when_that_can_help() {
        assert!(is_passing(
            "error validating data: the server is currently unable to handle the request"
        ));
        assert!(!is_passing(
            "Secret \"x\" is invalid: metadata.name: Invalid value"
        ));
        assert!(!is_passing(
            "secrets is forbidden: User cannot create resource"
        ));
    }

    #[test]
    fn only_enabled_services_are_installed() {
        let manifest = manifest(&platform("{postgres: on, rustfs: off}"));
        assert_eq!(installed(&manifest), ["postgres"]);
        let commit = &manifest["spec"]["resources"][0]["spec"]["ref"]["commit"];
        assert_eq!(commit.as_str().unwrap().len(), 40);
    }

    #[test]
    fn the_manifest_has_no_passwords() {
        let folder = tempfile::tempdir().unwrap();
        let mut store = Store::open(folder.path()).unwrap();
        let platform = platform("{rustfs: on}");
        let secrets = credentials(&platform, &mut store).unwrap();
        let password = store.password("rustfs-admin").unwrap();
        assert!(secrets
            .iter()
            .any(|item| item.to_string().contains(&password)));
        assert!(!manifest(&platform).to_string().contains(&password));
    }

    #[test]
    fn ready_means_this_version_is_ready() {
        let manifest = manifest(&platform("{}"));
        let commit = MODULES;
        let base = |revision: &str, status: &str| {
            json!({
                "metadata": {"name": "base", "generation": 2},
                "status": {
                    "observedGeneration": 2,
                    "lastAppliedRevision": format!("sha1:{revision}"),
                    "conditions": [{"type": "Ready", "status": status, "message": "broken"}],
                },
            })
        };
        assert!(waiting(&[base(commit, "True")], &manifest).is_empty());
        assert_eq!(
            waiting(&[base(commit, "False")], &manifest),
            ["base: broken"]
        );
        assert_eq!(waiting(&[base("old", "True")], &manifest).len(), 1);
        assert_eq!(waiting(&[], &manifest), ["base: not created yet"]);
    }
}

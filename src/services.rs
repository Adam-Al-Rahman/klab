//! The services of `klab.yaml`. Each is a module in a public repository, which
//! Flux installs. klab only says which ones, and gives them their passwords.

use std::{
    net::ToSocketAddrs,
    path::Path,
    thread,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use crate::{
    apps, builds,
    config::ClusterFile,
    kubectl::Kubectl,
    platform::{Platform, Site},
    secrets::Store,
};

const REPOSITORY: &str = "https://github.com/Adam-Al-Rahman/kubernetes-orchestration.git";

/// The tested version of the modules. A commit cannot be changed afterwards.
const MODULES: &str = "eb563c7b3e0d62a2d3a4886206ffa88756c20089";

const LIMIT: Duration = Duration::from_secs(1200);

/// What Flux has to install, as one object. Flux removes what disappears from it.
pub fn manifest(platform: &Platform, store: &mut Store) -> Result<Value> {
    let commit = platform.overrides.modules.as_deref().unwrap_or(MODULES);
    let mut resources = vec![
        json!({
            "apiVersion": "source.toolkit.fluxcd.io/v1",
            "kind": "GitRepository",
            "metadata": {"name": "modules", "namespace": "flux-system"},
            "spec": {"interval": "1h", "url": REPOSITORY, "ref": {"commit": commit}},
        }),
        kustomization("base", "base", json!([])),
    ];
    let sites = platform.sites();
    if let Some(certificates) = platform.certificates.as_ref().filter(|_| !sites.is_empty()) {
        let mut module = kustomization("gateway", "gateway", json!([{"name": "base"}]));
        let settings = json!([{
            "email": certificates.email,
            "server": certificates.server,
            "ca": platform.authority()?,
            "sites": sites,
        }]);
        module["spec"]["postBuild"] =
            json!({"substitute": {"SETTINGS": apps::as_settings(&settings)}});
        resources.push(module);
    }
    for name in platform.services.enabled() {
        let mut depends = json!([{"name": "base"}]);
        if name == "infisical" {
            resources.push(apps::database(name));
            depends = json!([{"name": "base"}, {"name": "database-infisical"}]);
        }
        let mut module = kustomization(name, name, depends);
        if name == "postgres" {
            // A second copy on another machine, which takes over when one fails.
            let several = platform.workers() > 1;
            module["spec"]["postBuild"] = json!({"substitute": {
                "INSTANCES": if several { "\"2\"" } else { "\"1\"" },
                "SEVERAL": format!("\"{several}\""),
            }});
        }
        if name == "forgejo" {
            let site = sites.iter().find(|site| site.name == name);
            let mut settings = match site {
                Some(site) => json!({
                    "DOMAIN": site.domain,
                    "ADDRESS": format!("https://{}/", site.domain),
                }),
                None => json!({"DOMAIN": "localhost", "ADDRESS": "http://localhost:3000/"}),
            };
            settings["BUILDS"] = format!("\"{}\"", platform.builds()).into();
            module["spec"]["postBuild"] = json!({"substitute": settings});
        }
        resources.push(module);
    }
    if platform.builds() {
        let depends = json!([{"name": "forgejo"}, {"name": "gateway"}]);
        let mut module = kustomization("builds", "builds", depends);
        module["spec"]["postBuild"] = json!({"substitute": {"DOMAIN": platform.registry()}});
        resources.push(module);
    }
    resources.extend(apps::manifests(platform, store)?);
    Ok(json!({
        "apiVersion": "fluxcd.controlplane.io/v1",
        "kind": "ResourceSet",
        "metadata": {
            "name": "platform",
            "namespace": "flux-system",
            "annotations": {"fluxcd.controlplane.io/reconcileEvery": "1h"},
        },
        "spec": {"resources": resources},
    }))
}

pub fn kustomization(name: &str, module: &str, depends: Value) -> Value {
    json!({
        "apiVersion": "kustomize.toolkit.fluxcd.io/v1",
        "kind": "Kustomization",
        "metadata": {"name": name, "namespace": "flux-system"},
        "spec": {
            "dependsOn": depends,
            "interval": "1h",
            "retryInterval": "1m",
            "timeout": "15m",
            "path": format!("./modules/{module}"),
            "prune": true,
            "sourceRef": {"kind": "GitRepository", "name": "modules"},
            "wait": true,
        },
    })
}

/// The services in an earlier manifest.
pub fn installed(manifest: &Value) -> Vec<String> {
    resources(manifest, "Kustomization")
        .filter(|name| {
            !["base", "gateway", "builds"].contains(name)
                && !name.starts_with("app-")
                && !name.starts_with("database-")
        })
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
            "forgejo" => vec![("forgejo-admin", administrator(service, store)?)],
            "monitoring" => vec![("grafana-admin", administrator(service, store)?)],
            "infisical" => {
                let database = store.password("infisical-postgres")?;
                let valkey = store.password("infisical-valkey")?;
                let (certificate, _) = store.authority("postgres-ca", "PostgreSQL")?;
                objects.push(namespace("postgres"));
                objects.push(apps::database_login(service, &database));
                vec![
                    (
                        "infisical-secrets",
                        json!({
                            // Infisical wants exactly 16 bytes here.
                            "ENCRYPTION_KEY": &store.password("infisical-encryption")?[..32],
                            "AUTH_SECRET": store.password("infisical-login")?,
                            "DB_CONNECTION_URI": format!("postgresql://infisical:{database}@postgres-rw.postgres.svc.cluster.local:5432/infisical?sslmode=verify-full"),
                            "REDIS_URL": format!("redis://:{valkey}@valkey.infisical.svc.cluster.local:6379"),
                        }),
                    ),
                    ("infisical-valkey", json!({"VALKEY_PASSWORD": valkey})),
                    ("postgres-ca", json!({"ca.crt": certificate})),
                ]
            }
            _ => vec![],
        };
        objects.push(namespace(service));
        for (name, data) in secrets {
            objects.push(secret(service, name, data));
        }
    }
    for (name, app) in &platform.apps {
        objects.extend(apps::credentials(name, app, store)?);
    }
    Ok(objects)
}

fn administrator(service: &str, store: &mut Store) -> Result<Value> {
    Ok(json!({
        "username": "platform-admin",
        "password": store.password(&format!("{service}-admin"))?,
    }))
}

pub fn namespace(name: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {
            "name": name,
            "labels": {"pod-security.kubernetes.io/enforce": "restricted"},
        },
    })
}

pub fn secret(namespace: &str, name: &str, data: Value) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": name, "namespace": namespace},
        "stringData": data,
    })
}

/// Hand everything to Flux, and wait until it is installed.
pub fn apply(
    kubectl: &Kubectl,
    cluster: &ClusterFile,
    platform: &Platform,
    store: &mut Store,
) -> Result<()> {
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

    let mut objects = credentials(platform, store)?;
    objects.extend(builds::prepare(cluster, platform)?);
    // First on disk: a password that only the cluster knows would be lost with it.
    store.save()?;
    // A platform without services has none, and Kubernetes refuses an empty list.
    if !objects.is_empty() {
        send(
            kubectl,
            &json!({"apiVersion": "v1", "kind": "List", "items": objects}),
        )?;
    }
    let manifest = manifest(platform, store)?;
    let postgres = platform.services.enabled().any(|name| name == "postgres");
    if !postgres {
        let kinds = "databases.postgresql.cnpg.io,databaseroles.postgresql.cnpg.io";
        let_go(kubectl, "postgres", kinds)?;
        // Without its operator and network rules, the server takes minutes to stop.
        let_go(kubectl, "postgres", "clusters.postgresql.cnpg.io")?;
    }
    if !platform.builds() {
        let kinds = "scaledjobs.keda.sh,triggerauthentications.keda.sh";
        let_go(kubectl, "forgejo-runner", kinds)?;
    }
    ask_again_for_certificates(kubectl, platform)?;
    send(kubectl, &manifest)?;
    let look = || -> Result<Vec<String>> {
        let found =
            kubectl.items_in("flux-system", "kustomizations.kustomize.toolkit.fluxcd.io")?;
        Ok(waiting(&found, &manifest))
    };
    if platform.registry().is_some() {
        // The others wait for logins that only a running Forgejo can give.
        println!("Waiting for: forgejo");
        wait(end, "Forgejo", || {
            let mut waiting = look()?;
            waiting.retain(|line| line.starts_with("forgejo:"));
            Ok(waiting)
        })?;
        builds::log_in(kubectl, platform)?;
    }
    let mut shown = Vec::new();
    let mut since = Instant::now();
    let mut explained = false;
    wait(end, "the services", || {
        if postgres {
            drop_lost_copy(kubectl)?;
        }
        let waiting = look()?;
        let names: Vec<String> = waiting
            .iter()
            .map(|line| line.split(':').next().unwrap_or(line).to_owned())
            .collect();
        if names != shown && !names.is_empty() {
            println!("Waiting for: {}", names.join(", "));
            shown = names;
            since = Instant::now();
            explained = false;
        } else if !explained && !waiting.is_empty() && since.elapsed().as_secs() >= 120 {
            println!("This takes longer than usual:\n  {}", waiting.join("\n  "));
            explained = true;
        }
        Ok(waiting)
    })
}

/// Delete what only its operator can finish deleting, while that one still runs.
/// Flux removes both at once, and the namespace would never go. No data is lost.
fn let_go(kubectl: &Kubectl, namespace: &str, kinds: &str) -> Result<()> {
    let there = kubectl.read(&[
        "get",
        "namespace",
        namespace,
        "--ignore-not-found",
        "--output=name",
    ])?;
    if there.trim().is_empty() {
        return Ok(());
    }
    let (deleted, answer) = kubectl.send(
        &[
            "-n",
            namespace,
            "delete",
            kinds,
            "--all",
            "--cascade=foreground",
            "--timeout=5m",
        ],
        "",
    )?;
    // The definition of the kind goes last, after all of them.
    if !deleted && !answer.contains("doesn't have a resource type") {
        bail!("removing {namespace}: {answer}\nRun `klab up` again");
    }
    Ok(())
}

pub fn send(kubectl: &Kubectl, manifest: &Value) -> Result<()> {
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

/// With one machine left, PostgreSQL goes back to one copy. Its operator never
/// removes a copy that cannot start, such as one whose machine is gone.
fn drop_lost_copy(kubectl: &Kubectl) -> Result<()> {
    // During the first installation, Kubernetes does not know this kind yet.
    let clusters = kubectl
        .items_in("postgres", "clusters.postgresql.cnpg.io")
        .unwrap_or_default();
    let Some(cluster) = clusters.first() else {
        return Ok(());
    };
    for name in lost_copies(cluster, &kubectl.items_in("postgres", "pods")?) {
        for kind in ["pvc", "pod"] {
            let (deleted, answer) = kubectl.send(
                &[
                    "-n",
                    "postgres",
                    "delete",
                    kind,
                    &name,
                    "--ignore-not-found",
                    "--wait=false",
                ],
                "",
            )?;
            if !deleted {
                bail!("removing a copy of the database without a machine: {answer}");
            }
        }
    }
    Ok(())
}

/// Never the primary, and nothing that has a machine.
fn lost_copies(cluster: &Value, pods: &[Value]) -> Vec<String> {
    let primary = cluster["status"]["currentPrimary"].as_str();
    let works = cluster["status"]["readyInstances"].as_u64() >= Some(1);
    if cluster["spec"]["instances"] != 1 || primary.is_none() || !works {
        return Vec::new();
    }
    pods.iter()
        .filter(|pod| {
            pod["metadata"]["labels"]["cnpg.io/cluster"] == "postgres"
                && pod["metadata"]["labels"]["cnpg.io/podRole"] == "instance"
                && pod["spec"]["nodeName"].is_null()
        })
        .filter_map(|pod| pod["metadata"]["name"].as_str())
        .filter(|name| Some(*name) != primary)
        .map(str::to_owned)
        .collect()
}

/// Modules that do not run the wanted version yet, with the reason.
pub fn waiting(kustomizations: &[Value], manifest: &Value) -> Vec<String> {
    let commit = manifest["spec"]["resources"][0]["spec"]["ref"]["commit"]
        .as_str()
        .unwrap_or_default();
    let wanted = manifest["spec"]["resources"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item["kind"] == "Kustomization");
    let mut waiting = Vec::new();
    for wanted in wanted {
        let name = wanted["metadata"]["name"].as_str().unwrap_or("?");
        let Some(found) = kustomizations
            .iter()
            .find(|found| found["metadata"]["name"] == name)
        else {
            waiting.push(format!("{name}: not created yet"));
            continue;
        };
        let ready = found["status"]["conditions"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|condition| condition["type"] == "Ready");
        // Until Flux has seen a change, it reports that the old settings are ready.
        let newest = found["spec"]["postBuild"] == wanted["spec"]["postBuild"]
            && found["status"]["observedGeneration"] == found["metadata"]["generation"]
            && found["status"]["lastAppliedRevision"]
                .as_str()
                .is_some_and(|revision| revision.ends_with(commit));
        if !newest || ready.is_none_or(|ready| ready["status"] != "True") {
            waiting.push(format!(
                "{name}: {}",
                ready
                    .filter(|ready| ready["status"] != "True")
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

/// Write all databases, with their users, into one compressed file.
pub fn dump_databases(kubectl: &Kubectl, file: &Path) -> Result<()> {
    let primary = kubectl.read(&[
        "-n",
        "postgres",
        "get",
        "clusters.postgresql.cnpg.io",
        "postgres",
        "-o",
        "jsonpath={.status.currentPrimary}",
    ])?;
    kubectl.write(
        &[
            "-n",
            "postgres",
            "exec",
            &primary,
            "-c",
            "postgres",
            "--",
            "bash",
            "-c",
            "set -o pipefail; pg_dumpall | gzip",
        ],
        file,
    )
}

/// How busy PostgreSQL is, and what to do when it holds everything else back.
pub fn database_load(kubectl: &Kubectl) -> Result<String> {
    let clusters = kubectl.items_in("postgres", "clusters.postgresql.cnpg.io")?;
    let cluster = clusters.first().context("PostgreSQL is not installed")?;
    let primary = cluster["status"]["currentPrimary"]
        .as_str()
        .context("PostgreSQL has no primary yet")?;
    let query = "select count(*) || ' ' || current_setting('max_connections') from pg_stat_activity where backend_type = 'client backend'";
    let answer = kubectl.read(&[
        "-n", "postgres", "exec", primary, "-c", "postgres", "--", "psql", "-Atc", query,
    ])?;
    let (used, most) = answer
        .trim()
        .split_once(' ')
        .context("reading connections")?;
    let (used, most): (u32, u32) = (used.parse()?, most.parse()?);
    let usage: Value = serde_json::from_str(&kubectl.read(&[
        "get",
        "--raw",
        &format!("/apis/metrics.k8s.io/v1beta1/namespaces/postgres/pods/{primary}"),
    ])?)?;
    let busy: f64 = usage["containers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|container| cores(container["usage"]["cpu"].as_str()?))
        .sum();
    let limit = cluster["spec"]["resources"]["limits"]["cpu"]
        .as_str()
        .and_then(cores)
        .context("PostgreSQL has no processor limit")?;
    Ok(describe_load(used, most, busy, limit))
}

fn describe_load(used: u32, most: u32, busy: f64, limit: f64) -> String {
    let mut text =
        format!("PostgreSQL: {used} of {most} connections, {busy:.1} of {limit:.1} processors");
    if used * 10 >= most * 8 {
        text += "\n  It is running out of connections. More copies of an application make this worse: use fewer connections in each copy.";
    }
    if busy >= limit * 0.8 {
        text += "\n  It is the bottleneck. More copies of an application do not help: look for slow queries with `klab login postgres`.";
    }
    text
}

/// Kubernetes writes processors as 2, 250m or 1234567n.
fn cores(text: &str) -> Option<f64> {
    let (number, unit) = match text.strip_suffix(['m', 'u', 'n']) {
        Some(number) => (number, text.chars().last()?),
        None => (text, ' '),
    };
    let divisor = match unit {
        'm' => 1e3,
        'u' => 1e6,
        'n' => 1e9,
        _ => 1.0,
    };
    Some(number.parse::<f64>().ok()? / divisor)
}

fn open(
    kubectl: &Kubectl,
    namespace: &str,
    service: &str,
    ports: &[&str],
    message: &str,
) -> Result<()> {
    println!("{message}\n\nOnly this computer can open it. Ctrl-C closes it.");
    let mut arguments = vec![
        "-n",
        namespace,
        "port-forward",
        "--address=127.0.0.1",
        service,
    ];
    arguments.extend(ports);
    kubectl.show(&arguments)?;
    Ok(())
}

/// The gateway asks for a certificate only when it starts, and never again after
/// a failure, such as a domain that did not point to it yet. So start it again.
fn ask_again_for_certificates(kubectl: &Kubectl, platform: &Platform) -> Result<()> {
    if platform.sites().is_empty() {
        return Ok(());
    }
    let (_, log) = kubectl.send(&["-n", "gateway", "logs", "deployment/gateway"], "")?;
    if log.contains("Unable to obtain ACME certificate") {
        let (deleted, answer) = kubectl.send(
            &[
                "-n",
                "gateway",
                "delete",
                "pods",
                "--selector=app.kubernetes.io/name=gateway",
            ],
            "",
        )?;
        if !deleted {
            bail!("asking for the certificates again: {answer}");
        }
    }
    Ok(())
}

/// The domains that have no certificate, in the measurements of the gateway.
fn without_certificate<'a>(sites: &'a [Site], metrics: &str) -> Vec<&'a str> {
    let names: Vec<&str> = metrics
        .lines()
        .filter(|line| line.starts_with("traefik_tls_certs_not_after{"))
        .filter_map(|line| line.split("sans=\"").nth(1)?.split('"').next())
        .flat_map(|names| names.split(','))
        .collect();
    sites
        .iter()
        .map(|site| site.domain.as_str())
        .filter(|domain| !names.contains(domain))
        .collect()
}

/// The public domains, and where each has to point. New certificates get some
/// time to arrive.
pub fn public(kubectl: &Kubectl, platform: &Platform, patience: Duration) -> Result<()> {
    let sites = platform.sites();
    if sites.is_empty() {
        return Ok(());
    }
    let address = kubectl.read(&[
        "-n",
        "gateway",
        "get",
        "service",
        "gateway",
        "-o",
        "jsonpath={.status.loadBalancer.ingress[*].ip}",
    ])?;
    println!("\nPublic, through the machine with the address {address}:");
    for site in &sites {
        let points_to = (site.domain.as_str(), 443)
            .to_socket_addrs()
            .ok()
            .and_then(|mut found| found.next());
        match points_to {
            Some(found) => println!("  https://{} (points to {})", site.domain, found.ip()),
            None => println!(
                "  https://{} (points nowhere yet: at your domain provider, add an A record with the public address of that machine)",
                site.domain
            ),
        }
    }
    let end = Instant::now() + patience;
    loop {
        let (_, metrics) = kubectl.send(
            &[
                "-n",
                "gateway",
                "exec",
                "deployment/gateway",
                "--",
                "wget",
                "-qO-",
                "http://127.0.0.1:9100/metrics",
            ],
            "",
        )?;
        let missing = without_certificate(&sites, &metrics);
        if missing.is_empty() {
            return Ok(());
        }
        if Instant::now() >= end {
            println!("\nNo certificate yet, so browsers cannot open: {}\nCheck that the domain points to your public address and that port 443 is open there. Then run `klab up` again.", missing.join(", "));
            return Ok(());
        }
        thread::sleep(Duration::from_secs(3));
    }
}

/// What is wrong now, and what to do about it, according to the monitoring.
pub fn alerts(kubectl: &Kubectl) -> Result<Vec<String>> {
    let answer = kubectl.read(&[
        "-n",
        "monitoring",
        "exec",
        "deployment/alertmanager",
        "--",
        "amtool",
        "alert",
        "query",
        "--output=json",
        "--alertmanager.url=http://localhost:9093",
    ])?;
    let alerts: Vec<Value> = serde_json::from_str(&answer).context("reading the alerts")?;
    Ok(alerts
        .iter()
        .map(|alert| {
            let text = |key: &str| alert["annotations"][key].as_str().unwrap_or("?");
            format!("{}. {}", text("summary"), text("action"))
        })
        .collect())
}

/// Open a service for the person at this computer, and for nobody else.
pub fn login(kubectl: &Kubectl, platform: &Platform, store: &mut Store, name: &str) -> Result<()> {
    if let Some(app) = platform.apps.get(name) {
        return open(
            kubectl,
            &format!("app-{name}"),
            "service/app",
            &[&format!("{}:80", app.port)],
            &format!("http://localhost:{}", app.port),
        );
    }
    if !platform.services.enabled().any(|service| service == name) {
        let mut on: Vec<&str> = platform.services.enabled().collect();
        on.extend(platform.apps.keys().map(String::as_str));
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
        "rustfs" => open(
            kubectl,
            "rustfs",
            "service/rustfs-svc",
            &["9000", "9001"],
            &format!(
                "Website:  http://localhost:9001/rustfs/console/\nS3:       http://localhost:9000\nUser:     admin\nPassword: {}",
                store.password("rustfs-admin")?
            ),
        )?,
        "forgejo" => open(
            kubectl,
            "forgejo",
            "service/forgejo-http",
            &["3000"],
            &format!(
                "Website:  {}\nUser:     platform-admin\nPassword: {}",
                match platform.sites().iter().find(|site| site.name == name) {
                    Some(site) => format!("https://{}", site.domain),
                    None => "http://localhost:3000".into(),
                },
                store.password("forgejo-admin")?
            ),
        )?,
        "monitoring" => open(
            kubectl,
            "monitoring",
            "service/grafana",
            &["3001:3000"],
            &format!(
                "Website:  http://localhost:3001\nUser:     platform-admin\nPassword: {}",
                store.password("monitoring-admin")?
            ),
        )?,
        "infisical" => open(
            kubectl,
            "infisical",
            "service/infisical-infisical-standalone-infisical",
            &["8080"],
            "Website:  http://localhost:8080\n\nThe first time, it asks you to make the administrator account.",
        )?,
        other => bail!("{other} has no login"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listed(platform: &Platform) -> Value {
        let folder = tempfile::tempdir().unwrap();
        manifest(platform, &mut Store::open(folder.path()).unwrap()).unwrap()
    }

    fn platform(services: &str) -> Platform {
        Platform::parse(&format!(
            "name: lab\nnodes: [{{host: local}}]\nservices: {services}"
        ))
        .unwrap()
    }

    #[test]
    fn finds_the_domains_without_a_certificate() {
        let site = |domain: &str| Site {
            name: String::new(),
            namespace: String::new(),
            domain: domain.into(),
            url: String::new(),
            login: String::new(),
        };
        let sites = [site("a.example.com"), site("example.com")];
        let metrics = "# HELP traefik_tls_certs_not_after x\ntraefik_tls_certs_not_after{cn=\"\",sans=\"a.example.com,b.example.com\",serial=\"1\"} 1.8e+09\n";
        assert_eq!(without_certificate(&sites, metrics), ["example.com"]);
        assert_eq!(without_certificate(&sites, "").len(), 2);
    }

    #[test]
    fn only_a_copy_without_a_machine_is_dropped() {
        let pod = |name: &str, node: Option<&str>| {
            json!({
                "metadata": {"name": name, "labels": {"cnpg.io/cluster": "postgres", "cnpg.io/podRole": "instance"}},
                "spec": {"nodeName": node},
            })
        };
        let cluster = |wanted: u8, primary: &str| json!({"spec": {"instances": wanted}, "status": {"currentPrimary": primary, "readyInstances": 1}});
        let pods = [pod("postgres-1", Some("a")), pod("postgres-2", None)];
        assert_eq!(
            lost_copies(&cluster(1, "postgres-1"), &pods),
            ["postgres-2"]
        );
        // Two are wanted, it is the primary, or it runs.
        assert!(lost_copies(&cluster(2, "postgres-1"), &pods).is_empty());
        assert!(lost_copies(&cluster(1, "postgres-2"), &pods).is_empty());
        let both = [pod("postgres-1", Some("a")), pod("postgres-2", Some("b"))];
        assert!(lost_copies(&cluster(1, "postgres-1"), &both).is_empty());
        assert!(lost_copies(&json!({"spec": {"instances": 1}}), &pods).is_empty());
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
        let manifest = listed(&platform("{postgres: on, rustfs: off}"));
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
        assert!(!manifest(&platform, &mut store)
            .unwrap()
            .to_string()
            .contains(&password));
    }

    #[test]
    fn says_when_the_database_is_the_bottleneck() {
        assert_eq!(cores("250m"), Some(0.25));
        assert_eq!(cores("500000000n"), Some(0.5));
        assert_eq!(cores("2"), Some(2.0));
        assert!(!describe_load(10, 100, 0.2, 2.0).contains('\n'));
        assert!(describe_load(90, 100, 0.2, 2.0).contains("connections. More"));
        assert!(describe_load(10, 100, 1.9, 2.0).contains("bottleneck"));
    }

    #[test]
    fn ready_means_this_version_is_ready() {
        let manifest = listed(&platform("{}"));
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
        let mut old = base(commit, "True");
        old["spec"]["postBuild"]["substitute"]["SETTINGS"] = "old".into();
        assert_eq!(waiting(&[old], &manifest), ["base: not started yet"]);
    }
}

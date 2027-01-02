//! The commands that work from `klab.yaml`.

use std::{
    fs,
    io::{ErrorKind, IsTerminal, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};

use crate::{
    app::{confirm_or_require_yes, reconcile, survey, target_from_host},
    apps, backup,
    cli::{
        GpuMode, InitArgs, LoginArgs, LogsArgs, NodeAddArgs, NodeRemoveArgs, NodeRole, PlanArgs,
        SecretsSetArgs, StopArgs, UpArgs, UpgradeArgs,
    },
    config::{
        append_list_item, atomic_write_with_backup, remove_list_item, yaml_quote, ClusterFile,
    },
    k0sctl::{verify_cluster_after_apply, wait_for_api_server},
    kubectl::Kubectl,
    operation_lock::ClusterOperationLock,
    platform::Platform,
    power, remove,
    render::{differences, discover, render, target, Machine, SECURITY_FILES},
    secrets, services,
    ssh::{run_remote_script, SshTarget},
    tooling,
};

const NEW_FILE: &str = "\
# The whole platform. `klab plan` shows what a change would do.
name: NAME
nodes:
  # Add more with: klab node add HOST --role worker
  - host: local # this machine; others: IP address or SSH name
    role: controller+worker
    gpu: auto # none: do not use the GPU
services:
  postgres: on # databases
  rustfs: on # S3 storage for files
  forgejo: off # Git, issues and packages
  monitoring: off # measurements, alerts and dashboards
  infisical: off # a place for the secrets of a team
# backup: {to: /mnt/backup/klab} # a disk or place outside this machine, for `klab backup`
";

/// Where klab keeps what it makes from a `klab.yaml`.
pub struct Paths {
    /// The generated k0sctl configuration.
    pub config: PathBuf,
    /// What Flux was told to install. Without passwords.
    services: PathBuf,
    /// Exists while a `klab up` is not finished. Contains `first` when it
    /// makes a new cluster.
    pub pending: PathBuf,
    pub secrets: PathBuf,
}

impl Paths {
    pub fn new(file: &Path, name: &str) -> Result<Self> {
        let config = k0sctl_config(file);
        let home = std::env::var_os("HOME").context("HOME is not set")?;
        Ok(Self {
            pending: config.with_file_name("pending"),
            services: config.with_file_name("services.yaml"),
            config,
            secrets: Path::new(&home).join(".klab-secrets").join(name),
        })
    }
}

pub fn k0sctl_config(file: &Path) -> PathBuf {
    file.parent()
        .unwrap_or(Path::new(""))
        .join(".klab")
        .join("k0sctl.yaml")
}

pub fn init(file: &Path, args: &InitArgs) -> Result<()> {
    let text = NEW_FILE.replace("NAME", &args.name);
    Platform::parse(&text)?;
    let mut new = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(file)
    {
        Ok(new) => new,
        Err(error) if error.kind() == ErrorKind::AlreadyExists => bail!(
            "{} exists already. Edit it, then run: klab plan",
            file.display()
        ),
        Err(error) => return Err(error).with_context(|| format!("creating {}", file.display())),
    };
    new.write_all(text.as_bytes())
        .with_context(|| format!("writing {}", file.display()))?;
    println!("Created {}. Next: klab plan", file.display());
    Ok(())
}

pub fn plan(file: &Path, args: &PlanArgs) -> Result<()> {
    let change = Change::prepare(file, Platform::load(file)?)?;
    if args.full {
        print!("{}", change.new);
        return Ok(());
    }
    change.show()
}

pub fn up(file: &Path, args: &UpArgs) -> Result<()> {
    let change = Change::prepare(file, Platform::load(file)?)?;
    change.show()?;
    if !change.newer()?.is_empty() {
        bail!("this klab brings other versions than the platform has. First run: klab upgrade");
    }
    change.check_removals(&args.remove)?;
    change.confirm(args.yes)?;
    change.apply()
}

/// Like `up`, for other versions: check, keep a copy, change, check again.
pub fn upgrade(file: &Path, args: &UpgradeArgs) -> Result<()> {
    let change = Change::prepare(file, Platform::load(file)?)?;
    let versions = change.newer()?;
    // One that stopped halfway has the new versions in its files already.
    let needed = !versions.is_empty() || change.unfinished;
    let Some(current) = change.current.as_ref().filter(|_| needed) else {
        println!(
            "The platform has the versions of this klab, {}. For newer ones, install a newer klab first.",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    };
    check_versions(
        &current.kubernetes_version,
        &ClusterFile::parse(&change.new)?.kubernetes_version,
    )?;
    change.check_removals(&[])?;
    if change.unfinished {
        println!("Continuing what was not finished.");
    } else {
        println!("New versions:\n  {}", versions.join("\n  "));
        println!("\nFirst, a check of the platform as it is...");
        verify(file).context(
            "nothing was changed: an upgrade starts from a platform that works. Solve this first",
        )?;
    }
    change.confirm(args.yes)?;
    if !change.unfinished {
        let copy = keep_copy(&change.paths, current, &change.platform)
            .context("nothing was changed: the copy for emergencies failed")?;
        println!("{copy}");
    }
    change
        .apply()
        .and_then(|()| verify(file))
        .context("the upgrade stopped here. Solve this, then continue with: klab upgrade")?;
    println!("\nThe upgrade is complete.");
    Ok(())
}

/// Kubernetes supports one minor version at a time, and never the way back.
fn check_versions(old: &str, new: &str) -> Result<()> {
    let parts = |version: &str| -> Result<Vec<u32>> {
        version
            .trim_start_matches('v')
            .split(['.', '+', '-'])
            .take(3)
            .map(|part| {
                part.parse()
                    .with_context(|| format!("reading the version {version}"))
            })
            .collect()
    };
    let (from, to) = (parts(old)?, parts(new)?);
    if to < from {
        bail!("Kubernetes cannot go back from {old} to {new}. Use a newer klab, or remove overrides.kubernetes");
    }
    if to[0] != from[0] || to[1] > from[1] + 1 {
        bail!(
            "Kubernetes cannot jump from {old} to {new}. Upgrade with each klab release in between"
        );
    }
    Ok(())
}

/// The state of the cluster on its controller, and the databases here.
fn keep_copy(paths: &Paths, cluster: &ClusterFile, platform: &Platform) -> Result<String> {
    println!("\nKeeping a copy for emergencies...");
    let controller = targets(cluster)?
        .into_iter()
        .zip(&cluster.hosts)
        .find(|(_, host)| host.role != "worker")
        .context("no controller")?
        .0;
    let place = run_remote_script(&controller, KEEP_STATE, true)?;
    let mut text = format!("  cluster:   {} on {}", place.trim(), controller.name());
    if platform.services.enabled().any(|name| name == "postgres") {
        let kubectl = Kubectl::connect(&paths.config, cluster)?;
        let folder = paths.config.with_file_name("before-upgrade");
        fs::create_dir_all(&folder)?;
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o700))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        let file = folder.join(format!("postgres-{now}.sql.gz"));
        services::dump_databases(&kubectl, &file)?;
        text += &format!("\n  databases: {}", file.display());
        let mut old: Vec<_> = fs::read_dir(&folder)?
            .map(|entry| Ok(entry?.path()))
            .collect::<Result<_>>()?;
        old.sort();
        for path in old.iter().rev().skip(3) {
            fs::remove_file(path).with_context(|| format!("removing {}", path.display()))?;
        }
    }
    Ok(text)
}

/// Keeps the newest three.
const KEEP_STATE: &str = "\
set -euo pipefail
folder=/var/lib/klab/before-upgrade
install -d -m 700 /var/lib/klab \"$folder\"
/usr/local/bin/k0s backup --save-path \"$folder\" >/dev/null 2>\"$folder/log\" || { tail -n 5 \"$folder/log\" >&2; exit 1; }
chmod 600 \"$folder\"/*
ls -1t \"$folder\"/*.tar.gz | tail -n +4 | xargs -r rm --
ls -1t \"$folder\"/*.tar.gz | head -n 1
";

pub fn login(file: &Path, args: &LoginArgs) -> Result<()> {
    let platform = Platform::load(file)?;
    let (paths, cluster) = existing(file)?;
    let kubectl = Kubectl::connect(&paths.config, &cluster)?;
    let mut store = secrets::Store::open(&paths.secrets)?;
    services::login(&kubectl, &platform, &mut store, &args.service)
}

pub fn list_apps(file: &Path) -> Result<()> {
    let platform = Platform::load(file)?;
    let (paths, cluster) = existing(file)?;
    apps::list(&Kubectl::connect(&paths.config, &cluster)?, &platform)
}

pub fn logs(file: &Path, args: &LogsArgs) -> Result<()> {
    find_app(&Platform::load(file)?, &args.app)?;
    let (paths, cluster) = existing(file)?;
    let namespace = format!("app-{}", args.app);
    let mut arguments = vec![
        "-n",
        &namespace,
        "logs",
        "--selector=app.kubernetes.io/name=app",
        "--prefix",
        "--tail=200",
        "--max-log-requests=50",
    ];
    if args.follow {
        arguments.push("--follow");
    }
    Kubectl::connect(&paths.config, &cluster)?.show(&arguments)?;
    Ok(())
}

pub fn set_secret(file: &Path, args: &SecretsSetArgs) -> Result<()> {
    let platform = Platform::load(file)?;
    find_app(&platform, &args.app)?;
    apps::check_variable(&args.name)?;
    let paths = Paths::new(file, &platform.name)?;
    if !paths.secrets.exists() {
        bail!("there are no keys yet. Make them with: klab secrets create");
    }
    let value = if std::io::stdin().is_terminal() {
        rpassword::prompt_password(format!("{} (not shown): ", args.name))?
    } else {
        std::io::read_to_string(std::io::stdin())?
    };
    let value = value.trim_end_matches(['\r', '\n']);
    if value.is_empty() {
        bail!("the value is empty. Nothing was changed");
    }
    let mut store = secrets::Store::open(&paths.secrets)?;
    store.set_app_secret(&args.app, &args.name, value);
    store.save()?;
    println!("Saved. Hand it to {} with: klab up", args.app);
    Ok(())
}

fn find_app(platform: &Platform, name: &str) -> Result<()> {
    if !platform.apps.contains_key(name) {
        let names: Vec<&str> = platform.apps.keys().map(String::as_str).collect();
        bail!(
            "klab.yaml has no application {name:?}. It has: {}",
            names.join(", ")
        );
    }
    Ok(())
}

pub fn create_secrets(file: &Path) -> Result<()> {
    let platform = Platform::load(file)?;
    let paths = Paths::new(file, &platform.name)?;
    let controllers = platform
        .nodes
        .iter()
        .filter(|node| platform.role(node) != NodeRole::Worker)
        .map(target)
        .collect::<Result<Vec<_>>>()?;
    secrets::create(&paths.secrets, &controllers)?;
    println!("The keys in {} are complete.", paths.secrets.display());
    Ok(())
}

pub fn add_node(file: &Path, args: &NodeAddArgs) -> Result<()> {
    let host = args
        .host
        .as_ref()
        .or(args.node.as_ref())
        .context("name the machine: klab node add HOST --role worker")?;
    let mut node = format!(
        "host: {}\nrole: {}",
        yaml_quote(host)?,
        args.role.as_k0sctl()
    );
    let mut add = |key: &str, value: Option<String>| -> Result<()> {
        if let Some(value) = value {
            node += &format!("\n{key}: {}", yaml_quote(&value)?);
        }
        Ok(())
    };
    add("address", args.private_address.clone())?;
    add("user", args.ssh_user.clone())?;
    add(
        "key",
        args.identity
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned()),
    )?;
    if let Some(port) = args.ssh_port {
        node += &format!("\nport: {port}");
    }
    match args.gpu {
        GpuMode::Auto => {}
        GpuMode::None => node += "\ngpu: none",
        GpuMode::Nvidia => node += "\ngpu: nvidia",
    }
    if args.shared {
        node += "\nshared: true";
    }

    Platform::load(file)?;
    let text = fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let text = append_list_item(&text, &["nodes"], &node)?;
    let change = Change::prepare(file, Platform::parse(&text)?)?;
    change.show()?;
    if args.dry_run {
        println!("\nDry run: nothing was changed.");
        return Ok(());
    }
    change.check_removals(&[])?;
    change.confirm(args.yes)?;
    atomic_write_with_backup(file, text.as_bytes())?;
    println!("Added {host} to {}.", file.display());
    change.apply()
}

pub fn remove_node(file: &Path, args: NodeRemoveArgs) -> Result<()> {
    let platform = Platform::load(file)?;
    let (paths, cluster) = existing(file)?;
    let host = &cluster.hosts[remove::find_host(&cluster, &args.node)?];
    let text = fs::read_to_string(file).with_context(|| format!("reading {}", file.display()))?;
    let index = platform.nodes.iter().position(|node| {
        target(node)
            .is_ok_and(|target| target.address == host.ssh_address && target.port == host.ssh_port)
    });
    // Before the cluster changes, be sure that the file can follow.
    let text = match index {
        Some(index) => {
            let text = remove_list_item(&text, &["nodes"], index)?;
            Platform::parse(&text).with_context(|| format!("{} cannot be removed", args.node))?;
            Some(text)
        }
        None => None,
    };
    let dry_run = args.dry_run;
    remove::remove_node(&paths.config, args)?;
    if let Some(text) = text.filter(|_| !dry_run) {
        atomic_write_with_backup(file, text.as_bytes())?;
        println!("Removed it from {}.", file.display());
        if Platform::parse(&text)?.workers() < platform.workers() {
            println!("Now fit the services to the remaining machines: klab up");
        }
    }
    Ok(())
}

pub fn start(file: &Path) -> Result<()> {
    let (paths, cluster) = existing(file)?;
    let _lock = ClusterOperationLock::acquire(&paths.config, "start the platform")?;
    let nodes = targets(&cluster)?;
    power::wake(&nodes)?;
    println!("Kubernetes started. Waiting for the applications (up to 10 minutes)...");
    let kubectl = Kubectl::connect(&paths.config, &cluster)?;
    power::wait_until_ready(&kubectl, &nodes)?;
    println!("The platform is running.");
    Ok(())
}

pub fn stop(file: &Path, args: &StopArgs) -> Result<()> {
    let (paths, cluster) = existing(file)?;
    let _lock = ClusterOperationLock::acquire(&paths.config, "stop the platform")?;
    if cluster.hosts.len() > 1 {
        confirm_or_require_yes(
            args.yes,
            &format!(
                "This stops all {} machines of {}, and every application on them.",
                cluster.hosts.len(),
                cluster.name
            ),
        )?;
    }
    power::stop(&targets(&cluster)?)?;
    println!("The platform is stopped. Your data is kept. Start it with: klab start");
    Ok(())
}

pub fn status(file: &Path) -> Result<()> {
    let (paths, cluster) = existing(file)?;
    if paths.pending.exists() {
        println!("{UNFINISHED}\n");
    }
    let kubectl = Kubectl::connect(&paths.config, &cluster)?;
    let (answers, _) = kubectl.send(&["get", "--raw", "/readyz", "--request-timeout=10s"], "")?;
    if !answers {
        bail!(
            "{} does not answer. Start it with: klab start",
            cluster.name
        );
    }
    kubectl.show(&["get", "nodes", "-o", "wide"])?;
    let waiting = power::not_ready(&kubectl.items("pods")?, None);
    if waiting.is_empty() {
        println!("\nAll applications are ready.");
    } else {
        println!("\nNot ready:\n  {}", waiting.join("\n  "));
    }
    let platform = Platform::load(file)?;
    let on: Vec<&str> = platform.services.enabled().collect();
    if on.contains(&"postgres") {
        match services::database_load(&kubectl) {
            Ok(load) => println!("{load}"),
            Err(error) => println!("PostgreSQL: unknown ({error:#})"),
        }
    }
    if on.contains(&"monitoring") {
        match services::alerts(&kubectl) {
            Ok(alerts) if alerts.is_empty() => println!("No alerts."),
            Ok(alerts) => println!("\nAlerts:\n  {}", alerts.join("\n  ")),
            Err(error) => println!("Alerts: unknown ({error:#})"),
        }
    }
    if !on.is_empty() {
        println!("{}", backup::age(&paths, &platform)?);
    }
    services::public(&kubectl, &platform, Duration::ZERO)
}

pub fn verify(file: &Path) -> Result<()> {
    let (paths, cluster) = existing(file)?;
    verify_cluster_after_apply(&paths.config, None)?;
    let kubectl = Kubectl::connect(&paths.config, &cluster)?;
    let private = |path: &Path| -> Result<bool> {
        let mode = fs::metadata(path)
            .with_context(|| format!("reading {}", path.display()))?
            .permissions()
            .mode();
        Ok(mode & 0o077 == 0)
    };
    let services: Option<serde_json::Value> = read_if_exists(&paths.services)?
        .map(|text| serde_yaml::from_str(&text))
        .transpose()?;
    // Flux looks at everything again each hour and after a restart. A service
    // is not broken because that happens now.
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        let mut waiting = power::not_ready(&kubectl.items("pods")?, None);
        if let Some(services) = &services {
            waiting.extend(services::waiting(
                &kubectl.items_in("flux-system", "kustomizations.kustomize.toolkit.fluxcd.io")?,
                services,
            ));
        }
        if waiting.is_empty() {
            break;
        }
        if Instant::now() >= end {
            bail!("not ready:\n  {}", waiting.join("\n  "));
        }
        thread::sleep(Duration::from_secs(3));
    }
    println!("All services are ready.");
    println!("\nSecurity:");
    let mut failed = 0;
    for (name, result) in [
        (
            "strangers cannot read the cluster",
            refuses_strangers(&kubectl),
        ),
        (
            "privileged containers are refused",
            refuses_privileged(&kubectl),
        ),
        (
            "passwords are stored encrypted",
            stores_encrypted(&kubectl, &cluster),
        ),
        (
            "only you can read the keys",
            private(&paths.secrets).and_then(|folder| {
                Ok(folder && private(&paths.secrets.join(secrets::ENCRYPTION))?)
            }),
        ),
    ] {
        match result {
            Ok(true) => println!("  ok    {name}"),
            Ok(false) => {
                failed += 1;
                println!("  FAIL  {name}");
            }
            Err(error) => {
                failed += 1;
                println!("  FAIL  {name}: {error:#}");
            }
        }
    }
    if failed > 0 {
        bail!("{failed} check(s) failed. `klab up` repairs what differs from klab.yaml");
    }
    println!("\n{} works, and is closed to outsiders.", cluster.name);
    Ok(())
}

fn refuses_strangers(kubectl: &Kubectl) -> Result<bool> {
    let (allowed, answer) = kubectl.send(
        &[
            "get",
            "secrets",
            "-A",
            "-o",
            "name",
            "--as=system:anonymous",
        ],
        "",
    )?;
    if !allowed && !answer.contains("Forbidden") {
        bail!("{answer}");
    }
    Ok(!allowed)
}

fn refuses_privileged(kubectl: &Kubectl) -> Result<bool> {
    let pod = "\
apiVersion: v1
kind: Pod
metadata: {name: klab-verify, namespace: default}
spec:
  containers:
    - {name: test, image: none.invalid/none, securityContext: {privileged: true}}
";
    let (accepted, answer) = kubectl.send(&["create", "--dry-run=server", "-f", "-"], pod)?;
    if !accepted && !answer.contains("violates PodSecurity") {
        bail!("{answer}");
    }
    Ok(!accepted)
}

/// Store a password, and search for it in the files of the database.
fn stores_encrypted(kubectl: &Kubectl, cluster: &ClusterFile) -> Result<bool> {
    let random = secrets::hex(&secrets::random()?);
    let (name, value) = random.split_at(16);
    let name = format!("klab-verify-{name}");
    let secret = format!(
        "{{apiVersion: v1, kind: Secret, metadata: {{name: {name}, namespace: default}}, stringData: {{test: {value}}}}}"
    );
    let controller = cluster
        .hosts
        .iter()
        .find(|host| host.role != "worker")
        .context("no controller")?;
    let (created, answer) = kubectl.send(&["create", "-f", "-"], &secret)?;
    if !created {
        bail!("{answer}");
    }
    // Names are never encrypted, so finding the name proves that the search works.
    let script = format!(
        "cd /var/lib/k0s/etcd\ngrep -rqF {name} . && echo name\nif grep -rqF {value} .; then echo value; fi\n"
    );
    let found = target_from_host(controller)
        .and_then(|controller| run_remote_script(&controller, &script, true));
    kubectl.read(&["-n", "default", "delete", "secret", &name, "--wait=false"])?;
    let found = found?;
    if !found.contains("name") {
        bail!("could not find the test in the database");
    }
    Ok(!found.contains("value"))
}

/// The cluster that `klab up` made.
pub fn existing(file: &Path) -> Result<(Paths, ClusterFile)> {
    let paths = Paths::new(file, &Platform::load(file)?.name)?;
    if !paths.config.exists() {
        bail!("there is no cluster yet. Create it with: klab up");
    }
    let cluster = ClusterFile::load_existing(&paths.config)?;
    Ok((paths, cluster))
}

pub fn targets(cluster: &ClusterFile) -> Result<Vec<SshTarget>> {
    cluster.hosts.iter().map(target_from_host).collect()
}

const UNFINISHED: &str = "The last `klab up` did not finish. Run it again.";

/// What `klab.yaml` asks for, next to what there is.
struct Change {
    paths: Paths,
    /// The generated configuration, as it is on disk.
    on_disk: Option<String>,
    /// The cluster in use. `None`: there is none, or its creation never finished.
    current: Option<ClusterFile>,
    unfinished: bool,
    machines: Vec<Machine>,
    new: String,
    platform: Platform,
    /// What Flux was told to install until now.
    old_services: Option<String>,
    new_services: String,
}

impl Change {
    fn prepare(file: &Path, platform: Platform) -> Result<Self> {
        let paths = Paths::new(file, &platform.name)?;
        let on_disk = read_if_exists(&paths.config)?;
        let pending = read_if_exists(&paths.pending)?;
        let current = match &on_disk {
            Some(text) if pending.as_deref() != Some("first") => Some(
                ClusterFile::parse_existing(text)
                    .with_context(|| format!("reading {}", paths.config.display()))?,
            ),
            _ => None,
        };
        if let Some(current) = current.as_ref().filter(|c| c.name != platform.name) {
            bail!(
                "the cluster here is called {}, and a cluster cannot be renamed. Put `name: {}` back",
                current.name,
                current.name
            );
        }
        let machines = discover(&platform, current.as_ref())?;
        let new = render(&platform, &machines, &paths.secrets)?;
        if let Some(current) = &current {
            check_change(current, &ClusterFile::parse(&new)?)?;
        }
        let old_services = read_if_exists(&paths.services)?;
        // Only looking: passwords made here are not saved, so `klab plan` changes nothing.
        let mut store = secrets::Store::open(&paths.secrets)?;
        let new_services = serde_yaml::to_string(&services::manifest(&platform, &mut store)?)?;
        Ok(Self {
            platform,
            old_services,
            new_services,
            paths,
            on_disk,
            current,
            unfinished: pending.is_some(),
            machines,
            new,
        })
    }

    fn show(&self) -> Result<()> {
        println!("{:<20} {:<16} {:<18} GPU", "MACHINE", "ADDRESS", "ROLE");
        for machine in &self.machines {
            println!(
                "{:<20} {:<16} {:<18} {}",
                machine.hostname,
                machine.address,
                machine.role.as_k0sctl(),
                machine.accelerator.unwrap_or("-")
            );
        }
        let controllers = self
            .machines
            .iter()
            .filter(|machine| machine.role != NodeRole::Worker)
            .count();
        if controllers % 2 == 0 {
            println!("\nWarning: {controllers} controllers are not safer than {}, because more than half must work. Use 1, 3 or 5.", controllers - 1);
        }
        if self.unfinished {
            println!("\n{UNFINISHED}");
        }
        match (&self.current, &self.on_disk) {
            (Some(_), Some(old)) => {
                let mut changes = differences(old, &self.new)?;
                if let Some(old) = &self.old_services {
                    changes.extend(differences(old, &self.new_services)?);
                } else {
                    changes.push("+ services: (new)".to_owned());
                }
                if changes.is_empty() {
                    println!("\nNothing to change.");
                } else {
                    println!("\nChanges:");
                    changes.iter().for_each(|line| println!("  {line}"));
                }
            }
            _ => println!("\nThis is a new cluster: everything will be installed."),
        }
        Ok(())
    }

    /// A service takes its data with it, so a changed word in a file is not enough.
    fn check_removals(&self, wanted: &[String]) -> Result<()> {
        let Some(old) = &self.old_services else {
            return Ok(());
        };
        let on: Vec<&str> = self.platform.services.enabled().collect();
        for name in services::installed(&serde_yaml::from_str(old)?) {
            if !on.contains(&name.as_str()) && !wanted.contains(&name) {
                bail!("{name} is off in klab.yaml, but it is installed and may have data. To remove it from the cluster with its data: klab up --remove {name}");
            }
        }
        Ok(())
    }

    /// Versions that differ from the ones in use. New things do not count.
    fn newer(&self) -> Result<Vec<String>> {
        let (Some(_), Some(old)) = (&self.current, &self.on_disk) else {
            return Ok(Vec::new());
        };
        let mut changes = differences(old, &self.new)?;
        if let Some(old) = &self.old_services {
            changes.extend(differences(old, &self.new_services)?);
        }
        Ok(changes
            .into_iter()
            .filter(|line| is_version(line))
            .collect())
    }

    fn confirm(&self, yes: bool) -> Result<()> {
        confirm_or_require_yes(
            yes,
            &format!(
                "\nPrepare {} machine(s) and apply this?",
                self.machines.len()
            ),
        )
    }

    fn apply(&self) -> Result<()> {
        let cluster = ClusterFile::parse(&self.new)?;
        let nodes = targets(&cluster)?;
        if nodes.iter().any(|node| !node.is_local()) {
            tooling::ensure_ssh_client()?;
        }
        let controllers: Vec<SshTarget> = cluster
            .hosts
            .iter()
            .filter(|host| host.role != "worker")
            .map(target_from_host)
            .collect::<Result<_>>()?;
        secrets::create(&self.paths.secrets, &controllers)?;

        let folder = self.paths.config.parent().context("no folder")?;
        fs::create_dir_all(folder).with_context(|| format!("creating {}", folder.display()))?;
        fs::set_permissions(folder, fs::Permissions::from_mode(0o700))?;
        // It holds the login of the cluster, which must not get into Git.
        write(&folder.join(".gitignore"), "*\n")?;
        if self.on_disk.is_none() {
            write(&self.paths.pending, "first")?;
            write(&self.paths.config, &self.new)?;
        }
        let lock = ClusterOperationLock::acquire(&self.paths.config, "klab up")?;
        let now = fs::read_to_string(&self.paths.config)?;
        if now != *self.on_disk.as_ref().unwrap_or(&self.new) {
            bail!("another klab changed the cluster in the meantime. Run this again");
        }
        if !self.paths.pending.exists() {
            write(&self.paths.pending, "change")?;
        }
        for (name, text) in SECURITY_FILES {
            write(&folder.join(name), text)?;
        }
        if now != self.new {
            atomic_write_with_backup(&self.paths.config, self.new.as_bytes())?;
        }

        // A machine whose owner turned off the automatic start keeps it off.
        let mut manual = Vec::new();
        if let Some(current) = &self.current {
            let old = targets(current)?;
            for node in &old {
                let state = run_remote_script(node, "systemctl is-enabled k0scontroller.service k0sworker.service 2>/dev/null || true\n", false)?;
                if state.lines().any(|line| line == "disabled") {
                    manual.push(node.clone());
                }
            }
            power::wake(&old)?;
            let kubectl = Kubectl::connect(&self.paths.config, current)?;
            wait_for_api_server(
                &kubectl.binary,
                &kubectl.kubeconfig,
                Duration::from_secs(300),
            )?;
        }
        let result = reconcile(&lock, &self.paths.config, &cluster, &survey(&cluster)?);
        for node in &manual {
            run_remote_script(node, "for unit in k0scontroller k0sworker; do if systemctl cat $unit.service >/dev/null 2>&1; then systemctl disable -q $unit.service crio.service; fi; done\n", true)?;
        }
        result?;
        let kubectl = Kubectl::connect(&self.paths.config, &cluster)?;
        let mut store = secrets::Store::open(&self.paths.secrets)?;
        write(
            &self.paths.services,
            &serde_yaml::to_string(&services::manifest(&self.platform, &mut store)?)?,
        )?;
        services::apply(&kubectl, &cluster, &self.platform, &mut store)?;
        // After a stop, the containers may still be starting.
        power::wait_until_ready(&kubectl, &targets(&cluster)?)?;
        fs::remove_file(&self.paths.pending).context("noting that the work is finished")?;
        println!(
            "\n{} is ready. Test it any time with: klab verify",
            cluster.name
        );
        services::public(&kubectl, &self.platform, Duration::from_secs(60))
    }
}

/// Lines of `differences` about the version of something that stays.
fn is_version(line: &str) -> bool {
    line.starts_with("~ ")
        && line.split(": ").next().is_some_and(|key| {
            key.ends_with("k0s.version")
                || (key.contains(".charts.") && key.ends_with(".version"))
                || key.ends_with(".ref.commit")
        })
}

/// Refuse what cannot be changed by applying a new configuration.
fn check_change(current: &ClusterFile, new: &ClusterFile) -> Result<()> {
    for old in &current.hosts {
        let name = old.hostname.as_deref().unwrap_or(&old.private_address);
        let Some(host) = new
            .hosts
            .iter()
            .find(|host| host.ssh_address == old.ssh_address && host.ssh_port == old.ssh_port)
        else {
            bail!("{name} is in the cluster, but not in klab.yaml any more. Put it back, then run: klab node remove {name}");
        };
        if host.role != old.role {
            bail!("{name} is a {} and cannot become a {} while it is in the cluster. Remove it with `klab node remove {name}`, then add it again", old.role, host.role);
        }
        if host.hostname != old.hostname {
            bail!("the machine {name} is now called {}. Kubernetes knows it by its old name: change it back", host.hostname.as_deref().unwrap_or("?"));
        }
    }
    if new.api_address != current.api_address {
        bail!("the controller with the address {} must stay the first controller in klab.yaml, because all machines use this address", current.api_address);
    }
    Ok(())
}

fn read_if_exists(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

/// An unchanged file keeps its date: k0sctl restarts Kubernetes for a newer one.
fn write(path: &Path, text: &str) -> Result<()> {
    if read_if_exists(path)?.as_deref() == Some(text) {
        return Ok(());
    }
    fs::write(path, text).with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{render::tests::machine, ssh::LOCAL};

    fn cluster(machines: &[Machine]) -> (String, ClusterFile) {
        let platform = Platform::parse("name: lab\nnodes: [{host: local}]").unwrap();
        let text = render(&platform, machines, Path::new("/keys")).unwrap();
        let cluster = ClusterFile::parse(&text).unwrap();
        (text, cluster)
    }

    #[test]
    fn versions_go_up_one_step_at_a_time() {
        for (old, new) in [
            ("v1.36.7+k0s.0", "v1.36.8+k0s.0"),
            ("v1.36.8+k0s.0", "v1.37.0+k0s.1"),
            ("v1.36.10+k0s.0", "v1.36.10+k0s.1"),
        ] {
            check_versions(old, new).unwrap();
        }
        for (old, new) in [
            ("v1.36.10+k0s.0", "v1.36.9+k0s.0"),
            ("v1.36.8+k0s.0", "v1.38.0+k0s.0"),
            ("v1.36.8+k0s.0", "v2.0.0+k0s.0"),
        ] {
            assert!(check_versions(old, new).is_err(), "{old} {new}");
        }
    }

    #[test]
    fn only_other_versions_need_an_upgrade() {
        let machines = [machine(LOCAL, NodeRole::ControllerWorker, None)];
        let text = |more: &str| {
            let platform =
                Platform::parse(&format!("name: lab\nnodes: [{{host: local}}]\n{more}")).unwrap();
            render(&platform, &machines, Path::new("/keys")).unwrap()
        };
        let count = |old: &str, new: &str| {
            let lines = differences(old, new).unwrap();
            lines.iter().filter(|line| is_version(line)).count()
        };
        let old =
            text("overrides: {kubernetes: v1.36.7+k0s.0, charts: {openebs: {version: 4.6.1}}}");
        assert_eq!(count(&old, &text("")), 2);
        let (one, _) = cluster(&machines);
        let (two, _) = cluster(&[
            machines[0].clone(),
            machine("10.0.0.2", NodeRole::Worker, Some("nvidia")),
        ]);
        assert_eq!(count(&one, &two), 0);
        assert!(
            is_version("~ spec.resources.modules.spec.ref.commit: a -> b")
                || is_version("~ spec.resources.modules/GitRepository.spec.ref.commit: a -> b")
        );
    }

    #[test]
    fn the_new_file_is_valid_and_can_grow_and_shrink() {
        let text = NEW_FILE.replace("NAME", "lab");
        Platform::parse(&text).unwrap();
        let more = append_list_item(&text, &["nodes"], "host: \"10.0.0.2\"\nrole: worker").unwrap();
        assert_eq!(Platform::parse(&more).unwrap().nodes.len(), 2);
        assert!(more.contains("# none: do not use the GPU"));
        assert_eq!(remove_list_item(&more, &["nodes"], 1).unwrap(), text);
        let flow = "name: lab\nnodes: [{host: local}]\n";
        assert!(append_list_item(flow, &["nodes"], "host: a").is_err());
    }

    #[test]
    fn an_unchanged_file_keeps_its_date() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("a");
        write(&path, "1").unwrap();
        let old = std::time::SystemTime::UNIX_EPOCH;
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(old)
            .unwrap();
        write(&path, "1").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), old);
        write(&path, "2").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "2");
    }

    #[test]
    fn a_generated_cluster_can_lose_a_node() {
        let (text, _) = cluster(&[
            machine(LOCAL, NodeRole::ControllerWorker, None),
            machine("10.0.0.2", NodeRole::Worker, None),
        ]);
        let text = remove_list_item(&text, &["spec", "hosts"], 1).unwrap();
        assert_eq!(ClusterFile::parse(&text).unwrap().hosts.len(), 1);
    }

    #[test]
    fn refuses_what_applying_cannot_do() {
        let first = machine("10.0.0.1", NodeRole::Controller, None);
        let second = machine("10.0.0.2", NodeRole::Worker, None);
        let third = machine("10.0.0.3", NodeRole::Controller, None);
        let (_, old) = cluster(&[first.clone(), second.clone()]);
        let error = |machines: &[Machine]| {
            check_change(&old, &cluster(machines).1)
                .unwrap_err()
                .to_string()
        };
        let mut other_role = second.clone();
        other_role.role = NodeRole::ControllerWorker;
        assert!(error(&[first.clone(), other_role]).contains("cannot become"));
        let mut other_name = second.clone();
        other_name.hostname = "new".into();
        assert!(error(&[first.clone(), other_name]).contains("old name"));
        let other = machine("10.0.0.9", NodeRole::Worker, None);
        assert!(error(&[first.clone(), other]).contains("klab node remove node-2"));
        assert!(error(&[third.clone(), first.clone(), second.clone()]).contains("first controller"));
        check_change(&old, &cluster(&[first, second, third]).1).unwrap();
    }
}

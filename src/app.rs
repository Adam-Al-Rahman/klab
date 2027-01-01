use std::{
    io::{self, Write},
    net::IpAddr,
    path::Path,
};

use anyhow::{bail, Context, Result};

use crate::{
    cli::{
        Accelerator, Cli, ClusterCommands, Commands, ConfirmArgs, NodeAddArgs, NodeCommands,
        NodeConnectionArgs,
    },
    config::{
        append_host_preserving_comments_locked, kubernetes_minor, reserve_for_gpu, ClusterFile,
        K0sHost, NewHost,
    },
    k0sctl,
    operation_lock::ClusterOperationLock,
    provision::{
        discover, discover_for_api, print_plan, provision, verify_address_assigned, FirewallConfig,
        RemoteFacts,
    },
    ssh::{expand_home, local_user, resolve_node_target, SshTarget},
    tooling,
};

pub fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Init(args) => crate::commands::init(&cli.file, &args)?,
        Commands::Plan(args) => crate::commands::plan(&cli.file, &args)?,
        Commands::Cluster { command } => match command {
            ClusterCommands::Init(args) => crate::init::init_cluster(&cli.config, &args)?,
            ClusterCommands::Validate => {
                let cluster = k0sctl::validate_local(&cli.config)?;
                println!(
                    "Valid k0sctl configuration: {} ({} host(s), Cilium + CRI-O + crun)",
                    cluster.name,
                    cluster.hosts.len()
                );
            }
            ClusterCommands::Bootstrap(args) => bootstrap(&cli.config, args)?,
            ClusterCommands::Apply(args) => apply_cluster(&cli.config, args)?,
            ClusterCommands::Status => k0sctl::kubectl_status(&cli.config)?,
        },
        Commands::Node { command } => match command {
            NodeCommands::List => list_nodes(&cli.config)?,
            NodeCommands::Inspect(args) => inspect_node(&args)?,
            NodeCommands::Plan(args) => add_node(&cli.config, args, true)?,
            NodeCommands::Add(args) => add_node(&cli.config, args, false)?,
            NodeCommands::Remove(args) => crate::remove::remove_node(&cli.config, args)?,
        },
    }
    Ok(())
}

fn list_nodes(config_path: &Path) -> Result<()> {
    let cluster = ClusterFile::load(config_path)?;
    println!("CLUSTER {} ({})", cluster.name, cluster.kubernetes_version);
    for host in cluster.hosts {
        println!(
            "{}\t{}\tprivate={}\tssh={}@{}:{}\taccelerator={}\tordinary-workloads={}",
            host.role,
            host.hostname.as_deref().unwrap_or("-"),
            host.private_address,
            host.ssh_user,
            host.ssh_address,
            host.ssh_port,
            host.accelerator.as_deref().unwrap_or("cpu"),
            if host.runs_general_workloads {
                "yes"
            } else {
                "no"
            }
        );
    }
    Ok(())
}

fn job_description(host: &NewHost) -> &'static str {
    match (host.role.as_str(), &host.accelerator, host.gpu_only) {
        ("controller", _, _) => "control plane only",
        (_, Some(_), true) => "GPU containers only",
        (_, Some(_), false) => "GPU and ordinary containers",
        (_, None, _) => "ordinary (CPU) containers",
    }
}

fn inspect_node(args: &NodeConnectionArgs) -> Result<()> {
    tooling::require_ssh_client()?;
    let target = target_from_args(args)?;
    let facts = discover(&target)?;
    print_facts(&facts);
    Ok(())
}

fn add_node(config_path: &Path, args: NodeAddArgs, plan_only: bool) -> Result<()> {
    // A single node-add command owns the entire operation. The lock covers the
    // inventory read, all remote changes, native YAML update and k0sctl apply.
    let operation_lock_guard = if plan_only || args.dry_run {
        None
    } else {
        Some(ClusterOperationLock::acquire(config_path, "add a node")?)
    };
    let cluster = k0sctl::validate_local(config_path)?;
    let stream = kubernetes_minor(&cluster.kubernetes_version)?;
    if plan_only || args.dry_run {
        tooling::require_ssh_client()?;
    } else {
        tooling::ensure_ssh_client()?;
    }

    let requested_host = args
        .host
        .as_deref()
        .or(args.node.as_deref())
        .unwrap_or("127.0.0.1");
    let resolved = resolve_node_target(
        requested_host,
        args.ssh_user.as_deref(),
        args.ssh_port,
        args.identity.as_deref(),
        10,
    )?;
    let mut target = resolved.target;
    // Dry-run is read-only even for SSH trust state: require the target key to
    // already exist in known_hosts instead of using OpenSSH accept-new.
    if plan_only || args.dry_run {
        target.accept_new_host_keys = false;
    }
    let facts = discover_for_api(&target, &cluster.api_address)?;
    let accelerator = facts.select_accelerator(args.gpu, args.role)?;
    facts.validate_for(accelerator)?;

    let private_address = match &args.private_address {
        Some(address) => address.clone(),
        None if !facts.private_address.is_empty() => facts.private_address.clone(),
        None => requested_host
            .parse::<IpAddr>()
            .map(|address| address.to_string())
            .map_err(|_| {
                anyhow::anyhow!(
                    "could not determine the node's Kubernetes-facing IP from its route to API {}. Retry with --private-address <IP>.",
                    cluster.api_address
                )
            })?,
    };
    facts
        .validate_address_selection(args.private_address.is_some())
        .with_context(|| {
            format!(
                "validating stable Kubernetes-facing address for node {} ({private_address})",
                facts.hostname
            )
        })?;
    private_address
        .parse::<IpAddr>()
        .context("the selected Kubernetes-facing node address is not a valid IP address")?;
    if args.private_address.is_some() {
        verify_address_assigned(&target, &private_address, !facts.is_wsl)?;
    }

    print_facts(&facts);
    print_plan(&facts, accelerator, &stream)?;
    print_cluster_actions(&cluster, accelerator == Accelerator::Nvidia);

    let identity = target
        .identity
        .as_ref()
        .map(|path| expand_home(path).to_string_lossy().into_owned());
    let controller_files = if matches!(
        args.role,
        crate::cli::NodeRole::Controller | crate::cli::NodeRole::ControllerWorker
    ) {
        cluster
            .hosts
            .iter()
            .find(|host| host.role == "controller" || host.role == "controller+worker")
            .map(|host| crate::config::files_for_new_controller(&host.files))
            .transpose()?
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let kubernetes_hostname = facts.kubernetes_hostname()?;
    let gpu_only = reserve_for_gpu(
        &cluster,
        args.role.as_k0sctl(),
        accelerator.as_label_value(),
        args.shared,
    );
    let new_host = NewHost {
        role: args.role.as_k0sctl().to_owned(),
        hostname: kubernetes_hostname.clone(),
        private_address: private_address.clone(),
        ssh_address: resolved.k0sctl_address.clone(),
        ssh_user: target.user.clone(),
        ssh_port: target.port,
        identity,
        accelerator: accelerator.as_label_value().map(ToOwned::to_owned),
        gpu_only,
        files: controller_files,
    };
    // Reject duplicate addresses or SSH endpoints before touching either the
    // existing firewall or the target host.
    crate::config::validate_new_host(&cluster, &new_host)?;

    if plan_only || args.dry_run {
        println!("\nWould add this node to {}:", config_path.display());
        println!(
            "  hostname: {} (detected: {})",
            kubernetes_hostname, facts.hostname
        );
        println!("  ssh target: {}", requested_host);
        println!("  role: {}", new_host.role);
        println!("  privateAddress: {}", new_host.private_address);
        println!(
            "  ssh: {}@{}:{}",
            new_host.ssh_user, new_host.ssh_address, new_host.ssh_port
        );
        println!(
            "  accelerator: {}",
            new_host.accelerator.as_deref().unwrap_or("none")
        );
        println!("  job: {}", job_description(&new_host));
        println!("\nDry run: no host changes, YAML edits, or k0sctl operations were performed.");
        return Ok(());
    }

    // Install/resolve k0sctl before touching the remote node. The operator
    // never needs to install or invoke k0sctl manually.
    k0sctl::ensure_k0sctl()?;
    let operation_lock = operation_lock_guard
        .as_ref()
        .context("internal error: mutating node addition has no cluster-operation lock")?;

    let firewall = FirewallConfig::from_cluster(&cluster, Some(&private_address))?;

    // Reconcile every existing node before joining the new one. This is
    // intentional: older clusters may already be blocked by host prerequisites
    // (for example WSL2's private /var/run/netns mount). A node-add operation
    // must repair the current cluster's declared nodes as well as prepare the
    // new target, using the expanded firewall peer set.
    // Discover and validate every existing node before mutating any of them.
    // Besides catching duplicate IP/SSH endpoints in the local YAML, this
    // catches a duplicate effective Kubernetes hostname even when that name
    // was not explicitly set as a k0sctl hostname override.
    let mut existing_nodes = Vec::with_capacity(cluster.hosts.len());
    for existing_host in &cluster.hosts {
        let existing_target = target_from_host(existing_host)?;
        let existing_accelerator = match existing_host.accelerator.as_deref() {
            Some("nvidia") => Accelerator::Nvidia,
            Some("amd") => Accelerator::Amd,
            Some("intel") => Accelerator::Intel,
            Some(other) => bail!(
                "host {} has unknown klab accelerator label {other:?}",
                existing_host.private_address
            ),
            None => Accelerator::None,
        };
        println!(
            "\n[WORKSTATION] Discovering existing node {}...",
            existing_host.private_address
        );
        let existing_facts = discover(&existing_target).with_context(|| {
            format!(
                "preflight discovery for existing node {}",
                existing_host.private_address
            )
        })?;
        existing_facts
            .validate_for(existing_accelerator)
            .with_context(|| {
                format!(
                    "host preflight for existing node {}",
                    existing_host.private_address
                )
            })?;
        let effective_hostname = existing_host
            .hostname
            .as_deref()
            .unwrap_or(&existing_facts.hostname)
            .to_ascii_lowercase();
        if effective_hostname == kubernetes_hostname {
            bail!(
                "Kubernetes hostname {kubernetes_hostname:?} is already in use by declared node {}; choose a different host or rename the node outside klab before retrying",
                existing_host.private_address
            );
        }
        existing_nodes.push((
            existing_host.private_address.clone(),
            existing_target,
            existing_facts,
            existing_accelerator,
        ));
    }

    for (address, existing_target, existing_facts, existing_accelerator) in existing_nodes {
        println!("\n[WORKSTATION] Reconciling existing node {address}...");
        let output = provision(
            &existing_target,
            &existing_facts,
            existing_accelerator,
            &stream,
            &firewall,
        )
        .with_context(|| format!("reconciling existing node {address}"))?;
        print!("{output}");
    }

    println!(
        "\n[WORKSTATION] Provisioning new node {} ({}, {})...",
        kubernetes_hostname,
        new_host.role,
        job_description(&new_host)
    );
    let result = provision(&target, &facts, accelerator, &stream, &firewall)
        .context("provisioning the new node")?;
    print!("{result}");
    println!("All declared hosts passed host provisioning.");

    append_host_preserving_comments_locked(operation_lock, config_path, &new_host)?;
    if accelerator == Accelerator::Nvidia {
        crate::config::ensure_nvidia_device_plugin_locked(operation_lock, config_path)?;
    }
    println!(
        "Updated {} (backup stored under .klab/backups).",
        config_path.display()
    );

    if let Err(error) = k0sctl::apply_locked(operation_lock, config_path) {
        eprintln!(
            "Node was prepared and added to k0sctl.yaml, but k0sctl did not complete: {error:#}"
        );
        eprintln!("The updated config is retained. Retry with: klab cluster apply");
        return Err(error);
    }
    k0sctl::verify_cluster_after_apply(config_path, Some(&new_host))
        .context("k0sctl applied, but post-apply cluster validation failed")?;
    println!(
        "Node {} is ready for: {}",
        new_host.hostname,
        job_description(&new_host)
    );
    Ok(())
}

fn bootstrap(config_path: &Path, args: ConfirmArgs) -> Result<()> {
    // Bootstrap changes every declared host and applies the cluster; keep the
    // same lock held for the complete transaction. Dry-run remains read-only.
    let operation_lock_guard = if args.dry_run {
        None
    } else {
        Some(ClusterOperationLock::acquire(
            config_path,
            "bootstrap the cluster",
        )?)
    };
    let cluster = k0sctl::validate_local(config_path)?;
    let stream = kubernetes_minor(&cluster.kubernetes_version)?;
    if args.dry_run {
        tooling::require_ssh_client()?;
    } else {
        tooling::ensure_ssh_client()?;
    }
    let firewall = FirewallConfig::from_cluster(&cluster, None)?;

    let mut discovered: Vec<(K0sHost, SshTarget, RemoteFacts, Accelerator)> = Vec::new();
    for host in cluster.hosts.iter().cloned() {
        let target = target_from_host(&host)?;
        let accelerator = match host.accelerator.as_deref() {
            Some("nvidia") => Accelerator::Nvidia,
            Some("amd") => Accelerator::Amd,
            Some("intel") => Accelerator::Intel,
            Some(other) => bail!(
                "host {} has unknown klab accelerator label {other:?}",
                host.private_address
            ),
            None => Accelerator::None,
        };
        let facts = discover(&target)
            .with_context(|| format!("preflight discovery for {}", host.private_address))?;
        facts
            .validate_for(accelerator)
            .with_context(|| format!("host preflight for {}", host.private_address))?;
        print_facts(&facts);
        print_plan(&facts, accelerator, &stream)?;
        discovered.push((host, target, facts, accelerator));
    }
    print_cluster_actions(
        &cluster,
        discovered
            .iter()
            .any(|(_, _, _, accelerator)| *accelerator == Accelerator::Nvidia),
    );

    if args.dry_run {
        println!("\nDry run: no hosts were changed and k0sctl was not invoked.");
        return Ok(());
    }
    confirm_or_require_yes(
        args.yes,
        &format!(
            "Provision {} host(s) and bootstrap cluster {}?",
            discovered.len(),
            cluster.name
        ),
    )?;
    // Resolve k0sctl locally before the first remote host mutation.
    k0sctl::ensure_k0sctl()?;
    let operation_lock = operation_lock_guard
        .as_ref()
        .context("internal error: mutating bootstrap has no cluster-operation lock")?;

    // Complete all read-only checks before the first host is changed.
    for (host, target, facts, accelerator) in &discovered {
        println!(
            "\n[WORKSTATION] Provisioning {} ({})...",
            host.private_address, host.role
        );
        let output = provision(target, facts, *accelerator, &stream, &firewall)
            .with_context(|| format!("provisioning host {}", host.private_address))?;
        print!("{output}");
    }

    if discovered
        .iter()
        .any(|(_, _, _, accelerator)| *accelerator == Accelerator::Nvidia)
    {
        crate::config::ensure_nvidia_device_plugin_locked(operation_lock, config_path)?;
    }
    println!("\nAll declared hosts passed host provisioning. Invoking k0sctl...");
    k0sctl::apply_locked(operation_lock, config_path)?;
    k0sctl::verify_cluster_after_apply(config_path, None)
        .context("k0sctl applied, but post-bootstrap cluster validation failed")
}

fn apply_cluster(config_path: &Path, args: ConfirmArgs) -> Result<()> {
    let operation_lock_guard = if args.dry_run {
        None
    } else {
        Some(ClusterOperationLock::acquire(
            config_path,
            "reconcile node prerequisites and apply the cluster",
        )?)
    };
    let cluster = k0sctl::validate_local(config_path)?;
    let stream = kubernetes_minor(&cluster.kubernetes_version)?;
    if args.dry_run {
        tooling::require_ssh_client()?;
    } else {
        tooling::ensure_ssh_client()?;
    }
    let firewall = FirewallConfig::from_cluster(&cluster, None)?;

    // `cluster apply` is also the repair path: every declared node is checked
    // and reconciled before k0sctl runs. This makes host-level prerequisites
    // (including Cilium mount propagation) self-healing through klab.
    let mut discovered: Vec<(K0sHost, SshTarget, RemoteFacts, Accelerator)> = Vec::new();
    for host in cluster.hosts.iter().cloned() {
        let target = target_from_host(&host)?;
        let accelerator = match host.accelerator.as_deref() {
            Some("nvidia") => Accelerator::Nvidia,
            Some("amd") => Accelerator::Amd,
            Some("intel") => Accelerator::Intel,
            Some(other) => bail!(
                "host {} has unknown klab accelerator label {other:?}",
                host.private_address
            ),
            None => Accelerator::None,
        };
        let facts = discover(&target)
            .with_context(|| format!("preflight discovery for {}", host.private_address))?;
        facts
            .validate_for(accelerator)
            .with_context(|| format!("host preflight for {}", host.private_address))?;
        print_facts(&facts);
        print_plan(&facts, accelerator, &stream)?;
        discovered.push((host, target, facts, accelerator));
    }
    print_cluster_actions(
        &cluster,
        discovered
            .iter()
            .any(|(_, _, _, accelerator)| *accelerator == Accelerator::Nvidia),
    );

    if args.dry_run {
        println!("\nDry run: no hosts were changed and k0sctl was not invoked.");
        return Ok(());
    }
    confirm_or_require_yes(
        args.yes,
        &format!(
            "Reconcile {} host(s) and apply cluster {}?",
            discovered.len(),
            cluster.name
        ),
    )?;
    k0sctl::ensure_k0sctl()?;
    let operation_lock = operation_lock_guard
        .as_ref()
        .context("internal error: mutating cluster apply has no cluster-operation lock")?;

    for (host, target, facts, accelerator) in &discovered {
        println!(
            "\n[WORKSTATION] Reconciling {} ({})...",
            host.private_address, host.role
        );
        let output = provision(target, facts, *accelerator, &stream, &firewall)
            .with_context(|| format!("reconciling host {}", host.private_address))?;
        print!("{output}");
    }
    if discovered
        .iter()
        .any(|(_, _, _, accelerator)| *accelerator == Accelerator::Nvidia)
    {
        crate::config::ensure_nvidia_device_plugin_locked(operation_lock, config_path)?;
    }
    k0sctl::apply_locked(operation_lock, config_path)?;
    k0sctl::verify_cluster_after_apply(config_path, None)
        .context("k0sctl applied, but post-apply cluster validation failed")
}

fn target_from_args(args: &NodeConnectionArgs) -> Result<SshTarget> {
    let ssh_address = args.ssh_address.as_deref().unwrap_or(&args.ip);
    let user = match &args.ssh_user {
        Some(user) => user.clone(),
        None => local_user()?,
    };
    Ok(SshTarget {
        address: ssh_address.to_owned(),
        user,
        port: args.ssh_port,
        identity: args.identity.as_ref().map(|path| expand_home(path)),
        accept_new_host_keys: args.accept_new_host_keys,
        connect_timeout: args.connect_timeout,
    })
}

pub(crate) fn target_from_host(host: &K0sHost) -> Result<SshTarget> {
    let identity = host
        .identity
        .as_ref()
        .map(|path| expand_home(Path::new(path)));
    let target = SshTarget {
        address: host.ssh_address.clone(),
        user: host.ssh_user.clone(),
        port: host.ssh_port,
        identity,
        accept_new_host_keys: false,
        connect_timeout: 10,
    };
    target.validate()?;
    Ok(target)
}

fn print_cluster_actions(cluster: &ClusterFile, has_nvidia: bool) {
    println!("\n[WORKSTATION] Cluster-level actions:");
    println!("  - Ensure the pinned k0sctl binary is available and checksum-verified");
    println!("  - Invoke native k0sctl apply with --no-wait for the custom Cilium CNI");
    println!("  - Export a private kubeconfig and install a patch-matched kubectl if needed");
    println!("  - Wait for the Kubernetes API, Cilium and all nodes to become Ready");
    if cluster.gateway_api_enabled {
        println!(
            "  - Ensure Gateway API v1.6.3 CRDs and restart cilium-operator only if they change"
        );
    }
    if has_nvidia {
        println!("  - Ensure the NVIDIA RuntimeClass and device-plugin Helm extension");
        println!("  - Wait for nvidia.com/gpu to become allocatable on declared GPU nodes");
    }
}

pub(crate) fn print_facts(facts: &RemoteFacts) {
    println!(
        "\n[NODE] {} {} {} | arch {} | kernel {} | init {} | WSL {}",
        facts.hostname,
        facts.id,
        facts.version_id,
        facts.architecture,
        facts.kernel,
        facts.init_system,
        facts.is_wsl
    );
    println!(
        "CRI-O: {} | crun: {} | NVIDIA driver interface: {} | cgroup: {} | sudo: {}",
        facts.crio_version, facts.crun_path, facts.has_nvidia_smi, facts.cgroup_fs, facts.can_sudo
    );
    if !facts.private_address.is_empty() {
        println!(
            "Kubernetes-facing address (route to API): {}",
            facts.private_address
        );
    }
}

pub(crate) fn confirm_or_require_yes(yes: bool, message: &str) -> Result<()> {
    if yes {
        return Ok(());
    }
    print!("{message}\nType 'yes' to continue: ");
    io::stdout()
        .flush()
        .context("flushing confirmation prompt")?;
    let mut response = String::new();
    io::stdin()
        .read_line(&mut response)
        .context("reading confirmation")?;
    if response.trim() != "yes" {
        bail!("operation cancelled; pass --yes to confirm non-interactively");
    }
    Ok(())
}

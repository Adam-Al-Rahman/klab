use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Deserialize;

#[derive(Debug, Parser)]
#[command(
    name = "klab",
    version,
    about = "Provision Linux nodes and manage k0s through native k0sctl configuration",
    long_about = "klab discovers and prepares Linux hosts (package repositories, CRI-O, crun, kernel prerequisites, and supported accelerator integration), then delegates Kubernetes installation to k0sctl. You describe the platform in klab.yaml."
)]
pub struct Cli {
    /// Work from your own k0sctl configuration instead of klab.yaml (`cluster`
    /// and `node` commands). Default: k0sctl.yaml, when there is no klab.yaml.
    #[arg(short, long, global = true)]
    pub config: Option<PathBuf>,

    /// The file that describes your platform.
    #[arg(short, long, global = true, default_value = "klab.yaml")]
    pub file: PathBuf,

    /// Increase diagnostic output. Set RUST_LOG for finer filtering.
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Write klab.yaml for a platform on this machine.
    Init(InitArgs),
    /// Show what `klab.yaml` would change. Changes nothing.
    Plan(PlanArgs),
    /// Create the cluster of klab.yaml, or change or repair it. Safe to repeat.
    Up(UpArgs),
    /// Show the nodes, and the containers that are not ready.
    Status,
    /// Test that the cluster works and is closed to outsiders.
    Verify,
    /// Start the platform, and wait until everything is ready.
    Start,
    /// Stop the platform, databases last. All data is kept.
    Stop(StopArgs),
    /// Save all data and keys, encrypted, to the place under `backup` in klab.yaml.
    Backup(BackupArgs),
    /// Bring back a backup, here or on new machines.
    Restore(RestoreArgs),
    /// Move the platform to the versions of this klab, step by step.
    Upgrade(UpgradeArgs),
    /// The applications of klab.yaml.
    App {
        #[command(subcommand)]
        command: AppCommands,
    },
    /// Show what an application writes.
    Logs(LogsArgs),
    /// Open a service or an application as its administrator. Only this computer can use it.
    Login(LoginArgs),
    /// The keys of the platform, in ~/.klab-secrets/.
    Secrets {
        #[command(subcommand)]
        command: SecretsCommands,
    },
    /// Work from your own k0sctl.yaml instead of klab.yaml.
    Cluster {
        #[command(subcommand)]
        command: ClusterCommands,
    },
    /// Provision and inspect individual Linux nodes.
    Node {
        #[command(subcommand)]
        command: NodeCommands,
    },
}

#[derive(Debug, Clone, Args)]
pub struct InitArgs {
    /// Name of the platform: lowercase letters, digits and hyphens.
    #[arg(default_value = "platform")]
    pub name: String,
}

#[derive(Debug, Clone, Args)]
pub struct PlanArgs {
    /// Print the complete k0sctl configuration instead of the changes.
    #[arg(long)]
    pub full: bool,
}

#[derive(Debug, Clone, Args)]
pub struct LoginArgs {
    /// A service or an application of klab.yaml, such as postgres or rustfs.
    pub service: String,
}

#[derive(Debug, Clone, Args)]
pub struct UpArgs {
    /// Really remove a service that is off in klab.yaml, with its data.
    #[arg(long, value_name = "SERVICE")]
    pub remove: Vec<String>,
    /// Do not ask before changing machines.
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Clone, Args)]
pub struct StopArgs {
    /// Do not ask, also when this stops several machines.
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Clone, Args)]
pub struct BackupArgs {
    /// Show the backups instead of making one.
    #[arg(long)]
    pub list: bool,
}

#[derive(Debug, Clone, Args)]
pub struct RestoreArgs {
    /// Which one, as in `klab backup --list`. Default: the newest.
    pub backup: Option<String>,
    /// Where the backups are, when klab.yaml does not say it.
    #[arg(long, value_name = "PLACE")]
    pub from: Option<String>,
    /// Test that the backup can be loaded here. Changes nothing.
    #[arg(long)]
    pub check: bool,
    /// Do not first back up what is replaced, for a platform too broken for that.
    #[arg(long)]
    pub without_backup: bool,
    /// Do not ask.
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Clone, Args)]
pub struct UpgradeArgs {
    /// Do not ask.
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Subcommand)]
pub enum AppCommands {
    /// Show the applications, and how many copies are ready.
    List,
}

#[derive(Debug, Clone, Args)]
pub struct LogsArgs {
    /// An application of klab.yaml.
    pub app: String,
    /// Keep showing new lines.
    #[arg(long)]
    pub follow: bool,
}

#[derive(Debug, Subcommand)]
pub enum SecretsCommands {
    /// Make the keys that are missing. `klab up` does this too.
    Create,
    /// Give an application a secret, such as the key of a payment service.
    /// klab asks for the value; it is never an argument.
    Set(SecretsSetArgs),
}

#[derive(Debug, Clone, Args)]
pub struct SecretsSetArgs {
    /// An application of klab.yaml.
    pub app: String,
    /// The name of the environment variable, such as STRIPE_KEY.
    pub name: String,
}

#[derive(Debug, Subcommand)]
pub enum ClusterCommands {
    /// Write k0sctl.yaml for a new cluster, with what klab finds on its first machine.
    Init(ClusterInitArgs),
    /// Validate native k0sctl YAML and the klab platform contract.
    Validate,
    /// Provision every declared host, then run `k0sctl apply`.
    Bootstrap(ConfirmArgs),
    /// Reconcile every declared host prerequisite, then apply native k0sctl YAML.
    Apply(ConfirmArgs),
    /// Display Kubernetes nodes using kubectl.
    Status,
}

#[derive(Debug, Subcommand)]
pub enum NodeCommands {
    /// Inspect a remote host without changing it.
    Inspect(NodeConnectionArgs),
    /// Print the provisioning plan without changing the host.
    Plan(NodeAddArgs),
    /// Add a node using its SSH host name/alias and requested k0s role.
    Add(NodeAddArgs),
    /// Move containers off a node, then take it out of the cluster.
    Remove(NodeRemoveArgs),
    /// List hosts declared in the native k0sctl configuration.
    List,
}

#[derive(Debug, Clone, Args)]
pub struct NodeConnectionArgs {
    /// Address used by SSH. Defaults to --ip for inspection.
    #[arg(long)]
    pub ssh_address: Option<String>,
    /// Node address used as the SSH target for inspection.
    #[arg(long)]
    pub ip: String,
    /// SSH login user. Defaults to the local USER environment variable.
    #[arg(long)]
    pub ssh_user: Option<String>,
    /// SSH port.
    #[arg(long, default_value_t = 22)]
    pub ssh_port: u16,
    /// Private key path. SSH agent/config is used when omitted.
    #[arg(long)]
    pub identity: Option<PathBuf>,
    /// Accept and persist a previously unknown host key during inspection.
    #[arg(long)]
    pub accept_new_host_keys: bool,
    /// SSH connection timeout in seconds.
    #[arg(long, default_value_t = 10)]
    pub connect_timeout: u16,
}

#[derive(Debug, Clone, Args)]
pub struct NodeAddArgs {
    /// Optional positional alias for the target host (kept for compatibility).
    #[arg(value_name = "NODE", conflicts_with = "host")]
    pub node: Option<String>,
    /// Target host IP, DNS name, or OpenSSH alias. Defaults to 127.0.0.1.
    #[arg(long, conflicts_with = "node")]
    pub host: Option<String>,
    /// k0s role to assign to the new node.
    #[arg(long, value_enum, alias = "type", required = true)]
    pub role: NodeRole,
    /// Override the node address used by Kubernetes. Normally auto-detected
    /// from the route the node uses to reach the existing API server.
    #[arg(long)]
    pub private_address: Option<String>,
    /// Override the SSH user resolved from the local OpenSSH configuration.
    #[arg(long = "user", alias = "ssh-user")]
    pub ssh_user: Option<String>,
    /// Override the SSH port resolved from the local OpenSSH configuration.
    #[arg(long)]
    pub ssh_port: Option<u16>,
    /// Override the SSH private key resolved from the local OpenSSH configuration.
    #[arg(long = "key", alias = "identity")]
    pub identity: Option<PathBuf>,
    /// GPU profile. `auto` prepares a GPU node when the target has a working
    /// NVIDIA driver and a CPU node otherwise.
    #[arg(long, value_enum, default_value = "auto")]
    pub gpu: GpuMode,
    /// Let ordinary (CPU) containers run on this GPU worker too. By default a
    /// GPU worker is reserved for GPU containers when another node can run
    /// the ordinary ones.
    #[arg(long)]
    pub shared: bool,
    /// Discover and display the plan without changing the node or cluster.
    #[arg(long)]
    pub dry_run: bool,
    /// Do not ask before changing machines (with klab.yaml).
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ClusterInitArgs {
    /// k0sctl configuration with KLAB_ placeholders. Defaults to klab's own
    /// minimal cluster: k0s, Cilium, CRI-O and crun.
    #[arg(long)]
    pub template: Option<PathBuf>,
    /// The first machine: an IP, DNS name or OpenSSH alias.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Address that Kubernetes uses on this machine. Normally the one it
    /// reaches other networks with.
    #[arg(long)]
    pub private_address: Option<String>,
    /// Override the SSH user resolved from the local OpenSSH configuration.
    #[arg(long = "user")]
    pub ssh_user: Option<String>,
    /// Override the SSH port resolved from the local OpenSSH configuration.
    #[arg(long)]
    pub ssh_port: Option<u16>,
    /// Override the SSH private key resolved from the local OpenSSH configuration.
    #[arg(long = "key")]
    pub identity: Option<PathBuf>,
    /// GPU profile. `auto` prepares a GPU node when the machine has a working
    /// NVIDIA driver and a CPU node otherwise.
    #[arg(long, value_enum, default_value = "auto")]
    pub gpu: GpuMode,
    /// Print the configuration instead of writing it.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub struct NodeRemoveArgs {
    /// Hostname, private address or SSH address shown by `klab node list`.
    #[arg(value_name = "NODE")]
    pub node: String,
    /// Continue even if volumes exist only on this node. Applications lose
    /// access to that data; the files stay on the machine's disk.
    #[arg(long)]
    pub abandon_volumes: bool,
    /// Remove the node without prompting.
    #[arg(long)]
    pub yes: bool,
    /// Show what would happen without changing the node or cluster.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ConfirmArgs {
    /// Confirm host provisioning and/or cluster changes without prompting.
    #[arg(long)]
    pub yes: bool,
    /// Show the planned actions without changing hosts or cluster state.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeRole {
    Controller,
    Worker,
    #[value(name = "controller+worker")]
    #[serde(rename = "controller+worker")]
    ControllerWorker,
}

impl NodeRole {
    pub fn as_k0sctl(&self) -> &'static str {
        match self {
            Self::Controller => "controller",
            Self::Worker => "worker",
            Self::ControllerWorker => "controller+worker",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuMode {
    #[default]
    Auto,
    None,
    Nvidia,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Accelerator {
    None,
    Nvidia,
    Amd,
    Intel,
}

impl Accelerator {
    pub fn as_label_value(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Nvidia => Some("nvidia"),
            Self::Amd => Some("amd"),
            Self::Intel => Some("intel"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_add(extra: &[&str]) -> NodeAddArgs {
        let mut argv = vec!["klab", "node", "add"];
        argv.extend_from_slice(extra);
        let parsed = Cli::try_parse_from(argv).expect("node add arguments should parse");
        let Commands::Node {
            command: NodeCommands::Add(args),
        } = parsed.command
        else {
            panic!("expected node add command");
        };
        args
    }

    #[test]
    fn options_do_not_collide() {
        <Cli as clap::CommandFactory>::command().debug_assert();
    }

    #[test]
    fn node_add_supports_all_roles_without_a_positional_node() {
        for role in ["controller", "worker", "controller+worker"] {
            let args = parse_add(&["--role", role]);
            assert_eq!(args.node, None);
            assert_eq!(args.host, None);
            assert_eq!(args.role.as_k0sctl(), role);
            assert_eq!(args.gpu, GpuMode::Auto);
            assert!(!args.shared);
        }
    }

    #[test]
    fn node_add_accepts_requested_host_user_key_and_gpu() {
        let args = parse_add(&[
            "--role",
            "worker",
            "--gpu=nvidia",
            "--host",
            "gpu-02",
            "--user",
            "ops",
            "--key",
            "/home/ops/.ssh/cluster",
        ]);
        assert_eq!(args.host.as_deref(), Some("gpu-02"));
        assert_eq!(args.ssh_user.as_deref(), Some("ops"));
        assert_eq!(
            args.identity.as_deref(),
            Some(std::path::Path::new("/home/ops/.ssh/cluster"))
        );
        assert_eq!(args.gpu, GpuMode::Nvidia);
    }

    #[test]
    fn positional_node_remains_a_compatibility_alias() {
        let args = parse_add(&["node-02", "--role", "worker"]);
        assert_eq!(args.node.as_deref(), Some("node-02"));
    }

    #[test]
    fn host_and_positional_node_cannot_be_combined() {
        assert!(Cli::try_parse_from([
            "klab", "node", "add", "node-02", "--host", "10.0.0.2", "--role", "worker"
        ])
        .is_err());
    }

    #[test]
    fn node_add_role_is_required() {
        assert!(Cli::try_parse_from(["klab", "node", "add"]).is_err());
    }

    #[test]
    fn legacy_type_flag_is_an_alias_for_role() {
        let args = parse_add(&["--type", "worker"]);
        assert_eq!(args.role, NodeRole::Worker);
    }
}

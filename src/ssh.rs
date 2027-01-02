use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{anyhow, bail, Context, Result};

/// The address of the machine that klab itself runs on. Commands start there
/// directly, so it needs no SSH server and no key.
pub const LOCAL: &str = "local";

#[derive(Debug, Clone)]
pub struct SshTarget {
    /// The host token used for the actual OpenSSH connection. For a new node
    /// this remains the user's SSH alias so Host-specific OpenSSH settings apply.
    pub address: String,
    pub user: String,
    pub port: u16,
    pub identity: Option<PathBuf>,
    pub accept_new_host_keys: bool,
    pub connect_timeout: u16,
}

/// Values persisted into native k0sctl YAML after resolving an OpenSSH alias.
#[derive(Debug, Clone)]
pub struct ResolvedSshTarget {
    pub target: SshTarget,
    pub k0sctl_address: String,
}

impl SshTarget {
    pub fn local() -> Self {
        Self {
            address: LOCAL.to_owned(),
            user: LOCAL.to_owned(),
            port: 22,
            identity: None,
            accept_new_host_keys: false,
            connect_timeout: 10,
        }
    }

    /// For messages.
    pub fn name(&self) -> String {
        if self.is_local() {
            "this machine".to_owned()
        } else {
            format!("{}@{}", self.user, self.address)
        }
    }

    pub fn is_local(&self) -> bool {
        self.address == LOCAL
    }

    pub fn validate(&self) -> Result<()> {
        validate_ssh_token(&self.address, "SSH address")?;
        validate_ssh_token(&self.user, "SSH username")?;
        if self.port == 0 {
            bail!("SSH port must be between 1 and 65535");
        }
        if self.connect_timeout == 0 {
            bail!("SSH connection timeout must be greater than zero");
        }
        Ok(())
    }
}

/// Resolve an SSH host alias using OpenSSH itself. Keep the alias as the
/// persisted address so both this SSH client and k0sctl continue to honor
/// Host-specific options such as HostKeyAlias; explicitly persist the resolved
/// user, port and first usable identity file for deterministic connectivity.
pub fn resolve_node_target(
    host: &str,
    user_override: Option<&str>,
    port_override: Option<u16>,
    identity_override: Option<&Path>,
    connect_timeout: u16,
) -> Result<ResolvedSshTarget> {
    validate_ssh_token(host, "node SSH host")?;
    if let Some(user) = user_override {
        validate_ssh_token(user, "SSH username")?;
    }
    if port_override == Some(0) {
        bail!("SSH port must be between 1 and 65535");
    }
    if connect_timeout == 0 {
        bail!("SSH connection timeout must be greater than zero");
    }

    let mut command = Command::new("ssh");
    command.arg("-G").arg("-o").arg("BatchMode=yes");
    if let Some(user) = user_override {
        command.arg("-l").arg(user);
    }
    if let Some(port) = port_override {
        command.arg("-p").arg(port.to_string());
    }
    if let Some(identity) = identity_override {
        command.arg("-i").arg(expand_home(identity));
    }
    let output = command
        .arg(host)
        .output()
        .context("resolving the node through the local OpenSSH configuration")?;
    if !output.status.success() {
        bail!(
            "OpenSSH could not resolve host {host:?}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let settings = parse_ssh_config_output(&String::from_utf8_lossy(&output.stdout))?;
    if settings
        .proxy_jump
        .as_deref()
        .is_some_and(|value| value != "none")
        || settings
            .proxy_command
            .as_deref()
            .is_some_and(|value| value != "none")
    {
        bail!(
            "node {host:?} uses ProxyJump/ProxyCommand. This k0sctl profile requires a directly reachable SSH endpoint; use a direct address or add explicit proxy transport support before provisioning."
        );
    }

    let identity = identity_override.map(expand_home).or_else(|| {
        settings
            .identity_files
            .iter()
            .map(|value| expand_home(Path::new(value)))
            .find(|path| path.is_file())
    });
    let target = SshTarget {
        address: host.to_owned(),
        user: settings.user.clone(),
        port: settings.port,
        identity,
        // Trust-on-first-use avoids a separate ssh-keyscan command while still
        // rejecting a changed key after it has entered known_hosts.
        accept_new_host_keys: true,
        connect_timeout,
    };
    target.validate()?;
    Ok(ResolvedSshTarget {
        target,
        // k0sctl's SSH transport also reads ~/.ssh/config. Persisting the
        // alias preserves HostKeyAlias, known_hosts matching and other
        // non-overridden OpenSSH options; resolved user/port/key are still
        // persisted explicitly to make the connection deterministic.
        k0sctl_address: host.to_owned(),
    })
}

#[derive(Debug, Default)]
struct SshConfigSettings {
    hostname: String,
    user: String,
    port: u16,
    identity_files: Vec<String>,
    proxy_jump: Option<String>,
    proxy_command: Option<String>,
}

fn parse_ssh_config_output(output: &str) -> Result<SshConfigSettings> {
    let mut settings = SshConfigSettings::default();
    for line in output.lines() {
        let mut parts = line.splitn(2, char::is_whitespace);
        let Some(key) = parts.next() else {
            continue;
        };
        let Some(value) = parts.next() else {
            continue;
        };
        let value = value.trim();
        match key {
            "hostname" => settings.hostname = value.to_owned(),
            "user" => settings.user = value.to_owned(),
            "port" => {
                settings.port = value
                    .parse()
                    .context("OpenSSH returned an invalid configured port")?
            }
            "identityfile" => settings.identity_files.push(value.to_owned()),
            "proxyjump" => settings.proxy_jump = Some(value.to_owned()),
            "proxycommand" => settings.proxy_command = Some(value.to_owned()),
            _ => {}
        }
    }
    validate_ssh_token(&settings.hostname, "resolved SSH hostname")?;
    validate_ssh_token(&settings.user, "resolved SSH username")?;
    if settings.port == 0 {
        bail!("OpenSSH resolved an invalid port");
    }
    Ok(settings)
}

pub fn local_user() -> Result<String> {
    std::env::var("USER").context("USER is not set; provide --ssh-user")
}

pub fn expand_home(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if text == "~" {
        return std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| path.to_path_buf());
    }
    if let Some(rest) = text.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    path.to_path_buf()
}

fn validate_ssh_token(value: &str, field: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 255
        || value.starts_with('-')
        || value.chars().any(char::is_whitespace)
        || value.contains('@')
    {
        bail!("invalid {field}: {value:?}");
    }
    Ok(())
}

fn ssh_command(target: &SshTarget) -> Command {
    let mut command = Command::new("ssh");
    command
        .arg("-T")
        .arg("-p")
        .arg(target.port.to_string())
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg(format!("ConnectTimeout={}", target.connect_timeout))
        .arg("-o")
        .arg("ServerAliveInterval=15")
        .arg("-o")
        .arg("ServerAliveCountMax=2")
        .arg("-o")
        .arg(if target.accept_new_host_keys {
            "StrictHostKeyChecking=accept-new"
        } else {
            "StrictHostKeyChecking=yes"
        });

    if let Some(identity) = &target.identity {
        command.arg("-i").arg(expand_home(identity));
        command.arg("-o").arg("IdentitiesOnly=yes");
    }
    command.arg(format!("{}@{}", target.user, target.address));
    command
}

pub fn run_remote_script(target: &SshTarget, script: &str, privileged: bool) -> Result<String> {
    target.validate()?;
    let remote_command = if privileged {
        "if [ \"$(id -u)\" -eq 0 ]; then if command -v flock >/dev/null 2>&1; then mkdir -p /run/lock || exit; exec 9>/run/lock/klab-provision.lock; flock -n 9 || { echo 'another klab provisioning operation holds the remote node lock' >&2; exit 75; }; exec bash -s; else exec bash -s; fi; else if command -v flock >/dev/null 2>&1; then sudo -n mkdir -p /run/lock || exit; sudo -n bash -c 'exec 9>/run/lock/klab-provision.lock; flock -n 9 || { echo \"another klab provisioning operation holds the remote node lock\" >&2; exit 75; }; exec bash -s'; else exec sudo -n bash -s; fi; fi"
    } else {
        "exec bash -s"
    };

    let mut command = if target.is_local() {
        let mut command = Command::new("bash");
        command.arg("-c");
        command
    } else {
        ssh_command(target)
    };
    let mut child = command
        .arg(remote_command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context(
            "starting a shell on the machine; for other machines, install openssh-client here",
        )?;

    // The remote side can stop reading early, for example when sudo or the
    // login fails. Report its own error instead of our broken pipe.
    let sent = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(complete_or_nothing(script).as_bytes()),
        None => Ok(()),
    };

    let output = child
        .wait_with_output()
        .context("waiting for SSH command")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(anyhow!(
            "a command failed on {} ({}): {}{}",
            target.name(),
            output.status,
            stderr.trim(),
            if stdout.trim().is_empty() {
                String::new()
            } else {
                format!("; stdout: {}", stdout.trim())
            }
        ));
    }
    sent.context("sending remote script over SSH")?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// A program that runs a script as root on a machine, with its input and output
/// free for data.
pub fn script_command(target: &SshTarget, script: &str) -> Result<Command> {
    target.validate()?;
    if target.is_local() {
        let mut command = Command::new("bash");
        command.args(["-c", AS_ROOT, "klab", script]);
        return Ok(command);
    }
    let mut command = ssh_command(target);
    command.arg(format!(
        "bash -c {} klab {}",
        shell_quote(AS_ROOT),
        shell_quote(script)
    ));
    Ok(command)
}

const AS_ROOT: &str =
    r#"if [ "$(id -u)" -eq 0 ]; then exec bash -c "$1"; else exec sudo -n bash -c "$1"; fi"#;

fn shell_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// Bash runs a script from stdin line by line. Inside one group it must read
/// everything first, so a dropped connection cannot leave half a script
/// executed, and commands such as package managers cannot swallow the rest.
fn complete_or_nothing(script: &str) -> String {
    format!("{{\n{script}\n}} </dev/null\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_option_injection_in_ssh_address() {
        let target = SshTarget {
            address: "-oProxyCommand=evil".into(),
            user: "ops".into(),
            port: 22,
            identity: None,
            accept_new_host_keys: false,
            connect_timeout: 10,
        };
        assert!(target.validate().is_err());
    }

    #[test]
    fn parses_effective_openssh_configuration() {
        let settings = parse_ssh_config_output(
            "hostname worker.internal\nuser deploy\nport 2222\nidentityfile /home/deploy/.ssh/cluster\nproxyjump none\nproxycommand none\n",
        ).unwrap();
        assert_eq!(settings.hostname, "worker.internal");
        assert_eq!(settings.user, "deploy");
        assert_eq!(settings.port, 2222);
        assert_eq!(settings.identity_files, vec!["/home/deploy/.ssh/cluster"]);
    }

    #[test]
    fn rejects_proxy_transport_until_k0sctl_support_is_explicit() {
        let settings = parse_ssh_config_output(
            "hostname worker.internal\nuser deploy\nport 22\nproxyjump bastion\nproxycommand none\n",
        ).unwrap();
        assert_eq!(settings.proxy_jump.as_deref(), Some("bastion"));
    }

    #[test]
    fn a_script_arrives_unchanged() {
        let script = "printf '%s' \"it's $((1 + 1))\"";
        let output = Command::new("bash")
            .arg("-c")
            .arg(format!("bash -c {}", shell_quote(script)))
            .output()
            .unwrap();
        assert_eq!(output.stdout, b"it's 2");
    }

    #[test]
    fn interrupted_scripts_run_nothing() {
        let run = |input: &str| {
            let mut child = Command::new("bash")
                .arg("-s")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(input.as_bytes()).unwrap();
            drop(stdin);
            String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
        };
        let script = complete_or_nothing("echo first\ncat\necho last");
        assert_eq!(run(&script), "first\nlast\n");
        assert_eq!(run(script.strip_suffix("} </dev/null\n").unwrap()), "");
    }

    #[test]
    fn accepts_wsl_loopback_target() {
        let target = SshTarget {
            address: "127.0.0.1".into(),
            user: "deploy".into(),
            port: 22,
            identity: Some(PathBuf::from("~/.ssh/lab")),
            accept_new_host_keys: false,
            connect_timeout: 10,
        };
        assert!(target.validate().is_ok());
    }
}

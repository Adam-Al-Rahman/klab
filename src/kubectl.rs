//! Calls to kubectl with the login of one cluster.

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{bail, Context, Result};
use serde_json::Value as JsonValue;

use crate::{config::ClusterFile, k0sctl::export_kubeconfig, tooling};

pub(crate) struct Kubectl {
    pub binary: PathBuf,
    pub kubeconfig: PathBuf,
}

impl Kubectl {
    /// Fetch the login of the cluster from its controller.
    pub fn connect(config: &Path, cluster: &ClusterFile) -> Result<Self> {
        Ok(Self {
            kubeconfig: export_kubeconfig(config, cluster)?,
            binary: tooling::ensure_kubectl(&cluster.kubernetes_version)?,
        })
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(&self.binary);
        command.args(args).env("KUBECONFIG", &self.kubeconfig);
        command
    }

    /// Run with output shown to the operator; returns whether it succeeded.
    pub fn show(&self, args: &[&str]) -> Result<bool> {
        let status = self.command(args).status().context("starting kubectl")?;
        Ok(status.success())
    }

    /// Run with the output going into a new file that only its owner can read.
    pub fn write(&self, args: &[&str], path: &Path) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("creating {}", path.display()))?;
        let status = self
            .command(args)
            .stdout(file)
            .status()
            .context("starting kubectl")?;
        if !status.success() {
            // Half a copy is worse than none.
            let _ = std::fs::remove_file(path);
            bail!("kubectl failed: {status}");
        }
        Ok(())
    }

    pub fn read(&self, args: &[&str]) -> Result<String> {
        let output = self.command(args).output().context("starting kubectl")?;
        if !output.status.success() {
            bail!(
                "kubectl {} failed: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// All objects of a kind, in all namespaces.
    pub fn items(&self, resource: &str) -> Result<Vec<JsonValue>> {
        self.list(resource, &["get", resource, "-A", "-o", "json"])
    }

    pub fn items_in(&self, namespace: &str, resource: &str) -> Result<Vec<JsonValue>> {
        self.list(resource, &["-n", namespace, "get", resource, "-o", "json"])
    }

    fn list(&self, resource: &str, arguments: &[&str]) -> Result<Vec<JsonValue>> {
        let text = self.read(arguments)?;
        let list: JsonValue = serde_json::from_str(&text)
            .with_context(|| format!("parsing the {resource} list from Kubernetes"))?;
        Ok(list["items"].as_array().cloned().unwrap_or_default())
    }

    /// Run with a manifest, which must not appear in the arguments.
    /// Returns whether it succeeded, and what kubectl wrote.
    pub fn send(&self, args: &[&str], manifest: &str) -> Result<(bool, String)> {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .context("starting kubectl")?;
        let sent = child
            .stdin
            .take()
            .context("no input for kubectl")?
            .write_all(manifest.as_bytes());
        let output = child.wait_with_output().context("waiting for kubectl")?;
        if output.status.success() {
            sent.context("sending a manifest to kubectl")?;
        }
        let text = [output.stdout, output.stderr].concat();
        Ok((
            output.status.success(),
            String::from_utf8_lossy(&text).trim().to_owned(),
        ))
    }
}

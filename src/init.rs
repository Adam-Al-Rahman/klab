//! `klab cluster init`: the configuration of a new cluster, made from a
//! template and from what klab finds on the first machine.

use std::{fs, io::Write, net::IpAddr, path::Path};

use anyhow::{bail, Context, Result};

use crate::{
    cli::{ClusterInitArgs, NodeRole},
    config::{node_labels, yaml_quote, ClusterFile},
    provision::{discover_for_api, verify_address_assigned},
    ssh::{expand_home, resolve_node_target},
    tooling,
};

/// Used when no template is given: a cluster without any applications.
const DEFAULT_TEMPLATE: &str = include_str!("../examples/k0sctl.template.yaml");

/// Any public address does: only the route to it is looked up, and nothing is sent.
const ROUTE_PROBE: &str = "1.1.1.1";

/// What the placeholders of a template stand for.
struct FirstNode {
    address: String,
    ssh_host: String,
    ssh_user: String,
    ssh_port: u16,
    ssh_key: Option<String>,
    accelerator: Option<&'static str>,
}

pub fn init_cluster(config: &Path, args: &ClusterInitArgs) -> Result<()> {
    if !args.dry_run && fs::symlink_metadata(config).is_ok() {
        bail!(
            "{} already describes a cluster. Change it by hand, or add machines with `klab node add`.",
            config.display()
        );
    }
    let template = match &args.template {
        Some(path) => fs::read_to_string(path)
            .with_context(|| format!("reading the template {}", path.display()))?,
        None => DEFAULT_TEMPLATE.to_owned(),
    };
    tooling::require_ssh_client()?;
    let resolved = resolve_node_target(
        &args.host,
        args.ssh_user.as_deref(),
        args.ssh_port,
        args.identity.as_deref(),
        10,
    )?;
    let mut target = resolved.target;
    target.accept_new_host_keys = !args.dry_run;
    let facts = discover_for_api(&target, ROUTE_PROBE)?;
    let accelerator = facts.select_accelerator(args.gpu, NodeRole::ControllerWorker)?;
    facts.validate_for(accelerator)?;
    crate::app::print_facts(&facts);

    let address = args
        .private_address
        .clone()
        .unwrap_or_else(|| facts.private_address.clone());
    address.parse::<IpAddr>().with_context(|| {
        format!("no usable network address found on {} ({address:?}); choose one with --private-address", facts.hostname)
    })?;
    if args.private_address.is_some() {
        verify_address_assigned(&target, &address, false)?;
    }
    let rendered = render(
        &template,
        &FirstNode {
            address: address.clone(),
            ssh_host: resolved.k0sctl_address,
            ssh_user: target.user.clone(),
            ssh_port: target.port,
            ssh_key: target
                .identity
                .as_ref()
                .map(|path| expand_home(path).to_string_lossy().into_owned()),
            accelerator: accelerator.as_label_value(),
        },
    )?;
    // The first machine is the whole cluster at first, so a changing address is
    // allowed here, unlike in `node add`.
    if facts.private_address_dynamic && address == facts.private_address {
        eprintln!(
            "Warning: {address} was given out by DHCP. The cluster stops working when it changes, so reserve it for this machine in your router or cloud network."
        );
    }
    if args.dry_run {
        print!("{rendered}");
        return Ok(());
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(config)
        .with_context(|| format!("creating {}", config.display()))?;
    file.write_all(rendered.as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| format!("writing {}", config.display()))?;
    println!(
        "Created {} for {} ({address}, {}). Create the cluster with: klab --config {} cluster bootstrap",
        config.display(),
        facts.hostname,
        accelerator.as_label_value().unwrap_or("no GPU"),
        config.display()
    );
    Ok(())
}

fn render(template: &str, node: &FirstNode) -> Result<String> {
    let values = [
        ("KLAB_NODE_ADDRESS", Some(node.address.clone())),
        ("KLAB_SSH_HOST", Some(yaml_quote(&node.ssh_host)?)),
        ("KLAB_SSH_USER", Some(yaml_quote(&node.ssh_user)?)),
        ("KLAB_SSH_PORT", Some(node.ssh_port.to_string())),
        (
            "KLAB_SSH_KEY",
            node.ssh_key.as_deref().map(yaml_quote).transpose()?,
        ),
    ];
    let mut lines = Vec::new();
    for line in template.lines() {
        // Comments may explain the placeholders.
        if line.trim_start().starts_with('#') {
            lines.push(line.to_owned());
            continue;
        }
        // Checked before anything is filled in, because a value may contain anything.
        for word in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if word.starts_with("KLAB_")
                && word != "KLAB_NODE_LABELS"
                && !values.iter().any(|(name, _)| *name == word)
            {
                bail!("the template contains the unknown placeholder {word}");
            }
        }
        if line.trim() == "- KLAB_NODE_LABELS" {
            let indent = &line[..line.len() - line.trim_start().len()];
            for label in node_labels(node.accelerator) {
                lines.push(format!("{indent}- {}", yaml_quote(&label)?));
            }
            continue;
        }
        let mut line = line.to_owned();
        let mut keep = true;
        for (name, value) in &values {
            if line.contains(name) {
                match value {
                    Some(value) => line = line.replace(name, value),
                    // Without a key, OpenSSH's own choice applies.
                    None => keep = false,
                }
            }
        }
        if keep {
            lines.push(line);
        }
    }
    let mut rendered = lines.join("\n");
    rendered.push('\n');
    let cluster = ClusterFile::parse(&rendered)
        .context("the template does not give a valid configuration")?;
    match cluster.hosts.as_slice() {
        [host] if host.private_address == node.address => {}
        [_] => bail!("the template must use KLAB_NODE_ADDRESS as the privateAddress of its host"),
        hosts => bail!(
            "the template must describe exactly one host, not {}; add the others with `klab node add`",
            hosts.len()
        ),
    }
    if cluster.hosts[0].accelerator.as_deref() != node.accelerator {
        bail!("the template must have `- KLAB_NODE_LABELS` under labels.apply of its host, so that a GPU is found");
    }
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(accelerator: Option<&'static str>) -> FirstNode {
        FirstNode {
            address: "10.1.2.3".into(),
            ssh_host: "127.0.0.1".into(),
            ssh_user: "ops".into(),
            ssh_port: 2222,
            ssh_key: Some("/home/ops/.ssh/id_ed25519".into()),
            accelerator,
        }
    }

    #[test]
    fn default_template_describes_the_detected_machine() {
        let text = render(DEFAULT_TEMPLATE, &node(None)).unwrap();
        let cluster = ClusterFile::parse(&text).unwrap();
        let host = &cluster.hosts[0];
        assert_eq!(cluster.api_address, "10.1.2.3");
        assert_eq!(
            (
                host.ssh_user.as_str(),
                host.ssh_port,
                host.identity.as_deref()
            ),
            ("ops", 2222, Some("/home/ops/.ssh/id_ed25519"))
        );
        assert!(host.runs_general_workloads);
        assert!(text.contains("k8sServiceHost: 10.1.2.3"));
        assert!(text.contains("klab.io/node-type=cpu"));
        assert!(text
            .lines()
            .all(|line| line.starts_with('#') || !line.contains("KLAB_")));
    }

    #[test]
    fn a_gpu_machine_is_labelled_for_the_device_plugin() {
        let text = render(DEFAULT_TEMPLATE, &node(Some("nvidia"))).unwrap();
        let cluster = ClusterFile::parse(&text).unwrap();
        assert_eq!(cluster.hosts[0].accelerator.as_deref(), Some("nvidia"));
    }

    #[test]
    fn no_key_line_is_written_without_a_key() {
        let mut machine = node(None);
        machine.ssh_key = None;
        let text = render(DEFAULT_TEMPLATE, &machine).unwrap();
        assert!(!text.contains("keyPath"));
    }

    #[test]
    fn refuses_templates_that_would_ignore_the_machine() {
        let fixed = DEFAULT_TEMPLATE.replace("KLAB_NODE_ADDRESS", "192.0.2.10");
        assert!(render(&fixed, &node(None)).is_err());
        let unlabelled = DEFAULT_TEMPLATE.replace("- KLAB_NODE_LABELS", "- a=b");
        assert!(render(&unlabelled, &node(Some("nvidia"))).is_err());
    }

    #[test]
    fn refuses_misspelt_placeholders() {
        let wrong = DEFAULT_TEMPLATE.replace("KLAB_SSH_USER", "KLAB_SSH_USR");
        let error = render(&wrong, &node(None)).unwrap_err().to_string();
        assert!(error.contains("KLAB_SSH_USR"), "{error}");
    }

    #[test]
    fn values_cannot_add_yaml() {
        let mut machine = node(None);
        machine.ssh_user = "ops\nroot: true".into();
        assert!(render(DEFAULT_TEMPLATE, &machine).is_err());
    }
}

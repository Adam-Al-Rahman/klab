//! The commands that work from `klab.yaml`.

use std::{
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};

use crate::{
    cli::{InitArgs, PlanArgs},
    config::ClusterFile,
    platform::Platform,
    render::{differences, discover, render, Machine},
};

const NEW_FILE: &str = "\
# The whole platform. `klab plan` shows what a change would do.
name: NAME
nodes:
  # More machines: host is an IP address or SSH name, and each needs a role
  # (controller, worker or controller+worker).
  - host: local
    gpu: auto # none: do not use the GPU
";

/// Where klab keeps what it makes from a `klab.yaml`.
struct Paths {
    config: PathBuf,
    secrets: PathBuf,
}

impl Paths {
    fn new(file: &Path, name: &str) -> Result<Self> {
        let folder = file.parent().unwrap_or(Path::new("")).join(".klab");
        let home = std::env::var_os("HOME").context("HOME is not set")?;
        Ok(Self {
            config: folder.join("k0sctl.yaml"),
            secrets: Path::new(&home).join(".klab-secrets").join(name),
        })
    }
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
    let platform = Platform::load(file)?;
    let paths = Paths::new(file, &platform.name)?;
    let (current, machines, new) = prepare(&platform, &paths)?;
    if args.full {
        print!("{new}");
        return Ok(());
    }
    print_machines(&machines);
    match current {
        None => println!("\nThis is a new cluster: everything will be installed."),
        Some(current) => {
            let changes = differences(&current, &new)?;
            if changes.is_empty() {
                println!("\nNothing to change.");
            } else {
                println!("\nChanges:");
                changes.iter().for_each(|line| println!("  {line}"));
            }
        }
    }
    Ok(())
}

/// The configuration in use, the machines, and the configuration that `klab.yaml` asks for.
fn prepare(platform: &Platform, paths: &Paths) -> Result<(Option<String>, Vec<Machine>, String)> {
    let current = match fs::read_to_string(&paths.config) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => {
            return Err(error).with_context(|| format!("reading {}", paths.config.display()))
        }
    };
    let cluster = current.as_deref().map(ClusterFile::parse).transpose()?;
    if let Some(cluster) = cluster.as_ref().filter(|c| c.name != platform.name) {
        bail!(
            "the cluster here is called {}, and a cluster cannot be renamed. Put `name: {}` back",
            cluster.name,
            cluster.name
        );
    }
    let machines = discover(platform, cluster.as_ref())?;
    let new = render(platform, &machines, &paths.secrets)?;
    Ok((current, machines, new))
}

fn print_machines(machines: &[Machine]) {
    println!("{:<20} {:<16} {:<18} GPU", "MACHINE", "ADDRESS", "ROLE");
    for machine in machines {
        println!(
            "{:<20} {:<16} {:<18} {}",
            machine.hostname,
            machine.address,
            machine.role.as_k0sctl(),
            machine.accelerator.unwrap_or("-")
        );
    }
}

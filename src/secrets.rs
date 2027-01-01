//! The keys of a platform. They exist only in `~/.klab-secrets/<name>/` and on
//! the controllers, never in Git, in logs or in the arguments of a command.

use std::{
    fs::{self, DirBuilder, OpenOptions, Permissions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};

use crate::ssh::{run_remote_script, SshTarget};

pub const ENCRYPTION: &str = "encryption-config.yaml";

/// A cluster with data, and the key that it uses now.
const KEY_IN_USE: &str = "\
if [ -e /etc/k0s/encryption-config.yaml ] && [ -e /var/lib/k0s/pki ]; then
  sha256sum /etc/k0s/encryption-config.yaml | cut -d' ' -f1
fi
";

/// Make what is missing. Never replaces a key: what it encrypted would be lost.
pub fn create(folder: &Path, controllers: &[SshTarget]) -> Result<()> {
    let path = folder.join(ENCRYPTION);
    let have = match fs::read(&path) {
        Ok(text) => Some(format!("{:x}", Sha256::digest(text))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
    };
    for controller in controllers {
        let in_use = run_remote_script(controller, KEY_IN_USE, true)
            .context("checking whether this machine has a cluster")?;
        let in_use = in_use.trim();
        if in_use.is_empty() || have.as_deref() == Some(in_use) {
            continue;
        }
        let problem = if have.is_none() {
            "is missing"
        } else {
            "is another key"
        };
        bail!(
            "{} has a cluster, but its key {} {problem}. With a wrong key, the cluster cannot read its own passwords. Restore the folder {} from your backup",
            controller.name(),
            path.display(),
            folder.display()
        );
    }

    for folder in [folder.parent().context("no parent folder")?, folder] {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(folder)
            .with_context(|| format!("creating {}", folder.display()))?;
        fs::set_permissions(folder, Permissions::from_mode(0o700))?;
    }
    if have.is_some() {
        fs::set_permissions(&path, Permissions::from_mode(0o600))?;
        return Ok(());
    }
    let text = format!(
        "\
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources: [secrets]
    providers:
      - secretbox:
          keys:
            - name: key-1
              secret: {}
      - identity: {{}}
",
        STANDARD.encode(random()?)
    );
    write_private(&path, &text)?;
    println!(
        "Created {}. Keep a copy of this folder outside this machine: without it, a backup of the cluster cannot be read.",
        path.display()
    );
    Ok(())
}

/// Complete or not at all, and readable by the owner only.
fn write_private(path: &Path, text: &str) -> Result<()> {
    let temporary = path.with_extension("new");
    let _ = fs::remove_file(&temporary);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .with_context(|| format!("creating {}", temporary.display()))?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(&temporary, path).with_context(|| format!("creating {}", path.display()))
}

pub fn random() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .context("reading random numbers from Linux")?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn makes_a_private_key_once() {
        let home = tempfile::tempdir().unwrap();
        let folder = home.path().join("all").join("lab");
        create(&folder, &[]).unwrap();
        let path = folder.join(ENCRYPTION);
        let first = fs::read_to_string(&path).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&folder), mode(&path)), (0o700, 0o600));

        let root: serde_yaml::Value = serde_yaml::from_str(&first).unwrap();
        let key = &root["resources"][0]["providers"][0]["secretbox"]["keys"][0]["secret"];
        assert_eq!(STANDARD.decode(key.as_str().unwrap()).unwrap().len(), 32);

        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        create(&folder, &[]).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), first);
        assert_eq!(mode(&path), 0o600);
    }
}

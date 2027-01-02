//! The keys of a platform. They exist only in `~/.klab-secrets/<name>/` and on
//! the controllers, never in Git, in logs or in the arguments of a command.

use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, OpenOptions, Permissions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::{Digest, Sha256};

use crate::ssh::{run_remote_script, SshTarget};

pub const ENCRYPTION: &str = "encryption-config.yaml";
const PASSWORDS: &str = "passwords.yaml";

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

/// Passwords and certificate authorities. Made when first asked for, and then
/// always the same, so that a platform can be built again with its old data.
pub struct Store {
    folder: PathBuf,
    passwords: BTreeMap<String, String>,
    changed: bool,
}

impl Store {
    pub fn open(folder: &Path) -> Result<Self> {
        let path = folder.join(PASSWORDS);
        let passwords = match fs::read_to_string(&path) {
            Ok(text) => serde_yaml::from_str(&text)
                .with_context(|| format!("{} is damaged", path.display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => return Err(error).with_context(|| format!("reading {}", path.display())),
        };
        Ok(Self {
            folder: folder.to_owned(),
            passwords,
            changed: false,
        })
    }

    pub fn password(&mut self, name: &str) -> Result<String> {
        if let Some(password) = self.passwords.get(name) {
            return Ok(password.clone());
        }
        // Letters and digits only, so that it fits into addresses unchanged.
        let password = hex(&random()?);
        self.passwords.insert(name.to_owned(), password.clone());
        self.changed = true;
        Ok(password)
    }

    /// A password that was made before.
    pub fn known(&self, name: &str) -> Option<String> {
        self.passwords.get(name).cloned()
    }

    /// A secret of an application that only its owner knows, such as the key of
    /// a payment service.
    pub fn set_app_secret(&mut self, app: &str, name: &str, value: &str) {
        self.passwords
            .insert(format!("app/{app}/{name}"), value.to_owned());
        self.changed = true;
    }

    pub fn app_secrets(&self, app: &str) -> BTreeMap<&str, &str> {
        let start = format!("app/{app}/");
        self.passwords
            .iter()
            .filter_map(|(key, value)| Some((key.strip_prefix(&start)?, value.as_str())))
            .collect()
    }

    /// Changes when the text changes, and cannot be used to guess the text.
    pub fn fingerprint(&mut self, text: &str) -> Result<String> {
        let key = self.password("fingerprint")?;
        // Hashing twice, each time with the key, is how HMAC prevents forgery.
        let inner = Sha256::digest(format!("{key}{text}"));
        Ok(hex(
            &Sha256::digest([key.as_bytes(), &inner[..]].concat())[..8]
        ))
    }

    pub fn save(&mut self) -> Result<()> {
        if self.changed {
            write_private(
                &self.folder.join(PASSWORDS),
                &serde_yaml::to_string(&self.passwords)?,
            )?;
            self.changed = false;
        }
        Ok(())
    }

    /// A certificate authority for ten years: its certificate and its key.
    pub fn authority(&mut self, name: &str, title: &str) -> Result<(String, String)> {
        let path = |ending: &str| self.folder.join(format!("{name}.{ending}"));
        let (key, certificate) = (path("key"), path("crt"));
        if !key.exists() {
            if certificate.exists() {
                bail!(
                    "{} is missing, but its certificate is there. Restore the key from your backup",
                    key.display()
                );
            }
            write_private(
                &key,
                &openssl(&["ecparam", "-name", "prime256v1", "-genkey", "-noout"])?,
            )?;
        }
        if !certificate.exists() {
            let key = key.to_str().context("the path is not valid text")?;
            let text = openssl(&[
                "req",
                "-x509",
                "-new",
                "-key",
                key,
                "-sha256",
                "-days",
                "3650",
                "-subj",
                &format!("/CN=klab {title}"),
                "-addext",
                "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ])?;
            write_private(&certificate, &text)?;
        }
        Ok((fs::read_to_string(certificate)?, fs::read_to_string(key)?))
    }
}

fn openssl(arguments: &[&str]) -> Result<String> {
    let output = Command::new("openssl")
        .args(arguments)
        .output()
        .context("klab makes certificates with openssl. Install it: sudo apt install openssl")?;
    if !output.status.success() {
        bail!(
            "openssl: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    String::from_utf8(output.stdout).context("reading the answer of openssl")
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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

    #[test]
    fn passwords_and_authorities_stay_the_same() {
        let folder = tempfile::tempdir().unwrap();
        let mut store = Store::open(folder.path()).unwrap();
        let (first, other) = (store.password("a").unwrap(), store.password("b").unwrap());
        assert!(first.len() == 64 && first != other);
        store.save().unwrap();
        let authority = store.authority("ca", "test").unwrap();
        assert!(authority.0.contains("BEGIN CERTIFICATE"));
        // CloudNativePG reads only this format.
        assert!(authority.1.contains("BEGIN EC PRIVATE KEY"));

        let mut again = Store::open(folder.path()).unwrap();
        assert_eq!(again.password("a").unwrap(), first);
        assert_eq!(again.authority("ca", "test").unwrap(), authority);
        for name in ["passwords.yaml", "ca.key"] {
            let mode = fs::metadata(folder.path().join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        fs::remove_file(folder.path().join("ca.key")).unwrap();
        assert!(again.authority("ca", "test").is_err());
    }
}
